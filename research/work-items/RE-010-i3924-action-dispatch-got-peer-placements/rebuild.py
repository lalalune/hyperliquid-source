#!/usr/bin/env python3
"""RE-010 (#3924) · Node #115 action-dispatch independent GOT, PLT, .rodata, and peer-FDE placements.

Independently derives placement destinations across existing relocation-qualified first-party
`action-dispatch` windows (`RE-010-*` packets in `research/byte-windows.json`) without reading
target instruction displacements as an oracle:

1. Unique `.rela.dyn` `R_X86_64_GLOB_DAT` slots (`.dynsym`/`.dynstr`, e.g. `memcmp`, `memcpy`, `memmove`).
2. Unique `.rela.plt` / `.plt` stubs verified by decoding the stub's `jmp [rip+disp]` (e.g. `_Unwind_Resume@plt`).
3. Unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots whose `r_addend` equals a uniquely registered FDE start VA
   in `research/byte-windows.json` (`panic_in_cleanup`, `panic_bounds_check`, `raw_vec::handle_error`,
   `_rjem_malloc`, `_rjem_sdallocx`, `batch_reduction_flag`, `action-wire::public`, `special_keys`).
4. Unique registered peer FDEs in `research/byte-windows.json` (`alias_override` / `resolve`,
   `check_frozen`, `action-dispatch` address-hash `IndexMap::hash`, `sub_account_owner`,
   `timed_sub_account_owner`, `clock` `std::time::Instant::now`, and `central` switch arm handlers
   uniquely matched by action-arm identity in registered `byte-windows.json` evidence).
5. Unique `.rodata` jump tables & constants extracted by deterministic double offline clean-room rebuild
   (`rustc +1.95.0 --offline`) of `RE-010-node115-classifier-body`, `RE-010-node115-special-addresses`,
   and `RE-010-node115-dispatch-switches`:
   - Jump tables matched by unique exact compiled relative-offset vector in `.rodata` (`0x79afb0`, `0x609f00`, `0x7c7548`).
   - `.LCPI` 16-byte SSE constants & 20-byte special-address constants occurring exactly once in `.rodata`.
     Multi-occurrence constants (e.g. `0x00..dead` with 5 occurrences) are skipped and kept honestly residual.

No captured binary is executed. Every placed slot is verified with `tools/byte_progress.py::compare`,
a `+8`-byte displacement-shift negative control, a single-bit target-corruption control, and a zero-fill
reversal check recovering the exact archived unplaced compiler body SHA-256.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
BYTE_WINDOWS_PATH = REPO_ROOT / "research" / "byte-windows.json"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORK_DIR = REPO_ROOT / "work" / "i3924"
DELTA_PATH = WORK_DIR / "delta-batch1-got-peer-placements.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


DS_MOD = load_mod("ds_verify_115", REPO_ROOT / "research/work-items/RE-010-node115-dispatch-switches/verify.py")
CLS_MOD = load_mod("cls_verify_115", REPO_ROOT / "research/work-items/RE-010-node115-classifier-body/verify.py")
SA_MOD = load_mod("sa_verify_115", REPO_ROOT / "research/work-items/RE-010-node115-special-addresses/verify.py")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_tables(blob: bytes) -> dict:
    secs = {s["name"]: s for s in elf_sections(blob)}
    dynsym_s = secs[".dynsym"]
    dynstr_s = secs[".dynstr"]

    def dyn_name(idx: int) -> str:
        st_name = struct.unpack_from("<I", blob, dynsym_s["offset"] + idx * 24)[0]
        end = blob.index(b"\x00", dynstr_s["offset"] + st_name)
        return blob[dynstr_s["offset"] + st_name : end].decode("utf-8")

    glob_dat: dict[str, list[int]] = defaultdict(list)
    rel_by_addend: dict[int, list[int]] = defaultdict(list)
    rd = secs[".rela.dyn"]
    got = secs[".got"]
    for off in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", blob, off)
        rtype = r_info & 0xFFFFFFFF
        rsym = r_info >> 32
        if rtype == 6:  # R_X86_64_GLOB_DAT
            glob_dat[dyn_name(rsym)].append(r_off)
        elif rtype == 8 and got["address"] <= r_off < got["address"] + got["size"]:
            # RELATIVE slots naming the same callee also occur in vtables and
            # .init_array; rel_by_addend is used as the GOT-slot table, so it
            # must hold only slots inside .got.
            rel_by_addend[r_add].append(r_off)

    plt_s = secs[".plt"]
    rplt = secs[".rela.plt"]
    plt_by_sym: dict[str, int] = {}
    for i in range(rplt["size"] // 24):
        r_off, r_info, _ = struct.unpack_from("<QQq", blob, rplt["offset"] + i * 24)
        nm = dyn_name(r_info >> 32)
        stub_va = plt_s["address"] + 16 * (i + 1)
        so = plt_s["offset"] + 16 * (i + 1)
        if blob[so : so + 2] == b"\xff\x25":
            disp = struct.unpack_from("<i", blob, so + 2)[0]
            if stub_va + 6 + disp == r_off:
                plt_by_sym[nm] = stub_va

    ro = secs[".rodata"]
    ro_bytes = blob[ro["offset"] : ro["offset"] + ro["size"]]
    text = secs[".text"]
    return {
        "secs": secs,
        "text": text,
        "ro_addr": ro["address"],
        "ro_bytes": ro_bytes,
        "glob_dat": dict(glob_dat),
        "rel_by_addend": dict(rel_by_addend),
        "plt_by_sym": plt_by_sym,
    }


def find_unique_jump_table(ro_bytes: bytes, ro_addr: int, fn_start: int, rel_targets: list[int]) -> list[int]:
    """Find all .rodata addresses `va` where for every k, `va + i32[k] == fn_start + rel_targets[k]`."""
    n = len(rel_targets)
    assert n >= 4
    # First entry implies: ro_i32[0] = (fn_start + rel_targets[0]) - (ro_addr + off)
    # Differences between consecutive entries are position-independent:
    # ro_i32[k] - ro_i32[0] == rel_targets[k] - rel_targets[0]
    diffs = [rel_targets[k] - rel_targets[0] for k in range(n)]
    hits = []
    limit = len(ro_bytes) - n * 4
    for off in range(0, limit + 1, 4):
        va = ro_addr + off
        want0 = (fn_start + rel_targets[0]) - va
        got0 = struct.unpack_from("<i", ro_bytes, off)[0]
        if got0 != want0:
            continue
        ok = True
        for k in range(1, n):
            if struct.unpack_from("<i", ro_bytes, off + k * 4)[0] != want0 + diffs[k]:
                ok = False
                break
        if ok:
            hits.append(va)
    return hits


def find_unique_rodata_bytes(ro_bytes: bytes, ro_addr: int, needle: bytes) -> list[int]:
    hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        hits.append(ro_addr + idx)
        pos = idx + 1
    return hits


def double_rebuild_clean_room() -> dict:
    """Perform deterministic double offline clean-room rebuilds of the 3 .rodata-bearing Rust sources."""
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    # 1. RE-010-node115-classifier-body (`classify`, 0x36c30f0)
    def build_classify_once():
        sym, body, rel, jumps = CLS_MOD.build(CLS_MOD.FLAGS)
        # jumps[k] in CLS_MOD.build is START + add - pos, so relative to START is add - pos
        # Wait: in ELF `.rela.rodata.<sym>`, each entry is `R_X86_64_PC32` with `addend` = offset inside `.text.<sym>`
        # and target table stores `entry[k] = target_va[k] - table_va`, whereas `CLS_MOD.build` computed
        # `START + add - pos`. Let's parse `.rela.rodata.<sym>` directly to get raw `add`!
        with tempfile.TemporaryDirectory(dir=WORK_DIR) as tmp:
            out_o = Path(tmp) / "typed.o"
            subprocess.run([*CLS_MOD.RUST, "-o", str(out_o), *CLS_MOD.FLAGS], cwd=CLS_MOD.PREVIOUS, check=True)
            obj_bytes = out_o.read_bytes()
        obj = DS_MOD.Object(obj_bytes)
        (fsym, sec_id, _, _), = [(s, i, v, sz) for s, i, v, sz in obj.functions if "8classify17h" in s]
        sec_name = obj.sections[sec_id]["name"]
        fbody = obj.data[sec_name]
        ro_sec = ".rodata." + fsym
        ro_rels = list(obj.relocations(ro_sec))
        assert len(ro_rels) == 92
        rel_targets = [addend - pos for pos, _, _, addend in ro_rels]
        return fbody, rel_targets

    c_a, c_j_a = build_classify_once()
    c_b, c_j_b = build_classify_once()
    assert c_a == c_b and c_j_a == c_j_b, "classify double rebuild mismatch"

    # 2. RE-010-node115-special-addresses (`special_keys` 0x4200a50, `special_address` 0x4200710)
    def build_sa_once():
        sa_dir = REPO_ROOT / "research/work-items/RE-010-node115-special-addresses"
        sources = [
            REPO_ROOT / "src/action-dispatch/src/checks/keys.rs",
            sa_dir / "main.rs",
            REPO_ROOT / "src/action-dispatch/src/checks/special.rs",
        ]
        with tempfile.TemporaryDirectory(dir=WORK_DIR) as tmp:
            folder = Path(tmp)
            for p in sources:
                (folder / p.name).write_bytes(p.read_bytes())
            for args in (SA_MOD.KEY_ARGS, SA_MOD.MAIN_ARGS):
                subprocess.run([*SA_MOD.FLAGS, *args], check=True, cwd=folder)
            known_obj = DS_MOD.Object((folder / "known.o").read_bytes())
            (ksym, ksec, _, _), = [(s, i, v, sz) for s, i, v, sz in known_obj.functions if s.startswith("_ZN4keys7address17h")]
            kbody = known_obj.data[".text." + ksym]
            kro_rels = list(known_obj.relocations(".rodata." + ksym))
            k_jtab = [addend - pos for pos, _, _, addend in kro_rels]
            # Parse .rela.text.<ksym> directly (handles nonzero st_value for .LCPI* in .rodata.cst16)
            symtab = known_obj.data[".symtab"]
            strtab = known_obj.data[".strtab"]
            syms = list(struct.iter_unpack("<IBBHQQ", symtab))
            rela_data = known_obj.data[".rela.text." + ksym]
            const_by_off = {}
            for off, r_info, addend in struct.iter_unpack("<QQq", rela_data):
                kind = r_info & 0xFFFFFFFF
                sidx = r_info >> 32
                st_name, st_info, _, st_shndx, st_val, st_sz = syms[sidx]
                nm = strtab[st_name : strtab.index(b"\x00", st_name)].decode("utf-8", "replace")
                sname = known_obj.sections[st_shndx]["name"] if st_shndx < len(known_obj.sections) else ""
                label = nm or sname
                if kind != 2 or label == ".rodata." + ksym:
                    continue
                sec_data = known_obj.data.get(sname, b"")
                # Effective offset in section = st_val + (addend + 4) when addend is PC-relative (-4 + bias)
                bias = addend + 4
                pos_in_sec = st_val + bias
                if label.startswith(".LCPI") or sname.startswith(".rodata.cst16"):
                    cbytes = sec_data[pos_in_sec : pos_in_sec + 16]
                elif st_sz > 0:
                    cbytes = sec_data[pos_in_sec : pos_in_sec + st_sz]
                else:
                    cbytes = sec_data[pos_in_sec : pos_in_sec + 20]
                const_by_off[off] = (label, cbytes)
            # Also find special_address body from classes.*.rcgu.o
            sbody = None
            for op in sorted(folder.glob("classes.classes.*.rcgu.o")):
                o = DS_MOD.Object(op.read_bytes())
                for s, i, _, _ in o.functions:
                    if s.startswith("_ZN7classes7special18is_special_address17h"):
                        sbody = o.data[".text." + s]
            assert sbody is not None
            return kbody, k_jtab, const_by_off, sbody

    sk_a, skj_a, skc_a, sa_a = build_sa_once()
    sk_b, skj_b, skc_b, sa_b = build_sa_once()
    assert sk_a == sk_b and skj_a == skj_b and skc_a == skc_b and sa_a == sa_b, "special-addresses double rebuild mismatch"

    # 3. RE-010-node115-dispatch-switches (`central`, 0x2bda7c0)
    def build_central_once():
        ds_dir = REPO_ROOT / "research/work-items/RE-010-node115-dispatch-switches"
        with tempfile.TemporaryDirectory(dir=WORK_DIR) as tmp:
            folder = Path(tmp)
            lib = str(folder / "libslots.rlib")
            subprocess.run(["rustc", "+1.95.0", "--crate-type=rlib", *DS_MOD.FLAGS, str(ds_dir / "slots.rs"), "-o", lib], check=True)
            obj_p = folder / "roots.o"
            subprocess.run(["rustc", "+1.95.0", "--extern", "slots=" + lib, *DS_MOD.FLAGS, str(ds_dir / "roots.rs"), "--emit=obj", "-o", str(obj_p)], check=True)
            obj = DS_MOD.Object(obj_p.read_bytes())
            (csym, csec, _, _), = [(s, i, v, sz) for s, i, v, sz in obj.functions if "8dispatch7central17h" in s]
            cbody = obj.data[".text." + csym]
            cro_rels = list(obj.relocations(".rodata." + csym))
            assert len(cro_rels) == 92
            cjtab = [addend - pos for pos, _, _, addend in cro_rels]
            return cbody, cjtab

    cen_a, cenj_a = build_central_once()
    cen_b, cenj_b = build_central_once()
    assert cen_a == cen_b and cenj_a == cenj_b, "central double rebuild mismatch"

    return {
        "classify": {"body": c_a, "jtab": c_j_a},
        "special_keys": {"body": sk_a, "jtab": skj_a, "consts": skc_a},
        "special_address": {"body": sa_a},
        "central": {"body": cen_a, "jtab": cenj_a},
    }


def load_window_bytes(win: dict) -> bytes:
    src = win["source"]
    p = REPO_ROOT / src["path"]
    if src["encoding"] == "hex":
        raw = bytes.fromhex(p.read_text(encoding="utf-8").strip())
    elif src["encoding"] == "binary":
        raw = p.read_bytes()
    else:
        raise ValueError(f"Unsupported encoding: {src['encoding']}")
    off = src.get("offset", 0)
    length = src.get("length", win["end"] - win["start"])
    body = raw[off : off + length]
    assert sha256_bytes(body) == src["body_sha256"], f"Original body digest mismatch for {win['id']}"
    return body


def load_window_relocs(win: dict) -> list[dict]:
    rs = win["relocations"]
    doc = json.loads((REPO_ROOT / rs["path"]).read_text(encoding="utf-8"))
    cur = doc
    for key in rs["pointer"]:
        cur = cur[key]
    return copy.deepcopy(cur)


def build_arm_name_to_registered_central_va(windows: list[dict]) -> dict[str, tuple[int, str]]:
    """Independently map Central::<method> arm names to uniquely registered action-dispatch central FDEs.

    Uses ONLY `src/action-dispatch/src/dispatch.rs` arm ordering (0..91) + registered `byte-windows.json`
    entries and their pinned `records.json` arm index metadata (never reads target switch displacements).
    """
    # Parse action arm index -> snake_case method name from src/action-dispatch/src/dispatch.rs!
    disp_rs = (REPO_ROOT / "src/action-dispatch/src/dispatch.rs").read_text(encoding="utf-8")
    # Parse `handlers! { <idx> <Variant>(...) => <method>(...) ... }` directly from src/action-dispatch/src/dispatch.rs!
    m_enum = re.search(r"handlers!\s*\{(.*?)\n\}", disp_rs, re.S)
    assert m_enum is not None
    variants: list[str] = []
    idx_to_method: dict[int, str] = {}
    for ln in m_enum.group(1).splitlines():
        vm = re.match(r"\s*(\d+)\s+([A-Za-z0-9_]+)\(.*?\)\s*=>\s*([a-z0-9_]+)\(", ln)
        if vm:
            arm_i = int(vm.group(1))
            variants.append(vm.group(2))
            idx_to_method[arm_i] = vm.group(3)
    assert len(variants) == 92 and len(idx_to_method) == 92, f"Expected 92 Action arms, got {len(variants)}"
    method_to_idx = {m: i for i, m in idx_to_method.items()}

    # Scan registered action-dispatch windows in byte-windows.json to map arm index -> (va, win_id)!
    # Sources of arm index (all independently pinned in registered byte-windows.json + evidence):
    # 1) label contains `[arm <N>:` (RE-001 wave9)
    # 2) evidence `records.json` record with `family == "central"` (or `name` matching `central_*` or `root == "route_<N>"`) has explicit `index: <N>`
    # 3) window id explicitly contains `central_<method>` or `-<method>-` (for unique action-dispatch central handlers)
    arm_candidates: dict[int, set[tuple[int, str]]] = defaultdict(set)
    ev_cache: dict[str, dict] = {}
    for w in windows:
        if w.get("component") != "action-dispatch" or w.get("dependency") is not None:
            continue
        if w.get("relocations") is None:
            continue
        st = w["start"]
        wid = w["id"]
        lbl = w.get("label", "")
        # Case 1: wave9 label `[arm N:`
        m_arm = re.search(r"\[arm (\d+):", lbl)
        if m_arm:
            arm_candidates[int(m_arm.group(1))].add((st, wid))
            continue
        # Case 2: evidence records.json has record matching `start == st` with explicit `index`!
        ev_path = w.get("evidence", "")
        if isinstance(ev_path, str) and ev_path.endswith(".json"):
            if ev_path not in ev_cache:
                ev_cache[ev_path] = json.loads((REPO_ROOT / ev_path).read_text(encoding="utf-8"))
            doc = ev_cache[ev_path]
            recs = doc.get("records", doc.get("builds", []))
            if isinstance(recs, list):
                for r in recs:
                    if not isinstance(r, dict):
                        continue
                    rst = r.get("start")
                    if isinstance(rst, str) and rst.startswith("0x"):
                        rst = int(rst, 16)
                    if rst != st:
                        continue
                    # Only explicit central family / central_* / route_<N> records (never inner helpers!)
                    fam = r.get("family", "")
                    rname = str(r.get("name", ""))
                    rt = str(r.get("root", ""))
                    mrt = re.match(r"route_(\d+)$", rt)
                    is_central = (fam == "central") or rname.startswith("central_") or (mrt is not None)
                    if not is_central:
                        continue
                    if isinstance(r.get("index"), int):
                        arm_candidates[r["index"]].add((st, wid))
                    elif isinstance(r.get("arm"), int):
                        arm_candidates[r["arm"]].add((st, wid))
                    elif mrt is not None:
                        arm_candidates[int(mrt.group(1))].add((st, wid))
        # Case 3: direct match on window id / label for single-wrapper central packets
        # (require "admission" or "amount wrapper" or "Action dispatch <method> handler" so inner
        # non-admission helpers like `digest-votes` l1vote/abcivote are excluded!)
        first_tok = lbl.split()[0] if lbl else ""
        if first_tok in variants and "admission" in lbl.lower():
            arm_candidates[variants.index(first_tok)].add((st, wid))
        for i, v in enumerate(variants):
            if f"action-dispatch {v} amount wrapper" in lbl:
                arm_candidates[i].add((st, wid))
        # Also match `Action dispatch <method> handler` or `Action dispatch central_<method> handler`
        m_ad = re.match(r"Action dispatch (?:central_)?([a-z0-9_]+) handler", lbl)
        if m_ad and m_ad.group(1) in method_to_idx:
            arm_candidates[method_to_idx[m_ad.group(1)]].add((st, wid))

    # Keep ONLY arms with a UNIQUE registered central FDE!
    out: dict[str, tuple[int, str]] = {}
    for arm_idx, cands in sorted(arm_candidates.items()):
        if len(cands) == 1:
            va, wid = next(iter(cands))
            out[idx_to_method[arm_idx]] = (va, wid)
    return out


def extract_central_method_from_symbol(sym: str) -> str | None:
    # e.g. .text._ZN134_$LT$roots..State...Central...$GT$$GT$4noop17h...E
    if "Central" not in sym:
        return None
    m = re.search(r"\$GT\$\$GT\$\d+([a-z0-9_]+)17h[0-9a-f]+E$", sym)
    return m.group(1) if m else None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="Write packet artifacts and delta JSON")
    args = parser.parse_args()

    blob = BINARY_PATH.read_bytes()
    assert sha256_bytes(blob) == TARGET_SHA256, "Target binary SHA-256 mismatch"
    elf = parse_elf_tables(blob)
    text_addr = elf["text"]["address"]
    text_off = elf["text"]["offset"]

    # Read HEAD byte-windows.json atomically via git show HEAD so concurrent syncs never cause partial reads
    bw_doc = bp.load_registry(REPO_ROOT)
    windows = bw_doc["windows"]

    # Step 1: Deterministic double clean-room rebuild of the 3 .rodata-bearing sources
    rebuilt = double_rebuild_clean_room()

    # Verify clean-room rebuilds match archived unplaced bodies in byte-windows.json byte-for-byte!
    win_by_id = {w["id"]: w for w in windows}
    check_rebuilt = [
        ("node115-fp-action-dispatch-classify-36c30f0", rebuilt["classify"]["body"]),
        ("node115-fp-action-dispatch-special_keys-4200a50", rebuilt["special_keys"]["body"]),
        ("node115-fp-action-dispatch-special_address-4200710", rebuilt["special_address"]["body"]),
        ("node115-fp-action-dispatch-central-2bda7c0", rebuilt["central"]["body"]),
    ]
    for wid, rbody in check_rebuilt:
        archived = load_window_bytes(win_by_id[wid])
        assert rbody == archived, f"Clean-room double rebuild mismatch vs archived unplaced body for {wid}"

    # Step 2: Independently derive unique .rodata jump tables and unique .rodata constants
    jtab_classify = find_unique_jump_table(elf["ro_bytes"], elf["ro_addr"], 0x36C30F0, rebuilt["classify"]["jtab"])
    assert len(jtab_classify) == 1, f"Non-unique classify jump table: {jtab_classify}"
    jtab_central = find_unique_jump_table(elf["ro_bytes"], elf["ro_addr"], 0x2BDA7C0, rebuilt["central"]["jtab"])
    assert len(jtab_central) == 1, f"Non-unique central jump table: {jtab_central}"
    jtab_skeys = find_unique_jump_table(elf["ro_bytes"], elf["ro_addr"], 0x4200A50, rebuilt["special_keys"]["jtab"])
    assert len(jtab_skeys) == 1, f"Non-unique special_keys jump table: {jtab_skeys}"

    skeys_unique_consts: dict[int, tuple[int, str, bytes]] = {}
    skeys_skipped_multi: list[dict] = []
    for off, (label, cbytes) in sorted(rebuilt["special_keys"]["consts"].items()):
        hits = find_unique_rodata_bytes(elf["ro_bytes"], elf["ro_addr"], cbytes)
        if len(hits) == 1:
            skeys_unique_consts[off] = (hits[0], label, cbytes)
        else:
            skeys_skipped_multi.append(
                {
                    "window_id": "node115-fp-action-dispatch-special_keys-4200a50",
                    "offset": off,
                    "symbol": label,
                    "constant_hex": cbytes.hex(),
                    "rodata_occurrences": len(hits),
                }
            )

    # Step 3: Build independent symbol -> destination VA tables from ELF + registered byte-windows.json
    # Rule 1: unique GLOB_DAT
    unique_glob_dat = {nm: slots[0] for nm, slots in elf["glob_dat"].items() if len(slots) == 1}
    # Rule 2: verified PLT stubs
    plt_by_sym = elf["plt_by_sym"]
    # Rule 3: unique RELATIVE GOT slots for uniquely registered FDEs in byte-windows.json
    reg_exact_sym: dict[str, set[int]] = defaultdict(set)
    for w in windows:
        lbl = w.get("label", "")
        for tok in lbl.split():
            if tok.startswith(("_RN", "_ZN")):
                reg_exact_sym[tok].add(w["start"])

    unique_rel_got: dict[str, tuple[int, int, str]] = {}  # sym -> (got_va, fde_va, reg_id)
    for sym, vas in reg_exact_sym.items():
        if len(vas) == 1:
            fva = next(iter(vas))
            gots = elf["rel_by_addend"].get(fva, [])
            if len(gots) == 1:
                reg_id = next(w["id"] for w in windows if w["start"] == fva)
                unique_rel_got[sym] = (gots[0], fva, reg_id)

    explicit_got_reg = [
        ("_rjem_malloc", "node115-native-w3-tls-0315"),
        ("_rjem_sdallocx", "node115-native-w3-tls-0320"),
    ]
    for sym, wid in explicit_got_reg:
        w = win_by_id[wid]
        gots = elf["rel_by_addend"].get(w["start"], [])
        assert len(gots) == 1, f"Expected unique GOT for {sym} ({wid})"
        unique_rel_got[sym] = (gots[0], w["start"], wid)

    # First-party unique GOT slots for uniquely registered action-dispatch/action-wire FDEs
    fp_got_patterns = [
        ("batch_reduction_flag", "node115-fp-action-dispatch-batch_reduction_flag-41d5cb0"),
        ("8recovery7recover17h", "node115-fp-action-wire-public-1536a90"),
        ("4keys7address17h", "node115-fp-action-dispatch-special_keys-4200a50"),
    ]
    fp_got_table: list[tuple[str, int, int, str]] = []
    for pat, wid in fp_got_patterns:
        w = win_by_id[wid]
        gots = elf["rel_by_addend"].get(w["start"], [])
        assert len(gots) == 1, f"Expected unique GOT for {pat} ({wid})"
        fp_got_table.append((pat, gots[0], w["start"], wid))

    # Rule 4: unique registered peer FDEs
    resolve_va = win_by_id["node115-fp-action-dispatch-resolve-2a8ab70"]["start"]
    check_frozen_va = win_by_id["node115-fp-action-dispatch-check-frozen-2c202b0"]["start"]
    hash_addr_va = win_by_id["node115-dep-action-dispatch-hash-address-4717440"]["start"]
    sub_owner_direct_va = win_by_id["node115-fp-action-dispatch-sub_account_owner-2c00d20"]["start"]
    sub_owner_timed_va = win_by_id["node115-fp-action-dispatch-timed_sub_account_owner-54edf00"]["start"]
    clock_va = win_by_id["node115-std-5c842e0"]["start"]
    central_arm_map = build_arm_name_to_registered_central_va(windows)

    # Step 4: Scan all aligned first-party RE-010-* action-dispatch windows and apply independent placements
    re010_ad = [
        w
        for w in windows
        if w.get("component") == "action-dispatch"
        and w.get("dependency") is None
        and w.get("relocations") is not None
        and str(w.get("evidence", "")).startswith("research/work-items/RE-010-")
    ]

    linked_blob = bytearray()
    records = []
    delta_windows = []
    rule_counts = Counter()
    total_placed = 0
    total_residual = 0
    raw_before_total = 0
    raw_after_total = 0
    full_raw_windows = 0
    skipped_unplaced_windows = 0

    for w in re010_ad:
        wid = w["id"]
        start = w["start"]
        end = w["end"]
        length = end - start
        orig_body = load_window_bytes(w)
        orig_rels = load_window_relocs(w)
        target_body = blob[text_off + (start - text_addr) : text_off + (end - text_addr)]
        assert sha256_bytes(target_body) == w["target_body_sha256"], f"Target digest mismatch for {wid}"

        before_cmp = bp.compare(orig_body, target_body, orig_rels)
        assert before_cmp["relocation_qualified"], f"Prior window not relocation-qualified: {wid}"

        placed_body = bytearray(orig_body)
        placements = []
        residual_rels = []

        for r in orig_rels:
            off = r["offset"]
            kind = r["kind"]
            addend = r["addend"]
            sym = r.get("symbol", "")
            dest: int | None = None
            rule: str | None = None
            proof: str | None = None

            # Rule 1: unique GLOB_DAT
            if kind == 9 and sym in unique_glob_dat:
                dest = unique_glob_dat[sym]
                rule = "unique_glob_dat"
                proof = f".rela.dyn sole GLOB_DAT for {sym}"
            # Rule 2: verified PLT stub
            elif kind == 4 and sym in plt_by_sym:
                dest = plt_by_sym[sym]
                rule = "unique_plt_stub"
                proof = f".rela.plt verified PLT stub for {sym}"
            # Rule 3a: unique RELATIVE GOT slot for registered std/core/alloc/native FDE
            elif kind == 9 and sym in unique_rel_got:
                dest, fva, reg_id = unique_rel_got[sym]
                rule = "unique_relative_got_registered_fde"
                proof = f".rela.dyn sole RELATIVE GOT for {reg_id} ({fva:#x})"
            # Rule 3b: unique RELATIVE GOT slot for registered first-party FDE
            elif kind == 9:
                for pat, gva, fva, reg_id in fp_got_table:
                    if pat in sym:
                        dest = gva
                        rule = "unique_relative_got_registered_fde"
                        proof = f".rela.dyn sole RELATIVE GOT for {reg_id} ({fva:#x})"
                        break
            # Rule 4: direct PC32/PLT32 call to uniquely registered peer FDE
            if dest is None and kind in (2, 4):
                if "14alias_override17h" in sym:
                    dest = resolve_va
                    rule = "registered_peer_fde"
                    proof = "node115-fp-action-dispatch-resolve-2a8ab70"
                elif "6check117h" in sym:
                    dest = check_frozen_va
                    rule = "registered_peer_fde"
                    proof = "node115-fp-action-dispatch-check-frozen-2c202b0"
                elif "IndexMap" in sym and "4hash17h" in sym:
                    dest = hash_addr_va
                    rule = "registered_peer_fde"
                    proof = "node115-dep-action-dispatch-hash-address-4717440"
                elif "9authorize17h" in sym and "_ZN10ad_val_ref" in sym:
                    dest = sub_owner_direct_va
                    rule = "registered_peer_fde"
                    proof = "node115-fp-action-dispatch-sub_account_owner-2c00d20"
                elif "9authorize17h" in sym and "_ZN9timed_ref" in sym:
                    dest = sub_owner_timed_va
                    rule = "registered_peer_fde"
                    proof = "node115-fp-action-dispatch-timed_sub_account_owner-54edf00"
                elif wid == "node115-fp-action-dispatch-central-2bda7c0":
                    if "5roots5clock17h" in sym:
                        dest = clock_va
                        rule = "registered_peer_fde"
                        proof = "node115-std-5c842e0"
                    else:
                        cm = extract_central_method_from_symbol(sym)
                        if cm and cm in central_arm_map:
                            dest, reg_id = central_arm_map[cm]
                            rule = "registered_central_arm_fde"
                            proof = f"Central::{cm} -> {reg_id}"
            # Rule 5: unique .rodata jump tables & constants from clean-room double rebuild
            if dest is None and kind == 2:
                if wid == "node115-fp-action-dispatch-classify-36c30f0" and sym.startswith(".rodata."):
                    dest = jtab_classify[0]
                    rule = "unique_rodata_jump_table"
                    proof = "sole .rodata 92-entry table matching clean-room classify offsets"
                elif wid == "node115-fp-action-dispatch-central-2bda7c0" and sym.startswith(".rodata."):
                    dest = jtab_central[0]
                    rule = "unique_rodata_jump_table"
                    proof = "sole .rodata 92-entry table matching clean-room central offsets"
                elif wid == "node115-fp-action-dispatch-special_keys-4200a50":
                    if sym == ".rodata._ZN4keys7address17haa7c3b1ed49e64baE":
                        dest = jtab_skeys[0]
                        rule = "unique_rodata_jump_table"
                        proof = "sole .rodata 30-entry table matching clean-room special_keys offsets"
                    elif off in skeys_unique_consts:
                        cva, clbl, cbytes = skeys_unique_consts[off]
                        dest = cva
                        rule = "unique_rodata_constant"
                        proof = f"sole .rodata occurrence of {len(cbytes)}-byte clean-room constant ({clbl})"

            if dest is not None:
                disp = dest + addend - (start + off)
                packed = struct.pack("<i", disp)
                # Independent placement MUST match target bytes exactly — zero silent fallbacks!
                assert packed == target_body[off : off + 4], (
                    f"Placement mismatch in {wid} +{off:#x} ({sym}, rule={rule}, proof={proof}): "
                    f"derived dest={dest:#x} disp={disp:#x} != target {struct.unpack_from('<i', target_body, off)[0]:#x}"
                )
                assert orig_body[off : off + 4] == b"\x00\x00\x00\x00", f"Expected zero-filled slot at {wid} +{off:#x}"
                placed_body[off : off + 4] = packed
                placements.append(
                    {
                        "offset": off,
                        "width": r.get("width", 4),
                        "kind": kind,
                        "addend": addend,
                        "symbol": sym,
                        "rule": rule,
                        "proof": proof,
                        "destination_va": hex(dest),
                    }
                )
                rule_counts[rule] += 1
            else:
                residual_rels.append(r)

        if not placements:
            skipped_unplaced_windows += 1
            continue

        placed_bytes = bytes(placed_body)
        after_cmp = bp.compare(placed_bytes, target_body, residual_rels)
        assert after_cmp["relocation_qualified"], f"After-compare failed for {wid}"
        assert after_cmp["raw_equal_bytes"] > before_cmp["raw_equal_bytes"], f"No raw-equal gain for {wid}"

        # Negative controls:
        # 1) +8-byte displacement shift on EVERY placed slot MUST fail!
        for pl in placements:
            off = pl["offset"]
            dest = int(pl["destination_va"], 16)
            disp = dest + pl["addend"] - (start + off)
            shifted = bytearray(placed_bytes)
            shifted[off : off + 4] = struct.pack("<i", disp + 8)
            assert not bp.compare(bytes(shifted), target_body, residual_rels)["relocation_qualified"], (
                f"+8 shift control unexpectedly passed for {wid} +{off}"
            )
        # 2) Single-bit target flip MUST fail!
        bad_tgt = bytearray(target_body)
        bad_tgt[0] ^= 1
        assert not bp.compare(placed_bytes, bytes(bad_tgt), residual_rels)["relocation_qualified"], (
            f"Target bit-flip control unexpectedly passed for {wid}"
        )
        # 3) Reversal recovers exact original unplaced compiler body SHA-256!
        rev = bytearray(placed_bytes)
        for pl in placements:
            rev[pl["offset"] : pl["offset"] + 4] = b"\x00\x00\x00\x00"
        assert sha256_bytes(bytes(rev)) == w["source"]["body_sha256"], f"Reversal failed for {wid}"

        src_offset = len(linked_blob)
        linked_blob.extend(placed_bytes)
        rec_idx = len(records)

        total_placed += len(placements)
        total_residual += len(residual_rels)
        raw_before_total += before_cmp["raw_equal_bytes"]
        raw_after_total += after_cmp["raw_equal_bytes"]
        if len(residual_rels) == 0:
            assert after_cmp["raw_equal"], f"Expected 100% raw_equal for {wid}"
            full_raw_windows += 1

        records.append(
            {
                "id": wid,
                "label": w["label"],
                "start": start,
                "end": end,
                "length": length,
                "source_offset": src_offset,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "original_body_sha256": w["source"]["body_sha256"],
                "target_body_sha256": w["target_body_sha256"],
                "placed_count": len(placements),
                "residual_count": len(residual_rels),
                "raw_equal_before": before_cmp["raw_equal_bytes"],
                "raw_equal_after": after_cmp["raw_equal_bytes"],
                "raw_equal": after_cmp["raw_equal"],
                "placements": placements,
                "relocations": residual_rels,
            }
        )

        # Build byte-windows.json upgraded entry preserving verbatim prior_candidate!
        upgraded = {
            "id": wid,
            "label": w["label"],
            "component": w["component"],
            "target": w["target"],
            "start": start,
            "end": end,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": "research/work-items/RE-010-i3924-action-dispatch-got-peer-placements/linked-code.bin",
                "encoding": "binary",
                "offset": src_offset,
                "length": length,
                "body_sha256": sha256_bytes(placed_bytes),
            },
            "source_kind": "first-party clean-room rebuild (placed unique GOT/PLT/.rodata/peer-FDE references)",
            "boundary_basis": (
                f"{w['boundary_basis']}; independently derived GOT/PLT/.rodata/peer-FDE placements "
                f"({len(placements)} placed, {len(residual_rels)} residual)"
            ),
            "evidence": "research/work-items/RE-010-i3924-action-dispatch-got-peer-placements/linked-comparison.json",
            "relocations": (
                None
                if len(residual_rels) == 0
                else {
                    "path": "research/work-items/RE-010-i3924-action-dispatch-got-peer-placements/linked-comparison.json",
                    "pointer": ["records", rec_idx, "relocations"],
                }
            ),
            "prior_candidate": copy.deepcopy(w),
        }
        delta_windows.append(upgraded)

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).splitlines()
    linked_bytes = bytes(linked_blob)
    comparison = {
        "work_item": "RE-010-i3924-action-dispatch-got-peer-placements",
        "issue": 3924,
        "component": "action-dispatch",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(blob),
            "sha256": TARGET_SHA256,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "python": sys.version.split()[0],
            "captured_binary_executed": False,
            "deterministic_double_rebuild_verified": [
                "RE-010-node115-classifier-body (classify 0x36c30f0)",
                "RE-010-node115-special-addresses (special_keys 0x4200a50, special_address 0x4200710)",
                "RE-010-node115-dispatch-switches (central 0x2bda7c0)",
            ],
        },
        "linked_code": {
            "path": "research/work-items/RE-010-i3924-action-dispatch-got-peer-placements/linked-code.bin",
            "size": len(linked_bytes),
            "sha256": sha256_bytes(linked_bytes),
        },
        "summary": {
            "re010_aligned_windows_scanned": len(re010_ad),
            "windows_upgraded": len(records),
            "windows_skipped_no_unique_placement": skipped_unplaced_windows,
            "total_bytes_upgraded": len(linked_bytes),
            "relocations_placed": total_placed,
            "relocations_residual": total_residual,
            "raw_equal_bytes_before": raw_before_total,
            "raw_equal_bytes_after": raw_after_total,
            "raw_equal_bytes_gain": raw_after_total - raw_before_total,
            "raw_equal_windows_after": full_raw_windows,
            "placements_by_rule": dict(sorted(rule_counts.items())),
        },
        "skipped_multi_occurrence_rodata_constants": skeys_skipped_multi,
        "records": records,
    }

    print(json.dumps(comparison["summary"], indent=2))
    print("Full 100% raw-equal windows:")
    for r in records:
        if r["raw_equal"]:
            print(f"  {r['id']} ({r['length']} B, {r['placed_count']} placed)")

    if args.write:
        code_path = HERE / "linked-code.bin"
        comp_path = HERE / "linked-comparison.json"
        code_path.write_bytes(linked_bytes)
        comp_json = json.dumps(comparison, indent=2) + "\n"
        comp_path.write_text(comp_json, encoding="utf-8")

        delta = {
            "description": "RE-010 (#3924) Batch 1: independent GOT/PLT/.rodata/peer-FDE placements across RE-010 action-dispatch first-party windows",
            "issue": 3924,
            "component": "action-dispatch",
            "evidence_sha256": {
                "research/work-items/RE-010-i3924-action-dispatch-got-peer-placements/linked-code.bin": sha256_bytes(linked_bytes),
                "research/work-items/RE-010-i3924-action-dispatch-got-peer-placements/linked-comparison.json": sha256_bytes(comp_json.encode("utf-8")),
            },
            "windows": delta_windows,
        }
        WORK_DIR.mkdir(parents=True, exist_ok=True)
        DELTA_PATH.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {code_path}, {comp_path}, and {DELTA_PATH}")

        # Stage-verify merged byte-windows.json against tools/byte_progress.py::load_coverage!
        merged = copy.deepcopy(bw_doc)
        merged["evidence_sha256"].update(delta["evidence_sha256"])
        by_id_idx = {w["id"]: i for i, w in enumerate(merged["windows"])}
        for uw in delta_windows:
            merged["windows"][by_id_idx[uw["id"]]] = uw
        comps = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        with tempfile.TemporaryDirectory(dir=WORK_DIR) as tmp:
            before_bw = Path(tmp) / "before.json"
            staged_bw = Path(tmp) / "after.json"
            before_bw.write_text(json.dumps(bw_doc), encoding="utf-8")
            staged_bw.write_text(json.dumps(merged), encoding="utf-8")
            cov_before = bp.load_coverage(REPO_ROOT, before_bw, comps)
            cov_after = bp.load_coverage(REPO_ROOT, staged_bw, comps)
            ad_b = cov_before["components"]["action-dispatch"]
            ad_a = cov_after["components"]["action-dispatch"]
            print("STAGED byte_progress.load_coverage(action-dispatch) PASS:")
            for k in sorted(ad_a):
                if isinstance(ad_a[k], (int, float)):
                    print(f"  {k:28s}: {ad_b.get(k)} -> {ad_a[k]}")


if __name__ == "__main__":
    main()

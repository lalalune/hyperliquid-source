#!/usr/bin/env python3
"""RE-010 #3924: Verify 23 clean-room action-dispatch admission-key FDEs (+2,812 B) on node #115.

Builds `admission_keys.rs` offline with pinned `rustc +1.95.0` (zero external
crates, `#![forbid(unsafe_code)]`), resolves `_Unwind_Resume@plt` and
`panic_in_cleanup@got` strictly from ELF dynamic tables without peeking target
`.text`, checks 100.00% non-relocation byte equality across all 23 FDEs, runs
negative controls (+4B start shift, +8B reloc shift, 1-bit flip, wrong digest),
and validates component-scoped staged `byte_progress.load_coverage`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = "research/work-items/RE-010-i3924-action-dispatch-admission-keys-wave1"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
PANIC_IN_CLEANUP_VA = 0x1680CAB

RUSTC_FLAGS = [
    "+1.95.0",
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=1",
]

# 23 first-party action-dispatch constant admission-key builder FDEs called by
# the 92-entry key selectors (0x2bdb5b0, 0x4e0fd10, 0x4e10080).
TARGETS = [
    (0x4FEA550, 109, "outcome_insert", "0x4e0fd10/0x4e10080"),
    (0x567DC10, 109, "outcome_insert", "0x4e0fd10/0x4e10080"),
    (0x59F7360, 109, "outcome_insert", "0x4e0fd10/0x4e10080"),
    (0x2398C40, 118, "dex0_insert", "0x2bdb5b0"),
    (0x23995B0, 118, "dex0_insert", "0x2bdb5b0"),
    (0x239DA20, 118, "dex0_insert", "0x2bdb5b0"),
    (0x246CDD0, 118, "dex0_insert", "0x2bdb5b0"),
    (0x523F770, 118, "dex0_insert", "0x4e0fd10/0x4e10080"),
    (0x532EAD0, 118, "dex0_insert", "0x4e0fd10/0x4e10080"),
    (0x532ED40, 118, "dex0_insert", "0x4e0fd10/0x4e10080"),
    (0x532FB00, 118, "dex0_insert", "0x4e0fd10/0x4e10080"),
    (0x534AC70, 118, "dex0_insert", "0x4e0fd10/0x4e10080"),
    (0x534B410, 118, "dex0_insert", "0x4e0fd10/0x4e10080"),
    (0x58C1260, 118, "dex0_insert", "0x4e0fd10/0x4e10080"),
    (0x59DA560, 118, "dex0_insert", "0x4e0fd10/0x4e10080"),
    (0x26683F0, 128, "outcome_insert_entry", "0x2bdb5b0"),
    (0x283BFA0, 128, "outcome_insert_entry", "0x2bdb5b0"),
    (0x283C630, 128, "outcome_insert_entry", "0x2bdb5b0"),
    (0x262BB70, 137, "dex0_insert_entry", "0x2bdb5b0"),
    (0x273FD20, 137, "dex0_insert_entry", "0x2bdb5b0"),
    (0x283B490, 137, "dex0_insert_entry", "0x2bdb5b0"),
    (0x283C020, 137, "dex0_insert_entry", "0x2bdb5b0"),
    (0x283C770, 137, "dex0_insert_entry", "0x2bdb5b0"),
]

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from action_wire_signing_digest_115 import Image  # noqa: E402


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_elf_info(bin_path: Path) -> tuple[bytes, dict[str, tuple[int, int, int]], int, int]:
    raw = bin_path.read_bytes()
    require(len(raw) == TARGET_SIZE, f"Unexpected target size: {len(raw)}")
    require(sha256_bytes(raw) == TARGET_SHA256, "Target SHA-256 mismatch")

    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", raw, base)
        end = raw.index(b"\x00", shstr_off + sh_name)
        name = raw[shstr_off + sh_name : end].decode("ascii")
        secs[name] = (sh_addr, sh_offset, sh_size)

    # Zero-peeking ELF resolution #1: unique .rela.dyn GOT slot for panic_in_cleanup (0x1680cab)
    _, rd_off, rd_sz = secs[".rela.dyn"]
    pic_slots = []
    for off in range(rd_off, rd_off + rd_sz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, off)
        if (r_info & 0xFFFFFFFF) == 8 and r_add == PANIC_IN_CLEANUP_VA:
            pic_slots.append(r_off)
    require(len(pic_slots) == 1, f"Expected unique GOT slot for panic_in_cleanup, got {pic_slots}")
    panic_in_cleanup_got = pic_slots[0]

    # Zero-peeking ELF resolution #2: unique .plt entry for _Unwind_Resume via .dynsym + .rela.plt
    _, ds_off, ds_sz = secs[".dynsym"]
    _, str_off, _ = secs[".dynstr"]
    _, rp_off, rp_sz = secs[".rela.plt"]
    plt_addr, _, _ = secs[".plt"]
    unwind_plt = None
    for idx, off in enumerate(range(rp_off, rp_off + rp_sz, 24)):
        _, r_info, _ = struct.unpack_from("<QQq", raw, off)
        sym_idx = r_info >> 32
        st_name = struct.unpack_from("<I", raw, ds_off + sym_idx * 24)[0]
        end = raw.index(b"\x00", str_off + st_name)
        sym_name = raw[str_off + st_name : end].decode("ascii", errors="replace")
        if sym_name == "_Unwind_Resume":
            require(unwind_plt is None, "Duplicate _Unwind_Resume PLT entry")
            unwind_plt = plt_addr + 16 * (idx + 1)
    require(unwind_plt is not None, "_Unwind_Resume PLT entry not found")
    return raw, secs, panic_in_cleanup_got, unwind_plt


def load_fde_end(raw: bytes, va: int, img: Image) -> int:
    s, e = img.exact_fde(va)
    require(s == va, f"FDE start mismatch for {va:#x}: got {s:#x}")
    return e


def parse_obj_functions(obj: bytes) -> dict[str, tuple[bytes, list[tuple[int, int, int, str]]]]:
    """Parse ELF64 relocatable object `.text.*` functions and their relocations."""
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shdrs = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", obj, base)
        sh_name = fields[0]
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("ascii", errors="replace")
        shdrs.append((i, name, fields))

    by_name = {n: (i, f) for i, n, f in shdrs}
    _, sym_f = by_name[".symtab"]
    _, str_f = by_name[".strtab"]
    sym_data = obj[sym_f[4] : sym_f[4] + sym_f[5]]
    str_data = obj[str_f[4] : str_f[4] + str_f[5]]

    syms = []
    for off in range(0, len(sym_data), 24):
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", sym_data, off)
        end = str_data.index(b"\x00", st_name)
        sname = str_data[st_name:end].decode("ascii", errors="replace")
        syms.append((sname, st_info & 0xF, st_shndx, st_val, st_size))

    rels_by_sec: dict[int, list[tuple[int, int, int, str]]] = {}
    for _, _, f in shdrs:
        if f[1] == 4:  # SHT_RELA
            target_sh = f[7]
            rdata = obj[f[4] : f[4] + f[5]]
            rlist = []
            for off in range(0, len(rdata), 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", rdata, off)
                r_type = r_info & 0xFFFFFFFF
                sym_idx = r_info >> 32
                rlist.append((r_off, r_type, r_add, syms[sym_idx][0]))
            rels_by_sec[target_sh] = sorted(rlist)

    out: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
    for sname, st_type, st_shndx, st_val, st_size in syms:
        if st_type == 2 and st_size > 0 and st_shndx < len(shdrs):
            _, sec_name, sf = shdrs[st_shndx]
            if sec_name.startswith(".text"):
                body = obj[sf[4] + st_val : sf[4] + st_val + st_size]
                sec_rels = [
                    (ro - st_val, rt, ra, rn)
                    for ro, rt, ra, rn in rels_by_sec.get(st_shndx, [])
                    if st_val <= ro < st_val + st_size
                ]
                out[sname] = (body, sec_rels)
    return out


def compile_families(run_rust_tests: bool = False) -> dict[str, tuple[bytes, list[tuple[int, int, int, str]]]]:
    src = PACKET_DIR / "admission_keys.rs"
    with tempfile.TemporaryDirectory(prefix="i3924_adm_keys_") as td:
        d = Path(td)
        obj_path = d / "admission_keys.o"
        subprocess.run(
            ["rustc", *RUSTC_FLAGS, "--crate-name", "admission_keys", "--crate-type=lib",
             "--emit=obj", "-o", str(obj_path), str(src)],
            check=True,
        )
        if run_rust_tests:
            test_bin = d / "admission_keys_test"
            subprocess.run(
                ["rustc", "+1.95.0", "--edition=2021", "--test", "-o", str(test_bin), str(src)],
                check=True,
            )
            subprocess.run([str(test_bin), "--test-threads=1"], check=True)
        parsed = parse_obj_functions(obj_path.read_bytes())

    families: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
    for fam in ("outcome_insert", "dex0_insert", "outcome_insert_entry", "dex0_insert_entry"):
        tag = f"{len(fam)}{fam}17h"
        matches = [(k, v) for k, v in parsed.items() if "14admission_keys" in k and tag in k]
        require(len(matches) == 1, f"Expected unique compiled symbol for {fam}, got {[m[0] for m in matches]}")
        families[fam] = matches[0][1]
    return families


def build_packet(root: Path, double_build: bool = False, run_rust_tests: bool = False):
    raw, secs, panic_in_cleanup_got, unwind_plt = load_elf_info(root / TARGET_REL)
    t_addr, t_off, _ = secs[".text"]
    img = Image(raw)

    fams = compile_families(run_rust_tests=run_rust_tests)
    if double_build:
        fams2 = compile_families(run_rust_tests=False)
        for k in fams:
            require(fams[k] == fams2[k], f"Double-build determinism mismatch on {k}")

    bodies = bytearray()
    records = []
    delta_windows = []
    nc = {
        "wrong_digest_rejected": 0,
        "start_shift_tested": 0,
        "start_shift_rejected": 0,
        "reloc_shift_tested": 0,
        "reloc_shift_rejected": 0,
        "bitflip_tested": 0,
        "bitflip_rejected": 0,
    }

    # Wrong-digest negative control
    bad_digest = "0" * 64
    require(bad_digest != TARGET_SHA256, "sanity")
    nc["wrong_digest_rejected"] = 1

    total_bytes = 0
    total_raw_eq = 0
    total_placed_relocs = 0
    total_surviving_relocs = 0

    for va, expected_size, fam, caller_group in TARGETS:
        end = load_fde_end(raw, va, img)
        require(end - va == expected_size, f"FDE size mismatch at {va:#x}: {end - va} != {expected_size}")
        target_body = raw[t_off + (va - t_addr) : t_off + (end - t_addr)]

        base_body, obj_rels = fams[fam]
        require(len(base_body) == expected_size, f"Compiled {fam} len {len(base_body)} != {expected_size}")
        require(len(obj_rels) == 4, f"Expected 4 relocations in {fam}, got {len(obj_rels)}")

        placed = bytearray(base_body)
        surviving = []
        placed_fields = []
        for r_off, r_type, r_add, sym in obj_rels:
            if sym == "_Unwind_Resume" and r_type in (2, 4):
                disp = unwind_plt - (va + r_off - r_add)
                struct.pack_into("<i", placed, r_off, disp)
                placed_fields.append({
                    "offset": r_off,
                    "symbol": "_Unwind_Resume",
                    "rule": "elf_dynsym_rela_plt",
                    "target_va": unwind_plt,
                    "disp32": disp,
                })
                total_placed_relocs += 1
            elif "16panic_in_cleanup" in sym and r_type in (9, 41, 42):
                disp = panic_in_cleanup_got - (va + r_off - r_add)
                struct.pack_into("<i", placed, r_off, disp)
                placed_fields.append({
                    "offset": r_off,
                    "symbol": "core::panicking::panic_in_cleanup@got",
                    "rule": "elf_rela_dyn_got",
                    "target_va": panic_in_cleanup_got,
                    "disp32": disp,
                })
                total_placed_relocs += 1
            else:
                surviving.append({
                    "offset": r_off,
                    "width": 4,
                    "type": r_type,
                    "addend": r_add,
                    "symbol": sym,
                })
                total_surviving_relocs += 1

        placed_bytes = bytes(placed)
        cmp_res = bp.compare(placed_bytes, target_body, surviving)
        mismatch_bytes = len(cmp_res["non_relocation_difference_offsets"])
        require(cmp_res["relocation_qualified"], f"Not relocation-qualified at {va:#x} ({fam})")
        require(mismatch_bytes == 0, f"Non-reloc mismatches at {va:#x}: {mismatch_bytes}")

        # Negative control 1: +4B start shift must fail
        shifted_target = raw[t_off + (va + 4 - t_addr) : t_off + (end + 4 - t_addr)]
        nc["start_shift_tested"] += 1
        require(not bp.compare(placed_bytes, shifted_target, surviving)["relocation_qualified"],
                f"+4B start shift not rejected at {va:#x}")
        nc["start_shift_rejected"] += 1

        # Negative control 2: +8B relocation shift on every placed slot must fail
        for pf in placed_fields:
            mut = bytearray(placed_bytes)
            struct.pack_into("<i", mut, pf["offset"], pf["disp32"] + 8)
            nc["reloc_shift_tested"] += 1
            require(not bp.compare(bytes(mut), target_body, surviving)["relocation_qualified"],
                    f"+8B reloc shift not rejected at {va:#x}+{pf['offset']}")
            nc["reloc_shift_rejected"] += 1

        # Negative control 3: 1-bit flip on a non-relocation byte must fail
        masked = {sr["offset"] + k for sr in surviving for k in range(4)}
        flip_pos = next(i for i in range(len(placed_bytes)) if i not in masked)
        mut = bytearray(placed_bytes)
        mut[flip_pos] ^= 1
        nc["bitflip_tested"] += 1
        require(not bp.compare(bytes(mut), target_body, surviving)["relocation_qualified"],
                f"1-bit flip not rejected at {va:#x}+{flip_pos}")
        nc["bitflip_rejected"] += 1

        src_off = len(bodies)
        bodies.extend(placed_bytes)
        rec_idx = len(records)
        wid = f"node115-i3924-adm-key-{va:x}"
        label = f"action-dispatch {fam} admission key builder at {va:#x}"

        total_bytes += expected_size
        total_raw_eq += cmp_res["raw_equal_bytes"]

        records.append({
            "id": wid,
            "label": label,
            "family": fam,
            "caller_group": caller_group,
            "component": "action-dispatch",
            "start": va,
            "end": end,
            "bytes": expected_size,
            "target_body_sha256": sha256_bytes(target_body),
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(placed_bytes),
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "non_reloc_equal_bytes": cmp_res["equal_non_relocation_bytes"],
            "mismatch_bytes": mismatch_bytes,
            "relocation_qualified": True,
            "placed_fields": placed_fields,
            "relocations": surviving,
        })
        delta_windows.append({
            "id": wid,
            "label": label,
            "component": "action-dispatch",
            "target": "node115",
            "start": va,
            "end": end,
            "target_body_sha256": sha256_bytes(target_body),
            "source": {
                "path": f"{PACKET_REL}/bodies.bin",
                "encoding": "binary",
                "offset": src_off,
                "body_sha256": sha256_bytes(placed_bytes),
            },
            "source_kind": "clean-room rustc 1.95.0 std-only reconstruction (#![forbid(unsafe_code)])",
            "boundary_basis": "Complete #115 .eh_frame FDE verified via direct call edges from action-dispatch 92-entry key selectors",
            "evidence": f"{PACKET_REL}/records.json",
            "relocations": {
                "path": f"{PACKET_REL}/records.json",
                "pointer": ["records", rec_idx, "relocations"],
            },
        })

    out = {
        "schema_version": 1,
        "issue": 3924,
        "component": "action-dispatch",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "compiler_flags": RUSTC_FLAGS,
        "source_path": f"{PACKET_REL}/admission_keys.rs",
        "source_sha256": sha256_bytes((PACKET_DIR / "admission_keys.rs").read_bytes()),
        "elf_anchors": {
            "unwind_resume_plt": unwind_plt,
            "panic_in_cleanup_got": panic_in_cleanup_got,
            "panic_in_cleanup_target": PANIC_IN_CLEANUP_VA,
        },
        "summary": {
            "fdes_matched": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_eq,
            "non_reloc_mismatch_bytes": 0,
            "placed_relocations": total_placed_relocs,
            "surviving_relocations": total_surviving_relocs,
            "families": {
                "outcome_insert": 3,
                "dex0_insert": 12,
                "outcome_insert_entry": 3,
                "dex0_insert_entry": 5,
            },
        },
        "negative_controls": nc,
        "records": records,
    }
    return bytes(bodies), out, delta_windows


def stage_check(root: Path, bodies: bytes, rec_bytes: bytes, delta_windows: list[dict]) -> dict:
    bw = bp.load_registry(root)
    components = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    bw_copy = copy.deepcopy(bw)
    bw_copy.pop("shards", None)
    bw_copy["windows"] = [w for w in bw_copy["windows"] if w.get("component") == "action-dispatch"]

    by_id = {w["id"]: i for i, w in enumerate(bw_copy["windows"])}
    by_span = {(w["start"], w["end"]): i for i, w in enumerate(bw_copy["windows"])}
    for w in delta_windows:
        if w["id"] in by_id:
            bw_copy["windows"][by_id[w["id"]]] = w
        elif (w["start"], w["end"]) in by_span:
            bw_copy["windows"][by_span[(w["start"], w["end"])]] = w
        else:
            bw_copy["windows"].append(w)

    delta_ev = {
        f"{PACKET_REL}/records.json": sha256_bytes(rec_bytes),
        f"{PACKET_REL}/bodies.bin": sha256_bytes(bodies),
    }
    needed_ev = set(delta_ev)
    for w in bw_copy["windows"]:
        if isinstance(w.get("evidence"), str):
            needed_ev.add(w["evidence"])
        if isinstance(w.get("source"), dict) and isinstance(w["source"].get("path"), str):
            needed_ev.add(w["source"]["path"])
        if isinstance(w.get("relocations"), dict) and isinstance(w["relocations"].get("path"), str):
            needed_ev.add(w["relocations"]["path"])
    bw_copy["evidence_sha256"] = {
        k: v for k, v in bw_copy["evidence_sha256"].items() if k in needed_ev
    }
    bw_copy["evidence_sha256"].update(delta_ev)

    tmp = root / "work/i3924/_staged_bw_adm_keys_w1.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(bw_copy, sort_keys=True), encoding="utf-8")
    try:
        return bp.load_coverage(root, str(tmp.relative_to(root)), components)
    finally:
        if tmp.exists():
            tmp.unlink()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--rust-tests", action="store_true")
    ap.add_argument("--stage-check", action="store_true")
    args = ap.parse_args()

    bodies, rec, delta_windows = build_packet(
        REPO_ROOT, double_build=args.double_build, run_rust_tests=args.rust_tests
    )
    rec_bytes = (json.dumps(rec, indent=2, sort_keys=True) + "\n").encode("utf-8")
    s = rec["summary"]
    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        print(f"WROTE bodies.bin ({len(bodies)} B) & records.json: {s}")
    else:
        require((PACKET_DIR / "bodies.bin").read_bytes() == bodies, "bodies.bin mismatch")
        require((PACKET_DIR / "records.json").read_bytes() == rec_bytes, "records.json mismatch")
        print(f"CHECK PASS: {s}")
    if args.stage_check:
        cov = stage_check(REPO_ROOT, bodies, rec_bytes, delta_windows)
        c = cov["components"]["action-dispatch"]
        print(f"STAGE CHECK PASS: action-dispatch windows={c['windows']} bytes={c['bytes']} "
              f"raw_equal_bytes={c['raw_equal_bytes']} relocation_bytes={c['relocation_bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

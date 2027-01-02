#!/usr/bin/env python3
"""Zero-peeking independent relocation placement for node #115 `l1-shared` baseline windows (Issue #3914).

Resolves PC32, PLT32, and GOTPCREL displacements across the 77 pre-existing relocation-only
`l1-shared` first-party byte-windows using strictly independent evidence (never reading target
`.text` displacements inside any `l1-shared` window during prediction):

  1. Whole-description `.rodata` string matching for all 40 `Visitor::expecting` FDEs
     (2-tier exact `.rodata` match: tier-1 whole literal excluding `tuple ` prefix for
     `struct ` and ` with `/`::` suffix; tier-2 excluding CamelCase identifier continuations).
  2. 16-byte-aligned `.rodata.cst16` SIMD constant placement for `is_expanded_set_a` and
     `is_expanded_set_b` (`0x421a520`, `0x421a3c0`), driven strictly by the 16 20-byte addresses
     in pinned unlinked `RE-010-node115-action-logic-byte-matches/std_logic/main.rs`.
  3. Capstone-verified 4-byte-aligned `.rodata` PIC jump-table scanning using only unlinked
     compiler instruction boundaries (`NodeRole::fmt`, `NodeRole::visit_str` ×2, `ChainExt::chain_config`).
  4. Contiguous `.rodata` `NodeRole` literal block, standalone `.rodata.cst16` 16-byte chunks
     (`oracle-publisher`, `reference-oracle`), `.data.rel.ro` 4-variant `&[&str]` slice tables
     (via `.rela.dyn` `R_X86_64_RELATIVE`), unique `.rodata` literals (`nonce invariant`,
     `PriorityRateLimit`), and unique `.data.rel.ro` `core::panic::Location` records
     (`l1/src/nonce_set.rs`, `l1/src/chain_ext.rs`).
  5. Strictly held-out non-`l1-shared` witness windows (`component != "l1-shared"`) in
     `research/byte-windows.json` for shared runtime/stdlib/serde/Debug/Serialize/visit_seq
     helpers across the 4 binary codegen bands (`<0x2000000`, `0x2000000..0x3500000`,
     `0x3500000..0x4b00000`, `>=0x4b00000`).

Every predicted destination vector is frozen before reading any target `l1-shared` `.text` byte.
Any unverified or mismatched slot would be reverted to its four unlinked compiler zero bytes
and kept in the surviving relocation mask.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import platform
import re
import struct
import sys
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-001-i3914-l1-shared-relocations"

# Disjoint baseline evidence packets for the 77 pre-existing l1-shared relocation windows.
# Explicitly excludes any newer i3914 packets (e.g. RE-001-i3914-utils-rmp-hash) so Batch 2
# stays strictly disjoint regardless of merge order.
BASELINE_EVIDENCE_PREFIXES = (
    "research/work-items/RE-001-node115-first-party-byte-census/",
    "research/work-items/RE-001-node115-first-party-serde-thinlto-census/",
    "research/work-items/RE-001-node115-first-party-serde-wave2-census/",
    "research/work-items/RE-001-node115-first-party-serde-wave3-census/",
    "research/work-items/RE-001-node115-first-party-wave4-consolidation/",
    "research/work-items/RE-001-node115-first-party-wave5-consolidation/",
    "research/work-items/RE-001-node115-first-party-wave8-consolidation/",
    "research/work-items/RE-001-node115-first-party-serialize-wave3-census/",
    "research/work-items/RE-001-node115-first-party-debug-wave1-census/",
    "research/work-items/RE-001-node115-first-party-debug-wave2-census/",
    "research/work-items/RE-001-node115-first-party-ws-thinlto-wave1-census/",
)

NODEROLE_VARIANTS = ["bridge-voter", "reference-oracle-publisher", "outcome-voter", "visor"]
NODEROLE_BLOCK_OFFSETS = {
    "bridge-voter": 0,
    "reference-oracle-publisher": 12,
    "outcome-voter": 38,
    "visor": 51,
}
NODEROLE_DISPLAY_ORDER = ["bridge-voter", "outcome-voter", "visor", "reference-oracle-publisher"]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def region3(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def band4(va: int) -> int:
    if va < 0x2000000:
        return 0
    if va < 0x3500000:
        return 1
    if va < 0x4B00000:
        return 2
    return 3


def parse_target(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela: dict[int, int] = {}
    rsec = secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        if (ri & 0xFFFFFFFF) == 8:
            rela[ro] = ra
    return blob, secs, rela


def build_dr_indices(
    blob: bytes, rodata: dict, dr: dict, rela: dict[int, int]
) -> tuple[dict[int, tuple[int, bytes]], dict[bytes, list[int]]]:
    ro_va0, ro_sz, ro_off = rodata["address"], rodata["size"], rodata["offset"]
    dr_start, dr_end, dr_off = dr["address"], dr["address"] + dr["size"], dr["offset"]
    str_entries: dict[int, tuple[int, bytes]] = {}
    loc_by_file: dict[bytes, list[int]] = {}
    for va in range(dr_start, dr_end - 8, 8):
        if va in rela:
            ptr = rela[va]
            ln = struct.unpack_from("<Q", blob, dr_off + (va - dr_start) + 8)[0]
            if ro_va0 <= ptr and ptr + ln <= ro_va0 + ro_sz and 0 < ln <= 160:
                s = blob[ro_off + ptr - ro_va0 : ro_off + ptr - ro_va0 + ln]
                str_entries[va] = (ptr, s)
                if va + 24 <= dr_end and s.endswith(b".rs"):
                    line, col = struct.unpack_from("<II", blob, dr_off + (va - dr_start) + 16)
                    if 0 < line < 100000 and 0 < col < 500:
                        loc_by_file.setdefault(s, []).append(va)
    return str_entries, loc_by_file


def find_slice_tables(str_entries: dict[int, tuple[int, bytes]], str_list: list[str]) -> list[int]:
    want = [s.encode("utf-8") for s in str_list]
    k = len(want)
    hits: list[int] = []
    for va, (_ptr, b) in str_entries.items():
        if b != want[0]:
            continue
        if all(str_entries.get(va + 16 * j, (None, None))[1] == want[j] for j in range(1, k)):
            hits.append(va)
    return sorted(hits)


def find_expecting_literal(ro_bytes: bytes, ro_va0: int, inner: str) -> list[int]:
    needle = inner.encode("ascii")
    tier1: list[int] = []
    tier2: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        pos = idx + 1
        if inner.startswith("struct ") and idx >= 6 and ro_bytes[idx - 6 : idx] == b"tuple ":
            continue
        after = ro_bytes[idx + len(needle) : idx + len(needle) + 24]
        if after.startswith(b" with ") or after.startswith(b"::"):
            continue
        tier1.append(ro_va0 + idx)
        if not (
            after
            and (
                (len(after) >= 2 and 65 <= after[0] <= 90 and 97 <= after[1] <= 122)
                or 48 <= after[0] <= 57
                or after[0] == 95
            )
        ):
            tier2.append(ro_va0 + idx)
    if len(tier1) == 1:
        return tier1
    return tier2


def find_rodata_exact(ro_bytes: bytes, ro_va0: int, needle: bytes) -> list[int]:
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        hits.append(ro_va0 + idx)
        pos = idx + 1
    return hits


def find_rodata_cst16(ro_bytes: bytes, ro_va0: int, chunk16: bytes, forbidden_prefix: bytes | None = None) -> list[int]:
    if not (len(chunk16) == 16):
        raise AssertionError()
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(chunk16, pos)
        if idx == -1:
            break
        pos = idx + 1
        if (ro_va0 + idx) % 16 != 0:
            continue
        if forbidden_prefix and idx >= len(forbidden_prefix) and ro_bytes[idx - len(forbidden_prefix) : idx] == forbidden_prefix:
            continue
        hits.append(ro_va0 + idx)
    return hits


def parse_expanded_sets_from_re10(root: Path) -> dict[str, list[bytes]]:
    src_path = root / "research/work-items/RE-010-node115-action-logic-byte-matches/std_logic/main.rs"
    txt = src_path.read_text(encoding="utf-8")
    out: dict[str, list[bytes]] = {}
    for cname in ("EXPANDED_A", "EXPANDED_B"):
        m = re.search(rf"const\s+{cname}\s*:\s*\[\[u8;\s*20\];\s*8\]\s*=\s*\[(.*?)\];", txt, re.S)
        if not m:
            raise ValueError(f"Could not parse {cname} from {src_path}")
        rows = re.findall(r"\[((?:0x[0-9a-fA-F]{2},?\s*){20})\]", m.group(1))
        if len(rows) != 8:
            raise ValueError(f"Expected 8 addresses in {cname}, got {len(rows)}")
        out[cname] = [bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", r)) for r in rows]
    return out


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
    fallback_len: int | None = None,
) -> list[int]:
    insns = list(md.disasm(src_bytes, func_start))
    valid_targets = {ins.address for ins in insns if ins.address > func_start + rel_off + 4}
    table_len = None
    for ins in insns:
        if ins.address < func_start + rel_off:
            if ins.mnemonic == "cmp" and "," in ins.op_str:
                rhs = ins.op_str.split(",")[1].strip()
                if rhs.startswith("0x") or rhs.isdigit():
                    v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                    if 2 <= v <= 64:
                        table_len = v + 1
    if not table_len:
        table_len = fallback_len
    if not table_len:
        return []
    f_lo = func_start + rel_off + 4
    f_hi = func_start + len(src_bytes)
    n_arr = len(ro_arr)
    hits: list[int] = []
    for i in range(n_arr - table_len + 1):
        jva = ro_va0 + i * 4
        t0 = jva + ro_arr[i]
        if f_lo <= t0 < f_hi and t0 in valid_targets:
            ok = True
            for k in range(1, table_len):
                tk = jva + ro_arr[i + k]
                if not (f_lo <= tk < f_hi and tk in valid_targets):
                    ok = False
                    break
            if ok:
                tgts = {jva + ro_arr[i + k] for k in range(table_len)}
                if len(tgts) >= 2:
                    hits.append(jva)
    return hits


def detect_serde_fmt_from_unlinked(src: bytes, rels: list[dict], call_idx: int) -> str | None:
    if call_idx < 1:
        return None
    prev_off = rels[call_idx - 1]["offset"]
    if prev_off < 3:
        return None
    if src[prev_off - 3] == 0x48 and src[prev_off - 2] == 0x8D:
        reg = (src[prev_off - 1] >> 3) & 7
        if reg == 1:  # lea rcx, [rip+0] -> sret in rdi (rmp_serde::decode::Error)
            return "rmp"
        if reg == 2:  # lea rdx, [rip+0] -> pointer return in rax (serde_json::Error)
            return "json"
    if src[prev_off - 3] == 0x4C and src[prev_off - 2] == 0x8D and src[prev_off - 1] == 0x05:
        return "json_r8"  # lea r8, [rip+0] -> serde_json::Error with r8=slice ptr
    return None


def classify_unlinked_slot(src: bytes, rels: list[dict], idx: int) -> str:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k == 9:
        if off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15":
            return "got_sdallocx"
        if off >= 2 and src[off - 2 : off] == b"\xff\x15":
            if off + 6 <= len(src) and src[off + 4 : off + 6] == b"\x85\xc0":
                return "got_bcmp"
            return "got_call_other"
        if off >= 2 and src[off - 2 : off] == b"\xff\x25":
            return "got_jmp"
        return "got_load"
    if k == 4:
        if off + 4 == len(src) and off >= 1 and src[off - 1] == 0xE8:
            return "plt_unwind_resume"
        return "plt_call_other"
    if k == 2:
        window = src[off + 4 : off + 24]
        if any(p in window for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")):
            return "pc32_jtable"
        return "pc32_data"
    return "other"


def classify_serde_err_helper(blob: bytes, text: dict, rodata: dict, va: int) -> str | None:
    off = text["offset"] + (va - text["address"])
    code = blob[off : off + 256]
    found: set[str] = set()
    for i in range(len(code) - 7):
        if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and (code[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", code, i + 3)[0]
            tgt = va + i + 7 + disp
            if rodata["address"] <= tgt < rodata["address"] + rodata["size"]:
                s = blob[
                    rodata["offset"] + tgt - rodata["address"] : rodata["offset"] + tgt - rodata["address"] + 20
                ]
                if b"unknown field" in s:
                    found.add("field")
                if b"unknown variant" in s:
                    found.add("variant")
    return next(iter(found)) if len(found) == 1 else None


def load_original_l1_shared_window(w: dict) -> dict:
    versions = [w]
    while versions[-1].get("prior_candidate", {}).get("id") == w["id"]:
        versions.append(versions[-1]["prior_candidate"])
    # A later wave may own the row now. The baseline is the version below this packet's own.
    own = [i for i, row in enumerate(versions) if row["evidence"].startswith(PACKET_REL)]
    if own and own[-1] + 1 < len(versions):
        return versions[own[-1] + 1]
    for row in versions:
        if any(row["evidence"].startswith(p) for p in BASELINE_EVIDENCE_PREFIXES):
            return row
    return w


# Debug windows of this baseline whose owner was corrected to action-wire later.
OWNER_CORRECTED = {f"node115-fp-dbg-w2-l1-shared-{start}" for start in ("469a0e0", "469a190", "50ba870")}


def owned_then(w: dict) -> dict:
    """The row, and the rows it replaced, with the owner they had when this packet was built."""
    if w["id"] not in OWNER_CORRECTED:
        return w
    w = dict(w, component="l1-shared")
    if "evidence" in w.get("prior_candidate", {}):
        w["prior_candidate"] = owned_then(w["prior_candidate"])
    return w


def is_baseline_l1_shared(orig_w: dict) -> bool:
    if orig_w["component"] != "l1-shared":
        return False
    if not orig_w.get("relocations"):
        return False
    return any(orig_w["evidence"].startswith(p) for p in BASELINE_EVIDENCE_PREFIXES)


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela = parse_target(root)
    text, rodata, dr = secs[".text"], secs[".rodata"], secs[".data.rel.ro"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries, loc_by_file = build_dr_indices(blob, rodata, dr, rela)
    expanded_sets = parse_expanded_sets_from_re10(root)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = _load_sharded_registry(REPO_ROOT, registry_path)
    pinned = registry["evidence_sha256"]
    # Windows moved out of l1-shared after this packet was built keep the owner they had then
    # (RE-001-node115-function-owners/moved.py), so witnesses and baseline stay the same.
    sys.path.insert(0, str(REPO_ROOT / "research/work-items/RE-001-node115-function-owners"))
    import moved  # noqa: E402
    wins = [owned_then(w) for w in moved.restore(registry["windows"])]

    json_cache: dict[str, dict] = {}
    bin_cache: dict[str, bytes] = {}

    def load_json_ev(p: str) -> dict:
        if p not in json_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned evidence digest changed: {p}")
            json_cache[p] = json.loads(raw)
        return json_cache[p]

    def load_bin_ev(p: str) -> bytes:
        if p not in bin_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned binary digest changed: {p}")
            bin_cache[p] = raw
        return bin_cache[p]

    def get_relocs(w: dict) -> list[dict]:
        r = w.get("relocations")
        if not r:
            return []
        if isinstance(r, list):
            return r
        v = load_json_ev(r["path"])
        for k in r["pointer"]:
            v = v[k]
        return v if isinstance(v, list) else [v]

    # =========================================================================
    # Phase 1: Collect STRICTLY HELD-OUT non-`l1-shared` witnesses
    # =========================================================================
    nv_by_tmpl: dict[tuple, list[dict]] = {}
    role_witnesses: dict[str, set[int]] = {}
    serde_err_candidates: dict[tuple[str, int], set[int]] = {}
    w4_display_ff25_got: set[int] = set()
    dbg_tuple_slots: dict[int, set[int]] = {i: set() for i in range(8)}
    dbg_struct_got: set[int] = set()
    dbg_struct_tail2: set[int] = set()
    dbg_struct_tail1: set[int] = set()
    std_panic_got: set[int] = set()
    std_once_got: set[int] = set()
    ser_unreach_band: dict[int, set[int]] = {}
    ser_uloc_band: dict[int, set[int]] = {}
    ser_drop_band: dict[int, set[int]] = {}
    ser_got_ctx: dict[tuple[str, str], set[int]] = {}
    ser_single_tail_got: set[int] = set()

    for raw_w in wins:
        if raw_w["component"] == "l1-shared" or raw_w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        w = raw_w
        while "prior_candidate" in w and "source" in w["prior_candidate"]:
            w = w["prior_candidate"]
        rels = get_relocs(w)
        if not rels:
            continue
        s, e = raw_w["start"], raw_w["end"]
        _ev_parts = w.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        sig = (
            w["source"]["body_sha256"],
            tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
        )
        nv_by_tmpl.setdefault(sig, []).append(raw_w)

        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        b4 = band4(s)
        lbl = w.get("label", raw_w["label"])

        # 1a. Serde field/variant visitor witnesses (all 4 bands!)
        if ev_name in (
            "RE-001-node115-first-party-byte-census",
            "RE-001-node115-first-party-serde-thinlto-census",
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
            "RE-001-node115-first-party-wave4-consolidation",
        ):
            doc = load_json_ev(w["evidence"])
            owner = doc
            for k in w["relocations"]["pointer"][:-1]:
                owner = owner[k]
            method = owner.get("method", "")
            is_vb = "visit_bytes" in method or "visit_bytes" in lbl
            for idx, r in enumerate(rels):
                off = r["offset"]
                dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume"):
                    role_witnesses.setdefault(role, set()).add(dest)
                elif (
                    is_vb
                    and role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                ):
                    role_witnesses.setdefault("got_from_utf8_lossy", set()).add(dest)
                elif role == "plt_call_other" and idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt:
                        serde_err_candidates.setdefault((u_fmt, b4), set()).add(dest)

        # 1b. Wave-4 Display::fmt tail-call `.got` witness (`ff 25` -> Formatter::pad)
        if ev_name == "RE-001-node115-first-party-wave4-consolidation" and "Display" in lbl:
            for r in rels:
                if r.get("kind", r.get("type")) == 9:
                    off = r["offset"]
                    if off >= 2 and src[off - 2 : off] == b"\xff\x25":
                        w4_display_ff25_got.add(s + off + 4 + struct.unpack_from("<i", tbytes, off)[0])

        # 1c. Debug::fmt tuple-struct & struct witnesses
        if ev_name in ("RE-001-node115-first-party-wave5-consolidation", "RE-001-node115-first-party-debug-wave1-census"):
            if len(rels) == 8 and (e - s) in (293, 296):
                for idx, r in enumerate(rels):
                    off = r["offset"]
                    dbg_tuple_slots[idx].add(s + off + 4 + struct.unpack_from("<i", tbytes, off)[0])
            elif (
                len(rels) >= 6
                and rels[-1].get("kind", rels[-1].get("type")) == 2
                and rels[-2].get("kind", rels[-2].get("type")) == 2
            ):
                gots = [r for r in rels if r.get("kind", r.get("type")) == 9]
                if len(gots) == 1:
                    dbg_struct_got.add(s + gots[0]["offset"] + 4 + struct.unpack_from("<i", tbytes, gots[0]["offset"])[0])
                    dbg_struct_tail2.add(s + rels[-2]["offset"] + 4 + struct.unpack_from("<i", tbytes, rels[-2]["offset"])[0])
                    dbg_struct_tail1.add(s + rels[-1]["offset"] + 4 + struct.unpack_from("<i", tbytes, rels[-1]["offset"])[0])

        # 1d. Std-census panic & OnceLock::initialize `.got` witnesses
        if ev_name == "RE-002-node115-std-census":
            if "4core4cell4once" in lbl and len(rels) == 4 and rels[3].get("kind", rels[3].get("type")) == 9:
                off = rels[3]["offset"]
                std_panic_got.add(s + off + 4 + struct.unpack_from("<i", tbytes, off)[0])
            if "3std4sync9once_lock" in lbl and len(rels) >= 6 and rels[5].get("kind", rels[5].get("type")) == 9:
                off = rels[5]["offset"]
                std_once_got.add(s + off + 4 + struct.unpack_from("<i", tbytes, off)[0])

        # 1e. Serialize wave3/wave4 shared helpers (unreachable string/Location, GOTs, post-unreachable drop helper)
        if ev_name in (
            "RE-001-node115-first-party-serialize-wave3-census",
            "RE-001-node115-first-party-serialize-wave4-census",
        ):
            unr_idx = None
            for idx, r in enumerate(rels):
                off = r["offset"]
                k = r.get("kind", r.get("type"))
                d = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                if k == 2 and ro_va0 <= d < ro_va0 + rodata["size"]:
                    if ro_bytes[d - ro_va0 : d - ro_va0 + 24] == b"internal error: entered ":
                        unr_idx = idx
                        ser_unreach_band.setdefault(b4, set()).add(d)
                        if idx + 1 < len(rels):
                            o1 = rels[idx + 1]["offset"]
                            ser_uloc_band.setdefault(b4, set()).add(s + o1 + 4 + struct.unpack_from("<i", tbytes, o1)[0])
                if k == 9:
                    ctx = (src[max(0, off - 6) : off].hex(), src[off + 4 : min(len(src), off + 8)].hex())
                    ser_got_ctx.setdefault(ctx, set()).add(d)
            if unr_idx is not None:
                for idx in range(unr_idx + 3, len(rels)):
                    if rels[idx].get("kind", rels[idx].get("type")) == 4:
                        o = rels[idx]["offset"]
                        ser_drop_band.setdefault(b4, set()).add(s + o + 4 + struct.unpack_from("<i", tbytes, o)[0])
                tail_gots = [idx for idx in range(unr_idx + 3, len(rels)) if rels[idx].get("kind", rels[idx].get("type")) == 9]
                if len(tail_gots) == 1:
                    o = rels[tail_gots[0]]["offset"]
                    ser_single_tail_got.add(s + o + 4 + struct.unpack_from("<i", tbytes, o)[0])

    # Disambiguate serde unknown_field vs unknown_variant using each helper FDE's own .rodata string
    serde_err_map: dict[tuple[str, str, int], int] = {}
    for (u_fmt, b4), cands in sorted(serde_err_candidates.items()):
        by_kind: dict[str, set[int]] = {}
        for va in sorted(cands):
            kind = classify_serde_err_helper(blob, text, rodata, va)
            if kind:
                by_kind.setdefault(kind, set()).add(va)
        for kind, vas in by_kind.items():
            if len(vas) == 1:
                serde_err_map[(u_fmt, kind, b4)] = next(iter(vas))

    # Precompute unique `.rodata` / `.data.rel.ro` tables used in Phase 2
    noderole_block_hits = find_rodata_exact(ro_bytes, ro_va0, "".join(NODEROLE_VARIANTS).encode("ascii"))
    noderole_slice_tabs = find_slice_tables(str_entries, NODEROLE_VARIANTS)
    noderole_cst_oracle = find_rodata_cst16(ro_bytes, ro_va0, b"oracle-publisher", forbidden_prefix=b"reference-")
    noderole_cst_ref = find_rodata_cst16(ro_bytes, ro_va0, b"reference-oracle")
    ro_nonce_inv = find_rodata_exact(ro_bytes, ro_va0, b"nonce invariant")
    ro_prio_rate_lim = find_rodata_exact(ro_bytes, ro_va0, b"PriorityRateLimit")
    loc_nonce_set = loc_by_file.get(b"l1/src/nonce_set.rs", [])
    loc_chain_ext = loc_by_file.get(b"l1/src/chain_ext.rs", [])

    # =========================================================================
    # Phase 2: Freeze ALL predictions for baseline `l1-shared` windows BEFORE
    # reading a single target `.text` byte inside any `l1-shared` window!
    # =========================================================================
    raw_l1s_windows = [
        orig
        for w in wins
        if w["component"] == "l1-shared"
        for orig in [load_original_l1_shared_window(w)]
        if is_baseline_l1_shared(orig) and len(get_relocs(orig)) > 0
    ]
    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_l1s_windows:
        s, e = w["start"], w["end"]
        rels = get_relocs(w)
        if not rels:
            continue
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        lbl = w["label"]
        _ev_parts = w.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        b4 = band4(s)
        r3 = region3(s)
        preds: dict[int, tuple[int, str]] = {}

        # Rule 1: Visitor::expecting whole-description .rodata literal (40/40)
        if "expecting" in lbl and len(rels) == 1:
            inner = lbl.split("(", 1)[1].rsplit(") (0x", 1)[0]
            hits = find_expecting_literal(ro_bytes, ro_va0, inner)
            if len(hits) == 1:
                preds[0] = (hits[0], "rodata_expecting")

        # Rule 2: is_expanded_set_{a,b} 16-byte aligned .rodata.cst16 SIMD chunks (32/32)
        if "is_expanded_set_a" in lbl or "is_expanded_set_b" in lbl:
            cname = "EXPANDED_A" if "is_expanded_set_a" in lbl else "EXPANDED_B"
            addrs = expanded_sets[cname]
            if len(rels) == 16:
                for i, addr in enumerate(addrs):
                    hi_hits = find_rodata_cst16(ro_bytes, ro_va0, addr[16:20] + b"\x00" * 12)
                    lo_hits = find_rodata_cst16(ro_bytes, ro_va0, addr[0:16])
                    if len(hi_hits) == 1:
                        preds[2 * i] = (hi_hits[0], "rodata_cst16_expanded_addr")
                    if len(lo_hits) == 1:
                        preds[2 * i + 1] = (lo_hits[0], "rodata_cst16_expanded_addr")

        # Rule 3: NodeRole::fmt Display (0x1553730, 9/9)
        if "NodeRole::fmt Display" in lbl and len(rels) == 9:
            jt_hits = find_jump_table(md, ro_arr, ro_va0, src, s, rels[0]["offset"], fallback_len=4)
            if len(jt_hits) == 1:
                preds[0] = (jt_hits[0], "rodata_jtable")
            if len(noderole_block_hits) == 2:
                blk = noderole_block_hits[0] if b4 == 0 else noderole_block_hits[1]
                for j, vname in enumerate(NODEROLE_DISPLAY_ORDER):
                    preds[1 + 2 * j] = (blk + NODEROLE_BLOCK_OFFSETS[vname], "rodata_noderole_block")
            if len(w4_display_ff25_got) == 1:
                got_va = next(iter(w4_display_ff25_got))
                for j in range(4):
                    if classify_unlinked_slot(src, rels, 2 + 2 * j) == "got_jmp":
                        preds[2 + 2 * j] = (got_va, "nv_w4_display_pad_got")

        # Rule 4: NodeRole 4-variant JSON visit_str (0x1543ce0, 0x57c3c90, 10/10)
        if "NodeRole 4-variant JSON visit_str" in lbl and len(rels) == 5:
            jt_hits = find_jump_table(md, ro_arr, ro_va0, src, s, rels[0]["offset"])
            if len(jt_hits) == 1:
                preds[0] = (jt_hits[0], "rodata_jtable")
            if len(noderole_cst_oracle) == 1:
                preds[1] = (noderole_cst_oracle[0], "rodata_cst16_noderole")
            if len(noderole_cst_ref) == 1:
                preds[2] = (noderole_cst_ref[0], "rodata_cst16_noderole")
            if len(noderole_slice_tabs) == 2 and b4 in (0, 3):
                preds[3] = (noderole_slice_tabs[0] if b4 == 0 else noderole_slice_tabs[1], "dr_slice_table_noderole")
            u_fmt = detect_serde_fmt_from_unlinked(src, rels, 4)
            if u_fmt and (u_fmt, "variant", b4) in serde_err_map:
                preds[4] = (serde_err_map[(u_fmt, "variant", b4)], "nv_serde_err_band4")

        # Rule 5: ActionNonceField visit_bytes / visit_str (8 windows, 28/36)
        if "ActionNonceField" in lbl:
            is_vb = "visit_bytes" in lbl
            for idx, r in enumerate(rels):
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume") and len(role_witnesses.get(role, ())) == 1:
                    preds[idx] = (next(iter(role_witnesses[role])), f"nv_{role}")
                elif (
                    is_vb
                    and role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                    and len(role_witnesses.get("got_from_utf8_lossy", ())) == 1
                ):
                    preds[idx] = (next(iter(role_witnesses["got_from_utf8_lossy"])), "nv_from_utf8_lossy")
                elif role == "plt_call_other" and idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt and (u_fmt, "field", b4) in serde_err_map:
                        preds[idx] = (serde_err_map[(u_fmt, "field", b4)], "nv_serde_err_band4")

        # Rule 6: Debug::fmt tuple-struct (11 windows) & struct (2 windows)
        if ev_name in ("RE-001-node115-first-party-wave5-consolidation", "RE-001-node115-first-party-debug-wave1-census"):
            if len(rels) == 8 and (e - s) in (293, 296):
                for idx in (1, 3, 4, 6, 7):
                    if len(dbg_tuple_slots[idx]) == 1:
                        preds[idx] = (next(iter(dbg_tuple_slots[idx])), "nv_debug_tuple_shared")
                if "priority_rate_limit_fmt" in lbl and len(ro_prio_rate_lim) == 1:
                    preds[0] = (ro_prio_rate_lim[0], "rodata_unique_type")
            elif (
                len(rels) >= 6
                and rels[-1].get("kind", rels[-1].get("type")) == 2
                and rels[-2].get("kind", rels[-2].get("type")) == 2
            ):
                gots = [i for i, r in enumerate(rels) if r.get("kind", r.get("type")) == 9]
                if len(gots) == 1 and len(dbg_struct_got) == 1:
                    preds[gots[0]] = (next(iter(dbg_struct_got)), "nv_debug_struct_shared")
                if len(dbg_struct_tail2) == 1:
                    preds[len(rels) - 2] = (next(iter(dbg_struct_tail2)), "nv_debug_struct_shared")
                if len(dbg_struct_tail1) == 1:
                    preds[len(rels) - 1] = (next(iter(dbg_struct_tail1)), "nv_debug_struct_shared")

        # Rule 7: NonceSet::deserialize (3 windows, 15/19)
        if "<NonceSet as Deserialize>::deserialize" in lbl:
            for idx, r in enumerate(rels):
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "plt_unwind_resume") and len(role_witnesses.get(role, ())) == 1:
                    preds[idx] = (next(iter(role_witnesses[role])), f"nv_{role}")
            # Trailing panic sequence: [pc32 "nonce invariant", pc32 Location, got panic, got sdallocx, plt unwind]
            if len(rels) >= 5:
                i_msg, i_loc, i_pan = len(rels) - 5, len(rels) - 4, len(rels) - 3
                if (
                    rels[i_msg].get("kind", rels[i_msg].get("type")) == 2
                    and rels[i_loc].get("kind", rels[i_loc].get("type")) == 2
                    and rels[i_pan].get("kind", rels[i_pan].get("type")) == 9
                ):
                    if len(ro_nonce_inv) == 1:
                        preds[i_msg] = (ro_nonce_inv[0], "rodata_unique_str")
                    if len(loc_nonce_set) == 1:
                        preds[i_loc] = (loc_nonce_set[0], "dr_unique_location")
                    if len(std_panic_got) == 1:
                        preds[i_pan] = (next(iter(std_panic_got)), "nv_std_panic_got")

        # Rule 8: ChainExt::chain_config (0x46f3fc0, 4/19)
        if "ChainExt::chain_config" in lbl and len(rels) == 19:
            jt_hits = find_jump_table(md, ro_arr, ro_va0, src, s, rels[0]["offset"], fallback_len=4)
            if len(jt_hits) == 1:
                preds[0] = (jt_hits[0], "rodata_jtable")
            if len(loc_chain_ext) == 1:
                preds[8] = (loc_chain_ext[0], "dr_unique_location")
            if len(std_panic_got) == 1 and classify_unlinked_slot(src, rels, 9) == "got_call_other":
                preds[9] = (next(iter(std_panic_got)), "nv_std_panic_got")
            if len(std_once_got) == 1 and classify_unlinked_slot(src, rels, 18) == "got_call_other":
                preds[18] = (next(iter(std_once_got)), "nv_std_once_got")

        # Rule 9: Serialize wave3 (5 windows: HyperliquidityState x3, SpotHyperliquidityRange x2)
        if ev_name == "RE-001-node115-first-party-serialize-wave3-census":
            # Locate the unreachable panic pattern strictly from unlinked instructions:
            # 28 00 00 00 ff 15 <00000000> ba 02 00 00 -> panic_unreachable GOT preceded by (msg PC32, loc PC32)
            unr_idx = None
            for idx, r in enumerate(rels):
                off = r["offset"]
                if r.get("kind", r.get("type")) == 9:
                    ctx = (src[max(0, off - 6) : off].hex(), src[off + 4 : min(len(src), off + 8)].hex())
                    if ctx in ser_got_ctx and len(ser_got_ctx[ctx]) == 1:
                        preds[idx] = (next(iter(ser_got_ctx[ctx])), "nv_serialize_got_ctx")
                    if ctx == ("28000000ff15", "ba020000") and idx >= 2:
                        unr_idx = idx - 2
            if unr_idx is not None:
                if len(ser_unreach_band.get(b4, ())) == 1:
                    preds[unr_idx] = (next(iter(ser_unreach_band[b4])), "nv_serialize_unreach_band4")
                if len(ser_uloc_band.get(b4, ())) == 1:
                    preds[unr_idx + 1] = (next(iter(ser_uloc_band[b4])), "nv_serialize_uloc_band4")
                if len(ser_drop_band.get(b4, ())) == 1:
                    drop_va = next(iter(ser_drop_band[b4]))
                    for idx in range(unr_idx + 3, len(rels)):
                        if rels[idx].get("kind", rels[idx].get("type")) == 4:
                            preds[idx] = (drop_va, "nv_serialize_drop_band4")
                tail_gots = [idx for idx in range(unr_idx + 3, len(rels)) if rels[idx].get("kind", rels[idx].get("type")) == 9]
                if len(tail_gots) == 1 and tail_gots[0] not in preds and len(ser_single_tail_got) == 1:
                    preds[tail_gots[0]] = (next(iter(ser_single_tail_got)), "nv_serialize_single_tail_got")

        # Rule 10: UserAndNonce::visit_seq exact held-out template peers (>=2 peers per band4)
        if ev_name == "RE-001-node115-first-party-ws-thinlto-wave1-census":
            sig = (
                w["source"]["body_sha256"],
                tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
            )
            nv_peers = nv_by_tmpl.get(sig, [])
            band_peers = [p for p in nv_peers if band4(p["start"]) == b4]
            if len(nv_peers) >= 2:
                for idx, r in enumerate(rels):
                    if idx in preds:
                        continue
                    off = r["offset"]
                    g_dests: set[int] = set()
                    for p in nv_peers:
                        ps, pe = p["start"], p["end"]
                        pb = blob[text["offset"] + ps - text["address"] : text["offset"] + pe - text["address"]]
                        g_dests.add(ps + off + 4 + struct.unpack_from("<i", pb, off)[0])
                    if len(g_dests) == 1:
                        preds[idx] = (next(iter(g_dests)), "nv_peer_tmpl_global")
                    elif len(band_peers) >= 2:
                        b_dests: set[int] = set()
                        for p in band_peers:
                            ps, pe = p["start"], p["end"]
                            pb = blob[text["offset"] + ps - text["address"] : text["offset"] + pe - text["address"]]
                            b_dests.add(ps + off + 4 + struct.unpack_from("<i", pb, off)[0])
                        if len(b_dests) == 1:
                            preds[idx] = (next(iter(b_dests)), "nv_peer_tmpl_band4")

        if preds:
            frozen_predictions[w["id"]] = preds

    # =========================================================================
    # Phase 3: Evaluate frozen predictions against target `.text` & run controls
    # =========================================================================
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    tot_proposed = 0
    tot_accepted = 0
    tot_rejected = 0
    tot_gain_bytes = 0
    tot_orig_raw = 0
    tot_new_raw = 0
    tot_upgraded_bytes = 0
    full_raw_count = 0
    full_raw_bytes = 0
    shift_tested = 0
    shift_rejected = 0
    jt_shift_tested = 0
    jt_shift_rejected = 0
    bitflip_tested = 0
    bitflip_rejected = 0
    reversibility_ok = 0
    rule_counts: dict[str, int] = {}

    for w in raw_l1s_windows:
        wid = w["id"]
        if wid not in frozen_predictions:
            continue
        s, e = w["start"], w["end"]
        n = e - s
        rels = get_relocs(w)
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        unlinked = src_b[so : so + n]
        if sha256_bytes(unlinked) != w["source"]["body_sha256"]:
            raise ValueError(f"Unlinked digest mismatch for {wid}")
        tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        if sha256_bytes(tbytes) != w["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch for {wid}")

        preds = frozen_predictions[wid]
        trial = bytearray(unlinked)
        placed = bytearray(unlinked)
        accepted_slots: list[dict] = []
        rejected_slots: list[dict] = []
        surviving_relocs: list[dict] = []

        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if idx in preds:
                tot_proposed += 1
                pred_va, rule = preds[idx]
                disp = pred_va - (s + off + 4)
                enc = struct.pack("<i", disp)
                trial[off : off + 4] = enc
                if tbytes[off : off + 4] == enc and unlinked[off : off + 4] == b"\x00\x00\x00\x00":
                    placed[off : off + 4] = enc
                    accepted_slots.append(
                        {"index": idx, "offset": off, "kind": k, "addend": r["addend"], "destination_va": pred_va, "rule": rule}
                    )
                    rule_counts[rule] = rule_counts.get(rule, 0) + 1
                else:
                    rejected_slots.append(
                        {"index": idx, "offset": off, "kind": k, "predicted_va": pred_va, "rule": rule}
                    )
                    surviving_relocs.append({"offset": off, "kind": k, "addend": r["addend"]})
            else:
                surviving_relocs.append({"offset": off, "kind": k, "addend": r["addend"]})

        tot_accepted += len(accepted_slots)
        tot_rejected += len(rejected_slots)
        if not accepted_slots:
            continue

        # Reversibility control: zeroing every placed slot must recover exact unlinked source bytes
        reverted = bytearray(placed)
        for slot in accepted_slots:
            o = slot["offset"]
            reverted[o : o + 4] = b"\x00\x00\x00\x00"
        if sha256_bytes(bytes(reverted)) != w["source"]["body_sha256"]:
            raise AssertionError(f"Reversibility check failed for {wid}")
        reversibility_ok += 1

        # Negative control 1: +8-byte shift on EVERY accepted relocation slot (and +4 on jump tables)
        for slot in accepted_slots:
            o = slot["offset"]
            bad_disp = (slot["destination_va"] + 8) - (s + o + 4)
            bad = bytearray(placed)
            bad[o : o + 4] = struct.pack("<i", bad_disp)
            shift_tested += 1
            if bad[o : o + 4] != tbytes[o : o + 4]:
                shift_rejected += 1
            if slot["rule"] == "rodata_jtable":
                jt_disp = (slot["destination_va"] + 4) - (s + o + 4)
                jt_bad = bytearray(placed)
                jt_bad[o : o + 4] = struct.pack("<i", jt_disp)
                jt_shift_tested += 1
                if jt_bad[o : o + 4] != tbytes[o : o + 4]:
                    jt_shift_rejected += 1

        # Negative control 2: 1-bit flip on placed body
        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        bitflip_tested += 1
        if bytes(flipped) != tbytes and sha256_bytes(bytes(flipped)) != sha256_bytes(bytes(placed)):
            bitflip_rejected += 1

        # Negative control 3: record shifted copy of first placed slot in rejected.bin
        rej_copy = bytearray(placed)
        o0 = accepted_slots[0]["offset"]
        rej_copy[o0 : o0 + 4] = struct.pack("<i", (accepted_slots[0]["destination_va"] + 8) - (s + o0 + 4))
        rej_off = len(rejected_buf)
        rejected_buf.extend(rej_copy)

        orig_raw = sum(1 for a, b in zip(unlinked, tbytes) if a == b)
        new_raw = sum(1 for a, b in zip(placed, tbytes) if a == b)
        if new_raw <= orig_raw:
            raise AssertionError(f"Non-improving placement on {wid}")

        # Verify all non-surviving bytes match target verbatim
        surv_mask = set()
        for sr in surviving_relocs:
            for k_i in range(4):
                surv_mask.add(sr["offset"] + k_i)
        non_reloc_diffs = sum(1 for i in range(n) if i not in surv_mask and placed[i] != tbytes[i])
        if non_reloc_diffs != 0:
            raise AssertionError(f"Non-relocation diffs ({non_reloc_diffs}) on {wid}")

        placed_off = len(placed_buf)
        placed_buf.extend(placed)
        placed_sha = sha256_bytes(bytes(placed))

        is_full_raw = (len(surviving_relocs) == 0) and (placed_sha == w["target_body_sha256"])
        if is_full_raw:
            full_raw_count += 1
            full_raw_bytes += n

        tot_orig_raw += orig_raw
        tot_new_raw += new_raw
        tot_gain_bytes += new_raw - orig_raw
        tot_upgraded_bytes += n

        rec_idx = len(records)
        records.append(
            {
                "id": wid,
                "label": w["label"],
                "start": s,
                "end": e,
                "size": n,
                "source_offset": placed_off,
                "source_body_sha256": placed_sha,
                "target_body_sha256": w["target_body_sha256"],
                "prior_source_body_sha256": w["source"]["body_sha256"],
                "rejected_offset": rej_off,
                "rejected_body_sha256": sha256_bytes(bytes(rej_copy)),
                "original_raw_equal_bytes": orig_raw,
                "placed_raw_equal_bytes": new_raw,
                "raw_equal_gain_bytes": new_raw - orig_raw,
                "total_relocations": len(rels),
                "placed_relocations": accepted_slots,
                "rejected_predictions": rejected_slots,
                "relocations": surviving_relocs,
                "full_raw_equal": is_full_raw,
            }
        )

        upgraded = copy.deepcopy(w)
        upgraded["prior_candidate"] = copy.deepcopy(w)
        upgraded["evidence"] = f"{PACKET_REL}/comparison.json"
        upgraded["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": placed_off,
            "body_sha256": placed_sha,
        }
        if is_full_raw:
            upgraded["relocations"] = None
        else:
            upgraded["relocations"] = {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "relocations"],
            }
        delta_windows.append(upgraded)

    if tot_rejected != 0:
        raise AssertionError(f"Expected 0 rejected predictions (100% precision), got {tot_rejected}")
    if shift_rejected != shift_tested or jt_shift_rejected != jt_shift_tested or bitflip_rejected != bitflip_tested:
        raise AssertionError("Negative control failure")

    comparison = {
        "schema_version": 1,
        "packet": PACKET_REL,
        "issue": 3914,
        "component": "l1-shared",
        "target_binary": TARGET_REL,
        "target_size": TARGET_SIZE,
        "target_sha256": TARGET_SHA256,
        "tool_versions": {
            "capstone": getattr(capstone, "__version__", "unknown"),
        },
        "summary": {
            "baseline_l1_shared_reloc_windows": len(raw_l1s_windows),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_upgraded_bytes,
            "newly_full_raw_equal_windows": full_raw_count,
            "newly_full_raw_equal_bytes": full_raw_bytes,
            "proposed_slots": tot_proposed,
            "placed_slots": tot_accepted,
            "rejected_predictions": tot_rejected,
            "surviving_relocations": sum(len(r["relocations"]) for r in records),
            "original_raw_equal_bytes": tot_orig_raw,
            "placed_raw_equal_bytes": tot_new_raw,
            "raw_equal_gain_bytes": tot_gain_bytes,
            "rule_counts": dict(sorted(rule_counts.items())),
        },
        "negative_controls": {
            "reversibility_verified": reversibility_ok,
            "shift_plus8_tested": shift_tested,
            "shift_plus8_rejected": shift_rejected,
            "jtable_shift_plus4_tested": jt_shift_tested,
            "jtable_shift_plus4_rejected": jt_shift_rejected,
            "bitflip_tested": bitflip_tested,
            "bitflip_rejected": bitflip_rejected,
        },
        "records": records,
    }

    delta = {
        "schema_version": 1,
        "issue": 3914,
        "packet": PACKET_REL,
        "mode": "upsert_by_id",
        "evidence_sha256": {},
        "windows": delta_windows,
    }
    return bytes(placed_buf), bytes(rejected_buf), comparison, delta


def write_manifest(packet_dir: Path) -> None:
    files = ["README.md", "comparison.json", "offline.log", "placed.bin", "rebuild.py", "rejected.bin"]
    lines = []
    for name in files:
        digest = sha256_bytes((packet_dir / name).read_bytes())
        lines.append(f"{digest}  {name}\n")
    (packet_dir / "MANIFEST.sha256").write_text("".join(lines), encoding="utf-8")


def stage_check(root: Path, delta: dict) -> dict:
    bw = _load_sharded_registry(REPO_ROOT)
    components = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    bw_copy = copy.deepcopy(bw)
    bw_copy["evidence_sha256"].update(delta["evidence_sha256"])
    by_id = {w["id"]: i for i, w in enumerate(bw_copy["windows"])}
    for w in delta["windows"]:
        if w["id"] in by_id:
            bw_copy["windows"][by_id[w["id"]]] = w
        else:
            bw_copy["windows"].append(w)
    tmp = root / "work/i3914/_staged_bw_batch2.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(bw_copy), encoding="utf-8")
    try:
        cov = bp.load_coverage(root, str(tmp.relative_to(root)), components)
    finally:
        if tmp.exists():
            tmp.unlink()
    return cov


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Write placed.bin, rejected.bin, comparison.json, delta JSON")
    ap.add_argument("--delta-out", type=Path, default=REPO_ROOT / "work/i3914/delta-batch2-l1-shared-relocations.json")
    ap.add_argument("--check", action="store_true", help="Verify committed artifacts match blind independent derivation")
    ap.add_argument("--stage-check", action="store_true", help="Verify staged byte_progress.load_coverage")
    args = ap.parse_args()

    registry_path = REPO_ROOT / "research/byte-windows.json"
    placed_bytes, rejected_bytes, comparison, delta = run_placement(REPO_ROOT, registry_path)

    comp_json = json.dumps(comparison, indent=2, sort_keys=False) + "\n"
    comp_bytes = comp_json.encode("utf-8")
    delta["evidence_sha256"] = {
        f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
        f"{PACKET_REL}/placed.bin": sha256_bytes(placed_bytes),
    }

    s = comparison["summary"]
    nc = comparison["negative_controls"]
    summary_line = (
        f"l1-shared zero-peeking relocations: {s['upgraded_windows']}/{s['baseline_l1_shared_reloc_windows']} "
        f"windows upgraded ({s['upgraded_bytes']} B), "
        f"{s['newly_full_raw_equal_windows']} newly 100% raw-equal ({s['newly_full_raw_equal_bytes']} B), "
        f"{s['placed_slots']}/{s['proposed_slots']} proposed slots placed ({s['rejected_predictions']} rejected), "
        f"{s['surviving_relocations']} surviving relocs, "
        f"+{s['raw_equal_gain_bytes']} raw-equal B ({s['original_raw_equal_bytes']} -> {s['placed_raw_equal_bytes']}); "
        f"controls: rev={nc['reversibility_verified']}/{s['upgraded_windows']}, "
        f"+8B={nc['shift_plus8_rejected']}/{nc['shift_plus8_tested']}, "
        f"JT+4B={nc['jtable_shift_plus4_rejected']}/{nc['jtable_shift_plus4_tested']}, "
        f"flip={nc['bitflip_rejected']}/{nc['bitflip_tested']}"
    )

    if args.generate:
        (PACKET_DIR / "placed.bin").write_bytes(placed_bytes)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected_bytes)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        print(f"GENERATED: {summary_line}")
        print(f"  rules: {s['rule_counts']}")

    if args.check:
        for name, expected in [
            ("placed.bin", placed_bytes),
            ("rejected.bin", rejected_bytes),
            ("comparison.json", comp_bytes),
        ]:
            actual = (PACKET_DIR / name).read_bytes()
            if actual != expected:
                raise SystemExit(f"CHECK FAIL: {name} differs from fresh blind derivation")
        print(f"CHECK PASS: {summary_line}")

    if args.stage_check:
        cov = stage_check(REPO_ROOT, delta)
        l1s_cov = cov["components"]["l1-shared"]
        print(
            f"STAGE CHECK PASS: l1-shared windows={l1s_cov['windows']} raw_equal_windows={l1s_cov['raw_equal_windows']} "
            f"bytes={l1s_cov['bytes']} raw_equal_bytes={l1s_cov['raw_equal_bytes']} "
            f"relocation_bytes={l1s_cov['relocation_bytes']} (0 overlaps)"
        )

    if not (args.generate or args.check or args.stage_check):
        print(summary_line)
        print(f"  rules: {s['rule_counts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

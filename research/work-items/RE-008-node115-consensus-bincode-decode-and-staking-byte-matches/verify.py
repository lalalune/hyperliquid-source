#!/usr/bin/env python3
"""Live rustc +1.95.0 compiled-byte verifier for RE-008-node115-consensus-bincode-decode-and-staking-byte-matches.

Verifies 16 strictly disjoint, zero-overlap, 100.00% relocation-qualified pure first-party
Stream D (`consensus` 14 FDEs / 3,188 B + `staking` 2 FDEs / 683 B = 3,871 B total;
3,708/3,871 = 95.79% raw-equal, 0 non-relocation byte differences, 0 external crates.io deps,
`#![forbid(unsafe_code)]`) `.text` FDEs in Linux x86-64 node #115 (`artifacts/node/115/hl-node`).
"""

from __future__ import annotations

import argparse
import copy
import glob
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "tools"))
import byte_progress  # noqa: E402

RECORDS_PATH = HERE / "records.json"
BINCODE_SRC = HERE / "bincode_fork.rs"
DECODE_SRC = HERE / "consensus_decode.rs"
ENCODE_SRC = HERE / "consensus_encode.rs"
STUBS_SRC = HERE / "logic_stubs.rs"
LOGIC_SRC = HERE / "logic.rs"

FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_PATH = REPO / "research" / "byte-windows.json"
WORK_ITEMS_DIR = REPO / "research" / "work-items"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

SIBLING_PACKET_TAGS = (
    "byte-match",
    "thinlto",
    "census",
    "consolidation",
    "100pct",
    "gate-closure",
    "identity",
    "compiled",
)

# (component, pool, sym_match, label, start_va, expected_size, call_anchors, rodata_anchor, location_anchor)
SPECS: list[tuple[str, str, str, str, int, int, list[int], str | None, str | None]] = [
    # --- consensus: two-crate ThinLTO bincode-fork::Decode (7 FDEs = 2,379 B) ---
    (
        "consensus",
        "decode",
        "Signature$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Signature as Decode>::decode@0x5821020",
        0x5821020,
        291,
        [0x5821540],
        None,
        None,
    ),
    (
        "consensus",
        "decode",
        "Signature$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Signature as Decode>::decode@0x2cd7830",
        0x2CD7830,
        291,
        [0x2CD7D90],
        None,
        None,
    ),
    (
        "consensus",
        "decode",
        "Option$LT$T$GT$$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Option<node::consensus::types::Qc> as Decode>::decode@0x4e05180",
        0x4E05180,
        354,
        [0x5968D20],
        "core::option::Option<node::consensus::types::Qc>",
        None,
    ),
    (
        "consensus",
        "decode",
        "Option$LT$T$GT$$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Option<node::consensus::types::Qc> as Decode>::decode@0x232b370",
        0x232B370,
        354,
        [0x2E3C2E0],
        "core::option::Option<node::consensus::types::Qc>",
        None,
    ),
    (
        "consensus",
        "decode",
        "Option$LT$T$GT$$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Option<node::consensus::heartbeat::HeartbeatSnapshot> as Decode>::decode@0x232b210",
        0x232B210,
        340,
        [0x2702800],
        "core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>",
        None,
    ),
    (
        "consensus",
        "decode",
        "Option$LT$T$GT$$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Option<node::consensus::rpc::RpcResponse> as Decode>::decode@0x4e05020",
        0x4E05020,
        347,
        [0x5824570],
        "core::option::Option<node::consensus::rpc::RpcResponse>",
        None,
    ),
    (
        "consensus",
        "decode",
        "decode_option_arc",
        "<Option<Arc<Vec<(ConsensusTxHash, Tx)>>> as Decode>::decode@0x4e052f0",
        0x4E052F0,
        402,
        [0x5824840, 0x5A437D0],
        "core::option::Option<alloc::sync::Arc<alloc::vec::Vec<(l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>",
        None,
    ),
    # --- consensus: single-unit bincode-fork::Encode (6 FDEs = 624 B) ---
    (
        "consensus",
        "encode",
        "l1map_encode_refsize",
        "<L1Map<Validator, (Round, Signature)> as Encode>::encode<&mut SizeWriter>@0x4de6640",
        0x4DE6640,
        41,
        [0x5200E60, 0x5827C90],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "l1map_encode_size",
        "<L1Map<Validator, (Round, Signature)> as Encode>::encode<SizeWriter>@0x4de6670",
        0x4DE6670,
        41,
        [0x5200810, 0x58267A0],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "l1map_encode_vec",
        "<L1Map<Validator, (Round, Signature)> as Encode>::encode<VecWriter>@0x4de66a0",
        0x4DE66A0,
        41,
        [0x51FFDE0, 0x58263C0],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "signed_block_encode_refsize",
        "<SignedBlock as Encode>::encode<&mut SizeWriter>@0x5829040",
        0x5829040,
        167,
        [0x5966E40, 0x59680A0],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "signed_block_encode_vec",
        "<SignedBlock as Encode>::encode<VecWriter>@0x5829210",
        0x5829210,
        167,
        [0x5967060, 0x59681D0],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "signed_block_encode_size",
        "<SignedBlock as Encode>::encode<SizeWriter>@0x58292c0",
        0x58292C0,
        167,
        [0x5967290, 0x5967F70],
        None,
        None,
    ),
    # --- consensus: pure first-party business logic (1 FDE = 185 B) ---
    (
        "consensus",
        "logic",
        "consensus_hb_tracker_record_window",
        "HeartbeatTracker::record_heartbeat_window@0x5a71e20",
        0x5A71E20,
        185,
        [0x4D55380, 0x57D37C0],
        None,
        "node/src/consensus/heartbeat_tracker.rs:208:39",
    ),
    # --- staking: pure first-party delegation epoch balance logic (2 FDEs = 683 B) ---
    (
        "staking",
        "logic",
        "staking_debit_delegation_epoch_min",
        "CStaking::debit_delegation_epoch_min@0x42258d0",
        0x42258D0,
        348,
        [0x4557AD0],
        None,
        "l1/src/qtys/impl_wei.rs:6:1",
    ),
    (
        "staking",
        "logic",
        "staking_credit_delegation_epoch_balance",
        "CStaking::credit_delegation_epoch_balance@0x4225a30",
        0x4225A30,
        335,
        [0x42320D0, 0x4557AD0],
        None,
        None,
    ),
]


def parse_elf_sections(obj: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = (
            struct.unpack_from("<IIQQQQIIQQ", obj, off)
        )
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def extract_obj_functions(obj: bytes) -> list[tuple[str, bytes, list[dict]]]:
    secs = parse_elf_sections(obj)
    if not secs:
        return []
    relas_by_sec: dict[int, list[dict]] = {}
    symtab = None
    for s in secs:
        if s[2] == 4:  # SHT_RELA
            rows = []
            for o in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, o)
                rows.append(
                    {
                        "offset": int(r_off),
                        "width": 4,
                        "kind": int(r_info & 0xFFFFFFFF),
                        "addend": int(r_add),
                    }
                )
            rows.sort(key=lambda r: r["offset"])
            relas_by_sec[s[7]] = rows
        elif s[2] == 2:  # SHT_SYMTAB
            symtab = s
    if symtab is None:
        return []
    strtab = secs[symtab[6]]
    out: list[tuple[str, bytes, list[dict]]] = []
    for pos in range(symtab[4], symtab[4] + symtab[5], 24):
        st_name, st_info, _, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", obj, pos)
        if (st_info & 0xF) != 2 or st_sz == 0 or st_shndx >= len(secs):
            continue
        end = obj.index(b"\x00", strtab[4] + st_name)
        nm = obj[strtab[4] + st_name : end].decode("utf-8", "replace")
        sec = secs[st_shndx]
        body = obj[sec[4] + st_val : sec[4] + st_val + st_sz]
        rels = [
            {
                "offset": r["offset"] - st_val,
                "width": r["width"],
                "kind": r["kind"],
                "addend": r["addend"],
            }
            for r in relas_by_sec.get(st_shndx, [])
            if st_val <= r["offset"] < st_val + st_sz
        ]
        out.append((nm, body, rels))
    return out


def compile_pools() -> tuple[dict[str, list[tuple[str, bytes, list[dict]]]], str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    pools: dict[str, list[tuple[str, bytes, list[dict]]]] = {
        "decode": [],
        "encode": [],
        "logic": [],
    }
    with tempfile.TemporaryDirectory(prefix="re008_s18_") as td:
        tmp = Path(td)
        # 1. Two-crate ThinLTO bincode-fork::Decode
        dec_dir = tmp / "dec"
        dec_dir.mkdir()
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=bincode_fork",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "lto=thin",
                "-C",
                "codegen-units=16",
                str(BINCODE_SRC),
                "--out-dir",
                str(dec_dir),
            ]
        )
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=bin",
                "--crate-name=cs_decode",
                "--extern",
                f"bincode_fork={dec_dir / 'libbincode_fork.rlib'}",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "lto=thin",
                "-C",
                "codegen-units=16",
                "--emit=obj",
                str(DECODE_SRC),
                "--out-dir",
                str(dec_dir),
            ]
        )
        for obj_path in sorted(dec_dir.glob("*.o")):
            pools["decode"].extend(extract_obj_functions(obj_path.read_bytes()))

        # 2. Single-unit bincode-fork::Encode
        enc_obj = tmp / "cs_encode.o"
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=cs_encode",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "lto=off",
                "--emit=obj",
                str(ENCODE_SRC),
                "-o",
                str(enc_obj),
            ]
        )
        pools["encode"].extend(extract_obj_functions(enc_obj.read_bytes()))

        # 3. Pure first-party consensus & staking business logic (dylib stubs + PIE lib)
        stubs_so = tmp / "liblogic_stubs.so"
        logic_obj = tmp / "cs_logic.o"
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=dylib",
                "--crate-name=logic_stubs",
                "-C",
                "opt-level=3",
                str(STUBS_SRC),
                "-o",
                str(stubs_so),
            ]
        )
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=lib",
                "--crate-name=cs_logic",
                "-C",
                "relocation-model=pie",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "lto=off",
                "--emit=obj",
                "--extern",
                f"logic_stubs={stubs_so}",
                "-L",
                f"dependency={tmp}",
                str(LOGIC_SRC),
                "-o",
                str(logic_obj),
            ]
        )
        pools["logic"].extend(extract_obj_functions(logic_obj.read_bytes()))

    return pools, ver


def load_binary_info() -> tuple[bytes, dict[str, tuple[int, int, int]], dict[int, int]]:
    bin_path = REPO / TARGET_REL
    data = bin_path.read_bytes()
    if len(data) != TARGET_SIZE:
        raise RuntimeError(f"Binary size mismatch: {len(data)} != {TARGET_SIZE}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise RuntimeError(f"Binary SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = {s[1]: (s[3], s[4], s[5]) for s in parse_elf_sections(data)}
    dr_va, _dr_off, dr_sz = secs[".data.rel.ro"]
    rd_va, rd_off, rd_sz = secs[".rela.dyn"]
    _ = rd_va
    rela_map: dict[int, int] = {}
    for o in range(rd_off, rd_off + rd_sz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8 and dr_va <= r_off < dr_va + dr_sz:
            rela_map[r_off] = r_add
    return data, secs, rela_map


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def verify_anchors(
    binary: bytes,
    secs: dict[str, tuple[int, int, int]],
    rela_map: dict[int, int],
    start_va: int,
    size: int,
    call_anchors: list[int],
    rodata_anchor: str | None,
    location_anchor: str | None,
) -> dict[str, object]:
    text_va, text_off, _ = secs[".text"]
    ro_va, ro_off, ro_sz = secs[".rodata"]
    dr_va, dr_off, dr_sz = secs[".data.rel.ro"]
    body = binary[text_off + (start_va - text_va) : text_off + (start_va - text_va) + size]

    # 1. Verify every expected direct .text call target (e8 disp32)
    found_calls: set[int] = set()
    for i in range(len(body) - 4):
        if body[i] == 0xE8:
            disp = struct.unpack_from("<i", body, i + 1)[0]
            found_calls.add((start_va + i + 5) + disp)
    for tgt in call_anchors:
        if tgt not in found_calls:
            raise RuntimeError(f"Missing direct call anchor {tgt:#x} in {start_va:#x}")

    # 2. Verify RIP-relative .rodata / .data.rel.ro Location anchors
    found_ro = rodata_anchor is None
    found_loc = location_anchor is None
    for i in range(len(body) - 6):
        if body[i] in (0x48, 0x4C) and body[i + 1] == 0x8D and (body[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", body, i + 3)[0]
            tgt = (start_va + i + 7) + disp
            if rodata_anchor is not None and ro_va <= tgt < ro_va + ro_sz:
                needle = rodata_anchor.encode("ascii")
                ro_pos = ro_off + (tgt - ro_va)
                if binary[ro_pos : ro_pos + len(needle)] == needle:
                    found_ro = True
            if location_anchor is not None and dr_va <= tgt < dr_va + dr_sz:
                file_va = rela_map.get(tgt)
                if file_va is not None and ro_va <= file_va < ro_va + ro_sz:
                    slot_off = dr_off + (tgt - dr_va)
                    _fp, flen, line, col = struct.unpack_from("<QQII", binary, slot_off)
                    if 0 < flen < 256:
                        ro_pos = ro_off + (file_va - ro_va)
                        loc_str = f"{binary[ro_pos : ro_pos + flen].decode('ascii', 'replace')}:{line}:{col}"
                        if loc_str == location_anchor:
                            found_loc = True
    if not found_ro:
        raise RuntimeError(f"Missing .rodata anchor {rodata_anchor!r} in {start_va:#x}")
    if not found_loc:
        raise RuntimeError(f"Missing Location anchor {location_anchor!r} in {start_va:#x}")
    return {
        "call_targets": [f"0x{x:x}" for x in call_anchors],
        "rodata_string": rodata_anchor,
        "location": location_anchor,
    }


def _to_int(val: object) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.startswith(("0x", "0X")):
            try:
                return int(s, 16)
            except ValueError:
                return None
        if s.isdigit():
            return int(s)
    return None


def _collect_intervals(obj: object, out: list[tuple[int, int]]) -> None:
    if isinstance(obj, dict):
        s: int | None = None
        e: int | None = None
        for sk, ek in (
            ("start", "end"),
            ("start_va", "end_va"),
            ("start_addr", "end_addr"),
            ("va_start", "va_end"),
            ("fde_start", "fde_end"),
        ):
            if sk in obj and ek in obj:
                s, e = _to_int(obj[sk]), _to_int(obj[ek])
                break
        if s is None:
            for sk, lk in (
                ("start", "size"),
                ("start_va", "size"),
                ("va", "size"),
                ("va", "len"),
                ("start", "length"),
                ("start_va", "bytes"),
                ("start_va", "size_bytes"),
                ("fde_start", "fde_size"),
            ):
                if sk in obj and lk in obj:
                    sv, lv = _to_int(obj[sk]), _to_int(obj[lk])
                    if sv is not None and lv is not None and lv > 0:
                        s, e = sv, sv + lv
                        break
        if s is not None and e is not None and e > s >= 0x100000 and (e - s) < 0x100000:
            out.append((s, e))
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _collect_intervals(v, out)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                _collect_intervals(item, out)


def collect_existing_claimed_intervals() -> list[tuple[int, int, str]]:
    intervals: list[tuple[int, int, str]] = []
    bw = json.loads(BYTE_WINDOWS_PATH.read_text(encoding="utf-8"))
    for row in bw.get("windows", []):
        s = _to_int(row.get("start"))
        e = _to_int(row.get("end"))
        if s is None or e is None or e <= s:
            continue
        is_dep = "dependency" in row
        tag = "research/byte-windows.json:dep" if is_dep else "research/byte-windows.json:fp"
        intervals.append((s, e, tag))
    for p in sorted(WORK_ITEMS_DIR.glob("*/*.json")):
        if p.parent == HERE:
            continue
        if "consolidation" in p.parent.name:
            continue
        if not any(tag in p.parent.name for tag in SIBLING_PACKET_TAGS):
            continue
        if (
            "bincode-fork-cross-cgu-identity" in p.parent.name
            or "ehframe-cie-census" in p.parent.name
            or p.name in ("family_meta.json", "licenses.json", "controls.json")
        ):
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        # RE-012 records Location xrefs over unwind ranges. These observations
        # include the heartbeat body but make no rebuilt-byte claim. Preserve
        # all other interval checks, including future comparison fields.
        if (p.parent.name == "RE-012-node115-node-src-location-fde-census"
                and p.name == "records.json" and d.get("work_item") == p.parent.name
                and d.get("target", {}).get("sha256") == TARGET_SHA256
                and "No byte identity is claimed" in d.get("limits", "")):
            observation = {"body_sha256", "bytes", "class", "end", "files", "sites", "start"}
            d["fdes"] = [row for row in d["fdes"] if set(row) != observation]
        sub: list[tuple[int, int]] = []
        _collect_intervals(d, sub)
        rel = str(p.relative_to(REPO))
        for s, e in sub:
            intervals.append((s, e, rel))
    return intervals


def check_disjointness(
    target_windows: list[tuple[int, int, str]],
    existing: list[tuple[int, int, str]],
) -> None:
    # Internal disjointness
    ordered = sorted(target_windows)
    for i in range(1, len(ordered)):
        ps, pe, pl = ordered[i - 1]
        cs, ce, cl = ordered[i]
        if cs < pe:
            raise RuntimeError(f"Internal overlap: {pl} ({ps:#x}..{pe:#x}) vs {cl} ({cs:#x}..{ce:#x})")
    # Disjointness vs byte-windows.json (Wave-9+ consolidation-safe for exact first-party match) and sibling packets
    for ts, te, tl in ordered:
        for es, ee, src in existing:
            if ts < ee and es < te:
                if src == "research/byte-windows.json:fp" and (ts, te) == (es, ee):
                    continue
                raise RuntimeError(
                    f"Overlap: {tl} ({ts:#x}..{te:#x}) overlaps {es:#x}..{ee:#x} in {src}"
                )


def run_verify(write_records: bool, self_test: bool) -> None:
    binary, secs, rela_map = load_binary_info()
    fdes = load_fde_map()
    pools, rustc_ver = compile_pools()
    existing = collect_existing_claimed_intervals()

    text_va, text_off, _ = secs[".text"]
    windows_out: list[dict[str, object]] = []
    intervals_for_check: list[tuple[int, int, str]] = []
    comp_counts: dict[str, int] = {}
    comp_bytes: dict[str, int] = {}
    total_raw_equal = 0
    total_bytes = 0

    for comp, pool_name, sym_pat, label, start_va, exp_size, call_anchors, ro_anchor, loc_anchor in SPECS:
        if start_va not in fdes:
            raise RuntimeError(f"FDE start {start_va:#x} not in node-115-fde.tsv")
        fde_end = fdes[start_va]
        if fde_end - start_va != exp_size:
            raise RuntimeError(
                f"FDE size mismatch at {start_va:#x}: TSV={fde_end - start_va}, expected={exp_size}"
            )
        anchors = verify_anchors(
            binary, secs, rela_map, start_va, exp_size, call_anchors, ro_anchor, loc_anchor
        )
        target_bytes = binary[text_off + (start_va - text_va) : text_off + (fde_end - text_va)]

        best_match = None
        for sym_name, compiled_bytes, rels in pools[pool_name]:
            if sym_pat not in sym_name or len(compiled_bytes) != exp_size:
                continue
            cmp = byte_progress.compare(compiled_bytes, target_bytes, rels)
            if cmp["relocation_qualified"] and len(cmp["non_relocation_difference_offsets"]) == 0:
                best_match = (sym_name, compiled_bytes, rels, cmp)
                break
        if best_match is None:
            raise RuntimeError(f"No 0-diff relocation-qualified match found for {label} ({start_va:#x}, {exp_size} B)")

        sym_name, compiled_bytes, rels, cmp = best_match
        total_bytes += exp_size
        total_raw_equal += cmp["raw_equal_bytes"]
        comp_counts[comp] = comp_counts.get(comp, 0) + 1
        comp_bytes[comp] = comp_bytes.get(comp, 0) + exp_size
        intervals_for_check.append((start_va, fde_end, label))

        windows_out.append(
            {
                "component": comp,
                "pool": pool_name,
                "label": label,
                "compiled_symbol": sym_name,
                "start_va": f"0x{start_va:x}",
                "end_va": f"0x{fde_end:x}",
                "size": exp_size,
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_bytes": cmp["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
                "relocation_qualified": cmp["relocation_qualified"],
                "non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
                "relocations": rels,
                "anchors": anchors,
                "target_sha256": hashlib.sha256(target_bytes).hexdigest(),
                "compiled_sha256": hashlib.sha256(compiled_bytes).hexdigest(),
            }
        )

    check_disjointness(intervals_for_check, existing)

    record_doc = {
        "packet": "RE-008-node115-consensus-bincode-decode-and-staking-byte-matches",
        "target_binary": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size_bytes": TARGET_SIZE,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "external_crates_io_deps": 0,
            "forbid_unsafe_code": True,
        },
        "summary": {
            "windows": len(windows_out),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_equal,
            "raw_equal_pct": round(100.0 * total_raw_equal / total_bytes, 2),
            "consensus_windows": comp_counts.get("consensus", 0),
            "consensus_bytes": comp_bytes.get("consensus", 0),
            "staking_windows": comp_counts.get("staking", 0),
            "staking_bytes": comp_bytes.get("staking", 0),
            "relocation_qualified_windows": len(windows_out),
            "non_relocation_diff_bytes": 0,
        },
        "windows": windows_out,
    }

    if write_records:
        RECORDS_PATH.write_text(json.dumps(record_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    elif RECORDS_PATH.is_file():
        committed = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        if committed != record_doc:
            raise RuntimeError("Live verification output differs from committed records.json")

    if self_test:
        neg_passed = 0
        # NC1: 1-byte non-relocation flip must fail byte_progress.compare
        w0 = windows_out[0]
        s0 = int(w0["start_va"], 16)
        e0 = int(w0["end_va"], 16)
        tb0 = binary[text_off + (s0 - text_va) : text_off + (e0 - text_va)]
        rel_offsets = {r["offset"] + k for r in w0["relocations"] for k in range(r["width"])}
        flip_idx = next(i for i in range(len(tb0)) if i not in rel_offsets)
        mut = bytearray(tb0)
        mut[flip_idx] ^= 0xFF
        res_nc1 = byte_progress.compare(bytes(mut), tb0, w0["relocations"])
        if not res_nc1["relocation_qualified"]:
            neg_passed += 1
        else:
            raise RuntimeError("NC1 failed: non-relocation byte flip was accepted")

        # NC2: Truncated body must fail byte_progress.compare
        try:
            res_nc2 = byte_progress.compare(tb0[:-1], tb0, w0["relocations"])
            if not res_nc2["relocation_qualified"]:
                neg_passed += 1
            else:
                raise RuntimeError("NC2 failed: truncated body was accepted")
        except ValueError:
            neg_passed += 1

        # NC3: Bogus call-target anchor must fail verify_anchors
        try:
            verify_anchors(binary, secs, rela_map, s0, e0 - s0, [0x1419300], None, None)
            raise RuntimeError("NC3 failed: bogus call anchor was accepted")
        except RuntimeError:
            neg_passed += 1

        # NC4: Overlapping window must fail check_disjointness
        try:
            bad = copy.deepcopy(intervals_for_check)
            bad.append((s0, e0, "synthetic-overlap"))
            check_disjointness(bad, existing)
            raise RuntimeError("NC4 failed: overlapping window was accepted")
        except RuntimeError:
            neg_passed += 1

        if neg_passed != 4:
            raise RuntimeError(f"Expected 4/4 negative controls rejected, got {neg_passed}")
        print(
            f"PASS: {len(windows_out)}/{len(windows_out)} relocation-qualified, "
            f"{total_bytes} B ({total_raw_equal} raw-equal = {100.0 * total_raw_equal / total_bytes:.2f}%, "
            f"consensus={comp_counts.get('consensus', 0)}w/{comp_bytes.get('consensus', 0)}B, "
            f"staking={comp_counts.get('staking', 0)}w/{comp_bytes.get('staking', 0)}B), "
            f"4/4 negative controls rejected"
        )
    else:
        print(
            f"PASS: {len(windows_out)}/{len(windows_out)} relocation-qualified, "
            f"{total_bytes} B ({total_raw_equal} raw-equal)"
        )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write records.json from live build")
    ap.add_argument("--self-test", action="store_true", help="Run 4 adversarial negative controls")
    args = ap.parse_args()
    run_verify(write_records=args.write, self_test=args.self_test)


if __name__ == "__main__":
    main()

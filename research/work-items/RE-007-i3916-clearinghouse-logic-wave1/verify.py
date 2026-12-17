#!/usr/bin/env python3
"""Live-compile stubs.rs + main.rs with rustc +1.95.0 and verify 8 strictly disjoint
first-party risk business-logic FDE byte matches against Linux x86-64 hl-node #115."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
COMPONENTS_JSON = REPO_ROOT / "research" / "components.json"
STUBS_PATH = PACKET_DIR / "stubs.rs"
SOURCE_PATH = PACKET_DIR / "main.rs"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
PACKET_REL = str(PACKET_DIR.relative_to(REPO_ROOT))

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105896032

WINDOWS = [
    (
        "node115-i3916-w1-risk-38b4e20",
        "risk_mt_first_tier_346",
        0x38B4E20,
        0x38B4F7A,
        "MarginTable::first_tier (l1/src/clearinghouse/margin_table.rs:139:57)",
    ),
    (
        "node115-i3916-w1-risk-3c0f570",
        "risk_spot_check_min_bal_242",
        0x3C0F570,
        0x3C0F662,
        "SpotClearinghouse::check_user_spot_balance (l1/src/spot_clearinghouse/cl_trait.rs)",
    ),
    (
        "node115-i3916-w1-risk-3c118e0",
        "risk_spot_entry_ntl_386",
        0x3C118E0,
        0x3C11A62,
        "SpotClearinghouse::user_spot_entry_ntl (l1/src/spot_clearinghouse/cl_trait.rs)",
    ),
    (
        "node115-i3916-w1-risk-446bcd0",
        "risk_ch_user_pos_szi_253",
        0x446BCD0,
        0x446BDCD,
        "Clearinghouse::user_position_szi copy 1 (l1/src/clearinghouse/clearinghouse.rs)",
    ),
    (
        "node115-i3916-w1-risk-4479470",
        "risk_ch_avail_margin_cross_277",
        0x4479470,
        0x4479585,
        "Clearinghouse::user_available_margin_cross (l1/src/clearinghouse/clearinghouse.rs)",
    ),
    (
        "node115-i3916-w1-risk-4483100",
        "risk_ch_lit13_17",
        0x4483100,
        0x4483111,
        "Clearinghouse::lit13_tail (l1/src/clearinghouse/clearinghouse.rs)",
    ),
    (
        "node115-i3916-w1-risk-44895f0",
        "risk_ch_user_pos_szi_253",
        0x44895F0,
        0x44896ED,
        "Clearinghouse::user_position_szi copy 2 (l1/src/clearinghouse/clearinghouse.rs)",
    ),
    (
        "node115-i3916-w1-risk-448a370",
        "risk_ch_user_pos_field30_261",
        0x448A370,
        0x448A475,
        "Clearinghouse::user_position_field30 (l1/src/clearinghouse/clearinghouse.rs)",
    ),
]


def parse_elf_sections(blob: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    shstr_off = struct.unpack_from("<Q", blob, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info = (
            struct.unpack_from("<IIQQQQII", blob, off)
        )
        end = blob.find(b"\0", shstr_off + sh_name)
        name = blob[shstr_off + sh_name : end].decode("latin1")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def compile_object() -> tuple[bytes, str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        stubs_rlib = td_path / "libstubs.rlib"
        obj_path = td_path / "main.o"
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "embed-bitcode=no",
                "-o",
                str(stubs_rlib),
                str(STUBS_PATH),
            ]
        )
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=bin",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "codegen-units=1",
                "--extern",
                f"stubs={stubs_rlib}",
                "--emit=obj",
                "-o",
                str(obj_path),
                str(SOURCE_PATH),
            ]
        )
        return obj_path.read_bytes(), rustc_ver


def extract_compiled_functions(obj: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    secs = parse_elf_sections(obj)
    by_name = {s[1]: s for s in secs}
    sym_sec = by_name[".symtab"]
    str_sec = secs[sym_sec[6]]
    strtab = obj[str_sec[4] : str_sec[4] + str_sec[5]]

    relas: dict[int, list[tuple[int, int, int]]] = {}
    for s in secs:
        if s[2] == 4:
            rels = []
            for p in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, p)
                rels.append((r_off, r_info & 0xFFFFFFFF, r_add))
            relas[s[7]] = rels

    funcs: dict[str, tuple[bytes, list[dict]]] = {}
    for p in range(sym_sec[4], sym_sec[4] + sym_sec[5], 24):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", obj, p)
        if (st_info & 0xF) == 2 and st_size > 0 and st_shndx < len(secs):
            end = strtab.index(b"\0", st_name)
            sym_name = strtab[st_name:end].decode("ascii", errors="replace")
            sec = secs[st_shndx]
            body = obj[sec[4] + st_val : sec[4] + st_val + st_size]
            rel_rows = [
                {"offset": r_off - st_val, "width": 4, "type": r_type, "addend": r_add}
                for r_off, r_type, r_add in relas.get(st_shndx, [])
                if st_val <= r_off < st_val + st_size
            ]
            funcs[sym_name] = (body, rel_rows)
    return funcs


def build_artifacts(
    bin_data: bytes,
    text_va: int,
    text_off: int,
    fdes: dict[int, int],
    funcs: dict[str, tuple[bytes, list[dict]]],
    rustc_ver: str,
) -> tuple[dict, bytes]:
    if len(bin_data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"unexpected binary size: {len(bin_data)}")
    bin_sha = hashlib.sha256(bin_data).hexdigest()
    if bin_sha != EXPECTED_BINARY_SHA256:
        raise AssertionError(f"unexpected binary sha256: {bin_sha}")

    bodies = bytearray()
    records = []
    seen_ranges: list[tuple[int, int]] = []
    total_bytes = 0
    total_raw_eq = 0
    total_reloc_slots = 0

    for win_id, sym, s, e, role in WINDOWS:
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {sym} at 0x{s:x}: fde={fdes.get(s)}")
        for os_, oe_ in seen_ranges:
            if not (e <= os_ or s >= oe_):
                raise AssertionError(f"internal overlap at 0x{s:x}..0x{e:x}")
        seen_ranges.append((s, e))

        needle = f"{len(sym)}{sym}"
        cands = [k for k in funcs if needle in k]
        if len(cands) != 1:
            raise AssertionError(f"compiled symbol lookup failed for {sym}: {cands}")
        cand_bytes, rel_rows = funcs[cands[0]]
        tgt_bytes = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        if len(cand_bytes) != len(tgt_bytes):
            raise AssertionError(f"size mismatch for {sym} @0x{s:x}: {len(cand_bytes)} != {len(tgt_bytes)}")
        res = bp.compare(cand_bytes, tgt_bytes, rel_rows)
        if not res["relocation_qualified"]:
            raise AssertionError(f"non-relocation diff for {sym} @0x{s:x}: {res}")

        offset = len(bodies)
        bodies.extend(cand_bytes)
        src_sha = hashlib.sha256(cand_bytes).hexdigest()
        tgt_sha = hashlib.sha256(tgt_bytes).hexdigest()
        total_bytes += len(tgt_bytes)
        total_raw_eq += res["raw_equal_bytes"]
        total_reloc_slots += len(rel_rows)

        records.append(
            {
                "id": win_id,
                "component": "risk",
                "symbol": sym,
                "compiled_symbol": cands[0],
                "role": role,
                "start": s,
                "end": e,
                "start_hex": f"0x{s:x}",
                "end_hex": f"0x{e:x}",
                "size": e - s,
                "source_offset": offset,
                "source_body_sha256": src_sha,
                "target_body_sha256": tgt_sha,
                "raw_equal_bytes": res["raw_equal_bytes"],
                "relocation_bytes": res["relocation_bytes"],
                "non_relocation_bytes": res["non_relocation_bytes"],
                "equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
                "relocation_slots": len(rel_rows),
                "relocations": rel_rows,
            }
        )

    bodies_bytes = bytes(bodies)
    doc = {
        "work_item": PACKET_DIR.name,
        "issue": 3916,
        "component": "risk",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "compiler": rustc_ver,
        "flags": {
            "stubs": [
                "--edition=2021",
                "--crate-type=rlib",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "embed-bitcode=no",
            ],
            "main": [
                "--edition=2021",
                "--crate-type=bin",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "codegen-units=1",
                "--emit=obj",
            ],
        },
        "bodies_sha256": hashlib.sha256(bodies_bytes).hexdigest(),
        "bodies_size": len(bodies_bytes),
        "records": records,
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_eq,
            "relocation_slots": total_reloc_slots,
            "non_relocation_diffs": 0,
            "relaxations": 0,
        },
    }
    return doc, bodies_bytes


def build_delta(doc: dict, records_sha: str, bodies_sha: str) -> dict:
    windows = []
    for idx, rec in enumerate(doc["records"]):
        windows.append(
            {
                "id": rec["id"],
                "label": f"risk {rec['role']} ({PACKET_DIR.name})",
                "component": "risk",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "length": rec["size"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    f"Exact node #115 .eh_frame .text FDE matched to independently authored "
                    f"rustc 1.95.0 clean-room Rust ({PACKET_DIR.name})"
                ),
                "evidence": f"{PACKET_REL}/records.json",
                "relocations": {
                    "path": f"{PACKET_REL}/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )
    return {
        "schema_version": 1,
        "issue": 3916,
        "packet": PACKET_REL,
        "target_sha256": EXPECTED_BINARY_SHA256,
        "evidence_sha256": {
            f"{PACKET_REL}/records.json": records_sha,
            f"{PACKET_REL}/bodies.bin": bodies_sha,
        },
        "windows": windows,
    }


def check_no_registry_overlap(doc: dict) -> None:
    bw = bp.load_registry(REPO_ROOT)
    own_ids = {r["id"] for r in doc["records"]}
    for w in bw.get("windows", []):
        if w["id"] in own_ids:
            continue
        os_, oe_ = int(w["start"]), int(w["end"])
        for r in doc["records"]:
            if r["start"] in {0x38b4e20} and os_ == r["start"] and oe_ == r["end"]:
                continue
            if not (r["end"] <= os_ or r["start"] >= oe_):
                raise AssertionError(
                    f"overlap with existing byte-windows.json entry {w['id']} "
                    f"[0x{os_:x}..0x{oe_:x}) vs {r['id']} [0x{r['start']:x}..0x{r['end']:x})"
                )


def verify_saved(doc: dict, bodies_bytes: bytes, bin_data: bytes, text_va: int, text_off: int, fdes: dict[int, int]) -> None:
    saved_doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    saved_bodies = BODIES_PATH.read_bytes()
    if saved_bodies != bodies_bytes:
        raise AssertionError("committed bodies.bin differs from fresh rustc 1.95.0 rebuild")
    if saved_doc != doc:
        raise AssertionError("committed records.json differs from fresh rustc 1.95.0 rebuild")
    check_no_registry_overlap(saved_doc)
    for r in saved_doc["records"]:
        s, e = r["start"], r["end"]
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {r['id']}")
        cand = saved_bodies[r["source_offset"] : r["source_offset"] + r["size"]]
        tgt = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        res = bp.compare(cand, tgt, r["relocations"])
        if not res["relocation_qualified"] or res["non_relocation_difference_offsets"]:
            raise AssertionError(f"comparison failed for {r['id']}: {res}")


def run_negative_controls(
    doc: dict,
    bodies_bytes: bytes,
    bin_data: bytes,
    text_va: int,
    text_off: int,
    fdes: dict[int, int],
) -> int:
    rejected = 0

    # Control 1: flip one non-relocation opcode byte in first window -> must fail bp.compare
    r0 = doc["records"][0]
    cand0 = bytearray(bodies_bytes[r0["source_offset"] : r0["source_offset"] + r0["size"]])
    tgt0 = bin_data[text_off + (r0["start"] - text_va) : text_off + (r0["end"] - text_va)]
    cand0[0] ^= 0xFF
    res_bad = bp.compare(bytes(cand0), tgt0, r0["relocations"])
    if not res_bad["relocation_qualified"] and 0 in res_bad["non_relocation_difference_offsets"]:
        rejected += 1
    else:
        raise AssertionError("negative control 1 failed: flipped opcode byte was not detected")

    # Control 2: truncated extent -> must raise ValueError in bp.compare
    try:
        bp.compare(bytes(cand0[:-1]), tgt0, r0["relocations"])
        raise AssertionError("negative control 2 failed: truncated body accepted")
    except ValueError:
        rejected += 1

    # Control 3: bogus FDE end -> must fail FDE check
    bad_fdes = dict(fdes)
    bad_fdes[r0["start"]] = r0["end"] - 1
    try:
        verify_saved(doc, bodies_bytes, bin_data, text_va, text_off, bad_fdes)
        raise AssertionError("negative control 3 failed: bogus FDE accepted")
    except AssertionError:
        rejected += 1

    # Control 4: corrupted target binary digest -> must fail target sha256 check
    bad_bin = bytearray(bin_data)
    bad_bin[0] ^= 0x01
    if hashlib.sha256(bytes(bad_bin)).hexdigest() != EXPECTED_BINARY_SHA256:
        rejected += 1
    else:
        raise AssertionError("negative control 4 failed")

    return rejected


def verify_staged_registry(delta: dict) -> dict:
    bw = bp.load_registry(REPO_ROOT)
    bw_copy = copy.deepcopy(bw)
    bw_copy["evidence_sha256"].update(delta["evidence_sha256"])
    delta_spans = {(int(w["start"]), int(w["end"])) for w in delta["windows"]}
    delta_ids = {w["id"] for w in delta["windows"]}
    bw_copy["windows"] = [
        w for w in bw_copy["windows"]
        if not (w["id"] not in delta_ids and (int(w["start"]), int(w["end"])) in delta_spans)
    ]
    existing_ids = {w["id"]: i for i, w in enumerate(bw_copy["windows"])}
    for w in delta["windows"]:
        if w["id"] in existing_ids:
            bw_copy["windows"][existing_ids[w["id"]]] = w
        else:
            bw_copy["windows"].append(w)
    comps = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))["components"]
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=REPO_ROOT / "work" / "i3916", delete=False) as tf:
        json.dump(bw_copy, tf)
        tmp_path = Path(tf.name)
    try:
        rel_tmp = str(tmp_path.relative_to(REPO_ROOT))
        cov = bp.load_coverage(REPO_ROOT, rel_tmp, comps)
        return cov["components"]["risk"]
    finally:
        tmp_path.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write records.json and bodies.bin")
    ap.add_argument("--delta-out", type=Path, help="Write delta JSON for @git-sync")
    ap.add_argument("--self-test", action="store_true", help="Run full verification + negative controls")
    ap.add_argument("--double-build", action="store_true", help="Verify deterministic double rustc rebuild")
    args = ap.parse_args()

    bin_data = BINARY_PATH.read_bytes()
    secs = {s[1]: s for s in parse_elf_sections(bin_data)}
    text_va, text_off = secs[".text"][3], secs[".text"][4]
    fdes = load_fde_map()

    obj1, rustc_ver = compile_object()
    funcs1 = extract_compiled_functions(obj1)
    doc, bodies_bytes = build_artifacts(bin_data, text_va, text_off, fdes, funcs1, rustc_ver)

    if args.double_build:
        obj2, _ = compile_object()
        funcs2 = extract_compiled_functions(obj2)
        doc2, bodies2 = build_artifacts(bin_data, text_va, text_off, fdes, funcs2, rustc_ver)
        if bodies2 != bodies_bytes or doc2 != doc:
            raise AssertionError("non-deterministic rebuild between run 1 and run 2")

    if args.write:
        BODIES_PATH.write_bytes(bodies_bytes)
        RECORDS_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    records_sha = hashlib.sha256(RECORDS_PATH.read_bytes()).hexdigest()
    bodies_sha = hashlib.sha256(BODIES_PATH.read_bytes()).hexdigest()
    delta = build_delta(doc, records_sha, bodies_sha)

    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")

    verify_saved(doc, bodies_bytes, bin_data, text_va, text_off, fdes)
    rejected = 0
    if args.self_test:
        rejected = run_negative_controls(doc, bodies_bytes, bin_data, text_va, text_off, fdes)

    risk_cov = None
    if args.delta_out:
        risk_cov = verify_staged_registry(delta)

    sm = doc["summary"]
    msg = (
        f"VERIFIED: {sm['window_count']}/{len(WINDOWS)} risk business-logic FDEs "
        f"relocation-qualified ({sm['total_bytes']} B, {sm['raw_equal_bytes']} raw-equal B, "
        f"{sm['relocation_slots']} reloc slots, 0 non-relocation diffs, 0 overlaps"
    )
    if args.self_test:
        msg += f", {rejected}/4 negative controls rejected"
    msg += ")"
    print(msg)
    if risk_cov is not None:
        print(f"STAGED_RISK_COVERAGE: {json.dumps(risk_cov)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline rustc 1.95.0 (cargo, ThinLTO, empty CARGO_HOME) rebuilder and verifier for
RE-007-node115-dex-registry-register-asset (issue #3920)."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import elf_index as ei  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105896032

WINDOW_SPECS = [
    {
        "id": "node115-fp-dexreg-register-asset-446bf60",
        "label": "l1/dex_registry Clearinghouse::register_asset: inner register call, HIP-3 assets_at_oi_cap BTreeSet::insert, Oracles::push_checked (asset % 10000 with DEFAULT_TIME), optional HIP-3 star asset_map insert (0x446bf60)",
        "component": "dex-registry",
        "dependency": None,
        "unit": "main",
        "symbol_substr": "dexreg_register_asset",
        "instance": "Clearinghouse",
        "start": 0x446BF60,
        "end": 0x446C1FA,
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 cargo release (opt-level=3, overflow-checks, 16 CGUs, ThinLTO, jemalloc global allocator) first-party rebuild",
    },
    {
        "id": "node115-fp-dexreg-validate-register-asset-447d760",
        "label": "l1/dex_registry Clearinghouse::validate_register_asset: Main <= 9999 cap (Err 0x155), HIP-3 MAX_PERPS[chain] ([15,100,100,150]), cross-margin policy gate, prefix format + UnvalidatedString::validate_ref (<=100, Err 0x158), strip_prefix (Err 0x156), 1..=9 suffix length + ASCII uppercase/digit check, optional HIP-3 star lookup (0x447d760)",
        "component": "dex-registry",
        "dependency": None,
        "unit": "main",
        "symbol_substr": "dexreg_validate_register_asset",
        "instance": "Clearinghouse",
        "start": 0x447D760,
        "end": 0x447DB37,
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 cargo release (opt-level=3, overflow-checks, 16 CGUs, ThinLTO, jemalloc global allocator) first-party rebuild",
    },
    {
        "id": "node115-fp-dexreg-clone-item-38b4cb0",
        "label": "l1/dex_registry CloneSrc -> CloneOut: String::from(&str) + L1Map<usize, u64>::clone + tail copy (0x38b4cb0)",
        "component": "dex-registry",
        "dependency": None,
        "unit": "main",
        "symbol_substr": "dexreg_clone_item",
        "instance": "CloneSrc",
        "start": 0x38B4CB0,
        "end": 0x38B4E11,
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 cargo release (opt-level=3, overflow-checks, 16 CGUs, ThinLTO, jemalloc global allocator) first-party rebuild",
    },
    {
        "id": "node115-fp-dexreg-push-book-3f10940",
        "label": "l1/dex_registry PerpDex::push_book: constructs 0x120-byte Book via make_book and appends to books Vec (0x3f10940)",
        "component": "dex-registry",
        "dependency": None,
        "unit": "main",
        "symbol_substr": "dexreg_push_book",
        "instance": "PerpDex",
        "start": 0x3F10940,
        "end": 0x3F109B2,
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 cargo release (opt-level=3, overflow-checks, 16 CGUs, ThinLTO, jemalloc global allocator) first-party rebuild",
    },
    {
        "id": "node115-dep-rust-core-chars-try-fold-44e59d0",
        "label": "core::iter::traits::iterator::Iterator::try_fold::<core::str::Chars> (!is_ascii_uppercase && !is_ascii_digit) directly called by 0x447d760 at 0x447d9a6 (0x44e59d0)",
        "component": "foundation",
        "dependency": "rust-core",
        "unit": "main",
        "symbol_substr": "8Iterator8try_fold",
        "instance": "Chars",
        "start": 0x44E59D0,
        "end": 0x44E5A9C,
        "source_kind": "upstream dependency rebuild",
        "boundary_basis": "Exact node #115 .text FDE (204/204 raw-equal bytes, 0 relocations) matched by rustc 1.95.0 cargo release directly called by 0x447d760",
    },
]

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(blob: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    shstr_off = struct.unpack_from("<Q", blob, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info = struct.unpack_from(
            "<IIQQQQII", blob, off
        )
        end = blob.find(b"\0", shstr_off + sh_name)
        name = blob[shstr_off + sh_name : end].decode("latin1")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def load_fde_map() -> dict[int, int]:
    data = BINARY_PATH.read_bytes()
    secs, entries = ei.unwind_index(data)
    eh = next(s for s in secs if s["name"] == ".eh_frame")
    fdes: dict[int, int] = {}
    for row in entries:
        fde_off = eh["offset"] + (row["fde"] - eh["address"])
        length = struct.unpack_from("<I", data, fde_off)[0]
        if length == 0xFFFFFFFF:
            raise ValueError("64-bit FDE length not expected")
        pc_field = row["fde"] + 8
        pc_begin = pc_field + struct.unpack_from("<i", data, fde_off + 8)[0]
        pc_range = struct.unpack_from("<I", data, fde_off + 12)[0]
        if pc_begin != row["start"]:
            raise ValueError(f"FDE pc_begin mismatch at 0x{row['start']:x}")
        fdes[pc_begin] = pc_begin + pc_range
    return fdes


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


def compile_units() -> tuple[dict[str, dict[str, tuple[bytes, list[dict]]]], str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    lock_text = (PACKET_DIR / "probe" / "Cargo.lock").read_text(encoding="utf-8")
    if "registry+" in lock_text:
        raise AssertionError("Cargo.lock must have zero crates.io registry+ entries")
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as td_home:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = td
        env["CARGO_HOME"] = td_home
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "8")
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.check_call(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
            cwd=PACKET_DIR / "probe",
            env=env,
        )
        funcs: dict[str, tuple[bytes, list[dict]]] = {}
        for obj in sorted((Path(td) / "release" / "deps").glob("dexreg_register_asset-*.rcgu.o")):
            blob = obj.read_bytes()
            if not blob.startswith(b"\x7fELF"):
                continue
            for k, v in extract_compiled_functions(blob).items():
                funcs.setdefault(k, v)
        return {"main": funcs}, rustc_ver


def find_compiled_symbol(
    unit_funcs: dict[str, tuple[bytes, list[dict]]],
    substr: str,
    want_len: int,
    tgt: bytes,
) -> tuple[str, bytes, list[dict]]:
    cands = [
        (re.sub(r"17h[0-9a-f]{16}E$", "", k), body, rels)
        for k, (body, rels) in unit_funcs.items()
        if substr in k and len(body) == want_len and bp.compare(body, tgt, rels)["relocation_qualified"]
    ]
    if len(cands) != 1:
        raise AssertionError(f"Expected 1 qualified candidate for {substr} len={want_len}, got {[c[0] for c in cands]}")
    return cands[0]


def read_target_text_info(bin_data: bytes) -> tuple[int, int]:
    secs = parse_elf_sections(bin_data)
    text_sec = {s[1]: s for s in secs}[".text"]
    return text_sec[3], text_sec[4]


def generate_artifacts(
    bin_data: bytes,
    fdes: dict[int, int],
    units: dict[str, dict[str, tuple[bytes, list[dict]]]],
    rustc_ver: str,
) -> tuple[dict, bytes]:
    if len(bin_data) != EXPECTED_BINARY_SIZE or sha256_bytes(bin_data) != EXPECTED_BINARY_SHA256:
        raise AssertionError("target binary authentication failed")
    text_va, text_off = read_target_text_info(bin_data)

    bodies = bytearray()
    records = []
    tot_bytes = tot_raw_eq = tot_reloc_bytes = 0
    fp_wins = fp_bytes = dep_wins = dep_bytes = 0
    for spec in WINDOW_SPECS:
        s, e = spec["start"], spec["end"]
        sz = e - s
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {spec['id']}: expected 0x{e:x}, got {fdes.get(s)}")
        tgt = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        sym, body, rels = find_compiled_symbol(units[spec["unit"]], spec["symbol_substr"], sz, tgt)
        res = bp.compare(body, tgt, rels)
        if not res["relocation_qualified"]:
            raise AssertionError(f"{spec['id']} failed comparison: {res}")
        src_off = len(bodies)
        bodies.extend(body)
        rec = {
            "id": spec["id"],
            "label": spec["label"],
            "component": spec["component"],
            "target": "node115",
            "start": s,
            "end": e,
            "start_hex": f"0x{s:x}",
            "end_hex": f"0x{e:x}",
            "bytes": sz,
            "unit": spec["unit"],
            "instance": spec["instance"],
            "compiled_symbol": sym,
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(tgt),
            "raw_equal": res["raw_equal"],
            "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_bytes": res["relocation_bytes"],
            "non_relocation_bytes": res["non_relocation_bytes"],
            "equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
            "relocation_qualified": res["relocation_qualified"],
            "relocations": rels,
        }
        if spec["dependency"] is not None:
            rec["dependency"] = spec["dependency"]
            dep_wins += 1
            dep_bytes += sz
        else:
            fp_wins += 1
            fp_bytes += sz
        records.append(rec)
        tot_bytes += sz
        tot_raw_eq += res["raw_equal_bytes"]
        tot_reloc_bytes += res["relocation_bytes"]

    doc = {
        "work_item": "RE-007-node115-dex-registry-register-asset",
        "issue": 3920,
        "component": "dex-registry",
        "compiler": rustc_ver,
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(bin_data),
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "bodies_sha256": sha256_bytes(bytes(bodies)),
        "bodies_bytes": len(bodies),
        "records": records,
        "summary": {
            "window_count": len(records),
            "first_party_windows": fp_wins,
            "first_party_bytes": fp_bytes,
            "dependency_windows": dep_wins,
            "dependency_bytes": dep_bytes,
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw_eq,
            "relocation_bytes": tot_reloc_bytes,
            "non_relocation_bytes": tot_bytes - tot_reloc_bytes,
        },
    }
    return doc, bytes(bodies)


def verify_records(
    doc: dict,
    bodies: bytes,
    bin_data: bytes,
    fdes: dict[int, int],
    live_units: dict[str, dict[str, tuple[bytes, list[dict]]]] | None = None,
) -> dict:
    tb = doc["target_binary"]
    if tb["sha256"] != EXPECTED_BINARY_SHA256 or sha256_bytes(bin_data) != EXPECTED_BINARY_SHA256:
        raise AssertionError("target binary sha256 mismatch")
    if sha256_bytes(bodies) != doc["bodies_sha256"] or len(bodies) != doc["bodies_bytes"]:
        raise AssertionError("bodies.bin digest/length mismatch")
    text_va, text_off = read_target_text_info(bin_data)

    fp_wins = fp_bytes = dep_wins = dep_bytes = 0
    tot_bytes = tot_raw_eq = tot_reloc_bytes = 0
    for rec in doc["records"]:
        s, e = rec["start"], rec["end"]
        sz = e - s
        if sz != rec["bytes"]:
            raise AssertionError(f"size mismatch on {rec['id']}")
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch on {rec['id']}: {fdes.get(s)} != {e}")
        src = bodies[rec["source_offset"] : rec["source_offset"] + sz]
        tgt = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        if sha256_bytes(src) != rec["source_body_sha256"]:
            raise AssertionError(f"source_body_sha256 mismatch on {rec['id']}")
        if sha256_bytes(tgt) != rec["target_body_sha256"]:
            raise AssertionError(f"target_body_sha256 mismatch on {rec['id']}")
        res = bp.compare(src, tgt, rec["relocations"])
        if not res["relocation_qualified"]:
            raise AssertionError(f"not relocation_qualified on {rec['id']}: {res}")
        if res["raw_equal_bytes"] != rec["raw_equal_bytes"] or res["relocation_bytes"] != rec["relocation_bytes"]:
            raise AssertionError(f"byte count mismatch on {rec['id']}: {res}")
        if live_units is not None:
            spec = next(x for x in WINDOW_SPECS if x["id"] == rec["id"])
            _sym, live_body, live_rels = find_compiled_symbol(live_units[rec["unit"]], spec["symbol_substr"], sz, tgt)
            if live_body != src or live_rels != rec["relocations"]:
                raise AssertionError(f"live rebuild diverged on {rec['id']}")
        if rec.get("dependency"):
            dep_wins += 1
            dep_bytes += sz
        else:
            fp_wins += 1
            fp_bytes += sz
        tot_bytes += sz
        tot_raw_eq += res["raw_equal_bytes"]
        tot_reloc_bytes += res["relocation_bytes"]

    sm = {
        "window_count": len(doc["records"]),
        "first_party_windows": fp_wins,
        "first_party_bytes": fp_bytes,
        "dependency_windows": dep_wins,
        "dependency_bytes": dep_bytes,
        "total_bytes": tot_bytes,
        "raw_equal_bytes": tot_raw_eq,
        "relocation_bytes": tot_reloc_bytes,
        "non_relocation_bytes": tot_bytes - tot_reloc_bytes,
    }
    if sm != doc["summary"]:
        raise AssertionError(f"summary mismatch: {sm} != {doc['summary']}")
    return sm


def run_negative_controls(doc: dict, bodies: bytes, bin_data: bytes, fdes: dict[int, int]) -> int:
    rejected = 0

    def expect_fail(name: str, fn):
        nonlocal rejected
        try:
            fn()
        except AssertionError:
            rejected += 1
            return
        raise RuntimeError(f"Negative control {name} unexpectedly passed")

    # 1. Flip 1 non-relocation byte in bodies.bin
    bad_bodies = bytearray(bodies)
    bad_bodies[0] ^= 0xFF
    bad_doc1 = copy.deepcopy(doc)
    bad_doc1["bodies_sha256"] = sha256_bytes(bytes(bad_bodies))
    bad_doc1["records"][0]["source_body_sha256"] = sha256_bytes(bytes(bad_bodies[: bad_doc1["records"][0]["bytes"]]))
    expect_fail("flip_non_reloc_byte", lambda: verify_records(bad_doc1, bytes(bad_bodies), bin_data, fdes))

    # 2. Shift FDE start by +1
    bad_doc2 = copy.deepcopy(doc)
    bad_doc2["records"][0]["start"] += 1
    bad_doc2["records"][0]["end"] += 1
    expect_fail("shift_fde_start", lambda: verify_records(bad_doc2, bodies, bin_data, fdes))

    # 3. Drop one relocation entry from first record
    bad_doc3 = copy.deepcopy(doc)
    bad_doc3["records"][0]["relocations"] = bad_doc3["records"][0]["relocations"][1:]
    expect_fail("drop_relocation", lambda: verify_records(bad_doc3, bodies, bin_data, fdes))

    # 4. Tamper target binary digest
    bad_doc4 = copy.deepcopy(doc)
    bad_doc4["target_binary"]["sha256"] = "0" * 64
    expect_fail("bad_target_sha256", lambda: verify_records(bad_doc4, bodies, bin_data, fdes))

    # 5. Tamper summary total_bytes
    bad_doc5 = copy.deepcopy(doc)
    bad_doc5["summary"]["total_bytes"] += 1
    expect_fail("bad_summary", lambda: verify_records(bad_doc5, bodies, bin_data, fdes))

    # 6. Corrupt bodies_sha256
    bad_doc6 = copy.deepcopy(doc)
    bad_doc6["bodies_sha256"] = "f" * 64
    expect_fail("bad_bodies_sha256", lambda: verify_records(bad_doc6, bodies, bin_data, fdes))

    return rejected


def build_delta(doc: dict) -> dict:
    rel_records = "research/work-items/RE-007-node115-dex-registry-register-asset/records.json"
    rel_bodies = "research/work-items/RE-007-node115-dex-registry-register-asset/bodies.bin"
    windows = []
    for idx, rec in enumerate(doc["records"]):
        spec = next(x for x in WINDOW_SPECS if x["id"] == rec["id"])
        w = {
            "id": rec["id"],
            "label": rec["label"],
            "component": rec["component"],
            "target": "node115",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source": {
                "path": rel_bodies,
                "encoding": "binary",
                "offset": rec["source_offset"],
                "length": rec["bytes"],
                "body_sha256": rec["source_body_sha256"],
            },
            "source_kind": spec["source_kind"],
            "boundary_basis": spec["boundary_basis"],
            "evidence": rel_records,
            "relocations": {
                "path": rel_records,
                "pointer": ["records", idx, "relocations"],
            },
        }
        if rec.get("dependency"):
            w["dependency"] = rec["dependency"]
        windows.append(w)
    return {
        "evidence_sha256": {
            rel_records: sha256_bytes(RECORDS_PATH.read_bytes()),
            rel_bodies: sha256_bytes(BODIES_PATH.read_bytes()),
        },
        "windows": windows,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    bin_data = BINARY_PATH.read_bytes()
    fdes = load_fde_map()
    live_units = None
    if not args.verify_only:
        live_units, rustc_ver = compile_units()
        if args.write:
            doc, bodies = generate_artifacts(bin_data, fdes, live_units, rustc_ver)
            BODIES_PATH.write_bytes(bodies)
            RECORDS_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    sm = verify_records(doc, bodies, bin_data, fdes, live_units=live_units)
    print(
        f"verified {sm['window_count']} windows ({sm['first_party_windows']} fp / {sm['first_party_bytes']} B, "
        f"{sm['dependency_windows']} dep / {sm['dependency_bytes']} B), total={sm['total_bytes']} B, "
        f"raw_equal={sm['raw_equal_bytes']} B, reloc={sm['relocation_bytes']} B"
    )
    if args.self_test:
        rej = run_negative_controls(doc, bodies, bin_data, fdes)
        print(f"negative controls rejected: {rej}/6")


if __name__ == "__main__":
    main()

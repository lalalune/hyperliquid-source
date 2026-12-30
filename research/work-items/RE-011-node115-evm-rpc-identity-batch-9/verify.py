#!/usr/bin/env python3
"""Verify node #115 FDEs 0x17512c0 (190 B, eth_sendRawTransaction registration wrapper)
and 0x2a0b970 (1,492 B, evm_store.rs:342 block system-transactions future) against
clean-room rustc 1.95.0 ThinLTO rebuilds (Issue #3922). MIT.

Default / --self-test: offline checks on committed bodies.bin & records.json + 4 negative controls.
--rebuild / --write: rebuild both harnesses offline from vendored bytes-1.11.1 + tikv-jemallocator-0.6.0
and require the rebuilt bodies and every relocation symbol to equal the committed artifacts.
"""
from __future__ import annotations

import argparse
import copy
import glob
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "artifacts/node/115/hl-node"
DEPS = PACKET.parent / "RE-011-node115-evm-rpc-identity-batch-4"
BYTES_SRC = ROOT / "src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path[:0] = [str(ROOT / "tools"), str(PACKET.parent / "RE-002-node115-std-census")]
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGETS = [
    {
        "id": "node115-fp-i3922-forwarder-register-17512c0",
        "label": "evm-rpc write-forwarder eth_sendRawTransaction module registration (0x17512c0)",
        "start": 0x17512C0,
        "end": 0x175137E,
        "size": 190,
        "sym_re": r"register_forwarder",
    },
    {
        "id": "node115-fp-i3922-store-block-system-txs-2a0b970",
        "label": "evm-rpc evm_store.rs:342 block system-transactions future (0x2a0b970)",
        "start": 0x2A0B970,
        "end": 0x2A0BF44,
        "size": 1492,
        "sym_re": r"block_x.*closure",
    },
]

LOC_VA = 0x6444FB0
LOC_FILE = b"evm_rpc/src/evm_store.rs"
LOC_LINE, LOC_COL = 342, 49
JT_VA = 0x601294
JT_OFFS = [0x3A, 0x4DD, 0x4D0, 0xB6]
SYS_CALLERS = [0x2A286DA, 0x2A28B2E]
METHOD_VA = 0x4806E7
METHOD_BYTES = b"eth_sendRawTransaction"


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def va_bytes(raw: bytes, secs: list[dict], va: int, n: int) -> bytes:
    for s in secs:
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            off = s["offset"] + va - s["address"]
            return raw[off : off + n]
    raise ValueError(f"unmapped VA {va:#x}")


def norm_sym(name: str) -> str:
    name = re.sub(r"^\.(text|rodata|data\.rel\.ro)\.", "", name)
    name = re.sub(r"17h[0-9a-f]{16}E", "17hHASH_E", name)
    name = re.sub(r"\.Lanon\.[0-9a-f]+\.\d+", ".Lanon.HASH", name)
    name = re.sub(r"\.llvm\.\d+", ".llvm.HASH", name)
    return name


def extract_fn(obj_glob: str, sym_re: str):
    hits = []
    for o in sorted(glob.glob(obj_glob)):
        for syms, code, rels in object_functions(Path(o).read_bytes()):
            if syms and re.search(sym_re, syms[0]):
                hits.append((o, syms[0], code, rels))
    check(len(hits) == 1, f"expected 1 match for {sym_re}, got {len(hits)}")
    o, sym, code, rels = hits[0]
    out = subprocess.run(["objdump", "-r", "-j", ".text." + sym, o], capture_output=True, text=True, check=True).stdout
    names = {
        int(a, 16): re.sub(r"[+-]0x[0-9a-f]+$", "", n)
        for a, _t, n in re.findall(r"^([0-9a-f]{16}) (R_X86_64_\w+)\s+(\S+)", out, re.M)
    }
    fields = [{"offset": off, "width": 4, "kind": kind, "addend": add, "symbol": norm_sym(names[off])}
              for off, kind, add in rels]
    return code, fields


def rebuild_all() -> tuple[bytes, list[dict]]:
    cache = ROOT / "work/regdeps"
    subprocess.run(
        ["cargo", "+1.95.0", "build", "-q", "--release", "--lib", "--offline", "--locked",
         "--manifest-path", str(DEPS / "Cargo.toml"), "--target-dir", str(cache), "-j4"],
        check=True,
    )
    deps = cache / "release/deps"
    jem = sorted(deps.glob("libtikv_jemallocator-*.rlib"))[0]

    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        # 1. Build 0x17512c0 (forwarder registration wrapper)
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16",
             "--crate-type=rlib", "--crate-name=sup", str(PACKET / "fwd_sup.rs"), "-o", str(tmp / "libsup.rlib")],
            check=True,
        )
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16",
             "-C", "lto=thin", "-C", "save-temps",
             "-L", f"dependency={deps}", "-L", f"dependency={tmp}",
             "--extern", f"tikv_jemallocator={jem}", "--extern", f"sup={tmp / 'libsup.rlib'}",
             str(PACKET / "fwd_main.rs"), "-o", str(tmp / "fwd_bin")],
            check=True,
        )
        code0, rels0 = extract_fn(str(tmp / "fwd_bin.*.rcgu.o"), TARGETS[0]["sym_re"])

        # 2. Build 0x2a0b970 (block system-transactions future)
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16",
             "--crate-type=rlib", "--crate-name=bytes", "--cfg", 'feature="std"', "--cfg", 'feature="default"',
             str(BYTES_SRC), "-o", str(tmp / "libbytes.rlib")],
            check=True,
        )
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16",
             "--crate-type=rlib", "--crate-name=mylib", "--extern", f"bytes={tmp / 'libbytes.rlib'}",
             str(PACKET / "sys_lib.rs"), "-o", str(tmp / "libmylib.rlib")],
            check=True,
        )
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16",
             "-C", "lto=thin", "-C", "save-temps",
             "-L", f"dependency={deps}", "-L", f"dependency={tmp}",
             "--extern", f"tikv_jemallocator={jem}",
             "--extern", f"bytes={tmp / 'libbytes.rlib'}",
             "--extern", f"mylib={tmp / 'libmylib.rlib'}",
             str(PACKET / "sys_main.rs"), "-o", str(tmp / "sys_bin")],
            check=True,
        )
        code1, rels1 = extract_fn(str(tmp / "sys_bin.*.rcgu.o"), TARGETS[1]["sym_re"])

    return code0 + code1, [
        {"code": code0, "rels": rels0, "offset": 0},
        {"code": code1, "rels": rels1, "offset": len(code0)},
    ]


def validate_one(raw: bytes, secs: list[dict], fde_map: dict[int, int], t: dict, rec: dict, cand: bytes) -> dict:
    start, end, size = t["start"], t["end"], t["size"]
    check(fde_map.get(start) == end and end - start == size, f"FDE mismatch {start:#x}")
    tgt = va_bytes(raw, secs, start, size)
    check(len(cand) == size, f"body length {len(cand)} != {size}")
    check(hashlib.sha256(tgt).hexdigest() == rec["target_body_sha256"], f"target sha256 mismatch {start:#x}")
    check(hashlib.sha256(cand).hexdigest() == rec["source_body_sha256"], f"candidate sha256 mismatch {start:#x}")
    rels = rec["relocations"]
    cmp = compare(tgt, cand, rels)
    check(cmp["relocation_qualified"], f"not relocation_qualified at {start:#x}: {cmp}")
    check(not cmp["non_relocation_difference_offsets"], f"non-reloc diffs at {start:#x}")
    # Require 1-to-1 bijection between candidate symbols and #115 target destinations.
    sym_to_dest: dict[str, int] = {}
    dest_to_sym: dict[int, str] = {}
    for r in rels:
        disp = struct.unpack_from("<i", tgt, r["offset"])[0]
        dest = start + r["offset"] + 4 + disp
        check(dest == int(r["target_dest"], 16), f"reloc dest drift at {start:#x}+{r['offset']}")
        s = r["symbol"]
        if s in sym_to_dest:
            check(sym_to_dest[s] == dest, f"symbol {s} maps to two dests")
        if dest in dest_to_sym:
            check(dest_to_sym[dest] == s, f"dest {dest:#x} maps to two symbols")
        sym_to_dest[s] = dest
        dest_to_sym[dest] = s
    return cmp


def validate_all(raw: bytes, secs: list[dict], fde_map: dict[int, int], rec_doc: dict, bodies: bytes) -> None:
    check(rec_doc["target_sha256"] == SHA256, "target sha256 mismatch")
    check(hashlib.sha256(bodies).hexdigest() == rec_doc["bodies_sha256"], "bodies.bin sha256 mismatch")
    for t, r in zip(TARGETS, rec_doc["records"]):
        off = r["source_offset"]
        validate_one(raw, secs, fde_map, t, r, bodies[off : off + t["size"]])
    # Verify ELF anchors
    check(va_bytes(raw, secs, METHOD_VA, len(METHOD_BYTES)) == METHOD_BYTES, "method literal mismatch")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    rel_map = {a: d for a, k, d in struct.iter_unpack("<QQq", raw[rela["offset"] : rela["offset"] + rela["size"]]) if k == 8}
    loc_bytes = va_bytes(raw, secs, LOC_VA, 24)
    fl_len, line, col = struct.unpack_from("<QII", loc_bytes, 8)
    check(va_bytes(raw, secs, rel_map[LOC_VA], fl_len) == LOC_FILE and (line, col) == (LOC_LINE, LOC_COL), "Location mismatch")
    jt = va_bytes(raw, secs, JT_VA, 16)
    offs = [JT_VA + struct.unpack_from("<i", jt, 4 * i)[0] - 0x2A0B970 for i in range(4)]
    check(offs == JT_OFFS, f"jump table mismatch {offs}")
    for at in SYS_CALLERS:
        ins = va_bytes(raw, secs, at, 5)
        check(ins[0] == 0xE8 and at + 5 + struct.unpack("<i", ins[1:])[0] == 0x2A0B970, f"caller {at:#x}")


def run_negative_controls(raw, secs, fde_map, rec_doc, bodies) -> list[str]:
    passed = []
    # 1. Flip one non-relocation byte in 0x17512c0
    b = bytearray(bodies)
    b[0] ^= 0xFF
    r = copy.deepcopy(rec_doc)
    r["bodies_sha256"] = hashlib.sha256(b).hexdigest()
    r["records"][0]["body_sha256"] = hashlib.sha256(bytes(b[:190])).hexdigest()
    try:
        validate_all(raw, secs, fde_map, r, bytes(b))
        raise AssertionError("control 1 accepted flipped byte")
    except ValueError:
        passed.append("flipped_non_reloc_byte_17512c0")

    # 2. Flip one non-relocation byte in 0x2a0b970
    b = bytearray(bodies)
    b[190] ^= 0xFF
    r = copy.deepcopy(rec_doc)
    r["bodies_sha256"] = hashlib.sha256(b).hexdigest()
    r["records"][1]["body_sha256"] = hashlib.sha256(bytes(b[190:])).hexdigest()
    try:
        validate_all(raw, secs, fde_map, r, bytes(b))
        raise AssertionError("control 2 accepted flipped byte")
    except ValueError:
        passed.append("flipped_non_reloc_byte_2a0b970")

    # 3. Drop one relocation field
    r = copy.deepcopy(rec_doc)
    r["records"][1]["relocations"].pop()
    try:
        validate_all(raw, secs, fde_map, r, bodies)
        raise AssertionError("control 3 accepted dropped reloc")
    except ValueError:
        passed.append("dropped_relocation_field")

    # 4. Corrupt a relocation destination
    r = copy.deepcopy(rec_doc)
    r["records"][0]["relocations"][0]["target_dest"] = "0xdeadbeef"
    try:
        validate_all(raw, secs, fde_map, r, bodies)
        raise AssertionError("control 4 accepted wrong target_dest")
    except ValueError:
        passed.append("wrong_relocation_target_dest")
    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    raw = BINARY.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SHA256, "target binary sha256 mismatch")
    secs = sections(raw)
    _, fde_rows = eh_frame_records(raw, secs)
    fde_map = {r["start"]: r["end"] for r in fde_rows }

    if args.write or args.rebuild:
        rebuilt_bodies, built = rebuild_all()
        if args.write:
            (PACKET / "bodies.bin").write_bytes(rebuilt_bodies)
            records = []
            for t, b in zip(TARGETS, built):
                tgt = va_bytes(raw, secs, t["start"], t["size"])
                rels = []
                for f in b["rels"]:
                    disp = struct.unpack_from("<i", tgt, f["offset"])[0]
                    dest = t["start"] + f["offset"] + 4 + disp
                    rels.append({**f, "target_dest": hex(dest)})
                cmp = compare(tgt, b["code"], rels)
                records.append({
                    "id": t["id"],
                    "label": t["label"],
                    "start": t["start"],
                    "end": t["end"],
                    "length": t["size"],
                    "source_offset": b["offset"],
                    "target_body_sha256": hashlib.sha256(tgt).hexdigest(),
                    "source_body_sha256": hashlib.sha256(b["code"]).hexdigest(),
                    "raw_equal_bytes": cmp["raw_equal_bytes"],
                    "relocation_count": len(rels),
                    "non_relocation_diffs": len(cmp["non_relocation_difference_offsets"]),
                    "relocation_qualified": cmp["relocation_qualified"],
                    "relocations": rels,
                })
            doc = {
                "schema_version": 1,
                "packet": PACKET.name,
                "component": "evm-rpc",
                "issue": 3922,
                "target_sha256": SHA256,
                "compiler": "rustc 1.95.0 (opt-level=3, lto=thin, overflow-checks=yes, codegen-units=16, tikv-jemallocator 0.6.0, bytes 1.11.1)",
                "bodies_sha256": hashlib.sha256(rebuilt_bodies).hexdigest(),
                "totals": {
                    "windows": len(records),
                    "bytes": sum(r["length"] for r in records),
                    "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
                    "relocations": sum(r["relocation_count"] for r in records),
                    "non_relocation_diffs": sum(r["non_relocation_diffs"] for r in records),
                },
                "records": records,
            }
            (PACKET / "records.json").write_text(json.dumps(doc, indent=2) + "\n")

    bodies = (PACKET / "bodies.bin").read_bytes()
    rec_doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
    validate_all(raw, secs, fde_map, rec_doc, bodies)
    if args.rebuild and not args.write:
        check(rebuilt_bodies == bodies, "rebuilt bodies.bin differs from committed bodies.bin")
        print("PASS (REBUILD): rebuilt bodies.bin matches committed bytes identically")
    controls = run_negative_controls(raw, secs, fde_map, rec_doc, bodies)
    tot = rec_doc["totals"]
    print(
        f"PASS (SELF-TEST): {tot['windows']}/2 windows relocation-qualified ({tot['bytes']} B, "
        f"{tot['raw_equal_bytes']} B raw-equal, {tot['relocations']} relocs, "
        f"{tot['non_relocation_diffs']} non-reloc diffs), controls={len(controls)}/4 rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

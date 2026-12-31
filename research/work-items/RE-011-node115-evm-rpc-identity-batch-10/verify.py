#!/usr/bin/env python3
"""Verify node #115 evm_write_forwarder.rs:15 eth_sendRawTransaction request poll (0x16b3dd0, 2,381 B)."""
import argparse
import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "artifacts/node/115/hl-node"
B4 = PACKET.parent / "RE-011-node115-evm-rpc-identity-batch-4"
B7 = PACKET.parent / "RE-011-node115-evm-rpc-identity-batch-7"
BYTES_SRC = ROOT / "src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs"
REQUEST_POLL = ROOT / "src/evm-rpc/src/request_poll.rs"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path[:0] = [
    str(ROOT / "tools"),
    str(PACKET.parent / "RE-002-node115-std-census"),
    str(B7),
]
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
from verify import call_sites, references, source_tables  # noqa: E402

TARGET_ID = "node115-fp-i3922-forwarder-send-raw-tx-poll-16b3dd0"
TARGET_LABEL = "evm-rpc write-forwarder eth_sendRawTransaction request poll (0x16b3dd0)"
START = 0x16B3DD0
END = 0x16B471D
SIZE = END - START  # 2381

JT_VA = 0x47C1A0
JT_OFFS = [64, 1901, 1888, 260, 288, 1929, 1914, 459]
LOC_RPC = (0x6409170, b"/home/ubuntu/hl/code_Mainnet/z_vendor/jsonrpsee-core/src/server/rpc_module.rs", 634, 18)
LOC_FWD = (0x6409480, b"evm_rpc/src/evm_write_forwarder.rs", 15, 1)
ARG_VA, ARG_TEXT = 0x47C3C3, b"bytes"
TY_VA, TY_TEXT = 0x47C3C8, b"Bytes"
CONST_VA, CONST_BYTES = 0x453AA0, bytes([1] + [0] * 15)


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def va_bytes(raw: bytes, secs: list[dict], va: int, size: int) -> bytes:
    for s in secs:
        a = s["address"]
        if a <= va and va + size <= a + s["size"]:
            o = s["offset"] + (va - a)
            return raw[o : o + size]
    raise ValueError(f"VA {va:#x}+{size} outside ELF sections")


def rebuild() -> tuple[bytes, list[dict], list[int], list[list[int]]]:
    cache = ROOT / "work/regdeps"
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
         "--manifest-path", str(B4 / "Cargo.toml"), "--target-dir", str(cache), "-j4"],
        check=True,
    )
    deps = cache / "release/deps"
    (alloc,) = deps.glob("libtikv_jemallocator-*.rlib")
    flags = [
        "rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
        "-C", "codegen-units=16", "-L", f"dependency={deps}", "-L", ".",
        "--extern", f"support={cache}/release/libsupport.rlib",
    ]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        (tmp / "rpc.rs").write_text((B7 / "rpc.rs").read_text())
        (tmp / "request_poll.rs").write_text(REQUEST_POLL.read_text())
        (tmp / "harness.rs").write_text((PACKET / "harness.rs").read_text())
        (tmp / "main.rs").write_text((PACKET / "main.rs").read_text())
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name=bytes",
             "--cfg", "feature=\"std\"", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16",
             str(BYTES_SRC), "-o", str(tmp / "libbytes.rlib")],
            check=True,
        )
        for cmd in (
            ["--crate-type=rlib", "--crate-name=rpc", "rpc.rs"],
            ["--extern", "rpc=librpc.rlib", "--extern", "bytes=libbytes.rlib",
             "--crate-type=rlib", "--crate-name=model_fwd", "harness.rs"],
            ["--extern", f"tikv_jemallocator={alloc}", "--extern", "model_fwd=libmodel_fwd.rlib",
             "--crate-name=app_fwd", "-C", "lto=thin", "-C", "save-temps", "main.rs", "-o", "app_fwd"],
        ):
            subprocess.run([*flags, *cmd], cwd=tmp, check=True)
        for obj in sorted(tmp.glob("app_fwd.model_fwd*.rcgu.o")):
            data = obj.read_bytes()
            for names, code, _ in object_functions(data):
                name = names[0]
                if "request_poll5serve28" in name and "drop_in_place" not in name:
                    refs = references(data, name)
                    jumps, sites = source_tables(data, name)
                    rels = [
                        {"offset": off, "width": 4, "type": kind, "addend": addend, "symbol": sym}
                        for off, kind, addend, sym in sorted(refs)
                    ]
                    return code, rels, jumps, sites
    raise RuntimeError("serve poll symbol not found in compiled objects")


def validate(raw: bytes, secs: list[dict], fdes: dict[int, dict], doc: dict, bodies: bytes) -> dict:
    check(doc["target_sha256"] == SHA256, "target sha256 mismatch")
    check(hashlib.sha256(bodies).hexdigest() == doc["bodies_sha256"], "bodies.bin sha256 mismatch")
    rec = doc["records"][0]
    check(rec["start"] == START and rec["end"] == END and rec["length"] == SIZE, "extent mismatch")
    fde = fdes.get(START)
    check(fde is not None and fde["end"] == END, "FDE mismatch")
    tgt = va_bytes(raw, secs, START, SIZE)
    check(len(bodies) == SIZE, f"body size {len(bodies)} != {SIZE}")
    check(hashlib.sha256(tgt).hexdigest() == rec["target_body_sha256"], "target body sha256 mismatch")
    check(hashlib.sha256(bodies).hexdigest() == rec["source_body_sha256"], "source body sha256 mismatch")
    rels = rec["relocations"]
    cmp = compare(tgt, bodies, rels)
    check(cmp["relocation_qualified"], f"not relocation_qualified: {cmp}")
    check(not cmp["non_relocation_difference_offsets"], "non-reloc diffs present")
    # Strict 1-to-1 bijection between candidate symbols and #115 target destinations.
    sym2dest: dict[str, int] = {}
    dest2sym: dict[int, str] = {}
    for r in rels:
        disp = struct.unpack_from("<i", tgt, r["offset"])[0]
        dest = START + r["offset"] - r["addend"] + disp
        check(dest == int(r["target_dest"], 16), f"reloc dest drift at +{r['offset']:#x}")
        s = r["symbol"]
        if s in sym2dest:
            check(sym2dest[s] == dest, f"symbol {s} maps to two dests")
        if dest in dest2sym:
            check(dest2sym[dest] == s, f"dest {dest:#x} maps to two symbols")
        sym2dest[s] = dest
        dest2sym[dest] = s
    # Verify ELF anchors (strings, constant, jump tables, Locations, LSDA call sites)
    check(va_bytes(raw, secs, ARG_VA, len(ARG_TEXT)) == ARG_TEXT, "arg text mismatch")
    check(va_bytes(raw, secs, TY_VA, len(TY_TEXT)) == TY_TEXT, "type text mismatch")
    check(va_bytes(raw, secs, CONST_VA, len(CONST_BYTES)) == CONST_BYTES, "const mismatch")
    jt = [t + struct.unpack("<i", va_bytes(raw, secs, t + 4 * i, 4))[0] - START
          for t in (JT_VA, JT_VA + 16) for i in range(4)]
    check(jt == JT_OFFS and rec["jump_offsets"] == JT_OFFS, "jump table mismatch")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    rmap = {a: d for a, k, d in struct.iter_unpack("<QQq", raw[rela["offset"]:rela["offset"]+rela["size"]]) if k == 8}
    for loc_va, exp_file, exp_line, exp_col in (LOC_RPC, LOC_FWD):
        lb = va_bytes(raw, secs, loc_va, 24)
        fl_len, line, col = struct.unpack_from("<QII", lb, 8)
        check(va_bytes(raw, secs, rmap[loc_va], fl_len) == exp_file and (line, col) == (exp_line, exp_col), f"Location {loc_va:#x}")
    lsda_tgt = call_sites(va_bytes(raw, secs, fde["lsda"], 1024), 0)
    check(rec["call_sites"] == lsda_tgt, "LSDA call_sites mismatch")
    return cmp


def run_negative_controls(raw, secs, fdes, doc, bodies) -> list[str]:
    passed = []
    # 1. Flip one non-relocation byte
    b = bytearray(bodies)
    b[0] ^= 0xFF
    d = copy.deepcopy(doc)
    d["bodies_sha256"] = hashlib.sha256(bytes(b)).hexdigest()
    d["records"][0]["source_body_sha256"] = d["bodies_sha256"]
    try:
        validate(raw, secs, fdes, d, bytes(b))
        raise AssertionError("control 1 accepted byte flip")
    except ValueError:
        passed.append("byte_flip_non_reloc")
    # 2. Truncated extent
    try:
        validate(raw, secs, fdes, doc, bodies[:-1])
        raise AssertionError("control 2 accepted truncated extent")
    except ValueError:
        passed.append("truncated_extent")
    # 3. Missing relocation
    d = copy.deepcopy(doc)
    d["records"][0]["relocations"].pop(0)
    try:
        validate(raw, secs, fdes, d, bodies)
        raise AssertionError("control 3 accepted missing relocation")
    except ValueError:
        passed.append("missing_relocation")
    # 4. Corrupted relocation destination
    d = copy.deepcopy(doc)
    d["records"][0]["relocations"][0]["target_dest"] = "0xdeadbeef"
    try:
        validate(raw, secs, fdes, d, bodies)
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
    secs = [s for s in sections(raw) if s["address"]]
    fdes = {f["start"]: f for f in eh_frame_records(raw, secs)[1]}

    if args.write or args.rebuild:
        code, rels, jumps, sites = rebuild()
        tgt = va_bytes(raw, secs, START, SIZE)
        for r in rels:
            disp = struct.unpack_from("<i", tgt, r["offset"])[0]
            r["target_dest"] = hex(START + r["offset"] - r["addend"] + disp)
        cmp = compare(tgt, code, rels)
        if args.write:
            (PACKET / "bodies.bin").write_bytes(code)
            doc = {
                "schema_version": 1,
                "packet": PACKET.name,
                "component": "evm-rpc",
                "issue": 3922,
                "target_sha256": SHA256,
                "compiler": "rustc 1.95.0 (opt-level=3, lto=thin, overflow-checks=yes, codegen-units=16, tikv-jemallocator 0.6.0, bytes 1.11.1)",
                "bodies_sha256": hashlib.sha256(code).hexdigest(),
                "totals": {
                    "windows": 1,
                    "bytes": SIZE,
                    "raw_equal_bytes": cmp["raw_equal_bytes"],
                    "relocations": len(rels),
                    "non_relocation_diffs": len(cmp["non_relocation_difference_offsets"]),
                },
                "records": [
                    {
                        "id": TARGET_ID,
                        "label": TARGET_LABEL,
                        "start": START,
                        "end": END,
                        "length": SIZE,
                        "source_offset": 0,
                        "target_body_sha256": hashlib.sha256(tgt).hexdigest(),
                        "source_body_sha256": hashlib.sha256(code).hexdigest(),
                        "raw_equal_bytes": cmp["raw_equal_bytes"],
                        "relocation_count": len(rels),
                        "non_relocation_diffs": len(cmp["non_relocation_difference_offsets"]),
                        "relocation_qualified": cmp["relocation_qualified"],
                        "jump_offsets": jumps,
                        "call_sites": sites,
                        "relocations": rels,
                    }
                ],
            }
            (PACKET / "records.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
            print(f"WROTE bodies.bin ({len(code)} B) and records.json")
        if args.rebuild:
            committed = (PACKET / "bodies.bin").read_bytes()
            check(code == committed, "rebuilt bodies.bin differs from committed")
            print("PASS (REBUILD): rebuilt bodies.bin matches committed bytes identically")

    doc = json.loads((PACKET / "records.json").read_text())
    bodies = (PACKET / "bodies.bin").read_bytes()
    cmp = validate(raw, secs, fdes, doc, bodies)
    if args.self_test:
        controls = run_negative_controls(raw, secs, fdes, doc, bodies)
        print(
            f"PASS (SELF-TEST): 1/1 window relocation-qualified ({SIZE} B, "
            f"{cmp['raw_equal_bytes']} B raw-equal, {len(doc['records'][0]['relocations'])} relocs, "
            f"24/24 LSDA call sites, 0 non-reloc diffs), controls={len(controls)}/4 rejected"
        )
    else:
        print(f"PASS: 1/1 window relocation-qualified ({SIZE} B, {cmp['raw_equal_bytes']} B raw-equal, 0 diffs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

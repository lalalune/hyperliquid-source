#!/usr/bin/env python3
"""Verify node #115 evm_rpc.rs:94 eth_estimateGas request poll (0x2d062f0, 3,222 B)."""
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
import unwind_compare_115 as unwind  # noqa: E402

TARGET_ID = "node115-fp-i3922-evm-rpc-estimate-gas-poll-2d062f0"
TARGET_LABEL = "evm-rpc eth_estimateGas request poll (0x2d062f0)"
START = 0x2D062F0
END = 0x2D06F86
SIZE = END - START  # 3222

JT_VA = 0x60FAC8
JT_OFFS = [48, 2626, 2613, 223, 251, 2654, 2639, 597]
LITERALS = (
    (0x617D83, b"request"), (0x617F17, b"TransactionRequest"),
    (0x459C80, b"block_id"), (0x617E94, b"Option < BlockId >"),
    (0x617F71, b"state_override"), (0x617EFF, b"Option < StateOverride >"),
)
# Boxed handler table: drop, size, alignment, poll (pointers via RELATIVE relocations).
HANDLER = (0x64455C8, 0x29EADD0, 0x8A0, 0x10, 0x2A225C0)
LOC_RPC = (0x6450C08, b"/home/ubuntu/hl/code_Mainnet/z_vendor/jsonrpsee-core/src/server/rpc_module.rs", 634, 18)
LOC_EVM = (0x6452E68, b"evm_rpc/src/evm_rpc.rs", 94, 1)


BYTES = ("cfa", "cie", "lsda")


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def encode_frame(frame: dict) -> dict:
    """JSON form of the compared unwind fields; byte fields as hex."""
    return {f: frame[f].hex() if f in BYTES and frame[f] is not None
            else list(frame[f]) if f == "types" and frame[f] is not None else frame[f]
            for f in unwind.FIELDS}


def decode_frame(rec: dict) -> dict:
    return {f: bytes.fromhex(rec[f]) if f in BYTES and rec[f] is not None
            else tuple(rec[f]) if f == "types" and rec[f] is not None else rec[f]
            for f in unwind.FIELDS}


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


WEIGHT = 1250  # empirical layout choice for the harness crate only


def rebuild(weight: int = WEIGHT, inline_clone: bool = False) -> tuple[bytes, list[dict], list[int], list[list[int]], dict]:
    cache = ROOT / "work/regdeps"
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
         "--manifest-path", str(B4 / "Cargo.toml"), "--target-dir", str(cache), "-j4"],
        check=True,
    )
    deps = cache / "release/deps"
    (alloc,) = deps.glob("libtikv_jemallocator-*.rlib")
    flags = [
        "rustc", "+1.95.0", "-O", "-C", "overflow-checks=yes",
        "-C", "codegen-units=16", "-L", f"dependency={deps}", "-L", ".",
        "--extern", f"support={cache}/release/libsupport.rlib",
    ]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        rpc = (PACKET / "rpc.rs").read_text()
        if inline_clone:
            old = "    fn clone(&self) -> Self {\n        Extensions {"
            check(rpc.count(old) == 1, "clone control anchor")
            rpc = rpc.replace(old, "    #[inline]\n" + old)
        (tmp / "rpc.rs").write_text(rpc)
        (tmp / "request_poll.rs").write_text(REQUEST_POLL.read_text())
        (tmp / "harness.rs").write_text((PACKET / "harness.rs").read_text())
        (tmp / "main.rs").write_text((PACKET / "main.rs").read_text())
        for cmd in (
            ["--edition=2024", "--crate-type=rlib", "--crate-name=rpc", "rpc.rs", "-o", "librpc.rlib"],
            ["--edition=2024", "--extern", "rpc=librpc.rlib", "--crate-type=rlib", "--crate-name=model_eg", "harness.rs", "-o", "libmodel_eg.rlib",
             f"-Cllvm-args=-likely-branch-weight={weight}"],
            ["--edition=2021", "--extern", f"tikv_jemallocator={alloc}", "--extern", "model_eg=libmodel_eg.rlib",
             "--crate-name=app_eg", "-C", "lto=thin", "-C", "save-temps", "main.rs", "-o", "app_eg"],
        ):
            subprocess.run([*flags, *cmd], cwd=tmp, check=True)
        for obj in sorted(tmp.glob("*.o")):
            data = obj.read_bytes()
            for names, code, _ in object_functions(data):
                name = names[0]
                if "request_poll5serve28" in name and "drop_in_place" not in name and len(code) > 500:
                    refs = references(data, name)
                    jumps, sites = source_tables(data, name)
                    rels = [
                        {"offset": off, "width": 4, "type": kind, "addend": addend, "symbol": sym}
                        for off, kind, addend, sym in sorted(refs)
                    ]
                    obj_ = unwind.Object(data)
                    frame, = [obj_.frame(sec, pos) for fn, sec, pos, _ in obj_.functions() if fn[0] == name]
                    return code, rels, jumps, sites, frame
    raise RuntimeError("serve poll symbol not found in compiled objects")


TARGET_FRAME = unwind.load_target().frame(START)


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
    for va, text in LITERALS:
        check(va_bytes(raw, secs, va, len(text)) == text and va in dest2sym, f"literal {va:#x}")
    jt = [t + struct.unpack("<i", va_bytes(raw, secs, t + 4 * i, 4))[0] - START
          for t in (JT_VA, JT_VA + 16) for i in range(4)]
    check(jt == JT_OFFS and rec["jump_offsets"] == JT_OFFS, "jump table mismatch")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    rmap = {a: d for a, k, d in struct.iter_unpack("<QQq", raw[rela["offset"]:rela["offset"]+rela["size"]]) if k == 8}
    for loc_va, exp_file, exp_line, exp_col in (LOC_RPC, LOC_EVM):
        lb = va_bytes(raw, secs, loc_va, 24)
        fl_len, line, col = struct.unpack_from("<QII", lb, 8)
        check(va_bytes(raw, secs, rmap[loc_va], fl_len) == exp_file and (line, col) == (exp_line, exp_col), f"Location {loc_va:#x}")
    table, drop, size, align, poll = HANDLER
    words = struct.unpack("<4Q", va_bytes(raw, secs, table, 32))
    check(words[1:3] == (size, align) and (rmap[table], rmap[table + 24]) == (drop, poll) and table in dest2sym, "handler table")
    uw = rec["unwind"]
    check(unwind.cause(decode_frame(uw["compiled"]), TARGET_FRAME) == uw["result"], "unwind verdict")
    check(uw["result"] in ("equal", "padding"), "unwind record differs")
    lsda_tgt = call_sites(va_bytes(raw, secs, fde["lsda"], 1024), 0)
    check(rec["call_sites"] == lsda_tgt, "LSDA call_sites mismatch")
    return cmp


def run_negative_controls(raw, secs, fdes, doc, bodies) -> list[str]:
    passed = []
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
    try:
        validate(raw, secs, fdes, doc, bodies[:-1])
        raise AssertionError("control 2 accepted truncated extent")
    except ValueError:
        passed.append("truncated_extent")
    d = copy.deepcopy(doc)
    d["records"][0]["relocations"].pop(0)
    try:
        validate(raw, secs, fdes, d, bodies)
        raise AssertionError("control 3 accepted missing relocation")
    except ValueError:
        passed.append("missing_relocation")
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
    ap.add_argument("--control", action="store_true", help="show that neighbouring branch weights fail")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    raw = BINARY.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SHA256, "target binary sha256 mismatch")
    secs = [s for s in sections(raw) if s["address"]]
    fdes = {f["start"]: f for f in eh_frame_records(raw, secs)[1]}

    if args.write or args.rebuild:
        code, rels, jumps, sites, frame = rebuild()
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
                "compiler": "rustc 1.95.0 (opt-level=3, lto=thin, overflow-checks=yes, codegen-units=16, tikv-jemallocator 0.6.0; harness crate -Cllvm-args=-likely-branch-weight=1250)",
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
                        "unwind": {"result": unwind.cause(frame, TARGET_FRAME),
                                   "compiled": encode_frame(frame)},
                        "relocations": rels,
                    }
                ],
            }
            (PACKET / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
            print(f"WROTE bodies.bin ({len(code)} B) and records.json")
        if args.rebuild:
            committed = (PACKET / "bodies.bin").read_bytes()
            check(code == committed, "rebuilt bodies.bin differs from committed")
            print("PASS (REBUILD): rebuilt bodies.bin matches committed bytes identically")

    if args.control:
        tgt = va_bytes(raw, secs, START, SIZE)
        for weight in (250, 1700):
            code, rels, *_ = rebuild(weight)
            diffs = len(compare(tgt, code, rels)["non_relocation_difference_offsets"]) if len(code) == SIZE else None
            check(len(code) != SIZE or bool(diffs), f"weight {weight} also matches")
            print(f"CONTROL weight={weight}: {len(code)} B, non-reloc diffs {diffs}: rejected")
        code, rels, _, _, frame = rebuild(inline_clone=True)
        check(len(code) == SIZE and compare(tgt, code, rels)["relocation_qualified"], "clone control text")
        cause = unwind.cause(frame, TARGET_FRAME)
        check(cause not in ("equal", "padding"), "clone control unwind also matches")
        rows = sum(a != b for a, b in zip(frame["sites"], TARGET_FRAME["sites"], strict=True))
        print(f"CONTROL inlined extensions clone: same text, {rows} LSDA rows differ ({cause}): rejected")

    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    bodies = (PACKET / "bodies.bin").read_bytes()
    cmp = validate(raw, secs, fdes, doc, bodies)
    ctrls = run_negative_controls(raw, secs, fdes, doc, bodies) if args.self_test else []
    mode = "SELF-TEST" if args.self_test else "VERIFY"
    print(
        f"PASS ({mode}): 1/1 window relocation-qualified "
        f"({SIZE} B, {cmp['raw_equal_bytes']} B raw-equal, {len(doc['records'][0]['relocations'])} relocs, "
        f"{len(doc['records'][0]['call_sites'])}/{len(doc['records'][0]['call_sites'])} LSDA call sites, "
        f"{len(cmp['non_relocation_difference_offsets'])} non-reloc diffs), "
        f"controls={len(ctrls)}/4 rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

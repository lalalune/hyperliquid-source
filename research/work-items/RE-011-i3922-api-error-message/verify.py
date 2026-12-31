#!/usr/bin/env python3
"""Verify evm-rpc API-error message builder FDE 0x174c930 (653 B) in node 115
against a clean-room rustc 1.95.0 ThinLTO rebuild (Refs 3922)."""
import argparse, glob, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x174C930, 0x174CBBD
SYMBOL = "rpc_174c930"
CALLERS = [0x1705105]
STRINGS = [(0x48089C, b"Missing request IP"), (0x4808AE, b"rate limited"), (0x4401E2, b"API error: ")]
CODE_TABLE = (0x480CD4, [40001, 40003, 40004])
FMT_PIECE = (0x449BD5, b"Unexpected error (code=")


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def va_bytes(data, secs, va, n):
    for s in secs:
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            off = s["offset"] + va - s["address"]
            return data[off:off + n]
    raise KeyError(hex(va))


def rela_addend(data, secs, where):
    s = [x for x in secs if x["name"] == ".rela.dyn"][0]
    raw = data[s["offset"]:s["offset"] + s["size"]]
    for i in range(0, len(raw), 24):
        if int.from_bytes(raw[i:i + 8], "little") == where:
            return int.from_bytes(raw[i + 16:i + 24], "little", signed=True)
    raise KeyError(hex(where))


def relocs():
    rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_221_0104)
    return rec["records"][0]["relocations"]


def check(cond, msg):
    if not cond:
        print("FAIL: " + msg)
        sys.exit(1)


def self_test():
    data = BINARY.read_bytes()
    check(hashlib.sha256(data).hexdigest() == BINARY_SHA256, "binary sha256")
    secs = sections(data)
    tgt = va_bytes(data, secs, START, END - START)
    body = (PACKET / "bodies.bin").read_bytes()
    rd = relocs()
    check(len(body) == len(tgt) == 653, "extent 653 B")
    c = compare(body, tgt, rd)
    check(c["relocation_qualified"] and not c["non_relocation_difference_offsets"], "relocation-qualified")
    print("window 0x174c930..0x174cbbd: %d B, raw_equal %d, relocation bytes %d, 0 non-reloc diffs"
          % (len(tgt), c["raw_equal_bytes"], 4 * len(rd)))
    for at in CALLERS:
        insn = va_bytes(data, secs, at, 5)
        check(insn[0] == 0xE8 and at + 5 + int.from_bytes(insn[1:], "little", signed=True) == START, "caller " + hex(at))
    for va, text in STRINGS + [FMT_PIECE]:
        check(va_bytes(data, secs, va, len(text)) == text, "string " + hex(va))
    lea = va_bytes(data, secs, 0x174CB72, 7)
    loc = 0x174CB79 + int.from_bytes(lea[3:], "little", signed=True)
    check(loc == 0x6411248, "Location lea")
    path = va_bytes(data, secs, rela_addend(data, secs, loc), 76)
    meta = va_bytes(data, secs, loc + 8, 16)
    line, col = int.from_bytes(meta[8:12], "little"), int.from_bytes(meta[12:16], "little")
    check(path.endswith(b"library/std/src/sync/once.rs") and (line, col) == (219, 20), "once.rs Location")
    table = va_bytes(data, secs, CODE_TABLE[0], 12)
    check([int.from_bytes(table[i:i + 4], "little") for i in (0, 4, 8)] == CODE_TABLE[1], "code table")
    print("anchors: 1/1 direct caller in 0x1705060, 4/4 rodata strings, code table 40001/40003/40004, std once.rs:219:20 Location")
    neg = 0
    flip = bytearray(body); flip[0x7C] ^= 0xFF
    neg += not compare(bytes(flip), tgt, rd)["relocation_qualified"]
    neg += not compare(body, tgt, [])["relocation_qualified"]
    nb = va_bytes(data, secs, 0x174CBC0, 653)
    neg += not compare(nb, tgt, rd)["relocation_qualified"]
    check(neg == 3, "negative controls")
    print("PASS (SELF-TEST): 1/1 evm-rpc API-error message FDE, 653 B, 3/3 negative controls rejected")


def rebuild():
    from census import object_functions
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "-p", "mybin", "--release", "--bin", "mybin",
                        "--", "-C", "save-temps"], cwd=PACKET / "harness", env=env, check=True)
        hits = []
        for o in sorted(glob.glob(tmp + "/release/deps/mybin-*.rcgu.o")):
            for syms, code, rels in object_functions(Path(o).read_bytes()):
                if syms and syms[0] == SYMBOL:
                    hits.append((code, [[r[0], r[1], r[2]] for r in rels]))
    check(len(hits) == 1, "one rebuilt symbol")
    code, rels = hits[0]
    check(code == (PACKET / "bodies.bin").read_bytes(), "rebuilt body equals bodies.bin")
    check(rels == [[r["offset"], r["type"], r["addend"]] for r in relocs()], "rebuilt relocations")
    print("PASS (REBUILD): rpc_174c930 rebuilt byte-identical to bodies.bin, %d relocations" % len(rels))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    a = ap.parse_args()
    if a.rebuild:
        rebuild()
    self_test()


if __name__ == "__main__":
    main()

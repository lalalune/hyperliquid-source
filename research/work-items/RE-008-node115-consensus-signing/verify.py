#!/usr/bin/env python3
"""Static node #115 signing checks. Run from any directory, offline."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-008-node115-consensus-bincode-encode-byte-matches"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
IMAGE = ROOT / "artifacts/node/115/hl-node"
FLAGS = ("rustc +1.95.0 --target=x86_64-unknown-linux-gnu --edition=2021 --crate-type=rlib "
         "--crate-name cs_bincode_enc -C opt-level=3 -C overflow-checks=yes "
         "-C relocation-model=pie -C lto=off --emit=obj -o out.o candidate.rs").split()

# Ordered destinations of the *target* operands. PLT32 is a direct call, PC32
# references Location data, GOTPCREL references a slot. Never infer one from
# the other or from the names of the comparison harness's opaque callees.
WINDOWS = [
    ("write_peer", 0x5b5b360, [0x58221e0, 0x58221e0, 0x5821f30, 0x5822910]),
    ("write_status", 0x5b561e0, [0x58221e0, 0x5822910, 0x5821f30, 0x5822910, 0x5822910, 0x4e05ad0]),
    ("count_status", 0x5b56070, [0x58223a0, 0x5822b90, 0x58220e0, 0x5822b90, 0x5822b90,
                                 0x5b5c1c0, 0x64b0ef0, 0x64df520]),
    ("count_snapshot", 0x5b5c1c0, [0x4e059d0, 0x542d860, 0x5200190, 0x5826c70, 0x64b0ef0, 0x64df520]),
    ("write_ring", 0x5827e70, None),
    ("write_tree", 0x51ff790, None),
    ("write_set", 0x542d2c0, None),
    ("write_signature", 0x59681d0, None),
]
SLOTS = {
    0x64e64b8: 0x57e8bd0, 0x64e64c0: 0x59d6b80, 0x64e0ad8: 0x1536a90,
    0x64df9d8: 0x632b660, 0x64df9e0: 0x632b7b0, 0x64df9e8: 0x632b480,
    0x64e0148: 0x5cda910, 0x64e0150: 0x5cdad40, 0x64e8780: 0x595bc40,
    0x64df520: 0x1681da0,
}
INDIRECT = {
    0x27868f6: 0x64e64b8, 0x2786909: 0x64e64c0, 0x2786b04: 0x64e64b8,
    0x57e8cd6: 0x64e0ad8, 0x57e8f1e: 0x64e0148, 0x57e8f4a: 0x64e0150,
    0x1536ba4: 0x64df9d8, 0x1536cba: 0x64df9e0, 0x1536db4: 0x64df9e8,
    0x2e118bc: 0x64e8780, 0x5960714: 0x64e8780, 0x5942d50: 0x64e64b8,
}
DIRECT = {
    0x57e8cc4: 0x57e8d40, 0x57e8da3: 0x5823db0, 0x5823e90: 0x5b56070,
    0x5967da9: 0x58221e0, 0x5967dc5: 0x5822910, 0x5967dde: 0x5822910,
    0x5967df7: 0x5822910, 0x5967e10: 0x5822910,
    0x4e05b30: 0x59cdf40, 0x4e05b54: 0x51ff790, 0x4e05b6f: 0x5827e70,
    0x59cdf59: 0x4e057e0, 0x59cdf94: 0x542d2c0, 0x4e0585e: 0x51ff790,
    0x4e05878: 0x5826dc0, 0x4e05894: 0x542d2c0, 0x542d4e9: 0x58221e0,
    0x51ff9c2: 0x58221e0, 0x51ff9e5: 0x5822910,
    0x5960255: 0x59615d0, 0x5960265: 0x4dbf950, 0x4dbf97e: 0x5b2e330,
    0x596072b: 0x595fd20, 0x5960785: 0x564b510,
}
DISPATCH = [
    (0x5823df8, 0x5823f82, 0x5823f8d, 0x5823fa6, 0x5967060),
    (0x5823f00, 0x5824031, 0x582403c, 0x5824055, 0x5966b90),
    (0x5823e67, 0x5823fdb, 0x5823fe6, 0x5823fff, 0x5967d90),
    (0x5823e86, 0x5824006, 0x5824011, 0x582402a, 0x5b561e0),
    (0x5823e1b, 0x5823fb0, 0x5823fbb, 0x5823fd4, 0x5b5b360),
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def baseline():
    require(sha((BASE / "verify.py").read_bytes()) ==
            "1aea7a078d75df5145779e96c5624e4a0851de1788b32926376195996a35a6fa", "parser")
    require(sha((BASE / "consensus_encode.rs").read_bytes()) ==
            "97ef9999c6ae6e426679746f81c2fa46088b29666a9fd936b0245517f201aca0", "ABI")
    spec = importlib.util.spec_from_file_location("enc", BASE / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rel32(data, off, base):
    return base + off + 4 + struct.unpack_from("<i", data, off)[0]


def anchors(image, sections, fdes):
    def take(address, size, section=".text"):
        start, base, length = sections[section]
        require(start <= address and address + size <= start + length, hex(address))
        pos = base + address - start
        return image[pos:pos+size]

    _, off, size = sections[".rela.dyn"]
    slots = {a: dest for a, info, dest in struct.iter_unpack("<QQq", image[off:off+size])
             if info == 8 and a in SLOTS}
    require(slots == SLOTS, f"slot mismatch {slots}")
    require(take(0x936313, 29, ".rodata") == b"Hyperliquid Consensus Payload", "domain")
    for pc, offset, data in [(0x57e8d7b, 3, 0x936313), (0x5823de8, 3, 0x935c44),
                             (0x5823f72, 3, 0x935c58)]:
        require(rel32(take(pc, offset+4), offset, pc) == data, hex(pc))
    calls = DIRECT.copy()
    for tag, (count, write, store, pc, dest) in enumerate(DISPATCH):
        for table, arm in [(0x935c44, count), (0x935c58, write)]:
            delta, = struct.unpack("<i", take(table+tag*4, 4, ".rodata"))
            require(table + delta == arm, f"dispatch tag {tag}")
        require(take(store, 4) == bytes([0xc6, 4, 8, tag]), hex(store))
        calls[pc] = dest
    for entries, opcode in [(calls, b"\xe8"), (INDIRECT, b"\xff\x15")]:
        for pc, addr in entries.items():
            ins = take(pc, len(opcode)+4)
            require(ins.startswith(opcode) and rel32(ins, len(opcode), pc) == addr, hex(pc))
    # Preserve the precise load/store spans independently of objdump formatting.
    spans = {
        0x2786870: [(0x278689e, 0x27868b9)],
        0x2786a20: [(0x2786a3a, 0x2786a3e), (0x2786a6e, 0x2786a8b), (0x2786a9d, 0x2786af7)],
        0x57e8bd0: [(0x57e8cad, 0x57e8cdc)],
        0x5967d90: [(0x5967da2, 0x5967e15)],
        0x59615d0: [(0x5961630, 0x5961638), (0x5961650, 0x59616a5), (0x59616b3, 0x59616ea)],
        0x5942cc0: [(0x5942cdc, 0x5942cfb), (0x5942d0d, 0x5942d6c)],
        0x5960390: [(0x59606ef, 0x596078a)],
        0x2e112f0: [(0x2e118bc, 0x2e118f2)],
    }
    require(take(0x5942d5d, 5) == bytes.fromhex("b909000000"), "TC failure tag")
    rows = []
    for start, ranges in spans.items():
        end = fdes[start]
        require(all(start <= a < b <= end for a, b in ranges), "span")
        rows.append(dict(start=hex(start), end=hex(end), sha256=sha(take(start, end-start)),
                         spans={hex(a): take(a, b-a).hex() for a, b in ranges}))
    return rows


def compile_object():
    source = (BASE / "consensus_encode.rs").read_bytes() + b"\n" + (HERE / "writers.rs").read_bytes()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        Path(d, "candidate.rs").write_bytes(source)
        subprocess.run(FLAGS, check=True, cwd=d)
        return Path(d, "out.o").read_bytes()


def destinations(start, target, relocs):
    out = []
    for r in relocs:
        off = r["offset"]
        prefix = {4: b"\xe8", 2: b"\x48\x8d\x3d", 9: b"\xff\x15"}[r["type"]]
        require(r["width"] == 4 and r["addend"] == -4 and target[:off].endswith(prefix), "operand")
        out.append(rel32(target, off, start))
    return out


def rebuild(parser, obj, fdes, image, text):
    va, offset, size = text
    sections = parser.parse_elf_sections(obj)
    symbols = parser.parse_symtab(obj)
    records, excerpts = [], bytearray()
    for name, start, expected in WINDOWS:
        key, = [k for k in sections if k.startswith(".text.") and name in k]
        if name.startswith("write"):
            key = parser.resolve_wrapper_encode_section(obj, sections, symbols, key)
        _, begin, n = sections[key]
        code = obj[begin:begin+n]
        end = fdes[start]
        require(va <= start < end <= va+size, "outside text")
        target = image[offset+start-va:offset+end-va]
        relocs = parser.parse_relocations(obj, sections, ".rela"+key)
        _, pos, length = sections[".rela"+key]
        names = [symbols[info >> 32] or "<section symbol>" for _, info, _ in
                 struct.iter_unpack("<QQq", obj[pos:pos+length])]
        comparison = compare(code, target, relocs) if len(target) == n else None
        require(bool(comparison and comparison["relocation_qualified"]) == (expected is not None), name)
        if expected:
            require(destinations(start, target, relocs) == expected, name + " targets")
            bad = bytearray(code)
            bad[0] ^= 1
            require(not compare(bad, target, relocs)["relocation_qualified"], "unmasked mutation")
            bad = bytearray(target)
            bad[relocs[0]["offset"]] ^= 1
            require(compare(code, bad, relocs)["relocation_qualified"] and
                    destinations(start, bad, relocs) != expected, "masked destination mutation")
        records.append(dict(name=name, section=key, start=start, end=end, target_body_sha256=sha(target),
                            source_offset=len(excerpts), source_length=n, source_body_sha256=sha(code),
                            relocations=relocs, source_symbols=names, target_operands=expected,
                            comparison=comparison))
        print(name, hex(start), n, len(target), comparison["raw_equal_bytes"] if comparison else "-",
              "qualified" if expected else "unmatched")
        excerpts.extend(code)
    return records, excerpts.hex()+"\n"


def inventory(image, text, fdes):
    # These are two overlapping reference sets, not a component denominator.
    closure = json.loads((HERE.parent / "RE-008-node115-consensus-closure/records.json").read_bytes())
    registered = json.loads((ROOT / "research/byte-windows.json").read_bytes())["windows"]
    extents = {(r["start"], r["end"]) for r in registered if r["target"] == "node115"
               and "dependency" not in r and r.get("comparison_mode") != "extent-mismatch"}
    va, offset, size = text
    for label, rows in [
        ("business", closure["business_fdes"]),
        ("Location", [r for f in closure["files"] for r in f["fdes"]]),
    ]:
        ranges = set()
        for r in rows:
            start, end = int(r["start_va"], 16), int(r["end_va"], 16)
            require(va <= start < end <= va+size and fdes[start] == end, "inventory extent")
            require(sha(image[offset+start-va:offset+end-va]) == r["sha256"], "inventory bytes")
            ranges.add((start, end))
        print(label, len(ranges), "extents", sum(b-a for a, b in ranges), "bytes, registered bounds",
              [hex(a) for a, b in sorted(ranges & extents)])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = IMAGE.read_bytes()
    require(sha(image) == SHA, "node #115 SHA-256")
    parser = baseline()
    sections = parser.parse_elf_sections(image)
    fdes = {r["start"]: r["end"] for r in eh_frame_records(image)[1]}
    evidence = anchors(image, sections, fdes)
    fixtures = subprocess.check_output([sys.executable, "-B", HERE / "fixtures.py"])
    require(fixtures == (HERE / "fixtures.tsv").read_bytes(), "independent transcript")
    obj = compile_object()
    require(obj == compile_object(), "independent object rebuild")
    records, bodies = rebuild(parser, obj, fdes, image, sections[".text"])
    result = dict(sha256=SHA, command=FLAGS, anchors=evidence, records=records)
    for file, data in [("records.json", json.dumps(result, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", bodies)]:
        if args.write:
            (HERE / file).write_text(data)
        require((HERE / file).read_bytes() == data.encode(), file)
    inventory(image, sections[".text"], fdes)
    print("Verified", SHA, "two builds, 24 checked relocation operands, 8 mutation controls")


if __name__ == "__main__":
    main()

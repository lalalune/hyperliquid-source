"""Rebuild two lazy map insertion shapes and check the callers and operands in node #115."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

Build = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-call-bindings/verify.py"))["Build"]
# Constructor address or GOT slot, tree insertion, queue insertion, literal, Location.
ROOTS = {
    0x24226c0: (0x2c65980, 0x26dd760, 0x24bfa00, 0x5ee15f, 0x642faf0),
    0x2422930: (0x64e4e90, 0x26da400, 0x24bfb10, 0x5ee15f, 0x642faf0),
    0x4da4790: (0x55e4ad0, 0x51f4880, 0x57eb220, 0x9171a2, 0x649cc08),
    0x4da5330: (0x64e4e90, 0x51f11c0, 0x57ef0c0, 0x9171a2, 0x649cc08),
}
# Containing FDE, lookup, offset of first call, offset of lazy call.
CALLERS = {
    0x24226c0: [(0x2c7fd80, 0x2db67b0, 659, 675)],
    0x4da4790: [(0x514d080, 0x4dcdbd0, 693, 709)],
    0x2422930: [(0x2d33e50, 0x2db7040, a, b) for a, b in [(948, 991), (2004, 2052)]],
    0x4da5330: [(p, 0x4dc3590, a, b) for p in [0x5a1a490, 0x5a1b0a0]
                for a, b in [(948, 991), (2004, 2052)]],
}
DECODE = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MESSAGE = b"Out of bounds access"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(image, addr, length):
    off = image.offset(addr)
    return bytes(image.blob[off:off + length])


def body(image, addr):
    start, end = image.exact_fde(addr)
    return read(image, start, end - start)


def endpoint(image, addr):
    code = body(image, addr)
    return dict(start=addr, size=len(code), sha256=sha(code))


def destination(data, start, pos):
    assert 0 <= pos <= len(data) - 4, 'destination extent'
    return start + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def callers(image, start):
    result = []
    for parent, entry, first, last in CALLERS[start]:
        raw = body(image, parent)
        stream = {a-parent: (op, args) for a, _, op, args in DECODE.disasm_lite(raw, parent)}
        for pos, target in [(first, entry), (last, start)]:
            require(stream[pos] == ("call", hex(target)) and raw[pos] == 0xe8, "call boundary")
            require(destination(raw, parent, pos + 1) == target, "relative call target")
        direct = last in (675, 709)
        lo, hi = (first - 59, last + 11) if direct else (first, last + 8)
        block = [[p, *ins] for p, ins in stream.items() if lo <= p < hi]
        require([op for _, op, _ in block].count("call") == 2, "intervening call")
        require(block[-1][1:] == ["mov", ("rbp" if direct else "rax") + ", qword ptr [rax]"],
                "returned value read")
        require(lo in stream and hi in stream, "partial instruction")
        result.append(dict(caller=endpoint(image, parent), lookup=endpoint(image, entry),
                           calls=[first, last], instructions=block))
    return result


def operands(image, build, name, start, raw, mandatory):
    direct = len(raw) == 279
    kinds = [4 if direct else 9, 4, 4, 2, 2, 9]
    labels = ["5roots6lookup" if direct else "8provider7resolve", "12insert_entry",
              "10insert_mut", ".rodata", ".data.rel.ro", "6option13expect_failed"]
    result = []
    for rel, kind, label, expected in zip(build.operands(".text." + name), kinds, labels,
                                          mandatory, strict=True):
        pos, actual, addend, (symbol, sec, val) = rel
        require(actual == kind and addend == -4 and label in symbol, "compiler reference")
        addr = destination(raw, start, pos)
        require(addr == expected, f"unexpected binding at {start:#x}+{pos}")
        row = dict(offset=pos, destination=addr, symbol=label)
        if kind in (4, 9):
            target = addr if kind == 4 else image.relative()[addr]
            if kind == 9:
                require(target == (0x1680bd0 if "expect_failed" in label else 0x3c11570), "GOT")
            row["callee"] = endpoint(image, target)
            if kind == 4:
                row["local_size"] = len(build.functions[sec.removeprefix(".text.")][0])
        elif label == ".rodata":
            require(build.data[sec][val:val+20] == read(image, addr, 20) == MESSAGE, "message")
            row["literal"] = MESSAGE.decode()
        else:
            path, line, col = image.location(addr, image.relative())
            require((path, line, col) == ("base/src/l1_map/entry.rs", 64, 17), "target Location")
            n, l, c = struct.unpack_from("<QII", build.data[sec], val + 8)
            ref, = [r for r in build.operands(sec) if r[0] == val]
            _, typ, extra, (_, path_sec, offset) = ref
            source = build.data[path_sec][offset+extra:offset+extra+n].decode()
            require(typ == 1 and source.endswith("src/l1_map.rs"), "source Location")
            row.update(location=[path, line, col], local_location=["src/l1_map.rs", l, c])
        result.append(row)
    return result


def verify(obj):
    image = load_image()
    build = Build(obj.read_bytes())
    records, output = [], bytearray()
    for start, destinations in ROOTS.items():
        raw = body(image, start)
        name, = [s for s in build.entries[len(raw)] if "or_insert_with" in s]
        local, rels = build.functions[name]
        check = compare(local, raw, rels)
        require(check["relocation_qualified"] and check["relocation_bytes"] == 24, "method mismatch")
        expected = (*destinations, 0x64df770)
        edges = operands(image, build, name, start, raw, expected)
        fields = {r["offset"] + i for r in rels for i in range(4)}
        rejected = 0
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            if i not in fields:
                require(not compare(local, bad, rels)["relocation_qualified"], "changed instruction")
            else:
                require(compare(local, bad, rels)["relocation_qualified"], "masked control")
                try:
                    operands(image, build, name, start, bad, expected)
                except ValueError as err:
                    if "unexpected binding" not in str(err):
                        raise
                else:
                    raise ValueError("accepted redirected operand")
            rejected += 1
        print(f"{start:#x} {len(raw)} bytes, {check['raw_equal_bytes']} equal, "
              f"{len(rels)} operands, {rejected} single-byte controls rejected")
        records.append(dict(id=f"node115-fp-foundation-lazy-{start:x}", start=start, end=start+len(raw),
                            target_body_sha256=sha(raw), source_body_sha256=sha(local),
                            source_offset=len(output), symbol_prefix=name.rsplit("17h", 1)[0], relocations=rels, comparison=check,
                            bindings=edges, callers=callers(image, start)))
        output.extend(local)
    return dict(target_sha256=SHA256, capstone=capstone.__version__, records=records), output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("object", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, code = verify(args.object)
    for path, data in [(HERE / "rebuilt.bin", code),
                       (HERE / "comparison.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, f"replay drift in {path.name}")
        print(sha(data), path.name)

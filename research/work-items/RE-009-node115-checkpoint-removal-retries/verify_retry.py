"""RE-009, #115. Check the EvmState caller, both retry loops and duration slots."""
from copy import copy
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import SHA256, at, import_name, load_image, relative, require, sha

FDE = {
    0x1698c00: 0x1698d08, 0x1561530: 0x1561968, 0x5cad7a0: 0x5cad7a8,
    0x5ca0ef0: 0x5ca0fee, 0x15ed960: 0x15edb81, 0x167e030: 0x167e141,
}
# Operand locations and destinations are checked independently of FDE hashes.
EDGES = {
    0x1698c3a: ("ff15", 0x64e0928), 0x1698c42: ("74", 0x1698c70),
    0x1698c4d: ("488d35", 0x4659e8), 0x1698c5e: ("e8", 0x1561530),
    0x1698c66: ("74", 0x1698c70), 0x1698c80: ("e8", 0x1696e00),
    0x156155f: ("77", 0x15615cb), 0x156158d: ("ff15", 0x64e0a30),
    0x15615ad: ("e8", 0x5ca0ef0), 0x15615b5: ("75", 0x15615e7),
    0x15615cb: ("488d0d", 0x5cad7a0), 0x15615dd: ("e8", 0x5c78ed0),
    0x15615e5: ("74", 0x15615b7), 0x1561604: ("74", 0x1561629),
    0x1561629: ("488d1d", 0x467738), 0x156163e: ("488d05", 0x467750),
    0x1561651: ("0f87", 0x156182f), 0x156167b: ("4c8b3d", 0x64e11e8),
    0x1561694: ("ff15", 0x64e0f70), 0x15616f3: ("0f85", 0x156191c),
    0x156173e: ("ff15", 0x64e0a30), 0x1561765: ("e8", 0x5ca0ef0),
    0x156176d: ("0f84", 0x156181b), 0x1561798: ("0f85", 0x1561690),
    0x15617f2: ("488d35", 0x44b859), 0x1561811: ("e8", 0x14cbdd0),
    0x156184a: ("4c8b35", 0x64e11e8), 0x1561851: ("4c8d2d", 0x5cad7a0),
    0x156185c: ("ff15", 0x64e0f70), 0x15618b2: ("75", 0x156191c),
    0x15618e0: ("e8", 0x5c78ed0), 0x15618e8: ("0f84", 0x156181b),
    0x1561911: ("0f85", 0x1561858), 0x1561917: ("e9", 0x156179e),
    0x5cad7a3: ("e9", 0x5ca0ef0), 0x5ca0f62: ("ff15", 0x64e1b88),
    0x5ca0f82: ("ff15", 0x64e0a38), 0x5ca0fe9: ("e9", 0x5ca0ff0),
}
FACTS = {
    0x1698c57: "ba0a00000031c9", 0x1698c68: "488b084889c7ff11",
    0x1561544: "4889cb", 0x1561558: "4981ff7f010000", 0x15615fc: "4885db",
    0x1561635: "48c744245003000000", 0x156164a: "4981ff7f010000",
    0x1561690: "f20f1003", 0x15616cd: "bf0100000031f6", 0x15616da: "41ffd7",
    0x15616f0: "83f804", 0x1561787: "4883c308", 0x1561793: "483b5c2418",
    0x1561858: "f20f1003", 0x1561893: "bf0100000031f6", 0x15618a0: "41ffd6",
    0x15618af: "83f804", 0x15618dd: "4c89e9", 0x1561903: "4883c308",
    0x156190c: "483b5c2418", 0x5cad7a0: "4889f7",
}
STRINGS = {0x4659e8: b"remove_dir",
           0x44b859: b"\x14sleep_retry retried \xc0\x11 for sleep times \xc0\x0a last err \xc0\0"}


def validate(image):
    for va, (opcode, dest) in EDGES.items():
        op = bytes.fromhex(opcode)
        if op[0] in range(0x70, 0x80):
            raw = at(image, va, 2)
            require(raw[:1] == op, f"short jump {va:#x}")
            offset, = struct.unpack("b", raw[1:])
            result = va + 2 + offset
        else:
            result = relative(image, va, op)
        require(result == dest, f"edge {va:#x} -> {result:#x}")
    for va, raw in FACTS.items():
        require(at(image, va, len(raw)//2).hex() == raw, f"instruction {va:#x}")
    for va, raw in STRINGS.items():
        require(at(image, va, len(raw)) == raw, f"literal {va:#x}")
    require(struct.unpack("<3d", at(image, 0x467738, 24)) == (0.001, 0.05, 1.0), "schedule")


def main():
    image = load_image()
    validate(image)
    slots = image.relative()
    for slot, dest in [(0x64e0928, 0x1500a60), (0x64e0a30, 0x167e030), (0x64e0f70, 0x15ed960)]:
        require(slots[slot] == dest, f"slot {slot:#x}")
    for slot, name in [(0x64e11e8, "clock_nanosleep"), (0x64e1b88, "lstat64"), (0x64e0a38, "unlink")]:
        require(import_name(image, slot) == name, f"import {slot:#x}")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    inventory = []
    boundaries = set()
    for start, end in FDE.items():
        require(tuple(image.exact_fde(start)) == (start, end), "FDE")
        raw = at(image, start, end-start)
        ins = list(decoder.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw), "decode")
        boundaries.update(i.address for i in ins)
        inventory.append(dict(start=start, end=end, instructions=len(ins), sha256=sha(raw)))
    require((FACTS.keys() | EDGES.keys()) <= boundaries, "instruction starts")
    controls = [va + len(op)//2 for va, (op, _) in EDGES.items()]
    controls.extend([*FACTS, *STRINGS, *range(0x467738, 0x467750)])
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    for va in controls:
        ix = image.offset(va)
        changed.blob[ix] ^= 1
        try:
            validate(changed)
        except ValueError:
            pass
        else:
            raise ValueError(f"missed mutation {va:#x}")
        changed.blob[ix] ^= 1
    report = dict(target_sha256=SHA256, inventory=inventory, rejected=len(controls))
    path = HERE / "records.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    require(json.loads(path.read_text()) == report, "inventory")
    print(SHA256, "Capstone", capstone.__version__)
    print(len(FDE), "complete FDEs,", sum(x["instructions"] for x in inventory), "instructions")
    print(len(controls), "rejected mutations including all 24 delay bytes")


if __name__ == "__main__":
    main()

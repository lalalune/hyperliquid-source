"""RE-009 #3910. Static normal-return edges only. Run from repository root."""
import csv
import hashlib
import json
import subprocess
from pathlib import Path

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
if hashlib.sha256(data).hexdigest() != TARGET or not __debug__:
    raise SystemExit("need authenticated #115 and enabled checks")
print("RE-009 #3910 Linux x86-64 #115", TARGET)
index = Path("work/index/node-115-fde")
assert json.loads(index.with_suffix(".json").read_text(encoding="utf-8"))["binary_sha256"] == TARGET
with index.with_suffix(".tsv").open() as f:
    ends = {int(r["start_va"], 16): int(r["end_va"], 16)
            for r in csv.DictReader(f, delimiter="\t")}
native = {w["start"]: w for p in Path("research/byte-windows").glob("dep-native-*.json")
          for w in json.loads(p.read_text(encoding="utf-8"))["windows"]}
slots = {
    0x64c9690: (0x5e4b620, "DBImpl20DisableFileDeletions"),
    0x64e20e0: (0x5d341d0, "rocksdb_checkpoint_object_create"),
    0x64e20d0: (0x5d342b0, "rocksdb_checkpoint_create"),
    0x64d7d30: (0x61e6b70, "CheckpointImpl16CreateCheckpoint"),
    0x64ed610: (0x5e49de0, "EnvWrapper10FileExists"),
    0x64ed618: (0x5e49ef0, "EnvWrapper11GetChildren"),
    0x64ed588: (0x5d4b210, "EnvWrapper10DeleteFile"),
    0x64ed5a0: (0x5d4b900, "EnvWrapper9DeleteDir"),
    0x64ed830: (0x5f37ef0, "EnvWrapper9CreateDir"),
}
relocs = subprocess.check_output(["readelf", "-rW", elf], text=True).splitlines()
wanted = {f"{slot:016x}" for slot in slots}
rows = {s[:16]: s for s in relocs if s[:16] in wanted}
for slot, (va, name) in slots.items():
    row = rows[f"{slot:016x}"]
    assert row.split()[2:] == ["R_X86_64_RELATIVE", f"{va:x}"]
    assert name in native[va]["label"]
    print(row, name)

ins = {}
for lo in (0x1698c00, 0x1697060, 0x1696e00, 0x61e05a0, 0x61e16b0,
           0x61cf670, 0x5d2e0e0, *(v for v, _ in slots.values())):
    hi = ends[lo]
    digest = hashlib.sha256(data[lo-0x1000:hi-0x1000]).hexdigest()
    if lo >= 0x5d00000:
        assert (hi, digest) == (native[lo]["end"], native[lo]["target_body_sha256"])
    print(hex(lo), hex(hi), digest)
    listing = subprocess.check_output(["objdump", "-dw", "-Mintel",
        f"--start-address={lo}", f"--stop-address={hi}", elf], text=True).splitlines()
    for line in listing:
        if line.count("\t") != 2:
            continue
        addr, raw, asm = line.split("\t")
        pc = int(addr[:-1], 16)
        code = bytes.fromhex(raw)
        assert data[pc-0x1000:pc-0x1000+len(code)] == code
        ins[pc] = code, asm.split(" <__register")[0].split(" <_ZNKSt5ctype")[0]

for va in (0x448942, 0x95cb70, 0x434352, 0x43709d, 0x95ead0, 0x962828,
           0x43fc3b, 0x4455da, 0x44a660, 0x963cb8):
    print(hex(va), data[va:data.index(b"\0", va)])

# Each boundary is a call site or a status/loop decision. Follow both sides
# of all intervening branches, including the Env wrapper fast paths.
groups = {
    "destination": [0x61e6cbf, 0x61e6d4d, 0x61e6dbd],
    "slot_test": [0x61e6cce], "register_test": [0x61e6d58], "npos": [0x61e6e0f],
    "nonzero": [0x61e6d60], "invalid": [0x61e6d25], "propagate": [0x61e6d62],
    "trim": [0x61e6e06], "append": [0x61e6ebb], "clean": [0x61e6f74],
    "create": [0x61e7076, 0x61e70d4, 0x61e7a54, 0x61e7b64],
    "created": [0x61e7159], "disable": [0x61e7255],
    "reclean": [0x61e71ca], "result": [0x61e71cf], "return": [0x61e6dac],
    "probe": [0x61e1805, 0x61e181d], "missing": [0x61e1824],
    "list": [0x61e19b2, 0x61e19da, 0x61e2047], "listed": [0x61e1a3b],
    "empty": [0x61e1a53], "file": [0x61e1c14, 0x61e1f48, 0x61e1f60],
    "end": [0x61e1cf6, 0x61e1fb9], "dir": [0x61e1de2, 0x61e1df8, 0x61e2058],
    "done": [0x61e1f24],
}
events = set().union(*groups.values())
# GetDBOptions and GetEnv are setup calls, separate from the Env operations.
setup = {0x61e6bc6, 0x61e6bd3, 0x61e6f87, 0x61e16fc, 0x61e18aa, 0x61e1ba0, 0x61e1d03}
# Selected operand evidence alongside every event, in ELF VA order.
selected = """
1698c15 1698c42 1698c5e 1698c6e 1698c80 1698c94 1698cb9
169707f 1696f0c 1696f0f 1696f11 1696f17 1696f1c 1696f1f
5d341fd 5d34261 5d34266 61e05bb 61e05c6 61e05ca 61e05ce
5d342c8 5d342e3 5d342ea 5d342ed 5d342f8 5d342fb 5d34301 5d34304 5d34308 5d34310
61e6b8a 61e6bdf 61e6be6 61e6cb6 61e6cc5 61e6ccc 61e6cf1 61e6d20
61e6d4f 61e6d56 61e6d5e 61e6d69 61e6d7c 61e6dbf 61e6df7 61e6dfe 61e6e03
61e6e0b 61e6e15 61e6e21 61e6e33 61e6e3d 61e6e53 61e6e5d 61e6e61 61e6e67 61e6e6b 61e6e81 61e7a88 61e7aaf 61e7ac2 61e6eaf 61e6eb4
61e6ed6 61e6ee9 61e6f18 61e6f4b 61e6f57 61e6f71 61e6f93 61e6f9a
61e7066 61e7099 61e70b2 61e70d1 61e7a47 61e7b57 61e70d6 61e70e5 61e70f6
61e7145 61e7157 61e7185 61e71c7 61e71e6 61e720e
61e16ba 61e1708 61e170f 61e1815 61e181f 61e1860 61e1867 61e18b6 61e18bd
61e1995 61e199f 61e19a7 61e19e8 61e19f5 61e1a34 61e1a39 61e1a41 61e1a46 61e1a50
61e1a70 61e1a74 61e1acb 61e1ae8 61e1aed 61e1af7 61e1afc 61e1b00 61e1b22
61e1b95 61e1bac 61e1bb3 61e1c0e 61e1c1a 61e1c2d 61e1c53 61e1c56 61e1c62 61e1c65 61e1c74 61e1c97 61e1ca3 61e1cb0 61e1cb3 61e1cd3 61e1cd6 61e1ce4
61e1cf1 61e1fb0 61e1fb4 61e1d0f 61e1d16 61e1ddc 61e1e77 61e1e7e
"""
for pc in sorted(events | setup | {int(a, 16) for a in selected.split()}):
    code, asm = ins[pc]
    print(f"{pc:x} {code.hex()} {asm}")


assert {pc for pc, (_, asm) in ins.items() if asm.split() == ["call", "61e16b0"]} == {
    0x61e6f74, 0x61e71ca
}


def next_events(start):
    todo, seen, hits = [start], set(), set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        if pc in events:
            hits.add(pc)
            continue
        code, asm = ins[pc]
        op, *args = asm.split()
        if op.startswith("j"):
            todo.append(int(args[0], 16))
        if op == "call" and pc not in setup:
            assert args[0] not in ("rax", "rcx", "r8", "QWORD"), hex(pc)
            if args[0] in ("63f0d70", "63f0de0"):  # canary failure or length throw
                continue
        if op != "jmp":
            assert op != "ret", hex(pc)
            todo.append(pc + len(code))
    return hits


def expect(start, name):
    hits = next_events(start)
    if hits != set(groups[name]):
        raise ValueError(f"{start:#x}: expected {name}, reached {sorted(map(hex, hits))}")


for start, name in ((0x61e6b70, "destination"), (0x61e16b0, "probe"),
                    (0x61e6cc5, "slot_test"), (0x61e6d4f, "register_test"),
                    (0x61e6dbf, "register_test")):
    expect(start, name)
    print("PASS", hex(start), "->", name)

for a, b in (("trim", "npos"),
             ("append", "clean"), ("clean", "create"), ("create", "created"),
             ("reclean", "result"), ("result", "return"), ("invalid", "return"),
             ("propagate", "return"), ("probe", "missing"), ("list", "listed"),
             ("file", "end"), ("dir", "done")):
    for pc in groups[a]:
        expect(pc + len(ins[pc][0]), b)
    print("PASS", a, "->", b)


def decision(pc, raw, equal, different):
    # JE/JNE rel8 or rel32. Derive both destinations from instruction bytes.
    width = 4 if raw[0] == 0x0f else 1
    opcode = raw[-width-1]
    assert opcode in ((0x84, 0x85) if width == 4 else (0x74, 0x75))
    fall = pc + len(raw)
    taken = fall + int.from_bytes(raw[-width:], "little", signed=True)
    eq, ne = (fall, taken) if opcode & 1 else (taken, fall)
    expect(eq, equal)
    expect(ne, different)


for pc, comparison, equal, different in (
    (0x61e6cce, "84c0", "invalid", "nonzero"), (0x61e6d58, "84c0", "invalid", "nonzero"),
    (0x61e6d60, "3c01", "trim", "propagate"), (0x61e6e0f, "4883f8ff", "invalid", "append"),
    (0x61e1824, "807c244001", "done", "list"), (0x61e1a3b, "84c0", "empty", "dir"),
    (0x61e1a53, "4839c5", "dir", "file"), (0x61e1cf6, "48396c2430", "dir", "file"),
    (0x61e1fb9, "48396c2430", "dir", "file"), (0x61e7159, "84c0", "disable", "reclean"),
):
    operand = bytes.fromhex(comparison)
    assert ins[pc - len(operand)][0] == operand
    raw, asm = ins[pc]
    decision(pc, raw, equal, different)
    print(f"PASS {pc:#x} {asm} EQ {equal} NE {different}")
    mutant = bytearray(raw)
    mutant[int(raw[0] == 0x0f)] ^= 1
    try:
        decision(pc, mutant, equal, different)
    except ValueError as error:
        print(f"REJECT {pc:#x} {raw.hex()} -> {mutant.hex()} {error}")
    else:
        raise AssertionError(f"accepted reversed branch at {pc:#x}")

# At the prefix length split, test both successors separately. The inline
# and allocated paths must each reach the same four-byte append.
assert ins[0x61e6e5d][0] == bytes.fromhex("4883fa0f")  # cmp rdx,15
branch = ins[0x61e6e61][0]
assert branch[:2] == b"\x0f\x87"  # unsigned above
for size in (15, 16):
    start = 0x61e6e61 + len(branch)
    if size > ins[0x61e6e5d][0][-1]:
        start += int.from_bytes(branch[2:], "little", signed=True)
    expect(start, "append")
    print(f"PASS prefix={size} via {start:#x} -> append")

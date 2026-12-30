"""Join the static arm-3 lookup, stake guard and actual resume instructions."""
import itertools
import re
import struct
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"resume-dispatch"))
import check as d
from check import x, o, rows, owner, sp, out

action, name, copy = out+0x100, out+0x200, out+0x300
bindings = {0x64e6a68: 0x446af70, 0x64e69b8: 0x421a8b0,
            0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
            0x64df9f8: "bcmp@", 0x64df508: "memcpy@"}
rel = o.run("readelf", "-rW", o.elf)
for slot, dest in bindings.items():
    line, = re.findall(f"^{slot:016x} .*", rel, re.M)
    print(line)
    if isinstance(dest, int):
        assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    else:
        assert "GLOB_DAT" in line and dest in line
for va in (0x2c4faf0, 0x446af70, 0x421a8b0, 0x43cd290):
    o.body(va)
table = 0x60a848
assert table+struct.unpack_from("<i", o.data, table+12)[0] == 0x2c48f3c


def oracle(m, case):
    state, pdi, user, tag, slack, length = struct.unpack("<BBB HBB", case[:7])
    coin = case[7:7+length]
    capacity = length+slack
    mem = m.memory
    freed, allocated = [], []
    present = bytearray([1]*24)

    def setup(cpu):
        r = cpu.regs
        r[x.R10] = action
        r[x.R14] = r[x.R15] = r[x.RBP] = x.POISON
        mem.write(sp+0x50, 8, owner)
        mem.write(action+1, 1, 0)
        mem.put_bytes(action+8, struct.pack("<QQQ", capacity, name, length))
        mem.put_bytes(name, coin)
        for i, names in enumerate([[b"MAIN", b":X", b"a:X"],
                                   [b"a:Y", b"a:X", b"a:X", b"a:X:Y", b"a:"+b"\xc3\xa9"*49]]):
            row = rows+0x510*i
            schema = out+0x400+0x500*i
            mem.write(row+0x50, 8, pdi if i else 0)
            mem.write(row+0x468, 1, state if i else 3)
            mem.write(row+0x4a0, 8, schema)
            mem.put_bytes(schema, struct.pack("<QQQ", 1, schema+24, 1)+b"a")
            mem.put_bytes(row, struct.pack("<QQQ", len(names), schema+32, len(names)))
            for j, key in enumerate(names):
                ptr = schema+256+j*128
                mem.put_bytes(ptr, key)
                mem.put_bytes(schema+32+j*32, struct.pack("<QQQ", len(key), ptr, len(key)))

        def remove(_):
            row, offset = divmod(r[x.RDI]-rows, 0x510)
            key = mem.read(r[x.RSI], 8)
            assert offset == 0x4c8 and row in (0, 1) and key//10000 < 2 and key%10000 < 6
            index = row*12+key//10000*6+key%10000
            r[x.RAX], present[index] = present[index], 0

        def equality(_):
            n = r[x.RDX]
            r[x.RAX] = int(mem.bytes_at(r[x.RDI], n) != mem.bytes_at(r[x.RSI], n))

        def alloc(_):
            allocated.append(r[x.RDI])
            r[x.RAX] = copy

        def duplicate(_):
            assert (r[x.RDI], r[x.RSI], r[x.RDX]) == (copy, name, length)
            mem.copy(copy, name, length)
            r[x.RAX] = copy

        def free(_):
            freed.append((r[x.RDI], r[x.RSI], r[x.RDX]))

        cpu.real = {0x2c4faf0, 0x446af70, 0x421a8b0, 0x43cd290, 0x2c4fa30, 0x2bee530}
        cpu.calls[0x243fb20] = remove
        for slot, dest in bindings.items():
            mem.statics[slot] = dest if isinstance(dest, int) else slot
        cpu.slots = {0x64df9f8: equality, 0x64df508: duplicate, 0x6355830: alloc, 0x635de30: free}

    raw = d.interpret(m, bytes([0, 0, state, 1])+bytes([user])*20+struct.pack("<H", tag)+bytes(110),
                      0x2c48f3c, setup)
    assert freed == ([(name, capacity, 0)] if capacity else [])
    error = raw[16:18] if raw[0] == 15 else bytes(2)
    missing = error == b"h\0"
    assert allocated == ([length] if missing and length else [])
    record = raw[:1]+error+raw[128:129]+present+bytes([missing])
    if missing:
        size, ptr, count = struct.unpack("<QQQ", raw[24:48])
        assert size == count == length and ptr == (copy if length else 1)
        if length:
            record += mem.bytes_at(ptr, count)
    return record.ljust(131, b"\0")


names = ["", "MAIN", ":X", "a:X", "a:Y", "a:X:Y", "a:", "b:X", "A:X", "X",
         "a:"+"é"*49, "a:"+"é"*49+"X", "a:"+"é"*50]
inputs = [struct.pack("<BBB HBB", state, pdi, user, tag, slack, len(key))+key.ljust(102, b"\0")
          for state, pdi, user, tag, slack, key in itertools.product(
              [0, 1, 2, 3], range(2), [0, 1], [0x1a2, 0x11a], [0, 7], map(str.encode, names))]
m = d.machine()
expected = [oracle(m, c) for c in inputs]
for pc, ins in sorted(m.cache.items()):
    print(hex(pc), m.read_code(pc, ins.size).hex(), ins.op)
from collections import Counter
print("outer and nested tags", Counter(r[:3].hex() for r in expected))
for i in (0, 3, 5, 7, 10, 11, 13*8+3, 13*16+3, 13*24+3):
    print(i, inputs[i][:7+inputs[i][6]].hex(), expected[i].hex())
for at, old, new in [(0x2c4fb08, 100, 99), (0x446afc8, 0x70, 0x71),
                     (0x421a8d5, 0x10, 0x11), (0x2c4a1a7, 16, 18)]:
    assert m.read_code(at, 1)[0] == old
    mutant = d.machine({at: new})
    i = next(i for i, c in enumerate(inputs) if oracle(mutant, c) != expected[i])
    print("rejected", hex(at), old, new, i)
extra = (o.src/"resume_dispatch.rs").read_text(encoding="utf-8")+(o.src/"resume_resolve.rs").read_text(encoding="utf-8")
cases = (here/"cases.rs").read_text(encoding="utf-8")
obj = d.build(o.root, extra, cases)
got = subprocess.run([o.root/"owned"], input=b"".join(inputs), capture_output=True, check=True).stdout
print("inputs", len(inputs), o.sha(b"".join(inputs)), "oracle", o.sha(b"".join(expected)), "Rust", o.sha(got))
assert got == b"".join(expected)

# Preserve the different ABI and extent, without aligning the two bodies.
import json
row, = [s.split() for s in o.run("objdump", "-h", obj).splitlines()
        if ".text." in s and "resolve_asset" in s]
label, size, start = row[1], int(row[2], 16), int(row[5], 16)
raw = obj.read_bytes()[start:start+size]
target, _ = o.body(0x2c4faf0)
block = o.run("objdump", "-r", obj).split("RELOCATION RECORDS FOR ["+label+"]:")[1].split("\n\n")[0]
result = dict(address="0x2c4faf0", target_sha256=o.sha(o.data), target_size=len(target),
              target_body_sha256=o.sha(target), size=size, label=label,
              source_sha256=o.sha((o.root/"hip3_check.rs").read_bytes()),
              raw_sha256=o.sha(raw), raw_equal=raw == target, placement=None,
              dependencies=[s.split() for s in block.splitlines()[2:]])
print("resolver", size, len(target), o.sha(raw))
(o.root/"compiler.hex").write_text(raw.hex()+"\n", encoding="utf-8")
(o.root/"body.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
assert size != len(target)

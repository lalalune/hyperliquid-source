"""Follow #115 arm three through index carry, arithmetic and refusal edges."""
import runpy
import struct
import subprocess
from pathlib import Path

here = Path(__file__).resolve().parent
build = runpy.run_path(str(here.parent/"resume-owner/check.py"))
ctx = build["ctx"]
o, d, x = ctx["o"], ctx["d"], ctx["x"]
owner, rows, out, sp = d.owner, d.rows, d.out, d.sp
action, name, copy = ctx["action"], ctx["name"], ctx["copy"]
meta = out+0x1000
for slot, fn in [(0x64df520, 0x1681da0), (0x64df870, 0x1681dc0), (0x6483fb0, 0x448f4e)]:
    line, = [s for s in ctx["rel"].splitlines() if s.startswith(f"{slot:016x} ")]
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{fn:x}"]
    print(line)
o.body(0x2bee530)
location = o.data[0x6483fb0-0x2000:0x6483fc8-0x2000]
assert struct.unpack("<QQII", location) == (0, 19, 32, 14)
assert o.data[0x448f4e:0x448f4e+19] == b"l1/src/asset/pdi.rs"
print("l1/src/asset/pdi.rs:32:14", location.hex())
for va in (0x1681da0, 0x1681dc0):
    body, _ = o.body(va)
    print(hex(va), body.hex())


def trace(m, case):
    pdi, count, hit, state, guard = case
    mem = m.memory
    mem.reset()
    r = m.regs = [x.POISON]*16
    r[x.RSP], r[x.R10] = sp, action
    mem.write(sp+0x20, 8, out)
    mem.write(sp+0x50, 8, owner)
    mem.put_bytes(sp+0x2bc, bytes([guard])*20)
    mem.write(action+1, 1, 0)
    mem.put_bytes(action+8, struct.pack("<QQQ", 1, name, 1))
    mem.put_bytes(name, b"X")
    mem.write(owner+0x7c8, 8, rows)
    mem.write(owner+0x7d0, 8, 2)
    mem.write(rows+0x378, 8, 1 << 63)
    mem.write(rows+0x468, 1, 3)
    mem.write(rows+0x510+0x378, 8, 0)
    mem.write(rows+0x510+0x468, 1, state)
    mem.write(rows+0x50, 8, pdi)
    mem.put_bytes(rows, struct.pack("<QQQ", count, meta, count))
    mem.put_bytes(meta, struct.pack("<QQQQ", 0, 1, 0, 0)*count)
    if hit < count:
        mem.put_bytes(meta+32*hit, struct.pack("<QQQQ", 1, name+8, 1, 0))
        mem.put_bytes(name+8, b"X")
    called = 0
    present = [1, 1]
    asset = None

    def stake(_):
        nonlocal called
        assert not called and guard and r[x.RCX] == 4
        called = 1
        mem.put_bytes(r[x.RDI], struct.pack("<H", 0x11a if guard == 1 else 0x1a2)+bytes(110))

    def remove(_):
        i, offset = divmod(r[x.RDI]-rows, 0x510)
        assert offset == 0x4c8 and mem.read(r[x.RSI], 8) == asset
        assert i in (0, 1) and asset == [9999, 10000][i]
        r[x.RAX], present[i] = present[i], 0

    def equal(_):
        assert r[x.RDX] == 1 and mem.read(r[x.RDI], 1) == mem.read(r[x.RSI], 1)
        r[x.RAX] = 0

    def alloc(_):
        assert r[x.RDI] == 1
        r[x.RAX] = copy

    def clone(_):
        mem.copy(copy, name, 1)
        r[x.RAX] = copy

    m.calls = {0x2c59480: stake, 0x243fb20: remove, 0x44e0810: lambda _: None}
    m.real = {0x2c4faf0, 0x446af70, 0x421a8b0, 0x43cd290, 0x2c4fa30, 0x2bee530}
    for slot, dest in [(0x64df520, 0x1681da0), (0x64df870, 0x1681dc0)]:
        mem.statics[slot] = dest
        m.real.add(dest)
    for slot, dest in ctx["bindings"].items():
        mem.statics[slot] = dest if isinstance(dest, int) else slot
    m.slots = {0x64df9f8: equal, 0x64df508: clone, 0x6355830: alloc, 0x635de30: lambda _: None}
    pc = 0x2c48f3c
    for _ in range(150000):
        if pc == 0x2c48f73 and mem.read(sp+0xf0, 2) == 0x1a2:
            asset = mem.read(sp+0xf8, 8)
        if pc in (0x2c4aaf4, 0x2c4c3fe):
            tag = mem.read(out, 1)
            outcome = f"{tag}-{mem.read(out+16, 2) if tag == 15 else 0}"
            break
        if pc in (0x1681db3, 0x1681dd3):
            assert r[x.RDX] == 0x6483fb0
            ptr = r[x.RDI]
            message = o.data[ptr:ptr+(r[x.RSI] >> 1)]
            outcome = {b"attempt to add with overflow": "add",
                       b"attempt to multiply with overflow": "mul"}[message]
            print("panic", hex(pc), hex(ptr), r[x.RSI], message)
            break
        if pc == 0x2bee641:
            assert mem.read(r[x.RDX], 2) == 0x156
            outcome = "row"
            break
        if pc not in m.cache:
            m.cache[pc] = x.decode(m.read_code, pc)
        pc = m.step(m.cache[pc])
    else:
        raise AssertionError("step limit")
    return f"{outcome} {called} {present[0]} {present[1]}", asset


limit = (2**64-1)//10000
cases = [(p, n, i, 0, guard) for p, n, i in [
    (limit+1, 0, 0), (limit+1, 1, 0), (limit, 1617, 1615),
    (limit, 1617, 1616), (limit, 1616, 1616), (2, 1, 0)]
    for guard in range(3)]
cases += [(0, 10001, i, state, guard) for i in [9999, 10000]
          for state in [0, 1] for guard in [0, 1, 2]]
m = d.machine()
expected = []
for case in cases:
    record, asset = trace(m, case)
    print("target", case, asset, record)
    expected.append(record)
for pc, ins in sorted(m.cache.items()):
    if 0x421a8b0 <= pc < 0x421a9cc or 0x2bee530 <= pc < 0x2bee664:
        print(hex(pc), m.read_code(pc, ins.size).hex(), ins.op)
for at, old, new, i in [(0x421a8d5, 0x10, 0x11, 6), (0x421a910, 0x82, 0x86, 6),
                        (0x2bee556, 11, 10, 24)]:
    assert m.read_code(at, 1)[0] == old and old != new
    got, _ = trace(d.machine({at: new}), cases[i])
    assert got != expected[i]
    print("rejected", hex(at), old, new, i, got)
root = o.root
src = build["src"]
src.write_text(src.read_text(encoding="utf-8").split("fn main()")[0]+(here/"cases.rs").read_text(encoding="utf-8"), encoding="utf-8")
print("joined", o.sha(src.read_bytes()))
o.run(*build["args"], "-o", root/"index")
inputs = "".join(" ".join(map(str, c))+"\n" for c in cases).encode()
got = subprocess.run([root/"index"], input=inputs, capture_output=True, check=True).stdout
print("Rust", got.decode())
assert got.decode().splitlines() == expected
print(len(cases), o.sha(inputs), o.sha(got))

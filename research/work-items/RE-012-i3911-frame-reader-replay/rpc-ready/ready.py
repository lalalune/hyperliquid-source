"""RPC second-poll readiness, adapted from sibling rpc-wheel-lifetime."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / "wheel-insert"))
from insert import x, v, image, setup, BASE, STRIDE, ADD, INSTALL, MAX, record
from poll import CLONE, DROP, XADD, WRAP, POLL, INIT, TICK, REGISTER

EDGES = set()
TABLE = v.HANDLE + 0x5000
SIB = TABLE + 256
CANCEL, REMOVE = 0x5ceafd0, 0x5ce29a0


def case(body, tag, occupied, now, end, patch=None):
    run = v.Run(image, "rpc", dict(time_header=True, desc="poll", limit=9), patch)
    m = run.m
    read, write = m.memory.read, m.memory.write
    driver = v.HANDLE + (0x160 if tag else 0x240)
    tick = 20005 if body else 40002
    signals = setup(m, driver, now, 1)
    write(driver+136, 8, 1000)
    write(driver+144, 4, 1)
    write(v.CX, 8, TABLE+32)
    write(TABLE+32, 8, TABLE)
    write(TABLE, 8, CLONE)
    write(TABLE+24, 8, DROP)
    if occupied:
        write(SIB+24, 8, MAX)
        m.run(INSTALL, {x.RDI: driver+80, x.RSI: driver, x.RDX: tick, x.RCX: SIB})
    initial = m.memory.bytes_at(BASE, 6*STRIDE)
    sibling = m.memory.bytes_at(SIB, 64)
    events = []
    old_step = m.step
    assert m.read_code(XADD, 5).hex() == "f0490fc107"
    m.cache[XADD] = x.Insn(XADD, 5, "xadd")
    link = v.FUT + (384 if body else 360) + 16
    names = {INSTALL: "install", ADD: "add", CANCEL: "cancel", REMOVE: "remove"}

    def step(row):
        if row.va in (0x5a52490, 0x5a462f0, 0x5a47120, *names, WRAP, POLL, INIT, TICK, REGISTER) and step.prev:
            EDGES.add((step.prev.va, m.read_code(step.prev.va, step.prev.size).hex(), row.va))
        step.prev = row
        if row.va == XADD:
            ptr = m.regs[x.R15]
            old = read(ptr, 8)
            write(ptr, 8, m.add_sub(old, m.regs[x.RAX], 0, 8, False))
            m.regs[x.RAX] = old
            return row.next
        if row.va in names:
            events.append(names[row.va])
        if row.va == 0x5ceae3e:
            assert row.target == INSTALL and m.regs[x.RCX] == link
        return old_step(row)

    def clone(cpu):
        cpu.keep_rdx = True
        cpu.regs[x.RAX], cpu.regs[x.RDX] = TABLE, cpu.regs[x.RDI]

    def handle(cpu):
        run.handle(cpu)
        cpu.regs[x.RAX] = tag

    def release(cpu):
        events.append(f"d{cpu.regs[x.RDI]}")
        events.append(int(read(link+24, 8) == MAX))
        assert read(link,16) == 0 and read(driver+80,1) == 1

    step.prev = None
    m.step = step
    m.slots.update({CLONE: clone, DROP: release,
                    0x5cf2b50: handle})
    m.real |= {WRAP, POLL, INIT, TICK, REGISTER, CANCEL, REMOVE}
    wire = bytes.fromhex(v.frame(9, 0, b"abcdefghi"))
    split = 6 if body else 1
    write(TABLE+40, 8, 11)
    result = run.poll([("d", wire[:split]), ("p", None)], False)
    assert result["status"] == "P"
    assert read(link+24, 8) == read(link+16, 8) == tick
    assert read(link+8, 8) == (SIB if occupied else 0)
    if occupied:
        assert read(SIB, 8) == link
    slots = [(i, read(BASE+i*STRIDE+1032, 8)) for i in range(6)]
    (level, mask), = [s for s in slots if s[1]]
    head = BASE + level*STRIDE + 16*(mask.bit_length()-1)
    assert read(head, 8) == link and read(head+8, 8) == (SIB if occupied else link)
    events.append(f"p{read(link+40, 8)}/{level}/{mask}")
    write(TABLE+40, 8, 22)
    second = run.poll([("d", wire[split:])] if end == "ok" else [(end, None)], False)
    assert second["status"] == "R" and second["state"] == 1
    assert not signals and read(driver+80, 1) == 0
    assert m.memory.bytes_at(SIB, 64) == sibling
    events.append(int(m.memory.bytes_at(BASE, 6*STRIDE) == initial))
    result = second["result"]
    assert result[0] == "ok" or result[:2] == ("err", "io")
    events.extend(["+".join(map(str, second["reads"])), second["requested"],
                   result[1] if result[0] == "ok" else result[2], len(run.allocs), len(run.frees)])
    return events


if __name__ == "__main__":
    for addr in (v.READERS["rpc"]["entry"], 0x5a462f0, 0x5a47120, 0x5a52490, WRAP, POLL, INIT, TICK, REGISTER, INSTALL, ADD, CANCEL, REMOVE):
        record(addr)
    for line in sys.stdin:
        *fields, end = line.split()
        args = [*map(int,fields), end]
        print(*args, *case(*args))
    rel = image.relative()
    assert len(EDGES) == 14
    print("edges", len(EDGES))
    for src, raw, dst in sorted(EDGES):
        print("edge", hex(src), raw, hex(dst))
        code = bytes.fromhex(raw)
        addr = src + len(code) + int.from_bytes(code[-4:], "little", signed=True)
        if code[0] == 255:
            assert rel[addr] == dst
            print("relative", hex(addr), hex(dst))
        else:
            assert code[0] in (232, 233) and addr == dst
    for site, old, new, occupied in [(0x5ce2a32, 0x31, 9, 0), (0x5ceb0c4, 255, 254, 1)]:
        assert image.blob[image.offset(site)] == old
        args = (1, 1, occupied, 0, "ok")
        changed = case(*args, {site: new})
        assert changed != case(*args)
        print("control", hex(site), old, new, *changed)

"""RPC pending polls and drop, adapting the sibling poll-install fixture."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "wheel-insert"))
from insert import x, v, image, setup, BASE, STRIDE, ADD, INSTALL, MAX, record
from poll import CLONE, DROP, XADD, WRAP, POLL, INIT, TICK, REGISTER

EDGES = set()
TABLE = v.HANDLE + 0x5000
WAKE = 0xede00030
FIRE, POP, NEXT = 0x5ceaa20, 0x5cf6510, 0x5cf6390
CANCEL, REMOVE = 0x5ceafd0, 0x5ce29a0


def case(body, tag, now, delta, patch=None):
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
    write(TABLE+8, 8, WAKE)
    initial = m.memory.bytes_at(BASE, 6*STRIDE)
    events = []
    old_step = m.step
    assert m.read_code(XADD, 5).hex() == "f0490fc107"
    m.cache[XADD] = x.Insn(XADD, 5, "xadd")
    link = v.FUT + (384 if body else 360) + 16
    names = {INSTALL: "install", ADD: "add", CANCEL: "cancel", REMOVE: "remove"}

    def step(row):
        if row.va in (POP, NEXT, 0x5ce2a80, *names, WRAP, POLL, INIT, TICK, REGISTER) and step.prev:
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
        events.append(f"c{cpu.regs[x.RDI]}")
        cpu.keep_rdx = True
        cpu.regs[x.RAX], cpu.regs[x.RDX] = TABLE, cpu.regs[x.RDI]

    def handle(cpu):
        run.handle(cpu)
        cpu.regs[x.RAX] = tag

    def wake(cpu):
        events.append(f"w{cpu.regs[x.RDI]}/{read(driver+80,1)}/{read(driver+120,8)}")

    m.real |= {POP, NEXT, 0x5ce2a80}
    m.slots[WAKE] = wake
    step.prev = None
    m.step = step
    m.slots.update({CLONE: clone, DROP: lambda cpu: events.append(f"d{cpu.regs[x.RDI]}"),
                    0x5cf2b50: handle})
    m.real |= {WRAP, POLL, INIT, TICK, REGISTER, CANCEL, REMOVE}
    data = bytes.fromhex(v.frame(9, 1)) + b'a' if body else b'\0'
    for n in (11, 22):
        write(TABLE+40, 8, n)
        result = run.poll(([("d", data)] if n == 11 else []) + [("p", None)], False)
        assert result["status"] == "P"
        assert read(link+24, 8) == read(link+16, 8) == tick
        events.append(f"p{read(link+40,8)}")
    step.prev = None
    m.run(FIRE, {x.RDI:driver+80, x.RSI:tick+delta})
    events.extend([read(driver+96,8),read(driver+120,8),int(read(link+24,8)==MAX)])
    write(TABLE+40,8,33)
    result = run.poll([("p", None)], False)
    events.extend([result["status"], result["state"]])
    if result["result"]:
        name = "tcp_read_exact" if body else "tcp_bytes"
        assert result["result"] == ("err", "message", f"lu::timeout {name}: deadline has elapsed", "")
        events.append(name)
    else:
        assert read(link+40, 8) == 33
        m.run(0x5a462f0 if body else 0x5a47120, {x.RDI: v.FUT + (0x88 if body else 0x50)})
    assert not signals and not read(driver+80, 1)
    assert read(link+24, 8) == MAX and read(link, 16) == 0
    events.append(int(m.memory.bytes_at(BASE, 6*STRIDE) == initial))
    return events


if __name__ == "__main__":
    for addr in (FIRE, POP, NEXT, 0x5ce2a80, v.READERS["rpc"]["entry"], 0x5a462f0,
                 0x5a47120, WRAP, POLL, INIT, TICK, REGISTER, INSTALL, ADD, CANCEL, REMOVE):
        record(addr)
    for line in sys.stdin:
        args = list(map(int, line.split()))
        print(*args, *case(*args))
    rel = image.relative()
    print("edges",len(EDGES))
    for src, raw, dst in sorted(EDGES):
        print("edge", hex(src), raw, hex(dst))
        code = bytes.fromhex(raw)
        addr = src + len(code) + int.from_bytes(code[-4:], "little", signed=True)
        if code[0] == 255:
            assert rel[addr] == dst
            print("relative", hex(addr), hex(dst))
        else:
            assert code[0] in (232, 233) and addr == dst
    for site, old, new in [(0x5cf6598, 0x87, 0x83), (0x5ceac18, 8, 24)]:
        assert image.blob[image.offset(site)] == old
        args = (1, 1, 20004, 0)
        changed = case(*args, {site: new})
        assert changed != case(*args)
        print("control", hex(site), old, new, *changed)

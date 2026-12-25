"""Elapsed body registration. Adapted from rpc-handoff."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / "wheel-insert"))
from insert import x, v, image, setup, BASE, STRIDE, ADD, INSTALL, MAX, record
from poll import CLONE, DROP, XADD, WRAP, POLL, INIT, TICK, REGISTER

EDGES = set()
TABLE = v.HANDLE + 0x5000
SIB = TABLE + 256
CANCEL, REMOVE = 0x5ceafd0, 0x5ce29a0


def case(tag, occupied, now, delay, progress, patch=None):
    run = v.Run(image, "rpc", dict(time_header=True, desc="poll", limit=9), patch)
    m = run.m
    read, write = m.memory.read, m.memory.write
    driver = v.HANDLE + (0x160 if tag else 0x240)
    tick = 40002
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
    link = v.FUT + 376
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
            events.append(f"i{m.regs[x.RCX]-v.FUT}@{m.regs[x.RDX]}")
            events.append(int(m.memory.bytes_at(BASE, 6*STRIDE) == initial))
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
        events.extend([read(link,16),read(driver+80,1),hex(step.prev.va)])

    step.prev = None
    m.step = step
    m.slots.update({CLONE: clone, DROP: release,
                    0x5cf2b50: handle})
    m.real |= {WRAP, POLL, INIT, TICK, REGISTER, CANCEL, REMOVE}
    wire = bytes.fromhex(v.frame(9, 0, b"abcdefghi"))

    def poll(waker, script):
        write(TABLE+40, 8, waker)
        result = run.poll(script, False)
        assert not signals and read(driver+80, 1) == 0
        events.extend([result["status"]+str(result["state"]),
                       "+".join(map(str, result["reads"])), result["requested"]])
        return result["result"]

    def pending():
        assert read(link+24, 8) == read(link+16, 8)
        slots = []
        for level in range(6):
            start = BASE + level*STRIDE
            mask = read(start+1032, 8)
            for bit in range(64):
                ptr = start + bit*16
                first, last = read(ptr, 8), read(ptr+8, 8)
                assert bool(mask & (1 << bit)) == bool(first)
                if first == link:
                    slots.append(level*64 + bit)
                    assert read(link, 8) == 0
                    nxt = read(link+8, 8)
                    assert last == (nxt or link)
                    if nxt:
                        assert occupied and nxt == SIB and read(SIB, 8) == link
                else:
                    assert first == last
                    assert not first or (occupied and first == SIB and not read(SIB, 8))
        slot, = slots
        events.append(f"p{read(link+40,8)}@{read(link+24,8)}/{slot}/{int(bool(read(link+8,8)))}")

    assert poll(11, [("d", wire[:1]), ("p", None)]) is None
    pending()
    run.clock += delay * 1_000_000
    # The cancellation callback still sees the header during the second poll.
    # Switch the expected link only when body registration starts.
    old_hook = m.step

    def handoff(row):
        nonlocal link
        if row.va == 0x5ceae3e:
            link = v.FUT + 400
        return old_hook(row)

    m.step = handoff
    result = poll(22, [("d", wire[1:5+progress]), ("p", None)])
    if result:
        assert m.memory.bytes_at(SIB, 64) == sibling
        assert result == ("err", "message", "lu::timeout tcp_read_exact: deadline has elapsed", "")
        assert run.frees == [9] and read(link+24,8) == MAX
        return events + ["timeout", "free9", int(m.memory.bytes_at(BASE,6*STRIDE)==initial)]
    pending()
    result = poll(33, [("d", wire[5+progress:])])
    assert result[0] == "ok"
    assert m.memory.bytes_at(SIB, 64) == sibling
    events.extend([result[1], int(m.memory.bytes_at(BASE, 6*STRIDE) == initial)])
    return events
if __name__ == "__main__":
    for addr in (v.READERS["rpc"]["entry"], 0x5a462f0, 0x5a47120, 0x5a52490, WRAP, POLL, INIT, TICK, REGISTER, INSTALL, ADD, CANCEL, REMOVE):
        record(addr)
    for line in sys.stdin:
        args = list(map(int, line.split()))
        print(*args, *case(*args))
    rel = image.relative()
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
    assert len(EDGES) == 14
    for site, old, new, now in [(0x5cf68a0, 0x86, 0x82, 20005),
                                (0x5ceb0c4, 255, 254, 20004)]:
        assert image.blob[image.offset(site)] == old
        args = (1, 1, now, 0, 8)
        changed = case(*args, {site: new})
        assert changed != case(*args)
        print("control", hex(site), old, new, now, *changed)

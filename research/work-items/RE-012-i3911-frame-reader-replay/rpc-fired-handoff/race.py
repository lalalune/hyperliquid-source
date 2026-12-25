"""Header completion after driver service. Adapted from rpc-fired-io."""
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


def case(codec, tag, progress, delta, delay, body, patch=None):
    run = v.Run(image, "rpc", dict(time_header=True, desc="poll", limit=9), patch)
    m = run.m
    read, write = m.memory.read, m.memory.write
    driver = v.HANDLE + (0x160 if tag else 0x240)

    tick = 40002
    now = 0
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
    link = v.FUT + 376
    names = {INSTALL: "install", ADD: "add", CANCEL: "cancel", REMOVE: "remove"}

    def step(row):
        nonlocal link
        if row.va == 0x5ab4b32:
            assert read(link+24,8) == MAX and read(link,16) == 0
            events.append("detached")
        if row.va == 0x5ab5421:
            link = v.FUT + 400
            assert m.memory.bytes_at(BASE, 6*STRIDE) == initial
            events.append("body")
        if row.va == 0x477f8c0:
            events.append("decode")
        if row.va in (0x5ab3a50, 0x5a52490, 0x477f8c0, POP, NEXT, 0x5ce2a80, *names, WRAP, POLL, INIT, TICK, REGISTER) and step.prev:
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
            events.append(m.regs[x.RDX])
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
    payload = v.lz4_block(b"test") if codec else b"abcdefghi"
    assert len(payload) == 9
    data = bytes.fromhex(v.frame(9, codec, payload))
    for n in (11, 22):
        write(TABLE+40, 8, n)
        result = run.poll(([("d", data[:progress])] if n == 11 else []) + [("p", None)], False)
        assert result["status"] == "P"
        assert read(link+24, 8) == read(link+16, 8) == tick
        events.append(f"p{read(link+40,8)}")
    step.prev = None
    m.run(FIRE, {x.RDI:driver+80, x.RSI:tick+delta})
    events.extend([read(driver+96,8),read(driver+120,8),int(read(link+24,8)==MAX)])
    write(TABLE+40,8,33)
    run.clock += delay * 1_000_000
    script = [("d", data[progress:5+body])]
    if body < 9:
        script.append(("p", None))
    result = run.poll(script, False)
    events.extend([result["status"], result["state"], *result["reads"],
                   result["requested"], *run.allocs, "free", *run.frees])
    outcome = result["result"]
    if outcome is None:
        assert read(link+40,8) == 33
        m.run(0x5a462f0, {x.RDI:v.FUT+0x88})
    elif outcome[0] == "ok":
        events.append(outcome[1])
    else:
        assert outcome == ("err","message","lu::timeout tcp_read_exact: deadline has elapsed","")
        events.append("timeout")
    events.append(len(signals))
    assert not read(driver+80, 1)
    assert signals in ([], [1])
    if body < 9:
        assert read(link+24, 8) == MAX and read(link, 16) == 0
    events.append(int(m.memory.bytes_at(BASE, 6*STRIDE) == initial))
    return events


if __name__ == "__main__":
    for addr in (0x5ab3a50, 0x5a52490, 0x477f8c0, FIRE, POP, NEXT, 0x5ce2a80, v.READERS["rpc"]["entry"], 0x5a462f0,
                 0x5a47120, WRAP, POLL, INIT, TICK, REGISTER, INSTALL, ADD, CANCEL, REMOVE):
        record(addr)
    for line in sys.stdin:
        args = tuple(map(int, line.split()))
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
        args = (1, 1, 3, 0, 19997, 8)
        changed = case(*args, {site: new})
        assert changed != case(*args)
        print("control", hex(site), old, new, *changed)

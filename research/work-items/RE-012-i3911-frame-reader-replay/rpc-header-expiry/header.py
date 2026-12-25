"""First-poll header readiness at expiry, using rpc-overdue fixtures."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / "wheel-insert"))
from insert import x, v, image, setup, BASE, STRIDE, ADD, INSTALL, MAX, record
from poll import CLONE, DROP, XADD, WRAP, POLL, INIT, TICK, REGISTER

EDGES = set()
TABLE = v.HANDLE + 0x5000
SIB = TABLE + 256
CANCEL, REMOVE = 0x5ceafd0, 0x5ce29a0


def case(tag, timed, now, progress, end, patch=None):
    run = v.Run(image, "rpc", dict(time_header=bool(timed), desc="poll", limit=9), patch)
    m = run.m
    read, write = m.memory.read, m.memory.write
    driver = v.HANDLE + (0x160 if tag else 0x240)
    signals = setup(m, driver, now, 1)
    write(driver+136, 8, 1000)
    write(driver+144, 4, 1)
    write(v.CX, 8, TABLE+32)
    write(TABLE+32, 8, TABLE)
    write(TABLE, 8, CLONE)
    write(TABLE+24, 8, DROP)
    initial = m.memory.bytes_at(BASE, 6*STRIDE)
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

    write(TABLE+40, 8, 11)
    script = [("d", wire[:progress])] if progress else []
    result = run.poll(script + [(end, None)], False)
    assert not signals and read(driver+80, 1) == 0
    outcome = {None: "pending",
               ("err", "message", "lu::timeout tcp_bytes: deadline has elapsed", ""): "timeout",
               ("err", "io", "kind37", "early eof"): "eof",
               ("err", "io", "scripted", ""): "socket"}[result["result"]]
    events.extend([result["status"]+str(result["state"]),
                   "+".join(map(str, result["reads"])), result["requested"],
                   outcome, len(run.allocs), len(run.frees),
                   int(initial == m.memory.bytes_at(BASE, 6*STRIDE))])
    return events


if __name__ == "__main__":
    for addr in (v.READERS["rpc"]["entry"], 0x5a47120, 0x5a52490, WRAP, POLL, INIT, TICK, REGISTER, INSTALL, ADD, CANCEL):
        record(addr)
    for line in sys.stdin:
        *nums, end = line.split()
        print(*nums, end, *case(*map(int, nums), end))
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
    assert len(EDGES) == 10
    for site in (0x5ab43f6, 0x5cf68a0):
        old = image.blob[image.offset(site)]
        assert old == (0x84 if site == 0x5ab43f6 else 0x86)
        new = 0x85 if old == 0x84 else 0x82
        args = (1, 1, 40002, 4, "p")
        changed = case(*args, {site: new})
        assert changed != case(*args)
        print("control", hex(site), old, new, *changed)

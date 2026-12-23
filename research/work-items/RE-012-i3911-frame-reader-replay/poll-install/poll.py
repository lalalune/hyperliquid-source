import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "install-tick"))
from trace import x, v, image, TICK, INSTALL, record

WRAP, POLL, INIT, REGISTER = 0x5ce94c0, 0x5cf2d30, 0x5cf1d70, 0x5ce91b0
TABLE = v.HANDLE + 0x3000
CLONE, DROP = 0xede00010, 0xede00020
XADD = 0x5cf2dde
MAX = (1 << 64) - 1


def case(reader, body, tag, constrained, patch=None):
    run = v.Run(image, reader, dict(time_header=True, desc="poll", limit=9), patch)
    m = run.m
    read, write = m.memory.read, m.memory.write
    driver = v.HANDLE + (0x160 if tag else 0x240)
    write(driver + 136, 8, 1000)
    write(driver + 144, 4, 1)
    write(v.CX, 8, TABLE + 32)
    write(TABLE + 32, 8, TABLE)
    write(TABLE, 8, CLONE)
    write(TABLE + 24, 8, DROP)
    write(v.TLS + 68, 1, constrained)
    events = []
    entries = []
    old_step = m.step
    assert m.read_code(XADD, 5).hex() == "f0490fc107"
    m.cache[XADD] = x.Insn(XADD, 5, "xadd")

    def step(row):
        if row.va == XADD:
            ptr = m.regs[x.R15]
            old = read(ptr, 8)
            write(ptr, 8, m.add_sub(old, m.regs[x.RAX], 0, 8, False))
            m.regs[x.RAX] = old
            events.append(("retain", old))
            return row.next
        if row.va == 0x5ceae3e:
            assert row.target == INSTALL
            lock, selected, tick, links = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX))
            assert (lock, selected) == (driver + 80, driver)
            entry = links - 16
            entries.append(entry)
            assert read(entry + 80, 8) == (1020 if body else 1040)
            assert read(entry + 88, 4) == (5000000 if body else 2000000)
            assert [read(entry + i, 8) for i in (0,8,16,24,32,40,48,64)] == [
                tag, v.HANDLE, 0, 0, 0, MAX, 0, 0]
            assert read(entry + 72, 1) == 0
            events.append(("insert", entry-v.FUT, tick))
            write(entry + 40, 8, tick)
            write(entry + 32, 8, MAX)
            write(driver + 104, 8, links)
            write(driver + 112, 8, links)
            return m.pop()
        return old_step(row)

    def clone(cpu):
        events.append(("clone", cpu.regs[x.RDI], read(entries[0]+64, 8)))
        cpu.keep_rdx = True
        cpu.regs[x.RAX], cpu.regs[x.RDX] = TABLE, cpu.regs[x.RDI]

    def handle(cpu):
        run.handle(cpu)
        cpu.regs[x.RAX] = tag

    m.step = step
    m.slots.update({CLONE: clone, DROP: lambda cpu: events.append(
        ("drop", cpu.regs[x.RDI], read(entries[0]+64, 8))), 0x5cf2b50: handle})
    m.real |= {WRAP, POLL, INIT, TICK, REGISTER}
    data = bytes.fromhex(v.frame(9, 1)) + b'a' if body else b'\0'
    for n in (11, 22, 33):
        write(TABLE + 40, 8, n)
        result = run.poll(([("d", data)] if n == 11 else []) + [("p", None)], False)
        assert result["status"] == "P"
        events.append(("pending", read(v.TLS+68, 2), read(entries[0]+56, 8),
                       read(entries[0]+64, 8), read(v.HANDLE, 8)))
    if reader == "rpc":
        m.real |= {0x5ceafd0}
        m.run(0x5a462f0 if body else 0x5a47120, {x.RDI: v.FUT + (0x88 if body else 0x50)})
        events.append(("cancel", read(v.HANDLE, 8), read(entries[0]+40, 8),
                       read(driver+104, 8), read(driver+112, 8)))
    return events


if __name__ == "__main__":
    for addr in (WRAP, POLL, INIT, TICK, REGISTER):
        record(addr)
    for slot, target in [(0x64e1358, WRAP), (0x64e0858, POLL), (0x64e0518, REGISTER)]:
        assert image.relative()[slot] == target
        print("slot", hex(slot), hex(target))
    for reader in ("rpc", "listener"):
        for body in (0, 1):
            for tag in (0, 1):
                for constrained in (0, 1):
                    args = reader, body, tag, constrained
                    for event in case(*args):
                        print(*args, *event)
    args = ("rpc", 1, 1, 1)
    clean = case(*args)
    for site, old, new in [(0x5cf2dda, 1, 2), (0x5ce91ec, 8, 16), (0x5ce9206, 0x74, 0xeb)]:
        assert image.blob[image.offset(site)] == old
        changed = case(*args, {site: new})
        assert changed != clean
        print("control", hex(site), old, new, changed)

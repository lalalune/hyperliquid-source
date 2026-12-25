import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "poll-install"))
from poll import x, v, image, record, INSTALL, MAX

ADD, SIGNAL = 0x5cf6880, 0x5ce09a0
BASE = x.HEAP_BASE + 0x4000
STRIDE = 1040


def setup(m, driver, now, hint):
    write = m.memory.write
    write(driver + 88, 8, BASE)
    write(driver + 96, 8, now)
    write(driver + 120, 8, hint)
    for i in range(6):
        write(BASE + STRIDE*i + 1024, 8, i)
    signals = []

    def notify(cpu):
        assert cpu.regs[x.RDI] == driver
        signals.append(cpu.memory.read(driver + 80, 1))

    m.calls[SIGNAL] = notify
    m.real |= {ADD, INSTALL}
    return signals


def snapshot(m, driver, link):
    read = m.memory.read
    assert read(driver + 80, 1) == 0
    assert read(driver + 104, 16) == read(link, 16) == 0
    data = m.memory.bytes_at(BASE, STRIDE*6)
    slots = []
    for i in range(6):
        start = STRIDE*i
        assert read(BASE + start + 1024, 8) == i
        for j in range(64):
            off = start + j*16
            if any(data[off:off+16]):
                assert read(BASE+off, 8) == read(BASE+off+8, 8) == link
                slots.append(i*64+j)
    return (*[read(link+i, 8) for i in (16, 24, 48)], read(link+56, 1),
            slots[0] if len(slots) == 1 else -len(slots)-1,
            *[read(BASE + STRIDE*i + 1032, 8) for i in range(6)])


def replay(now, tick, hint, patch=None):
    m = v.Machine(image, patch)
    driver, link = v.HANDLE + 352, v.FUT + 16
    signals = setup(m, driver, now, hint)
    m.memory.write(link+24, 8, MAX)
    m.memory.write(link+56, 1, 7)
    m.run(INSTALL, {x.RDI: driver+80, x.RSI: driver, x.RDX: tick, x.RCX: link})
    assert signals in ([], [1])
    return (*snapshot(m, driver, link), len(signals))


if __name__ == "__main__":
    for addr in (INSTALL, ADD, SIGNAL):
        record(addr)
    for pc, dst in [(0x5ceae3e, INSTALL), (0x5cea8d0, ADD), (0x5cea97d, SIGNAL)]:
        assert x.decode(v.Machine(image).read_code, pc).target == dst
        print("edge", hex(pc), hex(dst))
    for line in sys.stdin:
        args = tuple(map(int, line.split()))
        print(*args, *replay(*args))
    for addr, old, new, args in [
            (0x5cf68a6, 0x31, 0x09, (4096, 4097, 0)),
            (0x5cea978, 0x72, 0x76, (0, 64, 65)),
            (0x5cf68a0, 0x86, 0x82, (64, 64, 0))]:
        assert image.blob[image.offset(addr)] == old
        got = replay(*args, {addr: new})
        assert got != replay(*args)
        print("control", hex(addr), old, new, args, got)

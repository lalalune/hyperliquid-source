import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "wheel-insert"))
from insert import x, v, image, record, setup, BASE, STRIDE, INSTALL, ADD, MAX

CANCEL, REMOVE = 0x5ceafd0, 0x5ce29a0


def trace(tag, tick, order, patch=None):
    m = v.Machine(image, patch)
    driver = v.HANDLE + (352 if tag else 576)
    read, write = m.memory.read, m.memory.write
    signals = setup(m, driver, 0, 1)
    m.real |= {REMOVE, CANCEL}
    links = {name: v.FUT + 16 + 128*i for i, name in enumerate("ABCD")}
    names = {ptr: name for name, ptr in links.items()}
    names[0] = "-"
    level = min(5, (tick.bit_length()-1)//6)
    base = BASE + level*STRIDE
    slot = (tick >> (6*level)) & 63
    out = []
    for i, name in enumerate("ABCD" + order + "D"):
        p = links[name]
        if i < 4:
            write(p-16, 8, tag)
            write(p-8, 8, v.HANDLE)
            write(p+24, 8, MAX)
            key = tick ^ (1 << (6*level)) if name == "D" else tick
            m.run(INSTALL, {x.RDI: driver+80, x.RSI: driver, x.RDX: key, x.RCX: p})
            assert read(p+16, 8) == read(p+24, 8) == key
        else:
            m.run(CANCEL, {x.RDI: p-16})
            assert read(p+24, 8) == MAX
        assert read(driver+80, 1) == 0 and not signals
        pairs = [base+16*slot, base+16*(slot^1), *links.values()]
        state = ''.join(names[read(ptr+off, 8)] for ptr in pairs for off in (0, 8))
        out.append(f"{state}/{read(base+1032, 8)}")
    return out


if __name__ == "__main__":
    for addr in INSTALL, ADD, CANCEL, REMOVE:
        record(addr)
    for line in sys.stdin:
        tag, tick, order = line.split()
        print(tag, tick, order, *trace(int(tag), int(tick), order))
    for site, old, new in [(0x5cf693c, 0x75, 0x74), (0x5ce2a32, 0x31, 9),
                           (0x5ce29e2, 8, 0)]:
        assert image.blob[image.offset(site)] == old
        args = (1, 20005, "BAC")
        clean = trace(*args)
        altered = trace(*args, {site: new})
        assert clean != altered
        print("control", hex(site), old, new, *altered)

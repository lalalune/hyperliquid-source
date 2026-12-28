"""RE-001 #3914. Exercise per-token decimal metadata through outflow and settlement."""
from itertools import islice
import sys

from portfolio import HALF, HERE, MAX, SCALE, SHA, Other, Settlement, Trace, build, cpu, replay, require, trial


def cases():
    for op in (0, 3):
        for mode in (0, 1):
            for gap in range(20):
                for extra in (0, 1):
                    # Near the minimum at a given scale, then an increasingly
                    # fine active token while the other price is fixed.
                    price = min(5_000_003*10**gap, MAX) if extra else 50_000_003
                    normal = HALF, 100, 500, price, SCALE
                    others = [(HALF, 22, 103, 5_000_027, SCALE)]
                    yield (op, mode, 0, normal, others), [(2, 2+gap), (0, extra)]
            for other_gap in (0, 1, 2, 4, 8, 16, 19):
                for held in (199, 200, 201):
                    normal = HALF, 100, 500, 500_000_000, SCALE
                    others = [(HALF, 0, held, min(5_000_000*10**other_gap, MAX), SCALE)]
                    yield (op, mode, 0, normal, others), [(4, 6), (1, 1+other_gap)]
            for n in (0, 1, 2, 10, 18, 19):
                price = min(500_000*10**n, MAX)
                for ltv in (HALF, None):
                    normal = ltv, 100, 500, price, SCALE+1
                    others = [(None, 37, 0, 3_000_017, SCALE-1), (HALF, 0, 402, 5_000_003, SCALE)]
                    yield (op, mode, 1, normal, others), [(0, n), (6, 7), (3, 3)]


def controls(image):
    data, decimals = next(islice(cases(), 2, None))
    for site in (0x434f7b8, 0x4217e89):
        require(image.blob[image.offset(site)] == 0x48, "decimal subtraction")
    for cls in (Trace, Other, Settlement):
        # Subtract wei from itself instead of subtracting the size decimals.
        a = trial(build(cls, image), data, decimals=decimals)[0]
        b = trial(build(cls, image, {0x434f7b8: 0x49}), data, decimals=decimals)[0]
        c = trial(build(cls, image, {0x4217e89: 0x49}), data, decimals=decimals)[0]
        require(a.startswith("1,179,") and c.startswith("1,17,") and
                b == ("R1" if cls is Settlement else "R"), "direction")
        print(hex(cls.entry), "borrow", a, "without valuation scale", b, "without inverse scale", c)

    panic = image.relative()[0x64df830]
    require(panic == 0x1680c10 and image.location(0x6476a48, image.relative()) ==
            ("l1/src/spot_meta.rs", 1206, 57), "metadata panic")

    def stop(m):
        require(m.regs[cpu.RDI] == 0x6476a48, "panic location")
        raise cpu.Panicked()

    for entry, site in [(0x434f790, 0x434f8ee), (0x4217e60, 0x4217f78)]:
        for pair in [(4, 3), (0, 20), (0, 32), (0, 255)]:
            m = cpu.Machine(image)
            m.memory.statics[0x64df830] = panic
            m.slots[panic] = stop
            meta = cpu.HEAP_BASE
            m.memory.write(meta+0x20, 8, meta+128)
            m.memory.write(meta+0x28, 8, 1)
            m.memory.put_bytes(meta+128+0x48, bytes(pair))
            try:
                m.run(entry, {cpu.RDI: 1, cpu.RSI: 0, cpu.RDX: 100, cpu.RCX: 1, cpu.R8: meta})
            except cpu.Panicked:
                require(site in m.seen, "panic call site")
            else:
                raise ValueError("bad decimals accepted")
        print(hex(entry), "four invalid pairs reached", hex(site), "spot_meta.rs:1206:57")


if __name__ == "__main__":
    print("node #115", SHA)
    image = cpu.load_image(expected=SHA)
    controls(image)
    output = replay(image, cases())
    path = HERE / "decimals.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output)
    require(path.read_text() == output, "stored decimals")

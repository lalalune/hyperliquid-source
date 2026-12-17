"""RE-010 #3919. Static replay of fee, collateral and reserve writes."""
from hashlib import sha256
from dataclasses import replace
import importlib.util
from pathlib import Path
import sys

src = Path(__file__).resolve().parents[1] / "verify.py"
spec = importlib.util.spec_from_file_location("positions", src)
v = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = v
spec.loader.exec_module(v)


class Trace(v.Replay):
    missing = False

    def settle(self, fixture):
        self.path = []
        return super().settle(fixture)

    def step(self, row):
        if row.va in (0x4486085, 0x4202358, 0x448637D, 0x42043B1,
                      0x4204407, 0x420442C, 0x4207061, 0x4483519,
                      0x4483692, 0x448377E):
            self.path.append(row.va)
        return super().step(row)

    def leverage(self, c):
        super().leverage(c)  # checks the +0xa8 pointer and user
        if self.missing:
            # One row, different asset. Keep the position, price and fee inputs.
            c.memory.write(c.regs[v.x.RAX] + 0x80 + 0x40, 8, self.f.asset + 1)


def project(row):
    # charges in bid/ask order, then two 15-word records (maker first)
    w = [int(x) for x in row.split()]
    def signed(x):
        return (x + 2**63) % 2**64 - 2**63

    return (w[0], w[1], w[2], *(
        tuple(signed(w[i + j]) for j in (0, 9, 10, 6, 5))
        for i in (9, 24)
    ))


def main():
    target = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    v.require(v.TARGET == target, "Linux x86-64 node #115")
    image = v.p.load()
    print("node #115", target, "positions verifier", sha256(src.read_bytes()).hexdigest())
    edges = v.bindings(image)["edges"]
    starts = (0x23EBEA0, 0x44859A0, 0x42020F0, 0x4472010, 0x42040F0,
              0x448BC30, 0x4206F70, 0x4483500, 0x447C3B0)
    for addr in starts:
        a, b = image.exact_fde(addr)
        print("FDE", hex(a), hex(b), v.digest(v.blob(image, a, b - a)))
    for edge in edges:
        if int(edge[0], 16) in starts:
            print("caller", *edge)
    for pc, raw in (
        (0x44723AA, "498d87a8000000"), (0x447251D, "48898424a8000000"),
        (0x447253D, "4c8d842490000000"), (0x4207031, "498b7f18"),
        (0x4483519, "e842432900"), (0x4483541, "4c3b6540"),
        (0x4483692, "4c897528"), (0x448377E, "4c897348"),
        (0x447C45D, "4981c7a8000000"), (0x447C46A, "e881ad2900"),
        (0x447C474, "488b4048"),
    ):
        v.require(v.blob(image, pc, len(raw) // 2).hex() == raw, hex(pc))
        print("instruction", hex(pc), raw)
    print("lots, bid charge, ask charge, then maker and taker")
    print("cash, isolated raw, position size, index size, aggregate")
    partial = v.Fixture(lots=10, isolated=3, aggregate=1200000, old_size=20,
                        old_leverage=10, maker_raw=-800000, taker_raw=1200000)
    expected = (
        (20, 300, 100, (3199900, 0, 0, 0, 1199998), (3199700, 0, 0, 0, 1433212)),
        (10, 150, 50, (3099975, -400025, 10, 10, 1200000),
         (3099925, 599925, -10, -10, 1316606)),
    )
    for want in expected:
        f = replace(partial, lots=want[0])
        cpu = Trace(image)
        print("input", f.line())
        result = cpu.settle(f)
        print("output", result)
        print("path", *map(hex, cpu.path))
        print("projection", project(result))
        v.require(project(result) == want, "reduction")
        v.require(cpu.path == [0x4486085, 0x4202358, 0x448637D, 0x42043B1,
                               0x4204407, 0x420442C, 0x4207061, 0x4483519,
                               0x4483692, 0x448377E] * 2, "writes")
    cpu = Trace(image)
    cpu.missing = True
    miss = project(cpu.settle(partial))
    print("different asset", miss)
    v.require(miss == (10, 150, 50, (3099975, -400025, 10, 20, 1200000),
                       (3099925, 599925, -10, -20, 1200000)), "asset miss")
    for pc, old, new in ((0x4202359, 0x29, 1), (0x4483552, 0x75, 0x74),
                         (0x4483768, 0x29, 1)):
        v.require(v.blob(image, pc, 1)[0] == old, hex(pc))
        changed = project(Trace(image, {pc: new}).settle(partial))
        print("mutation", hex(pc), hex(old), "->", hex(new), changed)
        v.require(changed != expected[1], "undetected " + hex(pc))


if __name__ == "__main__":
    main()

"""Node #115 borrow and withdrawal replay with the real one-token valuation path."""
import struct
import sys

from paired import Trace, Other, SECOND
from settlement import Settlement
from verify import ENTRY, HERE, POS, REGISTRY, ROW, SCALE, SHA, cpu, require

HEALTH = {ENTRY: 0x2BBD0B0, SECOND: 0x5493C30, Settlement.entry: 0x2BBBBA0, 0x55DEFD0: 0x5493080}


def setup(machine):
    machine.real.add(HEALTH[machine.entry])
    for slot, target in ((0x64E71B8, 0x434F790), (0x64E7850, 0x369FF10), (0x64E7848, 0x36A0FE0)):
        require(machine.image.relative()[slot] == target, "valuation relocation")
        machine.memory.statics[slot] = target
        if target == 0x369FF10 and machine.entry == Settlement.entry:
            continue  # 0x2bb7270 computes the ratio inline.
        machine.real.add(target)
    return machine


def fixture(op, mode, enabled, ltv, debt, held, borrowed, supplied, cash, index, price):
    def prepare(mem):
        mem.put_bytes(ROW + 8, struct.pack("<QQ", int(ltv is not None), ltv or 0))
        mem.write(POS + 16, 8, debt)
        mem.write(POS + 32, 8, held)
        mem.write(REGISTRY + 0x28, 1, enabled)

    active, other = (borrowed, supplied) if op == 0 else (supplied, borrowed)
    case = (op, 0, 0, 109, active, 3000, 1000, index, other, cash, 3, 4, price, 1)
    return case, mode, prepare


def trial(machines, *inputs):
    case, mode, prepare = fixture(*inputs)
    first, second, nested = machines
    a = first.trial(case, mode, prepare)
    if second is None:
        return a[0]
    b = second.trial(case, mode, prepare)
    require(a == b, f"quote mismatch {a[0]} {b[0]}")
    nested.mode = mode
    c = nested.evaluate(*case, prepare=prepare)
    require(a[0] == c, f"settlement mismatch {a[0]} {c}")
    return a[0]


def cases():
    for op in (0, 3):
        for mode in (0, 1):
            for enabled in (0, 1):
                for ltv in (None, 0, SCALE // 2 - 1, SCALE // 2, 3 * SCALE // 4):
                    for debt in (0, 100, 300):
                        for index in (SCALE, SCALE + 1, 3 * SCALE // 2):
                            yield op, mode, enabled, ltv, debt, 500, 350, 1000, 1800, index, 5_000_000


                for borrowed, cash in ((890, 105), (900, 109), (950, 300), (960, 300)):
                    for price in (5_000_003, 100_000_000):
                        yield op, mode, enabled, SCALE // 2, 0, 500, borrowed, 1000, cash, SCALE, price
                for index in (SCALE - 1, SCALE + 1):
                    for held in (0, 19, 20, 21, 101):
                        yield op, mode, enabled, SCALE // 2, 0, held, 250, 1000, 900, index, 5_000_000


def replay(image):
    machines = tuple(setup(cls(image)) for cls in (Trace, Other, Settlement))
    rows = ["op mode enabled ltv debt held borrowed supplied cash index price "
            "conversions capped quantities equities alerts tag moved,shares,carried,total,cash,fees,pending"]
    for case in cases():
        try:
            fields = trial(machines, *case)
        except Exception:
            print("failed", case)
            raise
        rows.append(" ".join(map(str, (*case, *fields))))
    for m in machines:
        require(m.real <= m.seen, f"unseen helpers {m.real - m.seen}")
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    print("node #115", SHA)
    result = replay(image)
    path = HERE / "outflow.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(result)
    require(result == path.read_text(), "stored outflows")
    print(len(result.splitlines()) - 1, "outflows per entry")
    for va, old, new, selector in (
            (0x2C629A1, 0x51, 0x50, lambda c: c[1:3] == (0, 1) and c[6] == 890),
            (0x2C62997, 0x56, 0x50, lambda c: c[1:3] == (1, 1) and c[6] == 900),
            (0x2C634BB, 0xFF, 0xFE, lambda c: c[:2] == (3, 1) and c[3] == SCALE // 2 - 1)):
        require(image.blob[image.offset(va)] == old, "control site")
        changed = setup(Trace(image, {va: new}))
        differences = 0
        for case, line in zip(cases(), result.splitlines()[1:], strict=True):
            if selector(case):
                fields = trial((changed, None, None), *case)
                differences += [str(fields[-2]), fields[-1]] != line.split()[-2:]
        require(differences, f"undetected mutation {va:#x}")
        print(hex(va), "changed outputs", differences)

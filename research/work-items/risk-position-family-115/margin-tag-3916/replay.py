"""RE-007 #3916. Print the isolated margin-test matrix from the #115 interpreter."""
from hashlib import sha256
from itertools import product
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tools"))
import risk_position_family115 as p  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def case(tag, rest, third, second=0):
    keys = (p.key20(1), p.key20(2))
    return p.TestCase("tag", 0, keys, [(keys[0], p.ring([], 1, 0, 0))],
                      0, (0, 0), 0, 0, 0, 1, (tag, second, third, rest))


def observe(world, values, check=True):
    fixture = case(*values)
    _, got = p.run_case(world, fixture)
    if got[0] != "ret" or (check and got != p.spec_test(fixture, world.sites)):
        raise ValueError((values, got))
    return got[1]


def log(*fields):
    print(*fields, file=sys.stderr)


def main():
    image = p.load_image()
    if sha256(image.blob).hexdigest() != TARGET or image.exact_fde(0x469b990) != (0x469b990, 0x469bc9f):
        raise ValueError("wrong target or FDE")
    log("Linux x86-64 #115", TARGET)
    log("tools/risk_position_family115.py", sha256(Path(p.__file__).read_bytes()).hexdigest())
    for start, end in ((0x469b990, 0x469bc9f), (0x469bab2, 0x469bac4), (0x469bb1b, 0x469bb2f)):
        offset = image.offset(start)
        data = image.blob[offset:offset + end - start]
        log(hex(start), hex(end), "file", hex(offset), "sha256", sha256(data).hexdigest())
        if len(data) < 32:
            log(data.hex())
    world = p.World(image)
    limits = (-101, -100, -99)
    rows = []
    for tag in range(256):
        row = [observe(world, (tag, a, b)) for a, b in product(limits, repeat=2)]
        rows.append(bytes(row))
        print(tag, "".join(map(str, row)), sep="\t")
    for row in sorted(set(rows)):
        log("target bytes", row.hex(), "tags", rows.count(row))
    for args in ((3, 0, -101), (3, 0, -100), (0, 0, -101), (1, 0, -101),
                 (2, 0, -101), (1, 0, -101, 1), (3, 0, -101, 1)):
        log("tag, rest, third[, second]", args, "=>", observe(world, args))
    edits = (
        (0x469babd, 2, 3, (2, 0, 0)),
        (0x469bb1e, 0x9c, 0x9d, (0, -100, 0)),
        (0x469bb25, 0x9c, 0x9d, (3, 0, -100)),
        (0x469bb2a, 1, 0, (3, 0, -101)),
        (0x469bb2b, 0x08, 0x20, (3, 0, -100)),
        (0x469bb2d, 0x20, 0x08, (3, 0, -101)),
    )
    for pc, old, new, values in edits:
        if image.blob[image.offset(pc)] != old:
            raise ValueError(hex(pc))
        a = observe(world, values)
        b = observe(p.World(image, {pc: new}), values, check=False)
        log("mutation", hex(pc), hex(old), "->", hex(new), values, a, "->", b)
        if a == b:
            raise ValueError("undetected " + hex(pc))


if __name__ == "__main__":
    main()

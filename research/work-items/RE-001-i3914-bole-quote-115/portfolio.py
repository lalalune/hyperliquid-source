"""RE-001 #3914. Follow the active token through two and three position outflows."""
from collections import Counter
import struct
import sys

from outflow import fixture, setup
from paired import Trace, Other
from settlement import Settlement
from verify import CLONE, HERE, MAX, OUT, POS, REGISTRY, REQUEST, ROW, SCALE, SHA, STATE, TOKEN, USER, cpu, require

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

POSITIONS = cpu.HEAP_BASE + 0x2d00
HALF = SCALE // 2


def allocate(m):
    require(not m.live and m.regs[cpu.RDI] == 40 * m.count, "clone size")
    m.live = True
    m.regs[cpu.RAX] = CLONE


def release(m):
    require(m.live and m.regs[cpu.RDI] == CLONE and m.regs[cpu.RSI] == 40 * m.count, "free")
    m.live = False


def build(cls, image, patch=None):
    m = setup(cls(image, patch))
    m.slots.update({0x6355830: allocate, 0x635DE30: release})
    m.copies += (80, 120)
    return m


def trial(m, data, amount=None):
    op, mode, enabled, target, others = data
    ltv, debt, held, price, index = target
    case, m.mode, prepare = fixture(op, mode, enabled, ltv, debt, held, 350, 1000, 1800, index, price)
    m.count = count = 1 + len(others)
    require(count in (2, 3), "fixture size")
    m.explicit = amount
    m.visits, m.updates = [], []
    leg, side = m.fixture(*case, prepare=prepare)
    mem = m.memory
    mem.write(STATE + 0xb8, 8, TOKEN + count)
    mem.put_bytes(CLONE + 512 + (TOKEN + 1) * 344, bytes(344 * len(others)))
    mem.put_bytes(REGISTRY, struct.pack("<4Q", count, ROW, 0, count))
    mem.put_bytes(USER, struct.pack("<4Q", count, POSITIONS, 0, count))
    mem.copy(POSITIONS, POS, 40)
    for i, (weight, owed, owned, px, rate) in enumerate(others, 1):
        mem.put_bytes(POSITIONS + 40*i, struct.pack("<5Q", TOKEN+i, 34, owed, 56, owned))
        addr = ROW + 184*i
        mem.copy(addr, ROW, 184)
        mem.put_bytes(addr, struct.pack("<4Q", TOKEN+i, int(weight is not None), weight or 0, px))
        for k in (0, 32):
            mem.write(addr + 8 + 64 + 24 + k, 8, rate)
    before = mem.bytes_at(STATE, CLONE - STATE)
    original = mem.bytes_at(POSITIONS, 40 * count)
    m.run(m.entry, {cpu.RDI: OUT, cpu.RSI: STATE, cpu.RDX: REQUEST})
    require(before == mem.bytes_at(STATE, len(before)) and
            original == mem.bytes_at(POSITIONS, len(original)), "input changed")
    tag = mem.read(OUT, 8)
    require(tag in (int(ltv is not None), 2, 3) and m.live == (tag < 2), "clone ownership")
    state = None
    if tag < 2:
        require(mem.read(OUT + 0xe8, 8) == TOKEN and
                mem.bytes_at(OUT + 0xb0, 32) == struct.pack("<4Q", count, CLONE, 0, count), "result")
        clone = mem.bytes_at(CLONE, len(original))
        require(clone[:leg] == original[:leg] and clone[leg+16:] == original[leg+16:], "other legs")
        state = mem.bytes_at(OUT, 0xe8), clone
        values = [mem.read(at, 8) for at in (OUT + m.moved_offset, CLONE + leg + 8, CLONE + leg,
                                             OUT + side, OUT + 24, OUT + 32, OUT + 40)]
        result = ",".join(map(str, [tag, *values]))
    elif tag == 2:
        result = "N"
    else:
        result = "R" + str(mem.read(OUT + 8, 1)) if isinstance(m, Settlement) else "R"
    return result, state, m.capped, m.quantities, m.alerts


def cases():
    normal = HALF, 100, 500, 5_000_000, SCALE
    for op in (3, 0):
        for mode in (0, 1):
            for held in (0, 131, 132, 133, 134, 135, 198, 199, 200, 201, 500):
                yield op, mode, 0, normal, [(HALF, 0, held, 5_000_000, SCALE)]
            for weight in (None, 0, HALF-1, HALF, 3*SCALE//4):
                for debt in (0, 100, 300):
                    for index in (SCALE-1, SCALE, 3*SCALE//2):
                        other = weight, debt, 199, 5_000_003, index
                        yield op, mode, 0, normal, [other]
                        third = HALF, 12, 151, 7_777_777, SCALE+1
                        yield op, mode, 1, (weight, 120, 511, 4_999_993, SCALE+1), [other, third]
            # The unweighted supply and debt conversions both have strict
            # upper bounds, even when the supply does not count as collateral.
            limit = MAX // 100
            for weight in (None, HALF):
                for owed, held, px in [(0, limit-1, 100), (0, limit, 100), (0, limit+1, 100),
                                       (limit-1, 0, 100), (limit, 0, 100),
                                       (2*limit-1, 0, 50), (0, 2*limit-1, 50)]:
                    yield op, mode, 0, normal, [(weight, owed, held, px, SCALE)]
            for held in (0, 1, 100, 200):
                # Value each side with a different price and a non-integral index.
                yield op, mode, 0, normal, [(None, 101, 200, 3_000_001, SCALE+1),
                                           (HALF, 0, held, 10_000_001, SCALE-1)]


def replay(image):
    a, b, c = [build(cls, image) for cls in (Trace, Other, Settlement)]
    rows = ["op mode utilization tokens(ltv,debt,supply,price,index) maximum 1 100 499 500"]
    stats = Counter()
    for i, data in enumerate(cases()):
        op, mode, enabled, target, others = data
        left = trial(a, data)
        right = trial(b, data)
        require(left == right, f"quote pair {i}")
        results = [trial(c, data, amount)[0] for amount in (None, 1, 100, 499, 500)]
        require(left[0] == ("R" if results[0].startswith("R") else results[0]), f"maximum {i}")
        stats.update(s.split(",")[0] for s in results)
        tokens = "/".join(",".join(map(str, t)) for t in (target, *others))
        rows.append(" ".join(map(str, (op, mode, enabled, tokens, *results))))
    print(len(rows)-1, "per quote caller", sum(stats.values()), "settlements", sorted(stats.items()))
    return "\n".join(rows) + "\n"


def controls(image):
    first = next(cases())
    cutoff = (3, 0, 0, first[3], [(None, 0, MAX // 100, 100, SCALE)])
    for cls, site in [(Trace, 0x2bbd60d), (Other, 0x549418d), (Settlement, 0x2bbc1ba)]:
        require(image.blob[image.offset(site)] == 0x94, "excluded token comparison")
        require(image.blob[image.offset(0x434f840)] == 0x92, "rounded value comparison")
        base = build(cls, image)
        skip = build(cls, image, {site: 0x95})
        bound = build(cls, image, {0x434f840: 0x96})
        good = trial(base, first)[0]
        bad = "R1" if cls == Settlement else "R"
        require(good == "1,300,200,43,700,1496,7,0" and trial(skip, first)[0] == bad, "skip mutation")
        rejected = "R12" if cls == Settlement else "R"
        require(trial(base, cutoff)[0] == rejected and trial(bound, cutoff)[0] == good, "limit mutation")
        print(hex(cls.entry), hex(site), "reversed exclusion", bad, "inclusive bound rescued", rejected)


if __name__ == "__main__":
    check_manifest()
    print("node #115", SHA)
    image = cpu.load_image(expected=SHA)
    controls(image)
    output = replay(image)
    path = HERE / "portfolio.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output)
    require(path.read_text() == output, "stored portfolios")

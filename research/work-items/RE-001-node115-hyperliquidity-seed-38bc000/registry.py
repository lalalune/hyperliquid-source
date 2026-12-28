"""RE-001 #3914. Static seed decisions, insertion, and retry on #115."""
import runpy
import struct
from typing import NamedTuple
from pathlib import Path


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/seed_registry_115.rs', '../../../src/l1-shared/src/hyperliquidity/registry.rs'})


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
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
H = runpy.run_path(str(HERE.parent/'RE-010-i3914-agent-tracker-emulation-115/verify.py'))
x, need = H['x'], H['require']
SEED, CELL, ARGS, ONCE = 0x38bc000, 0x64fd958, 0x64f01c0, 0x5c87d50
OUT, REG, P, ST, CTX, ROW, USER, BAL, ITEMS = (x.HEAP_BASE+i for i in
    (0, 128, 256, 512, 2048, 2560, 3072, 3328, 4096))


class Memory(x.Memory):
    def __init__(self, image):
        super().__init__(image)
        self.statics.update(image.relative())
        pos = image.offset(CELL)
        self.cell = bytearray(image.blob[pos:pos+88])
        self.write(CELL, 8, image.relative()[CELL])
        self.statics[ARGS+24] = 0
        self.statics[ARGS] = 0
        self.statics[ARGS+8] = 1
        self.statics[ARGS+16] = 0

    def locate(self, addr, count):
        if CELL <= addr and addr+count <= CELL+88:
            return self.cell, addr-CELL
        return super().locate(addr, count)


def setup(image, patches=None):
    h = H['TrackerHarness'](image, patches=patches)
    m = h.m
    m.real = image.fde_ends.keys()
    m.step_limit = 4_000_000
    mem = Memory(image)
    for slot, role in H['HOOKED_SLOTS'].items():
        if role in ('malloc', 'mallocx', 'rallocx', 'realloc', 'sdallocx', 'memcpy', 'memmove', 'memcmp', 'bcmp', 'memset'):
            mem.statics[slot] = m.memory.statics[slot]
    m.memory = mem
    return h


MAX = (1 << 64)-1
MARKER = 1 << 63
SUPPLY, TOKENS, SPECIAL = (x.HEAP_BASE+i for i in (5000, 5200, 8100))


class Case(NamedTuple):
    price: int = 1_000_000
    spot: int = 0
    size: int = 50
    levels: int = 10
    seeded: int = 10
    cap: int = MAX
    user: str = 'absent'
    total: int = 0
    hold: int = 0
    quote: int = 0
    supply: int = 10**12
    base_exp: int = 0
    tick_exp: int = 0
    special: int = 0
    name: str = 'HYPE'


def cases():
    yield Case(user="same", total=1, hold=1)
    for supply in (10**12, 1_300_000_000_000, 1_300_000_000_001):
        yield Case(levels=1500, seeded=1500, supply=supply, name="TEST", base_exp=3)
    yield Case()
    for user in ('absent', 'other', 'same'):
        for total, hold in ((0, 0), (0, 1), (1, 0), (50, 1)):
            yield Case(levels=0, seeded=0, user=user, total=total, hold=hold, quote=1, supply=-1)
            yield Case(seeded=9, user=user, total=total, hold=hold)
    for n in (0, 1, 9, 10, 11, 32, 33, 4000, 4001):
        yield Case(levels=n, seeded=n, spot=1)
    yield Case(seeded=11)
    yield Case(levels=4001, seeded=4002)
    yield Case(quote=1, supply=-1)
    yield Case(supply=-1)
    yield Case(size=0)
    yield Case(size=MAX)
    yield Case(price=MAX)
    yield Case(price=10**15)
    for p in (1, 99, 19999, 20000, 20001, 100001, 1_000_123, 999_999_999_999_999):
        yield Case(price=p)
    for cap in (506804149, 506804150, 506804151):
        yield Case(cap=cap)
    for name in ('HYPE', 'TEST', 'HYP', 'HYPE1'):
        for supply in (0, 10**12, MAX):
            yield Case(name=name, supply=supply)
    for scale in (0, 2, 6):
        for special in (0, 1):
            yield Case(price=1_234_567, seeded=4, user='same', total=300*10**scale, base_exp=scale,
                       tick_exp=2, special=special, spot=2)
    yield Case(price=100, size=10000, special=1)
    yield Case(price=1, size=1_000_000)
    yield Case(price=10**11, size=1_000_000, levels=130, seeded=130)
    for n in (0, 1, 4, 31, 32):
        yield Case(levels=32, seeded=n, user='same', total=(32-n)*50)


def initialize(h, c):
    h.arena = H['ARENA_BASE']
    h.live.clear()
    h.m.memory.reset(8192)

    def words(a, *items):
        h.put(a, struct.pack('<'+'Q'*len(items), *items))

    words(REG, 4, ITEMS, 0, 0)
    words(P, c.price, c.spot, c.size, c.levels, c.seeded, c.cap)
    words(ST+0x18, ROW, c.spot+1)
    words(ROW+32*c.spot, 7, c.quote)
    words(ST+0x370, 4, USER, int(c.user != 'absent'))
    h.put(USER+0x58, b'\xff'*20 if c.user != 'other' else b'\xff'*19+b'\0')
    words(USER, 4, BAL, 0, 1)
    words(BAL, 7, c.total, c.hold, 0)
    words(ST+0x510, 1, SUPPLY, 0, int(c.supply >= 0))
    words(SUPPLY, 7, max(0, c.supply))
    words(ST+0x30, TOKENS, 8)
    words(ST+0x60, SPECIAL, c.special)
    words(SPECIAL+8, 7)
    for j in range(8):
        h.put(TOKENS+0x158*j+0x48, bytes([6, 6+(c.base_exp if j == 7 else c.tick_exp)]))
    words(TOKENS+0x158*7+0x38, TOKENS-24, len(c.name))
    h.put(TOKENS-24, c.name.encode())
    words(CTX+0x108, 9876)


def call(h):
    m = h.m
    m.seen.clear()
    m.steps = 0
    h.put(OUT, b'\xa5'*64)
    ret = h.call(SEED, {x.RDI: OUT, x.RSI: REG, x.RDX: P, x.RCX: ST, x.R8: CTX, x.R9: 0})
    need(ret == OUT and h.rd(OUT, 2) in (0xee, 0x1a2), 'result')
    if h.rd(OUT, 2) == 0xee:
        return h.get(h.rd(OUT+8), h.rd(OUT+16)).decode()
    return h.rd(OUT+8)


def snapshot(h):
    return (h.get(REG, 32), h.get(ITEMS, 4*40), h.rd(CTX+0x108),
            {ptr: h.get(ptr, size) for ptr, size in h.live.items()})


def observe(h, c):
    initialize(h, c)
    before = snapshot(h)
    cold = h.rd(CELL+80) == 3
    result = call(h)
    m = h.m
    seen = m.seen.intersection(h.image.fde_ends)
    once = cold and 0x4716cc0 in seen
    need(all((pc in seen) == once for pc in (ONCE, 0x3d25c00, 0x3c4c590)), 'cold initialization')
    if 0x4716cc0 in seen:
        need(h.get(CELL, 88) == struct.pack('<11Q', 0, 8, 0, 0, 0, 8, 0, 0, 0, 0, 0), 'published cell')
    path = [m.steps, ','.join(map(hex, sorted(seen)))]
    if isinstance(result, str):
        need(before == snapshot(h) and 0x3cd82a0 not in seen, 'error wrote registry')
        return (result, '-', '-'), path
    need({0x3cd82a0, 0x455be80, 0x4716cc0, 0x45584b0} <= seen, 'insert path')
    need(h.rd(CTX+0x108) == c.price and h.rd(REG+24) == 1 and h.rd(REG+16) == 3, 'insert result')
    at = ITEMS+3*40
    need(h.rd(at) == c.spot, 'spot')
    cap = h.rd(at+8)
    if cap == MARKER:
        need(c.levels == 0 and not h.live and result == 0, 'empty seed')
        prices = []
    else:
        need({0x38bddf0, 0x3be2a50, 0x434f660, 0x38bcb80, 0x3c4b1a0} <= seen, 'ladder path')
        ptr = h.rd(at+16)
        need(h.rd(at+24) == c.levels <= cap and h.rd(at+32) == c.size, 'range')
        need(h.live == {ptr: 24*cap}, 'level allocation')
        need(all(h.rd(ptr+24*i) == 0 for i in range(c.levels)), 'initial level tags')
        prices = [h.rd(ptr+24*i+16) for i in range(c.levels)]
    # Change the price to make an erroneous context update observable.
    h.wr(P, c.price+1)
    after = snapshot(h)
    need(call(h) == 'Hyperliquidity already exists' and snapshot(h) == after, 'retry')
    need(0x4716cc0 not in m.seen and 0x3cd82a0 not in m.seen, 'retry order')
    return ('ok', str(result), ','.join(map(str, prices)) or '-'), path


def controls(image):
    c = Case(cap=506804150)
    for pc, old, new in ((0x38bc94b, 0x87, 0x83), (0x38bc668, 8, 0)):
        need(image.blob[image.offset(pc)] == old, 'control site')
        h = setup(image, {pc: new})
        initialize(h, c)
        before = snapshot(h)
        result = call(h)
        if new:
            need(result == 'insufficient usdc for seeding hyperliquidity' and snapshot(h) == before,
                 'changing JA to JAE should reject exact funding')
        else:
            need(result == c.cap and h.rd(CTX+0x108) == 9876 and h.rd(CTX+0x100) == c.price,
                 'context displacement')
    print('funding equality and context displacement controls detected')


def run():
    image = x.load_image(x.BINARY, H['SHA256'])
    h = setup(image)
    vectors = ['\t'.join((*Case._fields, 'result', 'cost', 'prices'))]
    paths = ['case\tsteps\tfde_starts']
    for i, c in enumerate(dict.fromkeys(cases())):
        try:
            value, path = observe(h, c)
        except Exception as exc:
            raise ValueError(f'case {i} {c}') from exc
        vectors.append('\t'.join(map(str, (*c, *value))))
        paths.append('\t'.join(map(str, [i, *path])))
    controls(image)
    print(len(paths)-1, 'registry cases')
    return {'registry.tsv': '\n'.join(vectors)+'\n', 'registry-paths.tsv': '\n'.join(paths)+'\n'}


if __name__ == '__main__':
    check_manifest()
    for name, data in run().items():
        need((HERE/name).read_text() == data, name)

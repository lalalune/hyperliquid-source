"""RE-010 #3914. Single-threaded cold and warm #115 chain address lookups."""
from collections import Counter
from pathlib import Path
import runpy


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/chain_selectors.rs'})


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
x, require = H['x'], H['require']
SELECT, WRAP = 0x46f3fc0, 0x46f40b0
LOW, GATED = 0x64fdb30, 0x64fdbb0
INIT = {LOW: 0x46e83c0, LOW+32: 0x46e7ff0, LOW+64: 0x46e87c0, LOW+96: 0x46e7ec0, GATED: 0x46e8b90}
BASE = {1: LOW+32, 2: LOW+64, 3: LOW}
ONCE, ITER = 0x5c87d50, 0x2387b20
GATES = {0x2aeb90a: (0x2aeaef0, 0x2af0654), 0x2cb6f2a: (0x2cb6500, 0x2cbbbdf)}
REAL = {SELECT, WRAP, ONCE, ITER, *INIT.values(), 0x34bd400, 0x3547170, 0x37090e0, 0x39094e0,
        0x391c6a0, 0x3d3b560, 0x3dd0d70, 0x436ebb0, 0x451de70, 0x46dc4d0,
        0x4228620, 0x370bed0, 0x3506430}


class ChainMemory(x.Memory):
    """Five writable LazyLocks in a private interpreter mapping."""
    def __init__(self, image):
        super().__init__(image)
        start = image.offset(LOW)
        self.locks = bytearray(image.blob[start:start+160])
        for addr, init in INIT.items():
            require(image.relative()[addr] == init and self.read(addr+24, 8) == 3, 'cold image')
            self.write(addr, 8, init)

    def locate(self, addr, count):
        if LOW <= addr and addr+count <= LOW+160:
            return self.locks, addr-LOW
        return super().locate(addr, count)


def setup(image):
    h = H['TrackerHarness'](image)
    m = h.m
    mem = ChainMemory(image)
    mem.statics.update(image.relative())
    for slot, role in H['HOOKED_SLOTS'].items():
        if role in ('malloc', 'sdallocx', 'memcpy', 'memmove', 'memcmp', 'bcmp', 'memset'):
            mem.statics[slot] = m.memory.statics[slot]
    require(mem.statics[0x64df9f0] == ONCE, 'Once import')
    m.memory, m.real = mem, REAL
    return h


def keys(h, addr):
    ptr, height, count, state = [h.rd(addr+i) for i in range(0, 32, 8)]
    require(h.live[ptr] == 232 and height == state == 0 and count == (4 if addr < LOW+96 else 5), 'tree')
    require(h.rd(ptr) == 0 and h.rd(ptr+230, 2) == count, 'root and leaf length')
    values = [h.get(ptr+8+i*20, 20) for i in range(count)]
    require(values == sorted(set(values)), 'sorted leaf')
    return values


def select(h, entry, tag):
    m = h.m
    m.steps = 0
    m.seen.clear()
    result = h.call(entry, {x.RDI: tag})
    expected = LOW+96 if (entry, tag) == (WRAP, 3) else BASE[tag]
    require(result == expected and (SELECT in m.seen) == (expected != LOW+96), 'selector')
    return keys(h, result)


def gate(h, start, tag, address):
    # Enter only the compare block with synthetic saved registers and key.
    # Stop at the miss branch or the common bypass/hit continuation.
    m = h.m
    m.regs = [0]*16
    m.regs[x.RBX] = x.HEAP_BASE
    m.regs[x.RSP] = sp = x.STACK_TOP-0x5000
    m.unsupported_flags.clear()
    m.df = False
    h.wr(x.HEAP_BASE+0x72, tag, 1)
    h.wr(sp+16, x.HEAP_BASE)
    h.put(sp+0x2f30, address)
    m.seen.clear()
    pc, calls = start, 0
    for _ in range(4000):
        if pc in (start+0x1a4, start+0x155):
            return pc == start+0x1a4, calls
        calls += pc == ITER
        m.seen.add(pc)
        if pc not in m.cache:
            m.cache[pc] = x.decode(m.read_code, pc)
        pc = m.step(m.cache[pc])
    raise AssertionError('gate did not exit')


def replay():
    image = x.load_image(x.BINARY, H['SHA256'])
    print('node #115', H['SHA256'])
    rows = ['selector\ttag\tindex\tkey']
    paths = ['entry\ttag\tcold_steps\twarm_steps\tinitializers']
    visited = set()
    for entry in (SELECT, WRAP):
        for tag in (1, 2, 3):
            h = setup(image)
            cold = select(h, entry, tag)
            count = h.m.steps
            visited.update(h.m.seen & REAL)
            built = h.m.seen & set(INIT.values())
            expected = {INIT[BASE[tag]]}
            if (entry, tag) == (WRAP, 3):
                expected.add(INIT[LOW+96])
                require(set(keys(h, LOW)) < set(cold), 'wrapper subset')
            require(ONCE in h.m.seen and built == expected, 'cold initialization')
            saved = bytes(h.m.memory.locks), h.live.copy()
            require(select(h, entry, tag) == cold and ONCE not in h.m.seen, 'warm selection')
            require(saved == (bytes(h.m.memory.locks), h.live), 'warm storage')
            paths.append(f'{entry:#x}\t{tag}\t{count}\t{h.m.steps}\t'+','.join(map(hex, sorted(built))))
            for index, key in enumerate(cold):
                rows.append(f'{entry:#x}\t{tag}\t{index}\t{key.hex()}')
    totals = Counter()
    for start, bounds in GATES.items():
        require(image.fde(start) == bounds, 'gate frame')
        h = setup(image)
        for tag in (0, 1, 2):
            require(gate(h, start, tag, bytes(20)) == (True, 0) and not h.live, 'bypass')
        require(gate(h, start, 3, bytes(20)) == (False, 6), 'cold miss')
        require({ONCE, INIT[GATED], ITER} <= h.m.seen, 'cold gated path')
        visited.update(h.m.seen & REAL)
        values = keys(h, GATED)
        saved = bytes(h.m.memory.locks), h.live.copy()
        for index, key in enumerate(values):
            require(gate(h, start, 3, key) == (True, index+1), 'early hit')
            totals['hits'] += 1
            rows.append(f'{start:#x}\t3\t{index}\t{key.hex()}')
            for byte in range(20):
                bad = bytearray(key)
                bad[byte] ^= 1
                require(gate(h, start, 3, bad) == (False, 6), 'differing byte accepted')
                totals['misses'] += 1
        require(saved == (bytes(h.m.memory.locks), h.live) and keys(h, GATED) == values, 'gate storage')
    require(visited == REAL, 'unvisited '+str(REAL-visited))
    print('six cold/warm pairs, two gated cold misses, six bypasses')
    print(dict(totals))
    frames = ['start\tend']+[f'{a:#x}\t{image.exact_fde(a)[1]:#x}' for a in sorted(visited)]
    return {name+'.tsv': '\n'.join(table)+'\n' for name, table in
            [('cold-keys', rows), ('cold-paths', paths), ('cold-fdes', frames)]}


if __name__ == '__main__':
    check_manifest()
    for name, data in replay().items():
        require((HERE/name).read_text() == data, name)

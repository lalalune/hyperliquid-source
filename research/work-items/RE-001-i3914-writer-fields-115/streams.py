"""Compare Context JSON produced by two interpreted #115 paths with derived Rust output."""
import json
import lzma
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent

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

L = runpy.run_path(str(HERE.parent/'RE-001-i3914-tracker-oracle-115/replay.py'))
x, OUT, ENC, STATE, DATA, require = (L[k] for k in ('x', 'OUT', 'ENC', 'STATE', 'DATA', 'require'))
BOUNDARY = (0, 1, 9, 10, 99, 100, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**63, 2**64-2, 2**64-1)
TIMES = {
    struct.pack('<3I', (2000 << 13) | (60 << 4) | 4, 3723, 0): b'2000-02-29T01:02:03',
    struct.pack('<3I', (2024 << 13) | (366 << 4) | 6, 86399, 123456789): b'2024-12-31T23:59:59.123456789',
}
ROUTES = {
    0x276a740: (0x6431d20, 0x26a1370, 0x274b9b0, 0x282cb30, 0x2506190),
    0x4d92d00: (0x649ff88, 0x57a6f10, 0x4d6dbf0, 0x4e0aad0, 0x4fcd720),
}


def machine(image, patch=None):
    c = L['machine'](image, patch)
    # Restrict the interpreter to the writer and its measured JSON and integer helpers.
    c.real = {
        0x276a740, 0x2590810, 0x26077c0, 0x274b9b0, 0x259b800, 0x25b0f10, 0x25a1b50,
        0x282cb30, 0x25a2440, 0x282d950, 0x25fba40, 0x25bf330, 0x2e06970, 0x2506190,
        0x25ac7f0, 0x2caca90, 0x4d92d00, 0x507d670, 0x510d230, 0x4d6dbf0, 0x509b5b0, 0x5068480,
        0x508f390, 0x4e0aad0, 0x5072220, 0x4e0b200, 0x50fc010, 0x50a3510, 0x54282a0,
        0x4fcd720, 0x5089650, 0x4dfe400,
    }
    c.memory.statics[0x64df6f0] = 0x64df6f0
    return c


def write(c, entry, i, mode):
    m = c.memory
    m.reset(16384)
    c.seen.clear()
    numbers = [BOUNDARY[(i+j) % len(BOUNDARY)] for j in range(1, 12)]
    dates = list(TIMES)[::1 if i%2 == 0 else -1]
    fixture = struct.pack('<12Q', mode & 1, *numbers) + b''.join(dates) + bytes([mode >> 1])
    m.put_bytes(STATE, fixture)
    m.put_bytes(OUT, struct.pack('<3Q', 8192, DATA, 0))
    m.put_bytes(ENC, struct.pack('<4QB', OUT, OUT+64, 2, 0, 0))
    m.put_bytes(OUT+64, b'  ')
    table, method, *path = ROUTES[entry]
    pointers = []

    def stamp(cpu):
        args = cpu.regs[x.RCX]
        require(cpu.regs[x.RSI] == table and m.read(args+8, 8) == method, 'timestamp dispatch')
        ptr = args
        for _ in range(4):
            ptr = m.read(ptr, 8)
        pointers.append(ptr)
        value = TIMES[m.bytes_at(ptr, 12)]
        n = m.read(OUT+16, 8)
        require(m.read(m.read(cpu.regs[x.RDI], 8), 8) == OUT and n < 8192-len(value), 'adapter')
        m.put_bytes(DATA+n, value)
        m.write(OUT+16, 8, n+len(value))
        cpu.regs[x.RAX] = 0

    c.slots[0x64df6f0] = stamp
    c.run(entry, {x.RDI: STATE, x.RSI: ENC})
    n = m.read(OUT+16, 8)
    require(c.regs[x.RAX] == 0 and m.read(ENC+24, 8) == 0 and 0 < n < 8192, 'return')
    require(set(path) <= c.seen and pointers == [STATE+96, STATE+108], 'field offsets')
    require(m.bytes_at(STATE, len(fixture)) == fixture and m.read(OUT+8, 8) == DATA, 'fixture')
    return m.bytes_at(DATA, n)


if __name__ == '__main__':
    check_manifest()
    vectors = lzma.decompress((HERE/'vectors.jsonl.xz').read_bytes())
    if len(sys.argv) == 2:
        require(vectors == (Path(sys.argv[1])/'vectors.jsonl').read_bytes(), 'fresh Rust streams')
    cases = [json.loads(line).encode() for line in vectors.splitlines()]
    require(len(cases) == len(BOUNDARY)*4, 'cases')
    image = x.load_image(expected=L['SHA'])
    cpu = machine(image)
    print('node #115', L['SHA'])
    for entry in ROUTES:
        for j, expected in enumerate(cases):
            require(write(cpu, entry, j//4, j%4) == expected, f'{entry:#x} case {j}')
        # Read height instead of hardfork_height. Keep every key and helper unchanged.
        offset = image.offset(entry+81)
        require(image.blob[offset:offset+4] == bytes.fromhex('488d4b10'), 'height LEA')
        changed = machine(image, {entry+84: 40})
        bad = write(changed, entry, 0, 0)
        require(bad == cases[0].replace(b'"hardfork_height": 9,', b'"hardfork_height": 100,')
                and bad != cases[0], 'wrong height accepted')
        print(hex(entry), len(cases), 'pretty JSON streams match, height substitution detected')

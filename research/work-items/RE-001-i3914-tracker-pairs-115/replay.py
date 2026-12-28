"""RE-001 #3914. Compare both tracker shapes with the independently built Rust encoder."""
from itertools import product
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x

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

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OUT, ENC, STATE, MAP, ROWS, DATA = [x.HEAP_BASE+i for i in (0, 128, 256, 512, 1024, 8192)]
VEC, BUFFER = (0x367db10, 0x367f830), (0x367f100, 0x3683170)
PAIR = 0x41c25b0


def require(ok, message):
    if not ok:
        raise ValueError(message)


def machine(image, patch=None):
    c = x.Machine(image, patch)
    c.real = {PAIR, 0x41c6610, 0x41cfd50, 0x367a450, 0x4179f80, 0x4198600, 0x41c1b80,
              0x41bde90, 0x41d3320, 0x41ce910, 0x41d2290, 0x46e1690, 0x3ee76a0, 0x3d51450,
              0x41d4150, 0x3d50540, 0x2eabb50, 0x41394c0, 0x4148b10, 0x3d52310, 0x41acd70,
              0x3d4f6d0, 0x3d50270, 0x41c6110, 0x41d00e0, 0x41d3f60, 0x41359c0, 0x4142310,
              0x41acea0, 0x367a9f0, 0x4153060, 0x417bc30, 0x41cf830, 0x41cefc0, 0x41cf6c0,
              0x46e1500, 0x41fa1b0, 0x3d517e0}
    require(image.relative()[0x64e4d08] == 0x2eabb50, "hex slot")
    c.memory.statics[0x64e4d08] = 0x2eabb50

    def copy(cpu):
        d, s, n = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        require(DATA <= d <= DATA+8192-n, "copy bounds")
        cpu.memory.copy(d, s, n)
        cpu.regs[x.RAX] = d

    c.memory.statics[0x64df508] = 0x64df508
    c.slots[0x64df508] = copy
    return c


def encode(c, entry, seed, decided, named, wrap, force):
    m = c.memory
    m.reset(16384)
    m.put_bytes(OUT, bytes(16384))
    c.seen.clear()
    writer = ENC + 64 if entry in BUFFER else ENC
    flags = (named << 24) | (force << 32)
    m.put_bytes(writer, struct.pack("<4Q", 8192, DATA, 0, flags))
    if entry in BUFFER:
        m.put_bytes(ENC, struct.pack("<QQ", writer, flags))

    def ring(header, storage, length, stride):
        head = 3 if wrap and length else 0
        m.put_bytes(header, struct.pack("<4Q", 4, storage, head, length))
        for i in range(length):
            yield i, storage + stride*((head+i) % 4)

    m.put_bytes(STATE+32, bytes([1-decided])+bytes(range(32)))
    for j, row in ring(STATE, MAP, seed % 4, 96):
        m.put_bytes(row, bytes([j])*32)
        for side, width in enumerate((32, 20)):
            count = (seed+j+2*side) % 4
            addr = ROWS + 1024*j + 512*side
            for k, item in ring(row+32+32*side, addr, count, (104, 96)[side]):
                m.put_bytes(item, bytes([10+10*side+k])*width)
                i = seed+j+k+side
                high = (0, 1, 15, 16, 255, 256, 2**64-1)[i % 7]
                v = (0, 27, 127, 128, 255)[i % 5]
                m.put_bytes(item+(32, 24)[side], struct.pack("<8QB", high, 0, 0, 0, i, 1, 2, high, v))
    before = m.bytes_at(STATE, DATA-STATE)
    c.run(entry, {x.RDI: OUT, x.RSI: STATE, x.RDX: ENC})
    require(m.read(OUT, 8) == 2**63+4 and before == m.bytes_at(STATE, len(before)), "writer return")
    require((PAIR in c.seen) == (entry in VEC and seed % 4 != 0), "pair path")
    n = m.read(writer+16, 8)
    require(0 < n < 8192 and m.read(writer+8, 8) == DATA, "output")
    return m.bytes_at(DATA, n)


def replay(path):
    image = x.load_image(expected=SHA)
    print("node #115", SHA)
    expected = (HERE / "encoded.txt").read_bytes()
    if path:
        require(Path(path).read_bytes() == expected, "Rust oracle")
    c = machine(image)
    runs = count = 0
    coverage = set()
    for (seed, decided, named), line in zip(product(range(20), range(2), range(2)),
                                            expected.splitlines(), strict=True):
        raw = bytes.fromhex(line.decode())
        for entry, wrap, force in product((*VEC, *BUFFER), range(2), range(3)):
            actual = encode(c, entry, seed, decided, named, wrap, force)
            require(actual == raw, f"output {entry:#x} {seed} {decided} {named} {wrap} {force}")
            coverage.update(c.seen & c.real)
            runs += 1
            count += len(raw)
    print(runs, "writes", count, "bytes", len(coverage), "helper entries")
    require(coverage == c.real, f"coverage {c.real - coverage}")
    for site, old, new in [(0x41c2618, 0x92, 0x91), (0x41c263b, 0x92, 0x91)]:
        require(image.blob[image.offset(site)] == old, "header")
        altered = machine(image, {site: new})
        changes = []
        for force in range(3):
            args = (VEC[0], 3, 1, 1, 1, force)
            changes.append(encode(altered, *args) != encode(c, *args))
        require(changes == ([False, False, True] if site == 0x41c2618 else [True, True, False]), "byte mode")
        print(hex(site), "output changed by byte mode", changes)


if __name__ == "__main__":
    check_manifest()
    replay(sys.argv[1] if len(sys.argv) > 1 else None)

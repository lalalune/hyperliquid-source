"""RE-001 #3914. Traverse both tracker paths to TT and compare whole streams."""
import gzip
from hashlib import sha256
from itertools import product
from pathlib import Path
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

sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
JSON, VEC, BUF = 0x3682290, 0x28a01e0, 0x28a4d20
OUT, ENC, STATE, VOTES, COINS, SCALARS, TEXT, DATA = [
    x.HEAP_BASE+i for i in (0, 128, 256, 1024, 2048, 2560, 3072, 8192)]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def machine(image, patch=None):
    c = x.Machine(image, patch)
    c.real = {
        0x21f3b70, 0x21f3e30, 0x21f4780, 0x21f4ae0, 0x21f5360, 0x21f5bf0, 0x21fee70, 0x21ffb50,
        0x22055b0, 0x22107b0, 0x2211b90, 0x221ea10, 0x2223920, 0x2256670, 0x2258bb0, 0x225ed90,
        0x226a3b0, 0x226a420, 0x226a990, 0x226aa10, 0x2278880, 0x2278950, 0x227e1b0, 0x227e2e0,
        0x228b190, 0x2290380, 0x2291cd0, 0x2293d70, 0x2298730, 0x22989a0, 0x22997f0, 0x22999e0,
        0x25e7540, 0x25e7670, 0x25e7940, 0x25e7c10, 0x25e8750, 0x25e8bf0, 0x25e9c70, 0x25e9f10,
        0x25ea4b0, 0x25ea780, 0x25ea910, 0x25eab50, 0x2751510, 0x2751d30, 0x289d170, 0x289f910,
        0x28a01e0, 0x28a4d20, 0x28e06b0, 0x28e0b30, 0x28e7450, 0x28e9920, 0x3677840, 0x367c8f0,
        0x3682290, 0x4207110, 0x4207950, 0x4593400, 0x45ef2b0, 0x45fd8e0, 0x4618510, 0x461d850,
        0x46216e0, 0x4645a30, 0x4651d20, 0x46577f0, 0x465fa90, 0x466e880, 0x46708b0, 0x46b4230,
        0x46b9320, 0x46ef580, 0x4713ba0, 0x4719120, 0x47324f0, 0x4733130, 0x4733480, 0x4734790,
    }
    c.memory.statics = image.relative().copy()
    c.memory.statics[0x64df508] = 0x64df508

    def copy(cpu):
        d, s, n = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        require(DATA <= d <= DATA+8192-n, "copy")
        cpu.memory.copy(d, s, n)
        cpu.regs[x.RAX] = d

    c.slots[0x64df508] = copy
    return c


def fixture(m, i, decided, wrap):
    def string(addr, ptr, value):
        if value is None:
            m.write(addr, 8, 1 << 63)
        else:
            b = value.encode()
            m.put_bytes(ptr, b)
            m.put_bytes(addr, struct.pack("<3Q", len(b), ptr, len(b)))

    def setting(addr, j):
        nums = [0, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1]
        m.write(addr, 8, int(not (j & 4)))
        if not j & 4:
            m.write(addr+8, 8, nums[(j >> 3) % 10])
        text = ('', '1.20', 'a\n\t"\\\0β')[(j >> 4) % 3]
        string(addr+16, TEXT+64*(j-i), None if j & 8 else text)
        m.put_bytes(addr+40, bytes((j//16 % 3, j//48 % 3, j & 3)))

    def ring(header, storage, n, stride):
        head = 1 if wrap and n else 0
        m.put_bytes(header, struct.pack("<4Q", 2, storage, head, n))
        return [storage + stride*((head+j) % 2) for j in range(n)]

    if decided:
        vote = STATE
        ring(STATE+240, VOTES, 0, 304)
    else:
        m.write(STATE, 8, 134)
        vote, = ring(STATE+240, VOTES, 1, 304)
        for offset in [240, 272]:
            m.put_bytes(vote+offset, struct.pack("<4Q", 0, 8, 0, 0))
    m.write(vote, 8, 109)
    setting(vote+8, i)
    for j, a in enumerate(ring(vote+56, COINS, i % 3, 72)):
        string(a, TEXT+512+64*j, ("A", "B\tβ")[j])
        setting(a+24, i+1+j)
    for j, a in enumerate(ring(vote+88, SCALARS, i//3 % 3, 56)):
        m.write(a, 1, j)
        setting(a+8, i+3+j)


def encode(c, i, decided, entry, named, wrap):
    m = c.memory
    m.reset(16384)
    c.seen.clear()
    fixture(m, i, decided, wrap)
    before = m.bytes_at(STATE, DATA-STATE)
    if entry == JSON:
        writer = OUT
        m.put_bytes(OUT, struct.pack("<3Q", 8192, DATA, 0))
        m.put_bytes(ENC, struct.pack("<4QB", OUT, OUT+64, 2, 0, 0))
        m.put_bytes(OUT+64, b"  ")
        c.run(entry, {x.RDI: STATE, x.RSI: ENC})
        require(c.regs[x.RAX] == 0 and m.read(ENC+24, 8) == 0, "JSON return")
        require({0x3677840, 0x46b9320, 0x46b4230, 0x47324f0, 0x4733130, 0x4733480}
                <= c.seen and (0x46219fd in c.seen) != decided
                and (0x36779f2 in c.seen) == decided, "TT path")
    else:
        writer = ENC+64 if entry == BUF else ENC
        m.put_bytes(writer, struct.pack("<4Q", 8192, DATA, 0, named << 24))
        if entry == BUF:
            m.put_bytes(ENC, struct.pack("<2Q", writer, named << 24))
        c.run(entry, {x.RDI: OUT, x.RSI: STATE, x.RDX: ENC})
        require(m.read(OUT, 8) == 2**63+4 and
                (0x28e0b30 if entry == VEC else 0x28e06b0) in c.seen, "MessagePack return")
    n = m.read(writer+16, 8)
    require(0 < n < 8192 and m.read(writer+8, 8) == DATA and
            before == m.bytes_at(STATE, len(before)), "writer bounds")
    return m.bytes_at(DATA, n)


def replay(path):
    image = x.load_image(expected=SHA)
    print("node #115", SHA)
    c = machine(image)
    raw = gzip.decompress((HERE / "oracle.txt.gz").read_bytes())
    if path:
        require(raw == Path(path).read_bytes(), "Rust encoder")
    expected = [bytes.fromhex(line) for line in raw.decode().splitlines()]
    require(len(expected) == 864, "Rust rows")
    print("Rust", len(expected), "encodings", sha256(raw).hexdigest())
    hits = set()
    for entry, modes in [(JSON, [0]), (VEC, [1, 2]), (BUF, [1, 2])]:
        runs = total = 0
        for i, decided, mode, wrap in product(range(144), range(2), modes, range(2)):
            data = encode(c, i, decided, entry, int(mode == 2), wrap)
            want = expected[6*i+3*decided+mode]
            require(data == want, f"stream {entry:#x} {i} {decided} {mode} {wrap}")
            hits.update(c.seen)
            total += len(data)
            runs += 1
        print(hex(entry), runs, "writes", total, "bytes")
    require(hits & image.fde_ends.keys() == c.real, "helper coverage")
    print(len(c.real), "FDE entries")
    # Patch only decoded instructions, never the image. Change m to n, corrupt
    # the inline null literal, then reverse the scalar discriminator.
    for site, old, new, index, a, b in [
        (0x46b4287, 0xd3, 0xcf, 0, b'"m":', b'"n":'),
        (0x46b42fa, 0x6e, 0x4e, 3, b'"m": null', b'"m": Null'),
        (0x4207953, 1, 0, 3, b'"usdtUsdcPx"', b'"nativePx"'),
    ]:
        require(image.blob[image.offset(site)] == old, "control site")
        altered = machine(image, {site: new})
        for decided in range(2):
            original = expected[6*index+3*decided]
            changed = encode(altered, index, decided, JSON, 0, 1)
            require(changed != original and changed == original.replace(a, b), "control")
        print(hex(site), "detected via both routes")


if __name__ == "__main__":
    check_manifest()
    replay(sys.argv[1] if len(sys.argv) > 1 else None)

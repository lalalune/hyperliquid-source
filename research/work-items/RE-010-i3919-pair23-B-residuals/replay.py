"""Replay both #115 Pc writers against the stock Rust probe. No ELF execution."""
import struct
import subprocess
import sys

from compare import BORROWED, OWNED, TARGET, code, disasm, load_image, sha
from x86_115 import HEAP_BASE, Machine, RDI, RSI, RDX, RCX, R8, R9, RAX

# All ordinary calls in the successful and borrowed-failure cases execute as
# interpreted target instructions except for memcpy and the raw allocation.
REAL = {
    0x3D52310, 0x3D4F6D0, 0x3D50270, 0x3D4F9A0, 0x3D50540, 0x41C6110,
    0x3D517E0, 0x3D51450, 0x3D51D10, 0x3D51F40, 0x3D520D0, 0x43BD910,
}
OUT, RECORD, SERIALIZER, VEC, BUFFER = (HEAP_BASE + n for n in (0, 64, 128, 192, 256))
MEMCPY, GROW = 0x64DF508, 0x43BD550
ERROR = 1 << 63
LIMITS = (0, 1, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1)
SPECIAL = ((255, 256, 9), (65536, 2**32, 128), (0, 1, 0))


def memcpy(m):
    dst, src, n = (m.regs[i] for i in (RDI, RSI, RDX))
    assert n == 1 and src in (0x79C5D4, 0x79C6DD, 0x79D2D8)
    m.memory.copy(dst, src, n)
    m.regs[RAX] = dst


def replay(m, entry, named, fields, capacity, deny=False):
    p, pp, c = fields
    mem = m.memory
    mem.reset(2048)
    vec = VEC if entry == BORROWED else SERIALIZER
    row = struct.pack("<4Q", int(c is not None), c if c is not None else 0xF00D, p, pp)
    mem.put_bytes(RECORD, row)
    mem.put_bytes(vec, struct.pack("<3Q", capacity, BUFFER if capacity else 1, 0))
    if entry == BORROWED:
        mem.write(SERIALIZER, 8, vec)
    mem.write(SERIALIZER + (11 if entry == BORROWED else 27), 1, named)
    requests = []

    def grow(m):
        dst, old, ptr, new, align, size = (m.regs[i] for i in (RDI, RSI, RDX, RCX, R8, R9))
        assert (old, ptr) == (mem.read(vec, 8), mem.read(vec+8, 8))
        assert old < new <= 128 and align == size == 1
        requests.append(new)
        addr = BUFFER + len(requests)*256
        assert addr + new < HEAP_BASE + 2048
        if old and not deny:
            mem.copy(addr, ptr, old)
        mem.write(dst, 8, int(deny))
        mem.write(dst+8, 8, 0 if deny else addr)
        mem.write(dst+16, 8, 0 if deny else new)
        m.regs[RAX] = dst

    m.real = REAL
    m.calls[GROW] = grow
    m.slots[MEMCPY] = memcpy
    mem.statics[MEMCPY] = MEMCPY
    assert m.run(entry, {RDI: OUT, RSI: RECORD, RDX: SERIALIZER}) == OUT
    assert mem.bytes_at(RECORD, 32) == row
    length = mem.read(vec+16, 8)
    assert length <= mem.read(vec, 8)
    ptr = mem.read(vec+8, 8)
    if deny:
        assert len(requests) == 1 and mem.read(vec, 8) == capacity
        assert ptr == (BUFFER if capacity else 1)
        assert mem.read(OUT, 8) == ERROR
        status = (mem.read(OUT+8, 8), mem.read(OUT+16, 8))
    else:
        assert mem.read(OUT, 8) == ERROR+4
        status = None
    if ptr != 1:
        assert mem.bytes_at(ptr+length, 8) == bytes([0xA5])*8
    return mem.bytes_at(ptr, length) if length else b"", status, requests


def fixture_rows():
    # All eight presence masks with a staggered set of width boundaries.
    rows = []
    for i, v in enumerate(LIMITS):
        for mask in range(8):
            p = (v or 1) if mask & 1 else 0
            pp = (LIMITS[(i+4) % len(LIMITS)] or 1) if mask & 2 else 0
            c = v if mask & 4 else None
            rows.append((p, pp, c))
    return list(dict.fromkeys(rows + list(SPECIAL)))


def chunks(wire, named):
    # For capacity denial, predict the maximal sequence of complete writes.
    # Each (bytes, error-kind) is a marker write (0) or a payload write (1).
    yield wire[:1], 0
    cursor = 1
    for _ in range(wire[0] & 15):
        if named:
            assert wire[cursor] == 0xA1
            yield wire[cursor:cursor+1], 0
            yield wire[cursor+1:cursor+2], 1
            cursor += 2
        tag = wire[cursor]
        yield wire[cursor:cursor+1], 0
        cursor += 1
        if tag > 127:
            n = {0xCC: 1, 0xCD: 2, 0xCE: 4, 0xCF: 8}[tag]
            yield wire[cursor:cursor+n], 1
            cursor += n
    assert cursor == len(wire)


def main():
    image = load_image()
    print("RE-010-i3919-pair23-B-residuals", TARGET)
    for a in sorted(REAL | {BORROWED, OWNED, GROW}):
        body = code(image, a)
        print("fde", hex(a), len(body), sha(body))
    assert (MEMCPY, 6, 0, 7) in image.relocations()
    m = Machine(image)
    rows = fixture_rows()
    stdin = "".join(f"{p} {pp} {c if c is not None else '-'}\n" for p, pp, c in rows)
    result = subprocess.run([sys.argv[1]], input=stdin, text=True, capture_output=True, check=True)
    successes = failures = tight = 0
    print("rust_stdout_sha256", sha(result.stdout.encode()))
    for fields, line in zip(rows, result.stdout.splitlines(), strict=True):
        for named, wire in enumerate(map(bytes.fromhex, line.split())):
            assert len(line.split()) == 2
            growth = []
            for entry in (BORROWED, OWNED):
                for cap in (128, 0):
                    out, _, requested = replay(m, entry, named, fields, cap)
                    assert out == wire, (entry, named, fields, cap, out, wire)
                    assert bool(requested) == (cap == 0)
                    successes += 1
                    if requested:
                        growth.append("/".join(map(str, requested)))
            print("success", *fields, named, wire.hex(), *growth)
            if fields not in SPECIAL:
                continue
            for cap in range(len(wire)):
                if cap:
                    out, _, requested = replay(m, OWNED, named, fields, cap)
                    assert out == wire and requested
                    print("tight", *fields, named, cap, out.hex(), *requested)
                    tight += 1
                prefix = b""
                for part, kind in chunks(wire, named):
                    if len(prefix) + len(part) > cap:
                        break
                    prefix += part
                out, status, requested = replay(m, BORROWED, named, fields, cap, True)
                assert out == prefix and status == (kind, 0x2600000003), (fields, named, cap, out, prefix, status)
                failures += 1
                print("denied", *fields, named, cap, out.hex() or "-", *status, *requested)
    print("totals rows/success/tight/denied/steps", len(rows), successes, tight, failures, m.steps)
    for a in sorted(REAL | {BORROWED, OWNED}):
        start, end = image.exact_fde(a)
        observed = {addr for addr in m.seen if start <= addr < end}
        decoded = {i.address for i in disasm(code(image, a), a)}
        assert observed and observed <= decoded
        print("visited/decoded instruction starts", hex(a), len(observed), len(decoded))
    # Independent controls at both writer entries, changing only the first
    # map-vs-array branch. No stored file, compiled code or address is altered.
    for entry in (BORROWED, OWNED):
        at = entry + 0x37
        assert code(image, entry)[0x37] == 0x74
        altered = Machine(image, {at: 0x75})
        out, _, _ = replay(altered, entry, 1, SPECIAL[0], 128)
        reference = result.stdout.splitlines()[rows.index(SPECIAL[0])].split()[1]
        assert out.hex() != reference and out[0] == 0x93
        print("control rejected", hex(at), reference, out.hex())


if __name__ == "__main__":
    main()

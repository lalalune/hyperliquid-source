"""Static #115 claim failure evidence. Run from repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("wrong node")
print("node", digest)
elf = ELFFile(node.open("rb"))
hdr = elf.get_section_by_name(".eh_frame_hdr")
index = hdr.data()
if index[:4] != bytes.fromhex("011b033b"):
    raise ValueError("unexpected frame table encoding")
frames = elf.get_section_by_name(".eh_frame")
eh = frames.data()
decoder = Cs(CS_ARCH_X86, CS_MODE_64)


def read(va, size):
    off, = elf.address_offsets(va, size)
    elf.stream.seek(off)
    return elf.stream.read(size)


def body(start, stop, ranges=()):
    # Header pairs are data-relative. FDE initial_location is PC-relative.
    right, = unpack_from("<I", index, 8)
    left = 0
    while left < right:
        mid = (left + right) // 2
        delta, = unpack_from("<i", index, 12 + mid * 8)
        if hdr["sh_addr"] + delta < start:
            left = mid + 1
        else:
            right = mid
    delta, rel = unpack_from("<ii", index, 12 + left * 8)
    va = hdr["sh_addr"] + rel
    pos = va - frames["sh_addr"]
    size, back, pc, length = unpack_from("<IIiI", eh, pos)
    cie = pos + 4 - back
    if (hdr["sh_addr"] + delta, va + 8 + pc, length) != (start, start, stop-start):
        raise ValueError("FDE mismatch")
    if eh[cie+8:cie+12] == b"\x01zR\0":
        assert eh[cie+16] == 0x1b
    else:
        assert eh[cie+8:cie+14] == b"\x01zPLR\0" and eh[cie+23:cie+25] == b"\x1b\x1b"
    buf = read(start, length)
    print(f"FDE {va:x} CIE +{cie:x} [{start:x},{stop:x})", eh[pos:pos+size+4].hex())
    print("body", sha256(buf).hexdigest())
    listing = list(decoder.disasm(buf, start))
    assert listing[-1].address + listing[-1].size == stop
    for op in listing:
        if ranges and not any(a <= op.address < b for a, b in ranges):
            continue
        print(f"{op.address:x} {op.bytes.hex():22} {op.mnemonic} {op.op_str}".rstrip())
    return va


def sites(fde, start):
    assert read(fde+16, 1) == b"\x04"
    addr = fde + 17 + unpack_from("<i", read(fde+17, 4))[0]
    head = read(addr, 4)
    assert head[:3] == b"\xff\xff\x01" and head[3] < 128
    data = read(addr+4, head[3])
    print(f"LSDA {addr:x}", (head+data).hex())
    values = []
    n = shift = 0
    for byte in data:
        n |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            values.append(n)
            n = shift = 0
    assert shift == 0 and len(values) % 4 == 0
    rows = {}
    for i in range(0, len(values), 4):
        off, length, pad, action = values[i:i+4]
        pc = start + off
        assert length == 5 and action == 0 and read(pc, 1) == b"\xe8"
        target = pc + 5 + unpack_from("<i", read(pc+1, 4))[0]
        rows[pc] = (target, start + pad if pad else 0)
        print(f"call {pc:x} -> {target:x} cleanup {rows[pc][1]:x}")
    return rows


def check_edges(get):
    for addr, expected in (
        (0x628c0c2, "4885c00f84ee000000"), (0x628c1b9, "4889f05bc3"),
        (0x61c1e61, "f0480fb15510757c"), (0x61c1e70, "741e"),
        (0x61c1ea1, "ebcf"), (0x61c1f0a, "e9ddfeffff")):
        if get(addr, len(expected)//2).hex() != expected:
            raise ValueError(hex(addr))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable assertions")
    body(0x628c0b0, 0x628c1d6)
    hot = body(0x61c1e10, 0x61c1f0f)
    cold = body(0x61c1dec, 0x61c1e0a)
    assert sites(hot, 0x61c1e10) == {
        0x61c1e24: (0x60d5cd0, 0), 0x61c1e90: (0x628c0b0, 0x61c1f03),
        0x61c1ea8: (0x61c4080, 0), 0x61c1eec: (0x628c0b0, 0x61c1f03)}
    assert sites(cold, 0x61c1dec) == {0x61c1e05: (0x63f0a50, 0)}
    check_edges(read)
    for bad in (0x628c0c2, 0x61c1e61, 0x61c1ea1, 0x61c1f0a):
        def changed(addr, length):
            data = bytearray(read(addr, length))
            if addr == bad:
                data[-1] ^= 1
            return data
        try:
            check_edges(changed)
        except ValueError as error:
            assert str(error) == hex(bad)
            print("rejected displacement mutation", error)
        else:
            raise AssertionError("mutation survived")

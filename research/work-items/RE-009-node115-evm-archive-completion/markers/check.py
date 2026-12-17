"""RE-009. Static reads of selected x86-64 instructions, data and relocations."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

image = bytearray(Path("artifacts/node/115/hl-node").read_bytes())
digest = sha256(image).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("wrong ELF")
print("Linux x86-64 #115", digest)


def verify(verbose):
    def expect(offset, value):
        if image[offset:offset + len(value)] != value:
            raise ValueError(hex(offset))

    def code(pc, pattern):
        raw = bytes.fromhex(pattern)
        expect(pc - 0x1000, raw)
        if verbose:
            print(hex(pc), raw.hex())
        return pc + len(raw)

    def edge(pc, prefix, target):
        pos = code(pc, prefix)
        delta, = unpack_from("<i", image, pos - 0x1000)
        if pos + 4 + delta != target:
            raise ValueError(hex(pc))
        if verbose:
            print(" ->", hex(target))

    slots = {0x64e0a28: 0x1502b80, 0x64e0a00: 0x1502da0, 0x64e0950: 0x1500d20,
             0x64df6e8: 0x141e3a0, 0x648b938: 0x7d2298, 0x64e09e0: 0x1505a50,
             0x63fc108: 0x43caab, 0x64df4a0: 0x635de30}
    for slot, kind, dest in iter_unpack("<QQq", image[0x6be8:0x16a8b0]):
        if slot in slots:
            if kind != 8 or slots.pop(slot) != dest:
                raise ValueError(hex(slot))
            if verbose:
                print("RELATIVE", hex(slot), hex(dest))
    if slots:
        raise ValueError(slots)

    # The collector returns the selected count at +148 and row pointers at +140.
    edge(0x38c4361, "e8", 0x3d71420)
    code(0x38c478a, "488b9c2448010000 4c8d3cdd00000000")
    code(0x38c47b7, "4c8bb42440010000")
    edge(0x38c4a3b, "4d85ed 0f84", 0x38c4cac)
    edge(0x38c4cdf, "ff15", 0x64e0950)
    code(0x38c4ce5, "84c0 742b")
    edge(0x38c4cfc, "ff15", 0x64e0a28)
    edge(0x1502ba8, "ff15", 0x64e0950)
    edge(0x1502bb0, "84c0 0f84", 0x1502cfb)
    code(0x38c4d02, "803c2401 7560 488b7c2408 488b07 ff10 eb54")
    edge(0x38c4d24, "ff15", 0x64e0950)
    code(0x38c4d2a, "84c0 743a")
    edge(0x38c4d55, "ff15", 0x64e0a00)
    code(0x38c4d5b, "4885c0 7408 488b08 4889c7 ff11")
    code(0x38c4d68, "4c8ba42438010000 31db")
    edge(0x38c4d80, "4939df 740f 498b3c1e 4883c308 e8", 0x4468b70)
    code(0x38c4d92, "ebec")

    # Two Display arguments. The first reads pointer/length at +8/+16.
    edge(0x4468b7c, "488d05", 0x43cd590)
    code(0x43cd593, "488b7708 488b5710")
    edge(0x4468b88, "488d05", 0x648b938)
    expect(0x648b940 - 0x2000, (12).to_bytes(8, "little"))
    expect(0x7d2298, b"TAR_COMPLETE")
    edge(0x4468ba0, "488d35", 0x43aa84)
    expect(0x43aa84, b"\xc0\x01/\xc0\0")
    edge(0x4468baf, "ff15", 0x64df6e8)
    edge(0x4468bbf, "488d15", 0x63fc108)
    expect(0x43caab, b"base/src/fu.rs")
    if unpack_from("<QII", image, 0x63fc110 - 0x2000) != (14, 256, 23):
        raise ValueError("source location")
    edge(0x4468bc9, "ff15", 0x64e09e0)
    code(0x4468bcf, "4885c0 7408 488b08 4889c7 ff11 488b3424 4885f6 740b")
    edge(0x4468bea, "ff15", 0x64df4a0)


verify(True)
print("PASS completion arms, marker loop, slash, TAR_COMPLETE, error release")
for offset in (0x38c4d2d - 0x1000, 0x38c4d8c - 0x1000, 0x43aa86, 0x7d2298,
               0x4468bd2 - 0x1000, 0x4468bda - 0x1000):
    image[offset] ^= 1
    try:
        verify(False)
    except ValueError as error:
        print("rejected bit flip at", hex(offset), "in block", error)
    else:
        raise ValueError("mutation survived")
    finally:
        image[offset] ^= 1

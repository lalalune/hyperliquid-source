"""Independent projection of the successful buffer and padding path."""
def samples():
    return [b"", bytes.fromhex("fbff"), *[bytes([i]) for i in range(256)],
            *[bytes((i * 79 + n) % 256 for i in range(n)) for n in range(1, 513)]]

def project(raw, alphabet, padded):
    quotient, rem = divmod(len(raw), 3)
    size = quotient * 4
    if rem:
        size += 4 if padded else rem + 1
    out = bytearray()
    for offset in range(0, len(raw), 3):
        part = raw[offset:offset + 3]
        bits = int.from_bytes(part.ljust(3, b"\0"), "big")
        for shift in (18, 12, 6, 0)[:len(part) + 1]:
            out.append(alphabet[(bits >> shift) & 63])
    if rem and padded:
        for n in range(1, 4):
            out.append(0x3d)
            if n ^ rem == 3:
                break
    assert len(out) == size
    return bytes(out)

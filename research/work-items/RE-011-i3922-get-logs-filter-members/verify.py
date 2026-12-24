#!/usr/bin/env python3
"""Reads the member handling of the #115 eth_getLogs filter visitor from its bytes. Static only."""
import hashlib
import pathlib
import struct

ROOT = pathlib.Path(__file__).resolve().parents[3]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA = (ROOT / "artifacts/node/115/hl-node").read_bytes()
# seen test: (compare VA, compare bytes, `jne` VA, error block, name)
SEEN = [
    (0x26E73BA, "4883bc24f000000007", 0x26E73C3, 0x26E952A, "fromBlock"),
    (0x26E741A, "4883bc24e800000007", 0x26E7423, 0x26E9597, "toBlock"),
    (0x26E7050, "807c241702", 0x26E7055, 0x26E93B9, "blockHash"),
    (0x26E70EE, "807c243803", 0x26E70F3, 0x26E9426, "address"),
    (0x26E7194, "4d39fd", 0x26E7197, 0x26E9319, "topics"),
]
# Every name comparison that fails ends here.
UNKNOWN = 0x26E7D4E
MISS = [0x26E704A, 0x26E70E8, 0x26E7154, 0x26E7173]


def sections(data):
    table, = struct.unpack_from("<Q", data, 0x28)
    count, = struct.unpack_from("<H", data, 0x3C)
    return [struct.unpack_from("<IIQQQQIIQQ", data, table + 64 * i) for i in range(count)]


SECTIONS = sections(DATA)


def read(data, va, size):
    for s in SECTIONS:
        if s[3] and s[1] != 8 and s[3] <= va and va + size <= s[3] + s[5]:
            at = s[4] + va - s[3]
            return bytes(data[at:at + size])
    raise ValueError(f"{va:#x} is not stored")


def rel32(data, va, prefix):
    """Target of an instruction made of `prefix` and a 32-bit displacement."""
    raw = read(data, va, len(prefix) + 4)
    if raw[:len(prefix)] != prefix:
        raise ValueError(f"{va:#x}: {raw.hex()}")
    return va + len(raw) + struct.unpack("<i", raw[len(prefix):])[0]


def relative_relocations(data, start, end):
    out = {}
    for s in SECTIONS:
        if s[1] == 4:
            for at in range(s[4], s[4] + s[5], 24):
                where, info, addend = struct.unpack_from("<QQq", data, at)
                if start <= where < end:
                    if info != 8:
                        raise ValueError("not R_X86_64_RELATIVE")
                    out[where] = addend
    return out


def check(data, relocations):
    for va, compare, branch, block, name in SEEN:
        if read(data, va, len(compare) // 2).hex() != compare:
            raise ValueError(f"{name}: compare at {va:#x}")
        if rel32(data, branch, b"\x0f\x85") != block:
            raise ValueError(f"{name}: branch at {branch:#x}")
        code = read(data, block, 120)
        leas = [rel32(data, block + i, code[i:i + 3]) for i in range(len(code) - 7)
                if code[i:i + 3] in (b"\x48\x8d\x05", b"\x48\x8d\x3d")]
        text = next((read(data, t, len(name)) for t in leas if 0x5F3000 <= t < 0x5F4000), None)
        if text != name.encode():
            raise ValueError(f"{name}: error names {text}")
        if 0x43351A not in leas:
            raise ValueError(f"{name}: not the duplicate message")
    if read(data, 0x43351B, 17) != b"duplicate field `":
        raise ValueError("duplicate message")
    for va in MISS:
        if rel32(data, va, b"\x0f\x85") != UNKNOWN:
            raise ValueError(f"name miss at {va:#x}")
    fields = rel32(data, 0x26E7D67, b"\x48\x8d\x15")
    if read(data, 0x26E7D6E, 5) != b"\xb9\x05\0\0\0":
        raise ValueError("five expected names")
    if rel32(data, 0x26E7D7B, b"\xe8") != 0x2CF1270:
        raise ValueError("unknown-field constructor")
    names = []
    for i in range(5):
        size, = struct.unpack("<Q", read(data, fields + 16 * i + 8, 8))
        names.append(read(data, relocations[fields + 16 * i], size).decode())
    if sorted(names) != sorted(row[4] for row in SEEN):
        raise ValueError(f"expected names {names}")
    if read(data, rel32(data, 0x2CF1299, b"\x48\x8d\x3d") + 1, 15) != b"unknown field `":
        raise ValueError("unknown message")
    return names


def main():
    if hashlib.sha256(DATA).hexdigest() != SHA:
        raise ValueError("wrong target")
    relocations = relative_relocations(DATA, 0x6437248, 0x6437248 + 80)
    names = check(DATA, relocations)
    print("known members:", ", ".join(names))
    print("each repeats into `duplicate field`; any other name reaches `unknown field`")
    controls = [row[2] + 2 for row in SEEN] + [row[0] for row in SEEN] + [va + 2 for va in MISS]
    controls += [0x26E7D6F, 0x26E7D7C, 0x43351B, 0x2CF129C]
    for va in controls:
        section = next(s for s in SECTIONS if s[3] and s[1] != 8 and s[3] <= va < s[3] + s[5])
        at = section[4] + va - section[3]
        try:
            check(Patched(at), relocations)
        except (ValueError, StopIteration, KeyError):
            continue
        raise SystemExit(f"changed byte at {va:#x} was accepted")
    print(f"{len(controls)}/{len(controls)} changed bytes refused")


class Patched:
    """The target with one byte flipped, without copying it."""

    def __init__(self, at):
        self.at = at

    def __getitem__(self, key):
        raw = bytearray(DATA[key])
        if key.start <= self.at < key.stop:
            raw[self.at - key.start] ^= 1
        return bytes(raw)


if __name__ == "__main__":
    main()

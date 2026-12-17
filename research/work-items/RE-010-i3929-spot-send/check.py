#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset. .rodata has no difference.

CALLS = {
    0x245B84A: (0x2C00460, "the amount and the request"),
    0x2C005D7: (0x2BFD360, "the body"),
    0x2BFD9FC: (0x4200D90, "family 0"),
    0x2BFDA6B: (0x2BFAD60, "the fee"),
    0x2BFDEA2: (0x2BFC4E0, "a token that can pay it"),
    0x2BFE5FC: (0x3BFA910, "the debit"),
    0x2BFE736: (0x2C01920, "the other account"),
    0x2C01E42: (0x3BFA910, "the credit"),
    0x2C01E8C: (0x2C01570, "what waits for the account"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x245B7CA: (0x64E0B88, 0x150D640, "the address"),
    0x2C004C3: (0x64E50F8, 0x46DBBA0, "the token"),
    0x2C004E9: (0x64E4E60, 0x43099F0, "the number"),
    0x2C0053E: (0x64E6468, 0x421E9D0, "and its units"),
    0x2BFD841: (0x64E7A20, 0x421A740, "three special families"),
    0x2BFD899: (0x64E7A28, 0x3C49440, "is the receiver frozen"),
    0x2BFDBF3: (0x64E64A0, 0x3BF4FA0, "the balance"),
    0x2BFE120: (0x64E5AF8, 0x3BF4B00, "the hold"),
    0x46DBBD7: (0x64DFCB8, 0x167FF90, "the text is split"),
    0x46DBC71: (0x64EAEB8, 0x5BB84D0, "the identifier"),
    0x46DBCA6: (0x64E9670, 0x3C49540, "its token"),
    0x5BB88EC: (0x64E0B90, 0x5C4DAB0, "each byte"),
}
CODE = {
    0x2BFD49D: ("80beac42000000", "are spot sends off"),
    0x2BFD499: ("66bb0801", "then 0x108"),
    0x2BFD616: ("66bbed00", "the sender is 0xed"),
    0x2BFD641: ("66bb1c00", "an address in the table at +0xa18 is 0x1c"),
    0x2BFD663: ("660f7405056585fd", "and so is 0xff..ff"),
    0x2BFD68B: ("83bc240003000003", "a send that a user signs"),
    0x2BFD832: ("66bb7101", "is 0x171 to a special address"),
    0x2BFD8A7: ("66bb6e01", "a frozen account is 0x16e"),
    0x2BFD8C7: ("83ba8000000001", "is there a native token"),
    0x2BFD8D0: ("483bb288000000", "and is it this one"),
    0x2BFD8EA: ("c784243002000022222222", "0x22..22 if so"),
    0x2BFD91D: ("c684242002000020", "0x20 and the index if not"),
    0x2BFDA0B: ("ba5f010000", "another system address is 0x15f"),
    0x2BFDABF: ("66b85f01", "and 0x22..22 too"),
    0x2BFDD2C: ("6641c7060601", "too little is 0x106"),
    0x2BFE5EF: ("b901000000", "a debit"),
    0x2C00539: ("ba01000000", "the tolerant mode"),
    0x2C00527: ("0fb64c0849", "with the decimals at +0x49"),
    0x2C005BE: ("48c744242003000000", "kind 3"),
    0x2C01E3B: ("31c9", "a credit"),
    0x3BF50B6: ("4801f3", "what is on hold and the amount"),
    0x3BF50B9: ("4839cb", "up to the total"),
    0x3BFA9FF: ("743c", "a debit or a credit, after the row is made"),
    0x3BFAA14: ("4c29e8", "the debit also takes from the hold"),
    0x46DBC08: ("4883bc24a000000002", "two parts"),
    0x46DBD0B: ("41813e55534443", "USDC is token 0"),
    0x46DBD14: ("41813e50555252", "PURR is token 1"),
    0x46DBCE4: ("483b6c0840", "the name has to be that of the token"),
    0x5BB84F4: ("81f930780000", "0x is optional"),
    0x5BB88F2: ("833c2403", "nothing after 16 bytes"),
    0x5C4DBDF: ("49be0026000001000000", "tab, line feed, carriage return and space are skipped"),
}


def relative(data: bytes, at: int) -> int:
    return struct.unpack_from("<i", data, at)[0]


def check(data: bytes) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        at = address - TEXT
        if data[at] != 0xE8 or address + 5 + relative(data, at + 1) != target:
            bad.append(f"{address:#x} {what}")
    for address, (slot, target, what) in SLOTS.items():
        at = address - TEXT
        row = struct.pack("<QQq", slot, 8, target)
        if data[at : at + 2] != b"\xff\x15" or address + 6 + relative(data, at + 2) != slot:
            bad.append(f"{address:#x} {what}")
        elif row not in data[:0x200000]:
            bad.append(f"{slot:#x} {what}")
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if data[address - TEXT :][: len(want)] != want:
            bad.append(f"{address:#x} {what}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    if bad := check(data):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail, and so must each relocation.
    offsets = [address - TEXT + 1 for address in [*CALLS, *SLOTS, *CODE]]
    offsets += [data.index(struct.pack("<QQ", slot, 8)) + 16 for slot, _, _ in SLOTS.values()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    print(f"{len(offsets)} anchors match, and each rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())

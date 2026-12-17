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
    0x5A04FE9: (0x5483850, "the begin-block work"),
    0x5A052ED: (0x5486610, "then the signers of the whole block"),
    0x5921F1F: (0x4D907C0, "the class of the action"),
    0x4D90857: (0x55FEDB0, "the lookup of a known user"),
    0x2C75F2F: (0x29DFEA0, "the volume of the owner"),
    0x2C75F4F: (0x294BCD0, "then of its sub-accounts"),
    0x55FEDE4: (0x4716B00, "the key in agent_to_user"),
    0x5867742: (0x54848E0, "one action"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x54BAD84: (0x64E7900, 0x3BE8660, "removal of what is due"),
    0x54BB0AA: (0x64E7908, 0x3BE7FC0, "the sweep"),
    0x5484BA8: (0x64E7EE8, 0x3BE7E80, "the nonces of a key"),
    0x54BAE64: (0x64E0F58, 0x1567AD0, "the hour of the last clock"),
}
CODE = {
    0x55FEDD8: ("488dbe803b0000", "agent_to_user is at +0x3b80"),
    0x55FEE01: ("498b87d0070000", "then the perpetual accounts"),
    0x55FEEF7: ("4d8ba700040000", "then the spot accounts"),
    0x55FEFBE: ("66b85b00", "if none has it 0x5b"),
    0x4D907FE: ("488d0d9346b8fb", "the table of the classes"),
    0x59222BB: ("0f280424", "the account that was found"),
    0x59222BF: ("0f114303", "at +3"),
    0x59222D6: ("f3410f6f06", "the key that signed"),
    0x59222DB: ("f30f7f432b", "at +0x2b"),
    0x5484BA0: ("488db424d0010000", "the nonces are of +0x2b"),
    0x5484B99: ("498dbef03a0000", "in the tracker at +0x3af0"),
    0x5484D16: ("4c8b7c2408", "the usage is of +3"),
    0x54BAD4E: ("4c8db3f03a0000", "the tracker in the begin-block work"),
    0x54BAE83: ("f20f10055de5f9fa", "a duration"),
    0x54BAF4B: ("38c3", "are the hours the same"),
    0x54BAF4D: ("0f8447020000", "then there is no sweep"),
    0x3BE8679: ("4881c720010000", "user_to_pending_agent_removals at +0x120"),
    0x3BE8809: ("498db690000000", "agent_to_user"),
    0x3BE88B6: ("498db6d8000000", "and the nonces, unless the key has usage"),
    0x2C75F54: ("483d80969800", "less than 100,000 USD of volume"),
    0x2C75FE7: ("4883fa46", "one for each 100,000,000 USD, up to 70"),
    0x2C75FF5: ("4983c10a", "and 10 more"),
}
# Data before .text has no difference between address and file offset.
DATA = {
    0x4593E8: ("0000000000002440", "10.0 seconds"),
    0x914EA0: ("b4b94704", "class 3 goes to the lookup"),
    0x79DD60: ("0302030303030303030203020303030302020303010203030300030303020203030302030303030302020303030202020202020203020203040402040202020203030202030204040302030202020303030302030202020202030303", "the class of each action"),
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
    for address, (want, what) in DATA.items():
        want = bytes.fromhex(want)
        if data[address:][: len(want)] != want:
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
    offsets += list(DATA)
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

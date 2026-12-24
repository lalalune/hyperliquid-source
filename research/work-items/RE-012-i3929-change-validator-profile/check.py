#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Command dispatch table 0x60411c (RE-012-node115-cli-command-target-table): index 12.
TABLE = 0x60411C
CASES = {12: 0x2AE481B}

# Instruction bytes. A RIP-relative or direct-call operand is named by the address it reaches;
# the operand is the last four bytes of the instruction.
CODE = {
    # Selector: the parent's +0xc0 qword minus 2, index 12 on borrow (tags 0 and 1).
    0x2AE4586: ("488d83c0000000", None, "selector: parent +0xc0"),
    0x2AE4593: ("4883e902", None, "selector: minus 2"),
    0x2AE4597: ("ba0c000000", None, "selector: index 12 by default"),
    0x2AE459C: ("480f43d1", None, "selector: tag - 2 unless it borrowed"),
    0x2AE45A7: ("488d0d", TABLE, "selector: table base"),
    # Case entry: the arguments move into the executor.
    0x2AE481B: ("c6831702000000", None, "case entry: executor +0x217 cleared"),
    0x2AE4822: ("0f1083d0000000", None, "abci_state_fln from +0xd0"),
    0x2AE4857: ("0f1083e8000000", None, "name from +0xe8"),
    0x2AE4893: ("0f108300010000", None, "description from +0x100"),
    0x2AE483E: ("8b8b18010000", None, "node_ip tag and octets from +0x118"),
    0x2AE48A1: ("0fb68b1d010000", None, "disable_delegations from +0x11d"),
    0x2AE48AE: ("0fb68b33010000", None, "unjailed from +0x133"),
    0x2AE48BB: ("488b8bc8000000", None, "commission_bps value from +0xc8"),
    0x2AE48C2: ("488903", None, "commission_bps tag (the selector qword) to +0x0"),
    0x2AE48C9: ("0f10831e010000", None, "signer from +0x11e"),
    0x2AE4913: ("ff15", 0x64E73D8, "the wallet loader"),
    # Only a set node_ip reads the state file and checks the public IP.
    0x2AE4919: ("488d83e9010000", None, "node_ip tag at +0x1e9"),
    0x2AE4920: ("803800", None, "node_ip: is it set?"),
    0x2AE4923: ("0f84", 0x2AE4BE2, "node_ip unset: straight to the nonce"),
    0x2AE4943: ("ff15", 0x64E73D0, "the abci state loader"),
    0x2AE496C: ("4805580e0000", None, "the validator map at state +0xe58"),
    0x2AE497D: ("e8", 0x2DB0380, "the wallet's validator"),
    0x2AE4988: ("0f84", 0x2AE5FA6, "no validator: unwrap panic"),
    0x2AE4998: ("413b442438", None, "stored IP at +0x38 against the new IP"),
    0x2AE49AE: ("ff15", 0x64E0B48, "the public IP lookup"),
    0x2AE49FD: ("ff15", 0x64E1F70, "the IP parser"),
    0x2AE4A2A: ("41390f", None, "public IP against the new IP"),
    0x2AE4A2D: ("0f85", 0x2AE6301, "mismatch: assert_eq failure"),
    0x2AE4AD4: ("488d05", 0x445E36, "template checking reachability"),
    0x2AE4B39: ("488d3d", 0x43460D, "warning template"),
    0x2AE4B48: ("ff15", 0x64E0AE8, "_print"),
    0x2AE4BA1: ("e8", 0x2AE6D70, "the reachability check future"),
    0x2AE5FA6: ("488d3d", 0x6447D58, "unwrap location hl_node.rs:282:107"),
    0x2AE5FAD: ("ff15", 0x64DF830, "option unwrap failure"),
    0x2AE5FBF: ("488d3d", 0x605542, "Result::unwrap message"),
    0x2AE5FCD: ("4c8d05", 0x6447D70, "unwrap location hl_node.rs:286:55"),
    0x2AE5FE1: ("ff15", 0x64DF6A0, "result unwrap failure"),
    0x2AE6320: ("488d0d", 0x44D9D9, "assert message node ip must match"),
    0x2AE6327: ("4c8d0d", 0x6447D88, "assert location hl_node.rs:289:25"),
    0x2AE6343: ("e8", 0x2CACA58, "assert_failed"),
    # The request, inline at 0xd0(%rsp).
    0x2AE4BE2: ("ff15", 0x64E0A68, "one nonce"),
    0x2AE4BE8: ("48ba0000000000000080", None, "ChangeProfile niche 0x8000000000000000"),
    0x2AE4CDC: ("48c78424d000000001000000", None, "request Some(nonce) tag"),
    0x2AE4CE8: ("48898424d8000000", None, "request nonce"),
    0x2AE4CF0: ("48c78424e000000097000000", None, "action tag 0x97 (CValidatorAction)"),
    0x2AE4CFC: ("48899424e8000000", None, "the niche at +0x18"),
    0x2AE4D04: ("4c898c24f0000000", None, "commission_bps tag at +0x20"),
    0x2AE4D0C: ("4c899424f8000000", None, "commission_bps value at +0x28"),
    0x2AE4D14: ("48898c2400010000", None, "name at +0x30"),
    0x2AE4D1C: ("4889b42418010000", None, "description at +0x48"),
    0x2AE4D24: ("4488842435010000", None, "disable_delegations at +0x65"),
    0x2AE4D2C: ("44889c2436010000", None, "signer tag at +0x66"),
    0x2AE4D34: ("4088bc244b010000", None, "unjailed at +0x7b"),
    0x2AE4D3C: ("4c89b424d0010000", None, "wallet"),
    0x2AE4D44: ("c68424d801000000", None, "vault None"),
    0x2AE4D4C: ("4088ac24ed010000", None, "chain byte"),
    0x2AE4D64: ("ff15", 0x64E6C60, "the request builder"),
    0x2AE4DA8: ("e8", 0x2AE7FD0, "poll the send"),
}

DATA = {
    0x445E36: b">checking reachability first before changing validator ip from \xc0\x04 to \xc0\x00",
    0x44D9D9: b"9node ip to change to must match the machine's public ip: \xc0\x00",
    0x605542: b"called `Result::unwrap()` on an `Err` value",
    0x436A23: b"node/src/hl_node.rs",
}

# Location records: (line, column) after the 8-byte path pointer and its 8-byte length.
LOCATIONS = {0x6447D58: (282, 107), 0x6447D70: (286, 55), 0x6447D88: (289, 25)}

SLOTS = {
    0x64E73D8: 0x564A410,  # wallet loader
    0x64E73D0: 0x564A680,  # abci state loader
    0x64E0B48: 0x1562670,  # public IP lookup
    0x64E1F70: 0x1687620,  # IP parser
    0x64E0A68: 0x15064F0,  # nonce source
    0x64E6C60: 0x38D9C60,  # request builder
    0x64E0AE8: 0x5C9B830,  # std::io::_print
    0x64E14E8: 0x15B0BF0,  # IP Display for the warning
    0x6447D58: 0x436A23,  # location path
    0x6447D70: 0x436A23,
    0x6447D88: 0x436A23,
}

TABLES = {(0x79B290, 17): 0x36C5382, (0x79ACD0, 17): 0x36C3024}  # L1 pad; not exempt

FDES = [0x2AE41E0, 0x2DB0380, 0x1562670, 0x38D9C60, 0x564A410, 0x564A680, 0x15064F0, 0x36C5350]


def check(data, at, slots) -> list[str]:
    bad = []
    for index, case in CASES.items():
        if TABLE + struct.unpack_from("<i", data, at(TABLE) + 4 * index)[0] != case:
            bad.append(f"table {TABLE:#x}[{index}] does not reach {case:#x}")
    for address, (want, target, what) in CODE.items():
        want = bytes.fromhex(want)
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"{address:#x} {what}")
        elif target is not None:
            if address + len(want) + 4 + struct.unpack_from("<i", data, o + len(want))[0] != target:
                bad.append(f"{address:#x} {what} does not reach {target:#x}")
    for address, want in DATA.items():
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"data {address:#x}")
    for record, want in LOCATIONS.items():
        size, line, column = struct.unpack_from("<QII", data, at(record) + 8)
        if (size, line, column) != (19, *want):
            bad.append(f"location {record:#x}")
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    for (table, index), target in TABLES.items():
        if table + struct.unpack_from("<i", data, at(table) + 4 * index)[0] != target:
            bad.append(f"table {table:#x}[{index}]")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    slots = image.relative()
    for start in FDES:
        image.exact_fde(start)
    if bad := check(data, at, slots):
        sys.exit("\n".join(bad))
    # Each control changes one byte (or one relocation) and must be reported once.
    offsets = [at(TABLE) + 4 * index for index in CASES]
    for address, (want, target, _) in CODE.items():
        offsets.append(at(address) + len(want) // 2 - 1)
        if target is not None:
            offsets.append(at(address) + len(want) // 2)
    offsets += [at(address) + len(want) - 1 for address, want in DATA.items()]
    offsets += [at(record) + 16 for record in LOCATIONS] + [at(record) + 20 for record in LOCATIONS]
    offsets += [at(table) + 4 * index for table, index in TABLES]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at, slots)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    for slot in SLOTS:
        moved = dict(slots)
        moved[slot] += 1
        if len(check(data, at, moved)) != 1:
            sys.exit(f"a moved slot {slot:#x} was not reported once")
    print(
        f"{len(CASES)} dispatch entry, {len(CODE)} instruction anchors, {len(DATA)} data strings, "
        f"{len(LOCATIONS)} locations, {len(SLOTS)} slots, {len(TABLES)} table entries and "
        f"{len(FDES)} FDE starts match; {len(offsets)} changed bytes and {len(SLOTS)} moved slots "
        f"are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

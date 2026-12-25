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

# Command dispatch table 0x60411c (RE-012-node115-cli-command-target-table): tag 15 -> index 13.
TABLE = 0x60411C
CASES = {13: 0x2AE556D}

# Instruction bytes. A RIP-relative or direct-call operand is named by the address it reaches;
# the operand is the last four bytes of the instruction.
CODE = {
    0x2AE556D: ("c68305020000" "00", None, "case entry: executor +0x205 cleared"),
    0x2AE559E: ("ff15", 0x64E73D8, "the wallet loader"),
    0x2AE55A4: ("ff15", 0x64E73F0, "thread_rng() getter"),
    0x2AE55C1: ("e8", 0x2E22690, "SigningKey::random into executor +0x2d0"),
    0x2AE5671: ("ff15", 0x64E1380, "agent wallet from the big-endian secret"),
    0x2AE5686: ("e8", 0x2AC9C40, "agent wallet and address"),
    0x2AE56A5: ("ff15", 0x64E0A68, "one nonce"),
    0x2AE56B5: ("0fb6abe8010000", None, "chain byte from executor +0x1e8"),
    0x2AE56D3: ("e8", 0x2A8DF90, "the agent name"),
    0x2AE56D8: ("4080fd03", None, "chain byte 3 (Mainnet)?"),
    0x2AE56DC: ("b8b1a40000", None, "signatureChainId 42161"),
    0x2AE56E1: ("b9ee6e0600", None, "signatureChainId 421614"),
    0x2AE56E6: ("480f44c8", None, "42161 only on Mainnet"),
    0x2AE5740: ("48c78424d000000001000000", None, "request Some(nonce)"),
    0x2AE574C: ("4c89bc24d8000000", None, "request nonce"),
    0x2AE5754: ("48c78424e000000087000000", None, "action tag 0x87 (ApproveAgent)"),
    0x2AE5760: ("48898c2400010000", None, "signatureChainId limb 0"),
    0x2AE5768: ("4c89bc2420010000", None, "the same nonce in the action"),
    0x2AE5770: ("4088ac243c010000", None, "chain byte in the action"),
    0x2AE5778: ("4c89b424d0010000", None, "wallet"),
    0x2AE5780: ("c68424d801000000", None, "vault None"),
    0x2AE5788: ("888424ed010000", None, "chain byte in the request"),
    0x2AE579F: ("ff15", 0x64E6C60, "the request builder"),
    0x2AE57E3: ("e8", 0x2AE7FD0, "poll the send"),
    # After the send: two warning lines.
    0x2AE5846: ("488d05", 0x605523, "time format"),
    0x2AE589F: ("488b05", 0x64E73F8, "secret formatter slot"),
    0x2AE58AB: ("488d05", 0x436A37, "template Publisher wallet"),
    0x2AE5918: ("488d3d", 0x43460D, "warning template (wallet line)"),
    0x2AE5927: ("ff15", 0x64E0AE8, "_print (wallet line)"),
    0x2AE59E7: ("488b05", 0x64E0AE0, "address formatter slot"),
    0x2AE59F3: ("488d05", 0x432C18, "template Publisher address"),
    0x2AE5A48: ("488d3d", 0x43460D, "warning template (address line)"),
    0x2AE5A57: ("ff15", 0x64E0AE8, "_print (address line)"),
    # Agent name 0x2a8df90: 23 bytes, 16 from 0x605d06 then "_forever" at 15.
    0x2A8DF94: ("bf17000000", None, "name: allocate 23 bytes"),
    0x2A8DFA4: ("0f1005", 0x605D06, "name: first 16 bytes"),
    0x2A8DFAE: ("48b95f666f7265766572", None, "name: _forever"),
    0x2A8DFBC: ("48c70317000000", None, "name: capacity 23"),
    # Signer arm head for index 1 and arm 0x43d4ed0.
    0x36C5492: ("ff15", 0x64E8F10, "signer: arm for index 1"),
    0x43D4EDD: ("66b89300", None, "arm: chain mismatch 0x93"),
    0x43D4EE1: ("3a5654", None, "arm: chain byte at payload +0x54"),
    0x43D4EE6: ("66b81500", None, "arm: vault 0x15"),
    0x43D4EEA: ("f6411801", None, "arm: vault present"),
    0x43D4EF0: ("488b5638", None, "arm: nonce at payload +0x38"),
    0x43D4EF4: ("66b86000", None, "arm: nonce mismatch 0x60"),
    0x43D4EF8: ("48395110", None, "arm: against the context nonce"),
    0x43D4EFE: ("66b89000", None, "arm: expiry 0x90"),
    0x43D4F02: ("48833900", None, "arm: expiry present"),
    0x43D4F0D: ("48c70300000000", None, "arm: a failed check returns None"),
    0x43D4F34: ("e8", 0x46E2D60, "arm: the digest"),
    0x43D4F5D: ("ff15", 0x64E1390, "arm: the wallet signs it"),
    0x46E2D76: ("e8", 0x442E610, "digest: standalone ApproveAgent wrapper"),
    # <[u8; 32] as LowerHex>: "0x" only with '#', then 32 bytes as {:02x}.
    0x5BB8431: ("f6461280", None, "hex: alternate flag"),
    0x5BB843E: ("488d35", 0x9400AC, "hex: the 0x prefix"),
    0x5BB8480: ("488d05", 0x5BB92E0, "hex: byte formatter"),
    0x5BB8492: ("488d15", 0x459170, "hex: byte template"),
    0x5BB84A6: ("4883fd20", None, "hex: 32 bytes"),
}

DATA = {
    0x605D06: b"publisher valid_",
    0x436A37: b"\x12Publisher wallet:\n\xc0\x01\n\x00",
    0x432C18: b"\x13Publisher address:\n\xc0\x01\n\x00",
    0x43460D: b"\xc0\n WARN >>> \xc0\x04 @@ \xc0\x02\n\n\x00",
    0x605523: b"%Y-%m-%dT%H:%M:%S%.3fZ",
    0x455D40: b"0123456789abcdef",
    0x9400AC: b"0x",
}

SLOTS = {
    0x64E73D8: 0x564A410,  # wallet loader
    0x64E73F0: 0x5BB9730,  # thread_rng getter
    0x64E1380: 0x1588540,  # wallet from secret
    0x64E0A68: 0x15064F0,  # nonce source
    0x64E6C60: 0x38D9C60,  # request builder
    0x64E73F8: 0x5BB8420,  # [u8; 32] LowerHex
    0x64E0AE0: 0x150D0C0,  # address Display
    0x64E0AE8: 0x5C9B830,  # std::io::_print
    0x64E8F10: 0x43D4ED0,  # arm for index 1
    0x64E1390: 0x1588750,  # wallet sign_hash
}

SIGNER_HEAD = 0x36C547D  # 0x79b290[1]
FALSE = 0x36C3025  # 0x79acd0[1]: exempt

FDES = [0x2AE41E0, 0x2A8DF90, 0x2E22690, 0x36C5350, 0x43D4ED0, 0x46E2D60, 0x5BB8420, 0x5BB92E0]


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
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    if 0x79B290 + struct.unpack_from("<i", data, at(0x79B290) + 4)[0] != SIGNER_HEAD:
        bad.append("signer table entry 1")
    if 0x79ACD0 + struct.unpack_from("<i", data, at(0x79ACD0) + 4)[0] != FALSE:
        bad.append("exempt table entry 1")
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
    offsets += [at(0x79B290) + 4, at(0x79ACD0) + 4]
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
        f"{len(SLOTS)} slots, 2 table entries and {len(FDES)} FDE starts match; "
        f"{len(offsets)} changed bytes and {len(SLOTS)} moved slots are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

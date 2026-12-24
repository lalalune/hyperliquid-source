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

# Command dispatch table 0x60411c (RE-012-node115-cli-command-target-table):
# tags 6, 7, 8 -> indices 4, 5, 6.
TABLE = 0x60411C
CASES = {4: 0x2AE4731, 5: 0x2AE54B2, 6: 0x2AE5B13}

# Instruction bytes. A RIP-relative or direct-call operand is named by the address it reaches.
CODE = {
    # delegate case 0x2ae4731: validator +0xd0 (16 + 4 bytes), wei +0xc8, undelegate +0xe4.
    0x2AE4731: ("8b83e0000000", None, "delegate: validator bytes 16..20 from executor +0xe0"),
    0x2AE473E: ("0f1083d0000000", None, "delegate: validator bytes 0..16 from executor +0xd0"),
    0x2AE474D: ("4c8bb3c8000000", None, "delegate: wei from executor +0xc8"),
    0x2AE4754: ("0fb6abe4000000", None, "delegate: undelegate byte from executor +0xe4"),
    0x2AE478C: ("ff15", 0x64E73D8, "delegate: the wallet loader"),
    0x2AE4798: ("440fb6c5", None, "delegate: undelegate in r8"),
    0x2AE47A4: ("488d942430060000", None, "delegate: validator pointer in rdx"),
    0x2AE47B2: ("ff15", 0x64E73E0, "delegate: the TokenDelegate builder"),
    # staking-deposit case 0x2ae54b2.
    0x2AE54B2: ("4c8bb3c8000000", None, "deposit: wei from executor +0xc8"),
    0x2AE54EA: ("ff15", 0x64E73D8, "deposit: the wallet loader"),
    0x2AE5504: ("ff15", 0x64E73E8, "deposit: the CDeposit builder"),
    # staking-withdrawal case 0x2ae5b13.
    0x2AE5B13: ("4c8bb3c8000000", None, "withdrawal: wei from executor +0xc8"),
    0x2AE5B4B: ("ff15", 0x64E73D8, "withdrawal: the wallet loader"),
    0x2AE5B65: ("ff15", 0x64E7400, "withdrawal: the CWithdraw builder"),
}

# The three builders share one record shape: Some(nonce) at +0x8/+0x10, the
# action tag at +0x18, signatureChainId U256 1 at +0x20..+0x40, wei +0x40,
# nonce +0x48, wallet +0x108, vault None +0x110, chain byte +0x125.
for base, tag, chain_at in ((0x5A70C20, "c4", 0x50), (0x5A70CC0, "c3", 0x50)):
    d = base - 0x5A70C20
    CODE.update({
        0x5A70C38 + d: ("ff15", 0x64E0A68, f"builder {tag}: one nonce"),
        0x5A70C41 + d: ("0f11442428", None, f"builder {tag}: chain id limbs 1, 2 zero"),
        0x5A70C46 + d: ("48c744243800000000", None, f"builder {tag}: chain id limb 3 zero"),
        0x5A70C4F + d: ("48c744240801000000", None, f"builder {tag}: Some(nonce)"),
        0x5A70C58 + d: ("4889442410", None, f"builder {tag}: the nonce"),
        0x5A70C5D + d: ("48c7442418" + tag + "000000", None, f"builder {tag}: action tag"),
        0x5A70C66 + d: ("48c744242001000000", None, f"builder {tag}: chain id limb 0 is 1"),
        0x5A70C6F + d: ("4c89742440", None, f"builder {tag}: wei"),
        0x5A70C74 + d: ("4889442448", None, f"builder {tag}: the same nonce in the action"),
        0x5A70C79 + d: ("40886c2450", None, f"builder {tag}: chain byte in the action"),
        0x5A70C7E + d: ("48899c2408010000", None, f"builder {tag}: wallet"),
        0x5A70C86 + d: ("c684241001000000", None, f"builder {tag}: vault None"),
        0x5A70C8E + d: ("4088ac2425010000", None, f"builder {tag}: chain byte"),
        0x5A70C9E + d: ("ff15", 0x64E6C60, f"builder {tag}: the request builder"),
    })
CODE.update({
    0x5A70D83: ("ff15", 0x64E0A68, "builder a8: one nonce"),
    0x5A70D8C: ("0f11442428", None, "builder a8: chain id limbs 1, 2 zero"),
    0x5A70D91: ("48c744243800000000", None, "builder a8: chain id limb 3 zero"),
    0x5A70D9A: ("410f100424", None, "builder a8: validator bytes 0..16 ..."),
    0x5A70D9F: ("0f11442450", None, "... at +0x50"),
    0x5A70DA4: ("418b4c2410", None, "builder a8: validator bytes 16..20 ..."),
    0x5A70DA9: ("894c2460", None, "... at +0x60"),
    0x5A70DAD: ("48c744240801000000", None, "builder a8: Some(nonce)"),
    0x5A70DB6: ("4889442410", None, "builder a8: the nonce"),
    0x5A70DBB: ("48c7442418a8000000", None, "builder a8: action tag"),
    0x5A70DC4: ("48c744242001000000", None, "builder a8: chain id limb 0 is 1"),
    0x5A70DCD: ("4c897c2440", None, "builder a8: wei"),
    0x5A70DD2: ("4889442448", None, "builder a8: the same nonce in the action"),
    0x5A70DD7: ("44886c2464", None, "builder a8: chain byte in the action"),
    0x5A70DDC: ("40886c2465", None, "builder a8: isUndelegate"),
    0x5A70DE1: ("4c89b42408010000", None, "builder a8: wallet"),
    0x5A70DE9: ("c684241001000000", None, "builder a8: vault None"),
    0x5A70DF1: ("4488ac2425010000", None, "builder a8: chain byte"),
    0x5A70E01: ("ff15", 0x64E6C60, "builder a8: the request builder"),
    # Arms of the signer 0x36c5350 for indices 62, 61, 34.
    0x36C53B2: ("ff15", 0x64E8ED8, "arm 62 (CDeposit)"),
    0x36C53D2: ("ff15", 0x64E8EE0, "arm 61 (CWithdraw)"),
    0x36C55CF: ("ff15", 0x64E8F60, "arm 34 (TokenDelegate)"),
    0x36C562C: ("803c2400", None, "an arm result None falls back to the L1 pad"),
    # Digest routines: each calls its standalone EIP-712 wrapper (action-wire eip712.rs).
    0x46E2B36: ("e8", 0x4434A00, "TokenDelegate digest"),
    0x46E3AF6: ("e8", 0x442E980, "CDeposit digest"),
    0x46E41B6: ("e8", 0x4435B50, "CWithdraw digest"),
})

# The user-signed arms: chain byte, vault, nonce and expiry checks, then digest and wallet signature.
for base, chain, digest in ((0x43D65A0, "44", 0x46E2B20), (0x44FD230, "30", 0x46E3AE0), (0x44FE3F0, "30", 0x46E41A0)):
    d = base - 0x44FD230
    CODE.update({
        0x44FD23D + d: ("66b89300", None, f"arm {base:#x}: chain mismatch 0x93"),
        0x44FD241 + d: ("3a56" + chain, None, f"arm {base:#x}: chain byte at payload +0x{chain}"),
        0x44FD246 + d: ("66b81500", None, f"arm {base:#x}: vault 0x15"),
        0x44FD24A + d: ("f6411801", None, f"arm {base:#x}: vault present"),
        0x44FD250 + d: ("488b5628", None, f"arm {base:#x}: nonce at payload +0x28"),
        0x44FD254 + d: ("66b86000", None, f"arm {base:#x}: nonce mismatch 0x60"),
        0x44FD258 + d: ("48395110", None, f"arm {base:#x}: against the context nonce"),
        0x44FD25E + d: ("66b89000", None, f"arm {base:#x}: expiry 0x90"),
        0x44FD262 + d: ("48833900", None, f"arm {base:#x}: expiry present"),
        0x44FD26D + d: ("48c70300000000", None, f"arm {base:#x}: a failed check returns None"),
        0x44FD294 + d: ("e8", digest, f"arm {base:#x}: the digest"),
        0x44FD2BD + d: ("ff15", 0x64E1390, f"arm {base:#x}: the wallet signs it"),
    })

SLOTS = {
    0x64E73D8: 0x564A410,  # wallet loader
    0x64E73E0: 0x5A70D60,  # TokenDelegate builder
    0x64E73E8: 0x5A70C20,  # CDeposit builder
    0x64E7400: 0x5A70CC0,  # CWithdraw builder
    0x64E0A68: 0x15064F0,  # nonce source
    0x64E6C60: 0x38D9C60,  # request builder
    0x64E8ED0: 0x36C5350,  # signer
    0x64E8ED8: 0x44FD230,  # arm 62
    0x64E8EE0: 0x44FE3F0,  # arm 61
    0x64E8F60: 0x43D65A0,  # arm 34
    0x64E1390: 0x1588750,  # wallet sign_hash
}

# Arm heads in the 0x79b290 table (RE-012-i11358-send-signed-action) and the exempt table.
ARM_HEADS = {34: 0x36C55BA, 61: 0x36C53BD, 62: 0x36C539D}
FALSE = 0x36C3025

FDES = [0x2AE41E0, 0x5A70C20, 0x5A70CC0, 0x5A70D60, 0x36C5350, 0x43D65A0, 0x44FD230, 0x44FE3F0,
        0x46E2B20, 0x46E3AE0, 0x46E41A0]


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
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    for index, head in ARM_HEADS.items():
        if 0x79B290 + struct.unpack_from("<i", data, at(0x79B290) + 4 * index)[0] != head:
            bad.append(f"signer table entry {index}")
        if 0x79ACD0 + struct.unpack_from("<i", data, at(0x79ACD0) + 4 * index)[0] != FALSE:
            bad.append(f"exempt table entry {index}")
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
    offsets += [at(base) + 4 * i for base in (0x79B290, 0x79ACD0) for i in ARM_HEADS]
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
        f"{len(CASES)} dispatch entries, {len(CODE)} instruction anchors, {len(SLOTS)} slots, "
        f"2 x {len(ARM_HEADS)} table entries and {len(FDES)} FDE starts match; "
        f"{len(offsets)} changed bytes and {len(SLOTS)} moved slots are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Check the node #115 facts behind the README. Static: the target is only read."""
import hashlib
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Indices (tag - 0x86) covered by the first two packets
# (RE-012-i11358-send-signed-l1-bodies and -wave2).
FIRST = [2, 3, 4, 6, 12, 14, 15, 18, 19, 26, 35, 36, 37, 38, 39, 64, 65, 66,
         7, 22, 28, 31, 32, 33, 42, 43, 44, 55, 74, 78, 79, 80, 81, 82, 84, 89, 91]
# Indices this packet adds, with the payload name of their named.tsv rows.
ADDED = {
    13: "NetChildVaultPositionsAction", 23: "validatorL1Status", 41: "ValidatorSignWithdrawalAction",
    45: "VoteEthDepositAction", 47: "VoteEthFinalizedWithdrawalAction", 56: "SystemBoleAction",
    57: "SystemSpotSendAction", 58: "deployerSendToEvmForFrozenUser", 59: "SystemUsdClassTransferAction",
    70: "SystemApproveBuilderFeeAction", 71: "SystemSendAssetAction", 83: "l1ValidatorVoteBridgeDeposit",
    86: "voteL1Hash", 87: "voteAbciDigest", 88: "activateOutcomeDeployer",
}
# 0x36c3000 indexes 0x79acd0: 0x36c3024 returns true (not exempt, expiry set).
EXEMPT_TABLE, TRUE = 0x79ACD0, 0x36C3024
# 0x36c5350 indexes 0x79b290: 0x36c5382 is the L1 pad that calls 0x36aaf10.
SIGNER_TABLE, PAD = 0x79B290, 0x36C5382
NAMED = ROOT / "research/work-items/RE-005-node115-action-named-wire/named.tsv"
NAMED_MANIFEST = NAMED.parent / "MANIFEST.sha256"
SOURCE = ROOT / "src/hl-node/src/l1_action_body.rs"


def entry(data, at, base, index):
    return base + struct.unpack_from("<i", data, at(base) + 4 * index)[0]


def check(data, at) -> list[str]:
    bad = []
    for i in ADDED:
        if entry(data, at, EXEMPT_TABLE, i) != TRUE:
            bad.append(f"index {i}: 0x79acd0 does not return true")
        if entry(data, at, SIGNER_TABLE, i) != PAD:
            bad.append(f"index {i}: 0x79b290 does not select the L1 pad")
    return bad


def type_of(wire: bytes) -> str:
    # Every row is a map whose first key is "type" (a4 74797065) and whose
    # value is a fixstr, or a str8 (d9 len) for names of 32 bytes or more.
    if wire[1:6] != b"\xa4type":
        sys.exit("named.tsv row does not start with a type key")
    if 0xA0 <= wire[6] <= 0xBF:
        return wire[7 : 7 + (wire[6] & 0x1F)].decode()
    if wire[6] == 0xD9:
        return wire[8 : 8 + wire[7]].decode()
    sys.exit("named.tsv row type is not a fixstr or str8")


def main() -> int:
    image = x86_115.load_image()
    data, at = image.blob, image.offset
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    for start in (0x36C3000, 0x36C5350, 0x36AAF10):
        image.exact_fde(start)
    if bad := check(data, at):
        sys.exit("\n".join(bad))
    pinned = {line.split()[1].rsplit("/", 1)[-1]: line.split()[0] for line in NAMED_MANIFEST.read_text(encoding="utf-8").splitlines()}
    if hashlib.sha256(NAMED.read_bytes()).hexdigest() != pinned.get("named.tsv"):
        sys.exit("named.tsv differs from its packet manifest")
    rows = [line.split("\t") for line in NAMED.read_text(encoding="utf-8").splitlines()[1:]]
    for i, name in ADDED.items():
        mine = [r for r in rows if int(r[0]) == i]
        if sorted(r[2] for r in mine) != ["0", "3"]:
            sys.exit(f"index {i}: named.tsv lacks cases 0 and 3")
        if {type_of(bytes.fromhex(r[4])) for r in mine} != {name}:
            sys.exit(f"index {i}: named.tsv rows are not {name}")
    m = re.search(r"pub const COVERED: \[usize; (\d+)\] = \[([0-9,\s]+)\];", SOURCE.read_text(encoding="utf-8"))
    covered = [int(x) for x in m[2].replace("\n", " ").split(",") if x.strip()] if m else []
    if not set(FIRST + list(ADDED)) <= set(covered) or int(m[1]) != len(covered):
        sys.exit("COVERED in l1_action_body.rs lacks indices of the three packets")
    changed = bytearray(data)
    controls = 0
    for base in (EXEMPT_TABLE, SIGNER_TABLE):
        for i in ADDED:
            offset = at(base) + 4 * i
            changed[offset] ^= 1
            if len(check(changed, at)) != 1:
                sys.exit(f"a changed byte at {offset:#x} was not reported once")
            changed[offset] ^= 1
            controls += 1
    print(
        f"{len(ADDED)} added indices: 0x79acd0 returns true and 0x79b290 selects the L1 pad 0x36c5382; "
        f"3 FDE starts exact; named.tsv matches its manifest with cases 0 and 3 of the named payload for each; "
        f"COVERED ({len(covered)}) includes {len(FIRST)} + {len(ADDED)}; "
        f"{controls} changed table bytes are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

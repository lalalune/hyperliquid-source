#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset. .rodata has no difference.

TEMPLATE = 0x4325C4  # "missing field `"
# The only references to TEMPLATE in the deserializer of each type: one for
# each member that the type needs. Types not listed here need none.
REQUIRED = {
    "fileSnapshot": {"request": 0x1FB637D, "outPath": 0x1FB6448, "includeHeightInOutput": 0x1FB64A2},
    "webData3": {"user": 0x1FD8922},
    "outcomeDeployerLimits": {"venue": 0x1FE089F},
    "clearinghouseState": {"user": 0x1FD3DCB},
    "spotClearinghouseState": {"user": 0x1FBF4DE},
    "openOrders": {"user": 0x1FB524B},
    "frontendOpenOrders": {"user": 0x1FE237B},
    "activeAssetData": {"coin": 0x1FE140F, "user": 0x1FE1468},
    "userVaultEquities": {"user": 0x1FC6712},
    "leadingVaults": {"user": 0x1FC3F72},
    "extraAgents": {"user": 0x1FD54F2},
    "subAccounts": {"user": 0x1FB947B},
    "subAccounts2": {"user": 0x1FDD3C2},
    "userFees": {"user": 0x1FCDDC2},
    "userRateLimit": {"user": 0x1FE41F2},
    "spotDeployState": {"user": 0x1FE5C92},
    "votes": {"user": 0x1FC4FD2},
    "delegations": {"user": 0x1FB2B82},
    "delegatorSummary": {"user": 0x1FC9792},
    "maxBuilderFee": {"user": 0x1FC7A4E, "builder": 0x1FC7CA0},
    "userToMultiSigSigners": {"user": 0x1FBE802},
    "userRole": {"user": 0x1FB3612},
    "perpDexLimits": {"dex": 0x1FB87BE},
    "marginTable": {"id": 0x1FD93C2},
    "userDexAbstraction": {"user": 0x1FD4A62},
    "perpDexStatus": {"dex": 0x1FBBEAE},
    "borrowLendUserState": {"user": 0x1FCBBE2},
    "borrowLendReserveState": {"token": 0x1FC2712},
    "userAbstraction": {"user": 0x1FE6722},
    "perpAnnotation": {"coin": 0x1FDC1BE},
    "tokenAnnotation": {"token": 0x1FB4692},
    "settledOutcome": {"outcome": 0x1FB7D4E},
    "settledQuestion": {"question": 0x1FC5C8E},
    "approvedBuilders": {"user": 0x1FDFE12},
    "aqav2InterestHistory": {"token": 0x1FDED22},
    "userStarState": {"user": 0x1FD3112},
    "l4Snapshots": {"includeUsers": 0x1FBA9A3, "includeTriggerOrders": 0x1FBAAD2},
}
# Reference, and the text it leads to.
TEXTS = {
    0x14651BB: "Failed to deserialize the JSON body into the target type",
    0x146519B: "Failed to parse the request body as JSON",
    0x146517B: "Expected request with `Content-Type: application/json`",
    0x146AFF7: "text/plain; charset=utf-8",
    0x1465630: "application",
    0x14656FF: "json",
    0x146580F: "json",
}
CODE = {
    0x2F07444: ("66bda601", "422"),
    0x2F0744A: ("66bd9f01", "415"),
    0x2F07450: ("a801b890010000bd9d0100000f45e8", "400 or 413"),
    0x2F07461: ("66bd9001", "400"),
    0x2F074DD: ("6641896e68", "the status replaces that of the text reply"),
    0x14651C2: ("ba38000000", "length of the 422 text"),
    0x14651A2: ("ba28000000", "length of the 400 text"),
    0x1465182: ("ba36000000", "length of the 415 text"),
    0x2E45AA5: ("84c00f846b020000", "a wrong type ends the request before the body"),
    0x2E45E5D: ("41bc02000000", "error code 0 is the 422 case"),
}
# Jump table of the rejection, for its tags 2, 3, 4 and any other.
TABLE = {0: 0x2F07444, 1: 0x2F07461, 2: 0x2F0744A, 3: 0x2F07450}


def lea(data: bytes, address: int) -> int:
    code = data[address - TEXT :][:7]
    return address + 7 + struct.unpack("<i", code[3:])[0] if code[1] == 0x8D else -1


def check(data: bytes) -> list[str]:
    bad = []
    for name, members in REQUIRED.items():
        for member, address in members.items():
            if lea(data, address) != TEMPLATE:
                bad.append(f"{address:#x} {name} needs {member}")
    if not data[TEMPLATE:].startswith(b"\x0fmissing field `"):
        bad.append(f"{TEMPLATE:#x} template")
    for address, text in TEXTS.items():
        at = lea(data, address)
        if at < 0 or data[at : at + len(text)] != text.encode():
            bad.append(f"{address:#x} {text}")
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if data[address - TEXT :][: len(want)] != want:
            bad.append(f"{address:#x} {what}")
    for case, target in TABLE.items():
        if 0x643510 + struct.unpack_from("<i", data, 0x643510 + 4 * case)[0] != target:
            bad.append(f"case {case}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    if bad := check(data):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail.
    code = [a for members in REQUIRED.values() for a in members.values()] + [*TEXTS, *CODE]
    offsets = [a - TEXT + 3 for a in code] + [0x643510 + 4 * case for case in TABLE] + [TEMPLATE]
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

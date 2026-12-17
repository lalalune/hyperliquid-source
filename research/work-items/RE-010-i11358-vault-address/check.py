#!/usr/bin/env python3
"""Check the node #115 bytes behind the README, and the tables of vault_address.rs
against them. Static: the target is only read."""
import hashlib
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = ROOT / "src/hl-node/src/vault_address.rs"

CALLS = {
    0x5B3C490: (0x5921E20, "the lookup of signers of each action ends here"),
    0x59223D5: (0x55E8D30, "a named account is first looked up among vaults"),
    0x5922405: (0x4D90BA0, "for a vault, the perpetual DEXs of the action"),
    0x5922482: (0x51D7780, "lose the first DEX"),
    0x50D6A5C: (0x51D20F0, "an asset adds its DEX"),
}
CODE = {
    0x592227C: ("4180bd5001000000", "only with a vault address at +0x150"),
    0x59222A9: ("3c027554", "class 2 of 0x36c2fa0 ..."),
    0x59222AD: ("66c7031500", "... gives 0x15"),
    0x5922315: ("410fb684249a0b0000", "the chain byte at +0xb9a"),
    0x592231E: ("83f8020f829e000000", "below the testnet, no HLP"),
    0x5922394: ("498b0f", "the tag of the action"),
    0x59223A7: ("4883f82c", "HLP: an index up to 44"),
    0x59224E2: ("4d8dac24a03c0000", "else the index of sub-accounts at +0x3ca0"),
    0x59226C7: ("66c7030700", "7 if it is not there"),
    0x5922521: ("4981c4583c0000", "the owner from the rows at +0x3c58"),
    0x592256F: ("807c244001", "an owner was found"),
    0x59225D0: ("66c703eb00", "0xeb if it is not the account of the key"),
    0x592272B: ("84c07454", "class 0 ..."),
    0x592272F: ("66c703ea00", "... else 0xea"),
    0x5922758: ("c6430201", "a named account is marked at +2"),
    0x59222D2: ("c6430200", "and the account of the key is not"),
    0x22EC9E1: ("488d4103", "the handler gets the account at +3"),
    0x366AFED: ("488d0c52", "rows of 0x30 bytes"),
    0x366AFFC: ("f30f6f44081c", "the owner at +0x1c of a row"),
    0x5922447: ("4883f801", "a vault needs a set of DEXs"),
    0x5922717: ("66b88000", "0x80 for a vault of another leader"),
    0x50D69CC: ("66c7037401", "0x174 for an asset that is not perpetual"),
    0x50D6A43: ("48b94b598638d6c56d34", "the DEX of an asset is the asset / 10000"),
    0x36C2FA3: ("4881ee86000000", "the class table is indexed by tag - 0x86"),
}
TABLE = 0x79AB60
CLASS_OF_TARGET = {0x36C2FEB: 0, 0x36C2FEE: 1, 0x36C2FC5: 2, 0x36C2FD0: None}
HLP = {"HLP_TESTNET": (0x93801D, 0x5922338), "HLP_MAINNET": (0x938031, 0x5922354)}
MASK = 0x59223B1


def rust_list(source: str, name: str) -> list[int]:
    match = re.search(rf"const {name}: \[usize; \d+\] = \[([^\]]*)\]", source)
    return [int(n) for n in match.group(1).split(",")]


def rust_address(source: str, name: str) -> bytes:
    match = re.search(rf'const {name}: Address = \*b"([^"]*)"', source)
    return bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-f]{2})", match.group(1)))


def check(data, at) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        o = at(address)
        if data[o] != 0xE8 or address + 5 + struct.unpack_from("<i", data, o + 1)[0] != target:
            bad.append(f"{address:#x} {what}")
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if bytes(data[at(address) :][: len(want)]) != want:
            bad.append(f"{address:#x} {what}")
    source = SOURCE.read_text()
    classes = []
    for index in range(92):
        target = TABLE + struct.unpack_from("<i", data, at(TABLE) + 4 * index)[0]
        classes.append(CLASS_OF_TARGET.get(target, "?"))
    want = [0 if i in rust_list(source, "TRADING") else 1 if i in rust_list(source, "VAULT") else 2 for i in range(92)]
    want[int(re.search(r"const MULTI_SIG: usize = (\d+)", source).group(1))] = None
    if classes != want:
        bad.append("the class table of 0x36c2fa0 differs from vault_address.rs")
    for name, (prefix, imm) in HLP.items():
        address = bytes(data[at(prefix) :][:16]) + bytes(data[at(imm) + 7 :][:4])
        if address != rust_address(source, name):
            bad.append(f"{name} differs from {prefix:#x} and {imm:#x}")
    mask = struct.unpack_from("<Q", data, at(MASK) + 2)[0]
    if [bit for bit in range(64) if mask >> bit & 1] != rust_list(source, "HLP_ACTIONS"):
        bad.append("HLP_ACTIONS differs from the mask at 0x59223b1")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    if bad := check(data, at):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail: change one byte of it.
    offsets = [at(address) + 4 for address in CALLS]
    offsets += [at(address) + len(want) // 2 - 1 for address, (want, _) in CODE.items()]
    offsets += [at(TABLE) + 4 * 14, at(TABLE) + 4 * 44, at(0x93801D) + 3, at(0x5922354) + 8, at(MASK) + 3]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    print(f"{len(CALLS) + len(CODE)} anchors match")
    print("the 92 classes of 0x36c2fa0, both HLP addresses and the mask of HLP actions match vault_address.rs")
    print(f"{len(offsets)} changed bytes are each reported once")
    return 0


if __name__ == "__main__":
    sys.exit(main())

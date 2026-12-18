"""Check six required integer fields against node #115 without executing it."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROFILE = "deb6ca28b359602617e601511e4a894e0de9219461c5ff65328db77d36076877"
# Serializer call, missing-field template LEA, field name, recovered value width.
FIELDS = {
    "marginTable": (0x273C6BD, 0x1FD93C2, "id", "u32"),
    "borrowLendReserveState": (0x273CDBF, 0x1FC2712, "token", "u64"),
    "tokenAnnotation": (0x273E738, 0x1FB4692, "token", "u64"),
    "settledOutcome": (0x273CA30, 0x1FB7D4E, "outcome", "u64"),
    "settledQuestion": (0x273CC02, 0x1FC5C8E, "question", "u64"),
    "aqav2InterestHistory": (0x273C357, 0x1FDED22, "token", "u64"),
}
LOADS = {
    0x26EBCC0: (0x26EBD7F, "u32", bytes.fromhex("418b07")),
    0x26EB010: (0x26EB0CF, "u64", bytes.fromhex("498b07")),
    0x26EB1D0: (0x26EB28F, "u64", bytes.fromhex("498b07")),
}


def check(image, profile):
    # .text has VA minus file offset 0x1000. These .rodata VAs are file offsets.
    if image[0x4325C4:0x4325D4] != b"\x0fmissing field `":
        raise ValueError("missing-field template")
    if image[0x2F06444:0x2F06448] != bytes.fromhex("66bda601"):
        raise ValueError("HTTP 422")
    for name, (site, missing, key, width) in FIELDS.items():
        arm, = (r for r in profile["arms"] if r["type"] == name)
        field, = (f for f in arm["fields"] if f["key"] == key)
        off = site - 0x1000
        dest = site + 5 + unpack_from("<i", image, off + 1)[0]
        if (image[off] != 0xE8 or dest != int(field["helper"], 16)
                or site != int(field["site"], 16) or field["kind"] != width):
            raise ValueError(f"{name}: serializer call")
        load, kind, code = LOADS[dest]
        if kind != width or image[load - 0x1000:load - 0x1000 + len(code)] != code:
            raise ValueError(f"{name}: payload width")
        key_va = int(field["keyVa"], 16)
        if image[key_va:key_va + len(key)] != key.encode():
            raise ValueError(f"{name}: key")
        pos = missing - 0x1000
        if (image[pos + 1] != 0x8D or image[pos + 2] & 0xC7 != 5
                or missing + 7 + unpack_from("<i", image, pos + 3)[0] != 0x4325C4):
            raise ValueError(f"{name}: missing field")


def main():
    image = bytearray((ROOT / "artifacts/node/115/hl-node").read_bytes())
    raw = (HERE.parent / "RE-005-info-request-value-115/qualified-profile.json").read_bytes()
    if sha256(image).hexdigest() != NODE or sha256(raw).hexdigest() != PROFILE:
        raise ValueError("wrong input")
    profile = json.loads(raw)
    check(image, profile)
    offsets = {0x2F06446, 0x4325C4}
    for site, missing, _, _ in FIELDS.values():
        offsets.update(range(site - 0x1000, site - 0x1000 + 5))
        offsets.update(range(missing - 0x1000 + 3, missing - 0x1000 + 7))
    for load, _, code in LOADS.values():
        offsets.update(range(load - 0x1000, load - 0x1000 + len(code)))
    for pos in sorted(offsets):
        image[pos] ^= 1
        try:
            check(image, profile)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted changed byte at file offset {pos:#x}")
        image[pos] ^= 1
    print("node #115", NODE)
    print("6 required fields, 3 load sites, 1 u32 and 5 u64, HTTP 422")
    print(len(offsets), "independent changed bytes rejected")


if __name__ == "__main__":
    main()

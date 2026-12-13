"""Exercise every domain presence mask at the node #115 separator entry."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
import action_wire_signing_digest_115 as model

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x169e950
TYPES = [b"string name", b"string version", b"uint256 chainId", b"address verifyingContract", b"bytes32 salt"]
HELPERS = {0x169bf30, 0x169c190, 0x169c900, 0x169c970, 0x169dcc0, 0x169e1d0,
           0x169e5a0, 0x169e650, 0x169e6d0, 0x16a0810, 0x16a0900, 0x16a1440}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def inputs():
    for mask in range(32):
        yield mask, b"HyperliquidSignTransaction", b"1", bytes(range(32)), bytes(range(20)), bytes(range(32, 64))
        yield mask, b"", b"", bytes(32), bytes(20), bytes(32)
        yield mask, "Δ\0🌐".encode(), "v1.β".encode(), b"\xff"*32, b"\xff"*20, b"\xff"*32
    for n in [1, 31, 32, 33, 135, 136, 137, 271, 272, 273]:
        yield 31, b"a"*n, b"v"*(274-n), n.to_bytes(32, "big"), bytes(range(100, 120)), b"z"*32
    for name in (b"HyperliquidSignTransaction", b"Exchange"):
        for chain in (0, 1, 1337, 42161, 421614, (1 << 64)-1):
            yield 15, name, b"1", chain.to_bytes(32, "big"), bytes(20), bytes(32)


def encode(mask, name, version, chain, address, salt):
    r = bytearray([0xa5]*144)
    struct.pack_into("<Q", r, 0, (mask >> 2) & 1)
    if mask & 4:
        r[8:40] = chain[::-1]
    strings = []
    for i, (off, s) in enumerate([(40, name), (64, version)]):
        if mask & (1 << i):
            p = model.STR_AREA+i*512
            struct.pack_into("<QQQ", r, off, len(s), p, len(s))
            strings.append((p, s))
        else:
            struct.pack_into("<Q", r, off, 2**63)
    r[88] = (mask >> 3) & 1
    if mask & 8:
        r[89:109] = address
    r[109] = (mask >> 4) & 1
    if mask & 16:
        r[110:142] = salt
    require(len(r) == 144, "domain layout")
    return r, strings


def reference(mask, name, version, chain, address, salt):
    h = model.keccak256
    labels = [k for i, k in enumerate(TYPES) if mask & (1 << i)]
    text = b"EIP712Domain(" + b",".join(labels) + b")"
    fields = [h(name), h(version), chain, bytes(12)+address, salt]
    data = h(text) + b"".join(v for i, v in enumerate(fields) if mask & (1 << i))
    hashes = [s for i, s in enumerate((name, version)) if mask & (1 << i)]
    return hashes + [text, data], h(data)


def replay(image):
    rig = model.Rig(image)
    require(image.exact_fde(ENTRY) == (ENTRY, 0x169f713), "separator extent")
    require((image.relative()[model.SLOT_DOMAIN], rig.update, rig.final) ==
            (ENTRY, 0x5cda910, 0x5cdad40), "slot targets")
    for va in HELPERS:
        image.exact_fde(va)
    rig.real_extra = HELPERS.copy()
    lines = ["mask\tname_hex\tversion_hex\tchain_be\taddress\tsalt\ttype\tpreimage\tseparator\tsteps"]
    for values in inputs():
        mask, *fields = values
        record, strings = encode(*values)
        updates, digest = reference(*values)
        rig.set_mode(True)
        fast, _, _ = rig.call(ENTRY, record, strings)
        require(rig.updates == updates and fast == digest+b"\0", "preimage")
        rig.set_mode(False)
        raw, _, steps = rig.call(ENTRY, record, strings)
        require(raw == fast, "instruction-model Keccak")
        row = [str(mask), *(s.hex() if mask & (1 << i) else "-" for i, s in enumerate(fields)),
               updates[-2].decode(), updates[-1].hex(), raw[:32].hex(), str(steps)]
        lines.append("\t".join(row))
    # Verify that the observed literal and the salt byte order each matter.
    original = next(v for v in inputs() if v[0] == 31)
    expected = reference(*original)[1]
    mem = rig.m.memory
    mem.statics[0x47b7f9] = mem.read(0x47b7f9, 16) ^ 1
    require(rig.call(ENTRY, *encode(*original))[0][:32] != expected, "contract literal mutation")
    del mem.statics[0x47b7f9]
    for i in [3, 4, 5]:
        changed = list(original)
        changed[i] = changed[i][::-1]
        require(rig.call(ENTRY, *encode(*changed))[0][:32] != expected, "word order mutation")
    print("Node #115", TARGET)
    print(len(lines)-1, "domains with two hash paths, 32 masks, four controls")
    return "\n".join(lines)+"\n"


if __name__ == "__main__":
    data = replay(model.load_image(expected=TARGET))
    f = HERE/"domains.tsv"
    if sys.argv[1:] == ["--write"]:
        f.write_text(data)
    require(f.read_text() == data, "domain evidence drift")
    print(f.name, sha(data.encode()))

"""Predict pending-check operands from other callers, compiler data and ELF metadata."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / "RE-010-node115-pending-evm-tx-check"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START, SIZE = 0x4210FA0, 1329
# offset, relocation kind, addend (signed PC-relative 32-bit fields)
FIELDS = (
    (77, 9, -4), (242, 4, -4), (468, 2, -4), (474, 9, -4),
    (553, 9, -4), (664, 9, -4), (731, 2, 0), (738, 2, 4),
    (745, 2, -4), (813, 4, -4), (829, 4, -4), (887, 2, -4),
    (935, 2, -4), (1063, 9, -4), (1249, 9, -4),
)


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler():
    return json.loads((SOURCE / "records.json").read_bytes())["objects"][0]


def unique(values, name):
    require(len(values) == 1, name)
    return values[0]


def nearest(values, anchor):
    ordered = sorted((abs(v - anchor), v) for v in values)
    require(ordered and (len(ordered) == 1 or ordered[0][0] < ordered[1][0]),
            "no unique nearby value table")
    return ordered[0][1]


def matches(data, literal, base):
    require(literal, "empty literal")
    pos = data.find(literal)
    while pos >= 0:
        yield base + pos
        pos = data.find(literal, pos + 1)


def jump_table(data, base, cases):
    require(len(cases) == 5 and all(0 <= v < SIZE for v in cases), "cases")
    result = []
    for i, (delta,) in enumerate(struct.iter_unpack("<i", data)):
        addr = base + i * 4
        if addr + delta != START + cases[0] or i * 4 + 20 > len(data):
            continue
        words = struct.unpack_from("<5i", data, i * 4)
        if all(addr + word == START + c for word, c in zip(words, cases)):
            result.append(addr)
    return unique(result, "relative jump table")


def predict(obj, read_peer, base, data, slots):
    raw = bytes.fromhex(obj["body"])
    fields = obj["relocations"]
    require(len(raw) == SIZE, "object length")
    require(tuple((f["offset"], f["kind"], f["addend"]) for f in fields) == FIELDS,
            "compiler fields")
    constants = {f["offset"]: f["constant"] for f in fields if "constant" in f}

    def literal(offset):
        return bytes.fromhex(constants[offset]["bytes"])

    def peer(addr, offset, opcode):
        p = addr + offset
        op = bytes.fromhex(opcode)
        require(read_peer(p - len(op), len(op)) == op, "peer instruction")
        return p + 4 + struct.unpack("<i", read_peer(p, 4))[0]

    values = {}
    for k, off, op in ((77, 131, "ff15"), (242, 224, "e8"), (813, 325, "e8")):
        values[k] = peer(0x4210E00, off, op)
    values[829] = values[813]
    for k, off in ((468, 33), (474, 39), (553, 132), (664, 238)):
        values[k] = peer(0x3BE11D0, off, "0f1005" if k == 468 else "ff15")
    day = values[468] - base
    require(0 <= day <= len(data) - 8 and data[day:day + 8] == literal(468), "day")
    require(literal(731) == literal(738) == literal(745), "shared maximum")
    maximum = unique(list(matches(data, literal(731), base)), "maximum")
    values[731] = values[738] = values[745] = maximum
    values[887] = jump_table(data, base, constants[887]["cases"])
    tables = list(matches(data, literal(935), base))
    values[935] = nearest(tables, values[887])
    # node115-std-63efec0 in dep-other.json identifies compiler-builtins __udivti3.
    values[1063] = values[1249] = unique(
        [addr for addr, symbol in slots.items() if symbol == "0x63efec0"], "division slot")
    linked = bytearray(raw)
    for offset, _, addend in FIELDS:
        require(raw[offset:offset + 4] == bytes(4), "nonzero placeholder")
        struct.pack_into("<i", linked, offset, values[offset] + addend - START - offset)
    return bytes(linked), values, tables


def calculate(image):
    sec = image.secs[".rodata"]
    data = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    obj = compiler()
    linked, symbols, tables = predict(obj, image.body, sec["address"], data, image.slots)
    raw = bytes.fromhex(obj["body"])
    require(image.fdes[START]["end"] == START + SIZE, "FDE")
    require(linked == image.body(START, SIZE), "target comparison")
    require((SOURCE / "bodies.bin").read_bytes() == raw + linked, "prior packet")
    return dict(start=START, end=START + SIZE, target_sha256=uc.SHA256,
                source_sha256=sha256(raw).hexdigest(), linked_sha256=sha256(linked).hexdigest(),
                raw_before=sum(a == b for a, b in zip(raw, linked)), raw_after=SIZE,
                value_tables=[hex(x) for x in tables],
                fields=[dict(offset=o, kind=k, addend=a, symbol_address=hex(symbols[o]))
                        for o, k, a in FIELDS])


if __name__ == "__main__":
    report = calculate(uc.load_target())
    require(report == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_218_2334), "report")
    print("Pending check: 15 fields, 1270 -> 1329 raw-equal bytes")

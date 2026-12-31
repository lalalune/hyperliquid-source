"""Predict ELF destinations for TrailingStopOrderAction from disjoint #115 writers."""
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "trailing_census", HERE.parent / "RE-005-i3912-pretty-trailing-stop/census.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

START, END = c.VA, 0x46D4BFB
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = c.ROOT / "artifacts/node/115/hl-node"
# (ELF function start, instruction offset), not fields of the held-out body.
PRETTY = 0x46D3550
PACK = 0x46D3DA0
REFERENCES = {
    "serialize_struct": (PRETTY, 0x28),
    "serialize_key": (PRETTY, 0x74),
    "format_escaped_str_contents": (PRETTY, 0xDD),
    "memcpy": (PRETTY, 0x15A),
    "do_reserve_and_handle": (PRETTY, 0x1AC),
    "syntax": (PRETTY, 0x1F7),
    "internal error: entered unreachable code": (PRETTY, 0x1FF),
    "map_location": (PRETTY, 0x206),
    "panic": (PRETTY, 0x212),
    "end_location": (PRETTY, 0x2D2),
    "panic_const_sub_overflow": (PRETTY, 0x2D9),
    "asset": (PACK, 0xA5),
    "isBuy": (PACK, 0xF1),
    "sz": (PACK, 0x15C),
    "reduceOnly": (PACK, 0x1A0),
    "retracement": (PACK, 0x1EF),
    "RetracementWire": (PACK, 0x21F),
    "px": (PACK, 0x226),
    "pct": (PACK, 0x31F),
    "price_writer": (PACK, 0x353),
    "digits": (0x46DAE30, 0x277),
    "SerializeStruct$GT$3end": (0x46D84E0, 0x2D6),
    "open_location": (0x46D1DD0, 0x1246),
    "panic_const_add_overflow": (0x46D1DD0, 0x124D),
}
LOCATIONS = ("map_location", "open_location", "end_location")


def location(image, addr):
    length, line, column = struct.unpack("<QII", image.read(addr + 8, 16))
    assert 0 < length < 4096
    path = image.read(image.relative[addr], length)
    assert path.endswith(b"/src/ser.rs")
    return dict(path_length=length, path_sha256=c.digest(path), line=line, column=column)


def predict(image):
    """Caller supplies an image in which the writer comparison range is inaccessible."""
    assert START not in image.frames
    destinations, references, code = {}, {}, {}

    def follow(name, base, offset):
        if base not in code:
            code[base] = {i.address: i for i in c.decode(image.body(base))}
        insn = code[base][offset]
        field, = c.references([insn])
        dest = c.pc(image.body(base), base, field)
        assert not START <= dest < END
        destinations[name] = dest
        references[name] = dict(base=hex(base), site=hex(base + offset),
                                bytes=insn.bytes.hex(), destination=hex(dest))

    for role, (start, offset) in REFERENCES.items():
        follow(role, start, offset)
    follow("activationPx", destinations["price_writer"], 0x24)
    del destinations["price_writer"]
    origin = destinations.pop("RetracementWire")
    assert image.read(origin, 15) == b"RetracementWire"
    # The type follows this sibling's name in the same contiguous literal pool.
    destinations[c.NAMES[0]] = origin + len(b"RetracementWire")
    for name in c.NAMES:
        assert image.read(destinations[name], len(name)) == name.encode()
    for role, pair in zip(LOCATIONS, ((664, 42), (2022, 9), (2032, 9)), strict=True):
        loc = location(image, destinations[role])
        assert (loc["line"], loc["column"]) == pair
    variant, details = find_variant(image, destinations)
    destinations["variant"] = variant
    assert len(set(destinations.values())) == len(destinations) == 25
    return destinations, dict(xrefs=references, variant=details,
                              destinations={k: hex(v) for k, v in destinations.items()})


def find_variant(image, destinations):
    """Only the older compiled generic's object bytes and RELA metadata enter the search."""
    packet = HERE.parent / "RE-010-alt-action-serializers"
    rec = json.loads((packet / "comparison.json").read_text())["records"][2122]
    assert rec["symbol"].endswith("25serialize_newtype_variant")
    offset = rec["source_offset"]
    raw = (packet / "bodies.bin").read_bytes()[offset:offset + 977]
    assert c.digest(raw) == rec["source_body_sha256"]
    rows = rec["relocations"]
    assert len(rows) == 17
    expected = []
    for row, (_, symbol) in zip(rows, rec["refers"], strict=True):
        assert row["width"] == 4 and row["addend"] == -4
        if row["kind"] == 2:
            assert symbol is None
            name = "open_location"
        else:
            name, = [s for s in ("do_reserve_and_handle", "format_escaped_str_contents",
                                  "memcpy", "panic_const_add_overflow") if s in symbol]
        expected.append(destinations[name])
    possible = [va for va, frame in image.frames.items() if frame["end"] - va == len(raw)]
    matches, bound = [], []
    for va in possible:
        body = image.body(va)
        if not c.arms.compare(raw, body, rows)["relocation_qualified"]:
            continue
        matches.append(hex(va))
        fields = c.references(c.decode(body))
        assert fields == [r["offset"] for r in rows]
        if [c.pc(body, va, k) for k in fields] == expected:
            bound.append(va)
    selected, = bound
    return selected, dict(object_sha256=c.digest(raw), extent=len(raw),
                          candidates=len(possible), fixed_equal=matches,
                          destinations=list(map(hex, expected)), selected=hex(selected))


class Witness(c.Image):
    """Deny reads of the held-out range from both named and anonymous addresses."""
    def __init__(self):
        super().__init__(NODE, SHA)
        assert self.frames.pop(START)["end"] == END

    def read(self, va, n):
        if va < END and va + n > START:
            raise ValueError("held-out range")
        return super().read(va, n)


if __name__ == "__main__":
    print(json.dumps(predict(Witness())[1], indent=2, sort_keys=True))

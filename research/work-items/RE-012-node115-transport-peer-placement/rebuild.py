"""Predict Stream::peer_addr operands without reading its instruction fields."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-012-node115-tcp-stream-polls"
sys.path.insert(0, str(OLD))
from verify import (SHA256, compare, cstring, displacement, load_image, objects,
                    require, select, sha, stable)

START = 0x4784E20
CALLER = 0x5A64AA0
SITES = (0x5A66010, 0x5A69734)
PANIC = 0x5A662D7
FIELDS = [(23, 4), (91, 4), (100, 2), (106, 9)]


def original(address):
    row, = (r for r in json.loads((OLD / "records.json").read_text(encoding="utf-8"))["records"]
            if r["start"] == address)
    data = bytes.fromhex((OLD / "rebuilt.hex").read_text(encoding="utf-8"))
    off = row["source_offset"]
    body = data[off:off+row["source_size"]]
    require(sha(body) == row["source_body_sha256"], "old object")
    return row, body


def capture(directory):
    group = objects(directory, "peer_location", "net_utils")
    obj, name, section, code = select(group, "6Stream9peer_addr", START)
    fields = [dict(offset=a, kind=k, addend=d, symbol=stable(sym[0]))
              for a, k, d, sym in obj.rela(section)]
    return dict(name=stable(name), fields=fields, source=code.hex())


def closest(starts):
    distance = min(abs(a - START) for a in starts)
    hits = [a for a in starts if abs(a - START) == distance]
    require(len(hits) == 1, "ambiguous conversion")
    return hits[0]


def predict(im):
    def read(va, count):
        offset = im.offset(va)
        return im.blob[offset:offset+count]

    # The sole indirect getpeername call identifies the std helper.
    sym = im.named[".dynsym"]["offset"]
    strings = im.named[".dynstr"]["offset"]
    slot, = (a for a, k, _, n in im.relocations() if k == 6 and
             cstring(im.blob, strings + struct.unpack_from("<I", im.blob, sym+24*n)[0])
             == "getpeername")
    text = im.named[".text"]
    base = text["address"]
    segment = read(base, text["size"])
    call, = (base+m.start() for m in re.finditer(rb"\xff\x15", segment)
             if not START <= base+m.start() < START+110
             and displacement(base, segment, m.end()) == slot)
    lookup, _ = im.fde(call)

    # Locate code copies by the other Rust object's five relocation fields.
    conversion, source = original(0x4775EA0)
    relocs = conversion["relocations"]

    def fixed(code):
        out = bytearray(code)
        for r in relocs:
            at = r["offset"]
            out[at:at+4] = bytes(4)
        return out

    require(len(source) == 100 and [r["offset"] for r in relocs] == [20, 63, 82, 90, 96],
            "conversion mask")
    candidates = [a for a in im.starts if im.fde_ends.get(a) == a+100
                  and (a+100 <= START or a >= START+110)
                  and fixed(read(a, 100)) == fixed(source)]
    convert = closest(candidates)

    # A separate unwrap in the enclosing frame uses both panic operands.
    relative = im.relative()
    for site in SITES:
        insn = read(site, 6)
        require(im.fde(site)[0] == CALLER and insn[:2] == b"\xff\x15"
                and relative[displacement(site, insn, 2)] == START, "caller")
    op = read(PANIC, 13)
    require(im.fde(PANIC)[0] == CALLER and op[:3] == b"\x48\x8d\x3d"
            and op[7:9] == b"\xff\x15", "caller panic")
    loc, got = (displacement(PANIC, op, at) for at in (3, 9))
    path, line, column = im.location(loc, relative)
    require(path.endswith("/tokio/src/io/poll_evented.rs") and (line, column) == (302, 26),
            "PollEvented location")
    copies = sorted(a for a, p in relative.items() if p == relative[loc]
                    and read(a, 24) == read(loc, 24))
    panic = relative[got]
    message = b"called `Option::unwrap()` on a `None` value"
    require(read(displacement(panic, read(panic, 14), 10), len(message)) == message,
            "unwrap_failed")
    return dict(destinations=[lookup, convert, loc, got], getpeername_slot=slot,
                getpeername_call=call, conversions=candidates, panic_site=PANIC,
                panic_code=op.hex(), unwrap=panic, locations=copies)


def place(source, fields, destinations):
    require(len(source) == 110 and [(r["offset"], r["kind"]) for r in fields] == FIELDS,
            "extent or relocation set")
    code = bytearray(source)
    for r, dest in zip(fields, destinations, strict=True):
        at = r["offset"]
        require(r["addend"] == -4 and code[at:at+4] == bytes(4), "relocation field")
        struct.pack_into("<i", code, at, dest + r["addend"] - START - at)
    return bytes(code)


def replay(directory=None, write=False):
    record, linked = HERE / "records.json", HERE / "placed.hex"
    obj = capture(directory) if directory else json.loads(record.read_text(encoding="utf-8"))["object"]
    im = load_image()
    prediction = predict(im)
    source = bytes.fromhex(obj["source"])
    placed = place(source, obj["fields"], prediction["destinations"])
    row, old = original(START)
    require(obj["name"] == row["symbol"] and source == old and
            [r["symbol"] for r in obj["fields"]] == [r["object_symbol"] for r in row["bindings"]],
            "prior object")
    require(im.exact_fde(START) == (START, START+110), "peer FDE")
    offset = im.offset(START)
    target = im.blob[offset:offset+110]
    require(target == placed, "placement mismatch")
    result = dict(target_sha256=SHA256, start=START, end=START+110, object=obj,
                  prediction=prediction, before=compare(source, target, row["relocations"]),
                  source_body_sha256=sha(placed), raw_equal_bytes=len(placed))
    if write:
        require(directory is not None, "writing requires a rebuild")
        record.write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
        linked.write_text(placed.hex()+"\n", encoding="utf-8")
    require(result == json.loads(record.read_text(encoding="utf-8")) and placed == bytes.fromhex(linked.read_text(encoding="utf-8")),
            "replay drift")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    row = replay(args.target_dir, args.write)
    print(SHA256, hex(START), row["before"]["raw_equal_bytes"], "->", row["raw_equal_bytes"])

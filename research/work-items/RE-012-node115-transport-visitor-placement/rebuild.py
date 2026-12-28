"""Static #115 transport placement. Predict references before reading each target body."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-tcp-stream-polls"))
from verify import SHA256, compare, displacement, load_image, objects, require, select, sha

GROUP = 0x2B415D0
FUNCTIONS = {
    "exp_006_": (0x26A18B0, 0x4229080, 0x5A2F1F0),
    "exp_053_": (0x292C890, 0x445F520, 0x53D6970),
    "exp_054_": (0x292D930, 0x4229200, 0x53D5B70),
    "exp_085_": (0x2A8E070, 0x5A2F3F0),
    "exp_174_": (0x292D5F0, 0x46DD950, 0x53D67D0),
    "exp_221_": (0x292D6B0, 0x46DDD90, 0x53D60B0),
    "fp_transport_alert_config_field_expecting": (0x4783180,),
    "fp_transport_alert_config_expecting": (0x47831A0, 0x5942610),
    "BroadcastGroup": (GROUP,),
}


def capture(directory):
    group = objects(directory, "visitors", "visitors")
    functions = {}
    for key in FUNCTIONS:
        obj, name, section, source = select(group, key, 0)
        refs = []
        for off, kind, addend, (_, sec, value, size, _) in obj.rela(section):
            require(sec.startswith(".rodata") and (kind, addend) == (2, -4), "expected PC32")
            literal = obj.data[sec][value:value + (size or len(obj.data[sec]))]
            refs.append(dict(offset=off, kind=kind, addend=addend, string=literal.decode("ascii")))
        functions[key] = dict(symbol=name, body=source.hex(), relocations=refs)
    return functions


def predict(rodata, base, string):
    hits, longer = [], []
    for m in re.finditer(re.escape(string.encode("ascii")), rodata):
        # A serde sequence length diagnostic extends the same string.
        bucket = longer if re.match(rb" with [0-9]+ element", rodata[m.end():m.end()+32]) else hits
        bucket.append(base + m.start())
    require(len(hits) == 1, "ambiguous or missing description")
    return hits[0], longer


def read(im, va, length):
    start = im.offset(va)
    return im.blob[start:start+length]


def group_pair(im, rodata, base, refs):
    # Independent outer TcpGreeting formatter names the type and supplies the
    # BroadcastGroup Debug vtable. Test the nearest adjacent pair hypothesis.
    require(im.exact_fde(0x2B40880) == (0x2B40880, 0x2B4097D), "outer FDE")
    outer = read(im, 0x2B40880, 253)
    anchor = displacement(0x2B40880, outer, 0x28)
    table = displacement(0x2B40880, outer, 0x71)
    require(read(im, anchor, 11) == b"TcpGreeting" and im.relative()[table+24] == GROUP,
            "outer formatter binding")
    split, default = (r["string"].encode() for r in refs)
    require((default, split) == (b"Default", b"SplitClientBlocks"), "group names")
    pairs = [base+m.start() for m in re.finditer(default+split, rodata)]
    closest = min(pairs, key=lambda a: abs(a-anchor))
    require(sum(abs(a-anchor) == abs(closest-anchor) for a in pairs) == 1, "pair tie")
    return [(closest+delta, [a+delta for a in pairs if a != closest])
            for delta in (len(default), 0)]


def place(source, start, bindings):
    out = bytearray(source)
    for row in bindings:
        at = row["offset"]
        require((row["kind"], row["addend"]) == (2, -4) and out[at:at+4] == bytes(4),
                "invalid relocation")
        struct.pack_into("<i", out, at, row["destination"] + row["addend"] - start - at)
    return bytes(out)


def build(im, functions):
    section = im.named[".rodata"]
    base = section["address"]
    rodata = read(im, base, section["size"])
    slots = {a: [] for addresses in FUNCTIONS.values() for a in addresses}
    for slot, dest in im.relative().items():
        if dest in slots and read(im, slot-24, 24) == struct.pack("<QQQ", 0, 0, 1):
            slots[dest].append(slot)
    rows, code = [], bytearray()
    for key, addresses in FUNCTIONS.items():
        source = bytes.fromhex(functions[key]["body"])
        refs = functions[key]["relocations"]
        if key == "BroadcastGroup":
            require([r["offset"] for r in refs] == [20, 27], "group offsets")
            predicted = group_pair(im, rodata, base, refs)
        else:
            require([r["offset"] for r in refs] == [14], "description offset")
            require(len(refs[0]["string"]) == int.from_bytes(source[19:23], "little"), "length")
            predicted = [predict(rodata, base, refs[0]["string"])]
        bindings = [dict(**r, destination=dest, rejected=other)
                    for r, (dest, other) in zip(refs, predicted, strict=True)]
        for a in addresses:
            end = a + len(source)
            require(im.exact_fde(a) == (a, end), "incomplete extent")
            require(slots[a] or a == GROUP, "missing Expected vtable")
            placed = place(source, a, bindings)
            target = read(im, a, len(source))
            before = compare(source, target, refs)
            require(before["relocation_qualified"] and not before["raw_equal"], "prior comparison")
            require(placed == target, f"placement differs at {a:#x}")
            for i, binding in enumerate(bindings):
                for bad in [binding["destination"] + 1, *binding["rejected"]]:
                    wrong = list(bindings)
                    wrong[i] = dict(binding, destination=bad)
                    require(place(source, a, wrong) != target, "redirect accepted")
            rows.append(dict(start=a, end=end, key=key, source_offset=len(code),
                             source_body_sha256=sha(placed), original_sha256=sha(source),
                             expected_slots=slots[a], bindings=bindings, before=before))
            code.extend(placed)
    return dict(target_sha256=SHA256, functions=functions, records=rows), bytes(code)


def symbol_name(symbol):
    # A path dependency change can alter the Rust crate disambiguator.
    match = re.fullmatch(r"(_ZN.+)17h[0-9a-f]{16}E", symbol)
    require(match is not None, "invalid Rust symbol")
    return match[1]


def replay(directory=None, write=False):
    record, linked = HERE / "records.json", HERE / "placed.hex"
    funcs = capture(directory) if directory else json.loads(record.read_text(encoding="utf-8"))["functions"]
    result, code = build(load_image(), funcs)
    if write:
        require(directory is not None, "fresh objects required")
        linked.write_text(code.hex()+"\n", encoding="utf-8")
        record.write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    saved = json.loads(record.read_text(encoding="utf-8"))
    for key, function in funcs.items():
        previous = saved["functions"][key]
        require(symbol_name(previous["symbol"]) == symbol_name(function["symbol"]),
                "formatter symbol changed")
        previous["symbol"] = function["symbol"]
    require(result == saved and code == bytes.fromhex(linked.read_text(encoding="utf-8")),
            "placement drift")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = replay(args.target_dir, args.write)["records"]
    print(HERE.name, SHA256)
    print("raw equal", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows),
          "before", sum(r["before"]["raw_equal_bytes"] for r in rows),
          "references", sum(len(r["bindings"]) for r in rows))

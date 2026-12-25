#!/usr/bin/env python3
"""Export compiler records without opening the node, placed files or comparison reports."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Object, require

ROWS = json.loads((HERE / "inputs.json").read_bytes())


def digest(blob):
    return sha256(blob).hexdigest()


def encode(record):
    return (json.dumps(record, indent=2, sort_keys=True, default=bytes.hex) + "\n").encode()


def unique(xs, what):
    values = list(xs)
    require(len(values) == 1, f"{what}: want one, got {len(values)}")
    return values[0]


class Function:
    def __init__(self, obj, index, pos, size, names, group):
        self.obj, self.names, self.group = obj, names, group
        self.index, self.pos = index, pos
        self.body = obj.section(index)[pos:pos + size]
        self.fields = {loc - pos: rel for loc, rel in sorted(obj.relocations(index).items())
                       if pos <= loc < pos + size}
        require(len(self.body) == size, "truncated function")

    def definition(self, loc):
        obj = self.obj
        kind, sym, add = self.fields[loc]
        require(kind == 2 and add == -4, "non-PC32 data reference")
        _, _, index, base, size = obj.syms[sym]
        require(index > 0, "expected local definition")
        return index, base, obj.section(index)[base:base + size if size else None]

    def literal(self, loc):
        return self.definition(loc)[2]

    def target(self, loc):
        return self.obj.symbol(self.fields[loc][1])

    def export(self, frame=False):
        data = {"group": self.group, "symbol": self.names[0], "raw": self.body.hex(),
                "fields": [[i, k, add, self.obj.symbol(sym)] for i, (k, sym, add) in self.fields.items()]}
        if frame:
            data["frame"] = self.obj.frame(self.index, self.pos)
            require(data["frame"] is not None, "missing compiler FDE")
        return data


def functions(build, group):
    glob = {"paths": "hl_rocks_probe.hl_rocks_probe*.o", "visit": "root.probe*.o"}.get(group, "*.o")
    for path in sorted((build / group).glob(glob)):
        obj = Object(path.read_bytes())
        for names, index, pos, size in obj.functions():
            yield Function(obj, index, pos, size, names, group)


def export(build, admission):
    groups = {name: list(functions(build, name))
              for name in ("ffi", "paths", "visit", "task", "residual", "bridge")}

    groups["objects"] = list(functions(admission, "objects"))

    def get(group, text, size, sha=None):
        return unique((f for f in groups[group] if len(f.body) == size
                       and text in f.names[0] and (not sha or digest(f.body) == sha)), (group, text, size))

    def child(parent, offset):
        symbol = parent.target(offset)
        return unique((f for f in groups[parent.group] if symbol in f.names), symbol)

    def row(i, group, needle):
        r = ROWS[i]
        # Only the two same-size path specializations need a compiler-side tie break.
        sha = r["object"]["source"]["body_sha256"] if i in (0, 2) else None
        f = get(group, needle, r["end"] - r["start"], sha)
        if i != 22:  # The original Rayon build was linked, compare at verifier time.
            require(digest(f.body) == r["object"]["source"]["body_sha256"], f"compiler drift {i}")
        return f

    db = row(4, "ffi", "DBCommon")
    pin = row(14, "ffi", "get_pinned")
    serde = row(16, "ffi", "decode..Error")
    visit = row(17, "visit", "visit_seq")
    expected = row(18, "task", "generic..E")
    it = row(20, "residual", "IntoIter")
    rayon = row(22, "bridge", "CallbackB")
    read = child(pin, 564)
    task = row(9, "task", "15try_read_output")
    adhoc = row(7, "residual", "Adhoc3new")
    selected = [row(i, "paths", "to_cpath") for i in range(3)] + [
        row(3, "ffi", "5write"), db, db, db, adhoc, row(8, "residual", "poll_future"), task,
        read, row(11, "ffi", "DBRawIterator"), read, row(13, "paths", "to_cpath"),
        pin, row(15, "objects", "13encoded_input"), serde, visit, expected, row(19, "task", "generic..Three"),
        it, it, rayon, row(23, "residual", "no_backtrace"), row(24, "residual", "fmt..Debug"),
    ]
    # The private FromUtf8Error table can move one anonymous symbol
    # number between builds. Pin the full object and both RELA roles.
    stored = selected[15]
    section, offset, blob = stored.definition(349)
    require(offset == 0 and blob == struct.pack("<QQQQ", 0, 40, 8, 0), "FromUtf8Error vtable")
    edges = stored.obj.relocations(section)
    require(sorted(edges) == [0, 24], "FromUtf8Error vtable fields")
    for slot, role in ((0, "drop_in_place"), (24, "5Debug3fmt")):
        kind, sym, add = edges[slot]
        label = stored.obj.symbol(sym)
        require((kind, add) == (1, 0) and "FromUtf8Error" in label and role in label,
                "FromUtf8Error vtable targets")
    engine = get("ffi", "encode_engine", 465)
    encoder = get("ffi", "encoded_input", 12)
    path = get("ffi", "path", 298)
    helpers = {
        "clear": child(db, 20), "drop": child(db, 38), "options": child(db, 94),
        "vec": child(db, 201), "construct": child(adhoc, 57), "engine": engine,
        "bridge": child(rayon, 125), "u8": child(visit, 271),
    }
    for loc in (42, 155, 242, 300, 358):
        helpers[f"formatter-{loc}"] = child(serde, loc)
    table, base, raw = serde.definition(10)
    jump = []
    for ix, (off, (kind, sym, addend)) in enumerate(sorted(serde.obj.relocations(table).items())):
        _, _, section, start, _ = serde.obj.syms[sym]
        require((off, kind, section, start) == (base + 4 * ix, 2, serde.index, serde.pos), "jump table")
        jump.append(addend - ix * 4)
    require(len(jump) == 9 and len(raw) == len(jump) * 4, "jump table extent")
    literals = {"path": path.literal(157), "pin": pin.literal(247), "engine": encoder.literal(3),
                "utf8": engine.literal(377), "vtable": engine.literal(384), "i32": expected.literal(14),
                "output": task.literal(141), "vector_tag": visit.literal(285)[:16]}
    for off in (61, 117, 174, 208, 261, 319, 377, 439):
        literals[f"format-{off}"] = serde.literal(off)
    calls = {}
    for off in (310, 334, 391):
        index, base, entry = engine.definition(off)
        kind, sym, addend = engine.obj.relocations(index)[base]
        _, _, section, start, _ = engine.obj.syms[sym]
        file = engine.obj.section(section)[start + addend:]
        address, length, line, col = struct.unpack("<QQII", entry)
        suffix = b"base64-0.20.0/src/encode.rs"
        require((kind, address) == (1, 0) and file[:length].endswith(suffix), "location path")
        calls[str(off)] = [suffix.decode(), line, col]
    return {"functions": [f.export(frame=True) for f in selected],
            "helpers": {key: val.export() for key, val in helpers.items()},
            "literals": {key: val.hex() for key, val in literals.items()}, "locations": calls, "dispatch": jump}


def project(record):
    """Ignore crate disambiguators, LLVM private hashes and anonymous symbol hashes only."""
    def name(symbol):
        symbol = re.sub(r"17h[0-9a-f]{16}E", "17h<E>", symbol)
        symbol = re.sub(r"\.llvm\.[0-9]+", ".llvm.#", symbol)
        symbol = re.sub(r"anon\.[0-9a-f]{32}", "anon.#", symbol)
        return re.sub(r"Cs[A-Za-z0-9]+_", "Cs#_", symbol)

    out = json.loads(encode(record))
    for f in out["functions"] + list(out["helpers"].values()):
        if f:
            f["symbol"] = name(f["symbol"])
            for field in f["fields"]:
                field[3] = name(field[3])
    # This one ordinal is qualified by the definition and both roles
    # above. Keep the raw ordinal in the unprojected field export.
    table = unique((field for field in out["functions"][15]["fields"] if field[0] == 349), "vtable")
    require(re.fullmatch(r"rel\.ro\.\.Lanon\.#\.\d+", table[3]) is not None, "vtable symbol class")
    table[3] = "rel.ro..Lanon.#.FromUtf8Error"
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("admission", type=Path)
    parser.add_argument("--write", type=Path)
    args = parser.parse_args()
    output = export(args.build, args.admission)
    if args.write:
        args.write.write_bytes(encode(output))
    else:
        require(project(output) == project(json.loads((HERE / "compiler.json").read_bytes())), "compiler drift")
    n = sum(f is not None for f in output["functions"])
    print(f"{n} fresh STT_FUNC windows and {len(output['helpers'])} helper projections")

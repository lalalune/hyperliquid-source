#!/usr/bin/env python3
"""Fees windows compiled from sources whose reports and checks sit at the first-party Locations of node #115 (issue 3913).

Usage: census.py --objects DIR | --check | --apply
The code that takes functions out of objects and compares them is census.py of RE-004-i3913-fees-right-instances. This file adds one check:
a first-party panic Location must have the same complete path, line and column as the one #115 has there.
"""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-004-i3913-fees-right-instances"))
import census as base  # noqa: E402

base.HERE = HERE
engine, need, contents_, text_at_, replaced_, fields_, init_ = base.engine, base.need, base.contents, base.Object.text_at, base.replaced, base.Object.fields, base.Object.__init__
LIBRARY = ("/rustc/", "/home/", "/root/", "/Users/")


def template(raw):
    """The length of a fmt::Arguments template of plain placeholders and short literals, or None."""
    at = placeholders = 0
    while at < len(raw):
        if raw[at] == 0:
            return at + 1 if placeholders else None
        if raw[at] == 0xc0:
            at, placeholders = at + 1, placeholders + 1
        elif raw[at] < 0x80:
            at += 1 + raw[at]
        else:
            return None
    return None


def text_at(self, index, at):
    """As before; a Location below l1/ or base/ also keeps its complete path, and a format template ends at its own zero byte."""
    out = text_at_(self, index, at)
    raw = bytes.fromhex(out.get("data_hex", ""))
    if raw[:1] == b"\xc0" and template(raw):
        out["data_hex"] = raw[:template(raw)].hex()
    if "location" in out:
        _, _, addend, symbol = next(r for r in self.rela[index] if r[0] == at)
        to, size = symbol["st_value"] + addend, struct.unpack_from("<Q", self.section(index), at + 8)[0]
        path = self.section(symbol["st_shndx"])[to:to + size].decode()
        out["first_party"] = path if path.startswith(("l1/", "base/")) else None
        if out["first_party"] is None:
            del out["first_party"]
    return out


def init(self, path):
    init_(self, path)
    self.path = Path(path)


def exported(folder, cache={}):
    """name -> (object, symbol) of every constant that the objects of one build define."""
    if folder not in cache:
        cache[folder] = {}
        for path in sorted(folder.glob("*.o")):
            obj = base.Object(path)
            for symbol in obj.symbols:
                if symbol.name and symbol["st_info"]["type"] == "STT_OBJECT" and isinstance(symbol["st_shndx"], int):
                    cache[folder][symbol.name] = obj, symbol
    return cache[folder]


def fields(self, y):
    """As before; a constant that another object of the same build defines (anon.*) is recorded by its content, not by its name."""
    out = fields_(self, y)
    addends = {at - y["st_value"]: addend for at, _, addend, _ in self.rela.get(y["st_shndx"], [])}
    for x in out:
        if x.get("symbol", "").startswith("anon."):
            x["constant_of"] = x.pop("symbol")
            if x["constant_of"] not in exported(self.path.parent):  # a constant of the precompiled library: counted as "no check"
                continue
            obj, symbol = exported(self.path.parent)[x["constant_of"]]
            x.update(obj.text_at(symbol["st_shndx"], symbol["st_value"] + addends[x["offset"]] + 4))
    return out


def place(image, va):
    """(path, line, column) of the Location at an address of #115."""
    path, size, line, col = image.relative(va), *struct.unpack("<QII", image.read(va + 8, 16))
    return image.read(path, size).decode(), line, col


def contents(image, start, fields):
    same, other, open_ = contents_(image, start, fields)
    need(not any(x.get("symbol", "").startswith("anon.") for x in fields), "a constant that is known by name only")
    for x in fields:
        if "location" in x:
            at = start + x["offset"]
            path, line, col = place(image, at + 4 + struct.unpack("<i", image.read(at, 4))[0])
            if not path.startswith(LIBRARY) and (x.get("first_party"), *x["location"][1:]) != (path, line, col):
                other += 1
    return same, other, open_


def replaced(w, records, rel):
    return {**replaced_(w, records, rel), "source_kind": "rustc 1.95.0 harness; first-party panic Locations placed at the path, line and column read from #115"}


base.Object.text_at, base.Object.fields, base.Object.__init__, base.contents, base.replaced = text_at, fields, init, contents, replaced


def check():
    base.check()
    image, count, bad = engine.Image(), 0, 0
    for r in json.loads((HERE / "records.json").read_text())["records"]:
        for x in r["relocations"]:
            if "first_party" in x:
                count += 1
                for wrong in ({**x, "first_party": x["first_party"] + "x"}, {**x, "location": [x["location"][0], x["location"][1] + 1, x["location"][2]]},
                              {**x, "location": [*x["location"][:2], x["location"][2] + 1]}):
                    need(contents(image, r["start"], [wrong])[1] >= 1, "a moved Location passes")
                    bad += 1
    print("%d fields reach a first-party Location with the path, line and column of #115; %d moved Locations refused" % (count, bad))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--objects"]:
        base.collect(Path(sys.argv[2]))
        check()
    elif sys.argv[1:] == ["--apply"]:
        base.apply()
    else:
        need(sys.argv[1:] == ["--check"], __doc__)
        check()

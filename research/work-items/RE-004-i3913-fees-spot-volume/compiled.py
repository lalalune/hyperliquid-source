#!/usr/bin/env python3
"""The compiled body of the spot fill writer 0x3c10000 and its comparison with #115.

    compiled.py --objects DIR | --check | --apply

The reader, the comparison and the byte controls are those of RE-004-i3913-fees-right-instances/census.py. This file adds:
a constant that ThinLTO promoted to another object of the build is read there; the Location of a workspace file is compared
with its whole path; one compiled function must have one address in #115; and the unwind program and the exception table are
compared. --apply registers the window. The target is read as data and never run.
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
engine, need = base.engine, base.need
SHARD = "research/byte-windows/fees-spot-volume.json"
CIE = b"zPLR\0"


class Object(base.Object):
    folder = {}

    def __init__(self, path):
        super().__init__(path)
        self.path = Path(path)

    def promoted(self, name, offset):
        """The words of a constant that another object of the same build defines."""
        known = self.folder.setdefault(self.path.parent, {})
        if not known:
            for path in sorted(self.path.parent.glob("*.o")):
                other = Object(path)
                known.update({y.name: (other, y) for y in other.symbols if y.name.startswith("anon.") and isinstance(y["st_shndx"], int)})
        need(name in known, "no object defines " + name)
        other, y = known[name]
        return other.text_at(y["st_shndx"], y["st_value"] + offset)

    def text_at(self, index, at):
        data = self.section(index)
        first = next((r for r in self.rela.get(index, []) if r[0] == at), None)
        if first and len(data) >= at + 24 and isinstance(first[3]["st_shndx"], int):
            size, line, column = struct.unpack_from("<QII", data, at + 8)
            to = first[3]["st_value"] + first[2]
            path = self.section(first[3]["st_shndx"])[to:to + size]
            if path.endswith(b".rs") and len(path) == size and line and column:
                path = path.decode()
                # a vendored crate has the directory of its build in front; the node had another one
                return {"location": [path[path.rindex("/src/"):] if path.startswith("/") else path, line, column]}
        return super().text_at(index, at)

    def fields(self, y):
        out = super().fields(y)
        inside = {r[0] - y["st_value"]: r[2] + 4 for r in self.rela.get(y["st_shndx"], [])}
        for x in out:
            if x.get("symbol", "").startswith("anon."):
                x.update(self.promoted(x.pop("symbol"), inside[x["offset"]]))
        return out

    def unwind(self, y):
        """(call frame instructions, exception table) of a function, both as compiled."""
        index = next(i for i, s in enumerate(self.elf.iter_sections()) if s.name == ".eh_frame")
        data, rows = self.section(index), {r[0]: r for r in self.rela[index]}
        at = 0
        while at < len(data):
            size, back = struct.unpack_from("<II", data, at)
            r = rows.get(at + 8)
            if back and r and r[3]["st_shndx"] == y["st_shndx"] and r[3]["st_value"] + r[2] == y["st_value"]:
                need(data[at + 4 - back + 9:][:5] == CIE and data[at + 16] == 4, "another CIE")
                _, _, addend, table = rows[at + 17]
                return program(data[at + 21:at + 4 + size]), exceptions(self.section(table["st_shndx"])[table["st_value"] + addend:])
            at += 4 + size
        raise ValueError("no unwind record")


def program(data):
    """Call frame instructions without the padding."""
    return data.rstrip(b"\0").hex()


def exceptions(data):
    """An exception table without type records: header, call sites, actions."""
    need(data[:3] == b"\xff\xff\x01", "another table header")
    size, shift, i = 0, 0, 3
    while True:
        size |= (data[i] & 127) << shift
        shift, i = shift + 7, i + 1
        if data[i - 1] < 128:
            return data[:i + size].hex()


def target_unwind(image, start, size):
    """The same two of a function of #115, by its .eh_frame record."""
    sys.path.insert(0, str(ROOT / "tools"))
    import fees_credit_distribution_115 as reader
    img = reader.Image(Path(ROOT / reader.BINARY).read_bytes())
    frame = reader.Fdes(img).range_of(start)
    need((frame["start"], frame["end"]) == (start, start + size), "another extent")
    at = frame["fde"]
    length, back = struct.unpack("<II", img.read(at, 8))
    need(img.read(at + 4 - back + 9, 5) == CIE and img.read(at + 16, 1) == b"\4", "another CIE")
    table = at + 17 + struct.unpack("<i", img.read(at + 17, 4))[0]
    return program(img.read(at + 21, length - 17)), exceptions(img.read(table, 4096))


def collect(folder):
    base.collect(folder)
    doc = json.loads((HERE / "records.json").read_text())
    r, = doc["records"]
    obj = Object(folder / r["build"] / r["object"])
    y, = [y for y in obj.functions() if y.name == r["symbol"]]
    r["unwind"], r["exception_table"] = obj.unwind(y)
    (HERE / "records.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")


def callees(image, r):
    """{compiled function: its address or slot in #115}; one name must be one place."""
    out = {}
    for x in r["relocations"]:
        if "symbol" in x:
            at = r["start"] + x["offset"]
            to = at + 4 + struct.unpack("<i", image.read(at, 4))[0]
            need(out.setdefault(x["symbol"], to) == to, x["symbol"] + ": two places")
    return out


def check():
    base.check()
    image = engine.Image()
    r, = json.loads((HERE / "records.json").read_text())["records"]
    found = target_unwind(image, r["start"], r["end"] - r["start"])
    need((r["unwind"], r["exception_table"]) == found, "another unwind program or exception table")
    print("unwind program (%d bytes) and exception table (%d bytes) equal those of #115" % tuple(len(x) // 2 for x in found))
    called = callees(image, r)
    print("%d compiled functions are called, each at one of %d places of #115" % (len(called), len(set(called.values()))))
    for old, new in ((r["unwind"], "00" + r["unwind"][2:]), (r["exception_table"], r["exception_table"][:-2] + "7f")):
        need(old != new and new not in found, "a changed unwind record passes")


def apply():
    """Register the window in a shard of its own."""
    rel = "research/work-items/" + HERE.name
    r, = json.loads((HERE / "records.json").read_text())["records"]
    text = (ROOT / engine.INDEX).read_text()
    index = json.loads(text)
    for path in [engine.INDEX] + index["shards"]:
        for w in json.loads((ROOT / path).read_text()).get("windows", []):
            need(path == SHARD or w["target"] != "node115" or w["end"] <= r["start"] or w["start"] >= r["end"], "already registered in " + path)
    row = {"id": "node115-fees-spot-volume-writer-3c10000", "label": "Volume and fee writer of a spot fill (0x3c10000)", "component": "fees",
           "target": "node115", "start": r["start"], "end": r["end"],
           "target_body_sha256": engine.sha(engine.Image().read(r["start"], r["end"] - r["start"])),
           "source": {"path": rel + "/bodies.bin", "encoding": "binary", "offset": 0, "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
           "source_kind": "rustc 1.95.0 harness, first-party clean-room source",
           "boundary_basis": "Complete #115 FDE, equal unwind program and exception table",
           "evidence": rel + "/records.json", "relocations": {"path": rel + "/records.json", "pointer": ["records", 0, "relocations"]}}
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": [row]}, indent=1) + "\n")
    if SHARD not in index["shards"]:
        index["shards"].append(SHARD)
        index["shards"].sort()
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][rel + "/" + name] = engine.sha((HERE / name).read_bytes())
    lines = text.strip().split("\n")
    indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
    style = dict(indent=indent) if indent else dict(separators=(",", ":"))
    (ROOT / engine.INDEX).write_text(json.dumps(index, ensure_ascii=text.isascii(), **style) + "\n" * text.endswith("\n"))
    print("registry: %s" % row["id"])


def main(argv):
    base.Object = Object
    if argv[:1] == ["--objects"]:
        collect(Path(argv[1]))
    elif argv == ["--check"]:
        check()
    elif argv == ["--apply"]:
        apply()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])

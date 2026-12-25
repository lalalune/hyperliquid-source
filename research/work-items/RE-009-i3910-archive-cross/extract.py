"""Read the final post-ThinLTO ET_REL members and follow references from route."""
from collections import defaultdict
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-009-i3910-archive-private")]
import compare as private
from unwind_compare_115 import require
from compare import only


class Archive:
    """Resolve by section for a local target, unique external definition otherwise."""

    def __init__(self, folder):
        self.folder = folder
        self.funcs = {}
        self.defs = defaultdict(list)
        self.objects = {}
        for file, obj, names, idx, start, size in private.extract(folder):
            require(start == 0 and len(obj.section(idx)) == size, "one body per text section")
            self.funcs[file, idx] = (file, obj, names, idx, start, size)
            self.objects[file] = obj
        for file, obj in self.objects.items():
            table = only((s for s in obj.sh if s[1] == 2), "symbol table")
            for i, (name, kind, idx, start, size) in enumerate(obj.syms):
                binding = obj.data[table[4] + 24 * i + 4] >> 4
                if idx and name and binding != 0 and idx < len(obj.sh):
                    self.defs[obj.text(name)].append((file, idx, start, size))
        self.rows = {}
        self.locations = {}

    def resolve(self, loc, field):
        file, idx = loc
        obj = self.objects[file]
        kind, num, add = obj.relocations(idx)[field["offset"]]
        require((kind, add, obj.symbol(num)) == (field["kind"], field["addend"], field["symbol"]),
                "raw symbol or field mismatch")
        sym, _, sec, start, size = obj.syms[num]
        if sec:
            return file, sec, start, size or len(obj.section(sec))
        return only(self.defs[obj.text(sym)], "external definition " + obj.text(sym))

    def add(self, label, loc):
        if label in self.locations:
            require(self.locations[label] == loc, "two destinations for " + label)
            return
        obj = self.funcs[loc]
        record, blob = private.project(obj)
        record.update(code=blob.hex(), index=loc[1])
        self.rows[label] = record
        self.locations[label] = loc

    def edge(self, caller, token, label, count=1):
        fields = [r for r in self.rows[caller]["relocations"] if all(t in r["symbol"] for t in token.split())]
        require(len(fields) == count, f"{caller} to {label} needs {count} references")
        for r in fields:
            require(r["kind"] == 4 and r["addend"] == -4, "expected PLT32")
            file, idx, start, _ = self.resolve(self.locations[caller], r)
            require(start == 0 and (file, idx) in self.funcs, "unresolved code")
            self.add(label, (file,idx))
            require(r["symbol"] in self.rows[label]["symbols"], "alias mismatch for " + label)
            source, sec = self.locations[caller]
            source_obj = self.objects[source]
            symbol = source_obj.relocations(sec)[r["offset"]][1]
            link = "section" if source_obj.syms[symbol][2] else "external"
            r.update(to=label, definition=[file,idx], resolution=link)

    def location(self):
        loc = self.locations["concat"]
        field = only((r for r in self.rows["concat"]["relocations"] if r["kind"] == 2),
                     "concat panic Location")
        file, section, start, length = self.resolve(loc, field)
        obj = self.objects[file]
        require(start == 0 and length == 24, "concat Location size")
        offset, (kind, sym, addend) = only(obj.relocations(section).items(), "Location address")
        require((offset, kind, addend) == (0, 1, 0), "Location ABS64")
        _, _, target, begin, size = obj.syms[sym]
        path = obj.section(target)[begin:begin + size]
        require(path.endswith(b"\0"), "concat source path")
        return dict(location=obj.section(section).hex(), path=path[:-1].decode(),
                    file_ref=dict(kind=kind, offset=offset, addend=addend, symbol=obj.symbol(sym)))

    def read(self):
        self.add("route", only((loc for loc, fn in self.funcs.items() if "route" in fn[2]), "route"))
        for label in ("height", "place", "block"):
            self.edge("route", "put_" + label, label)
            self.edge(label, "DBWithThreadModeInnerE5write", "submit")
        self.edge("route", "drop_in_place", "outer_drop")
        self.edge("block", "14or_insert_with", "tracker")
        self.edge("block", "7row_key", "key")
        self.edge("block", "9serialize", "encode", 2)
        self.edge("block", "3std2io5error5Error", "io")
        self.edge("block", "13drop_in_place 16BlockAndReceipts", "inner_drop", 2)
        self.edge("tracker", "7row_key", "key")
        self.edge("tracker", "10row_prefix", "prefix")
        self.edge("key", "10row_prefix", "prefix")
        self.edge("key", "6concat", "concat")
        self.edge("key", "13drop_in_place", "key_drop")
        self.edge("prefix", "6concat", "concat")
        self.edge("prefix", "13drop_in_place", "key_drop")
        for role, prefix in (("block",""), ("height","height_"), ("place","place_")):
            self.edge(role, "Writer5write", prefix+"journal")
            self.edge(prefix+"journal", "7records3put", prefix+"line")
        self.edge("line", "9serialize", "json")
        self.rows["concat"]["data"] = self.location()
        data = [r["symbol"] for r in self.rows["submit"]["relocations"] if r["kind"] == 2]
        require(len(data) == 2, "submit PC32 pair")
        self.rows["submit"]["data"] = private.compiler_data(self.folder, data)
        self.rows["encode"]["data"] = self.literals(self.locations["encode"], self.rows["encode"])
        self.rows["json"]["data"] = self.literals(self.locations["json"], self.rows["json"])
        # Four labels may be written directly and one by a separate serde_json
        # specialization. Follow that call. Never select another same-size copy.
        for r in self.rows["json"]["relocations"]:
            if r["kind"] != 4 or "7address7Address" not in r["symbol"] or "serialize_entry" in r["symbol"]:
                continue
            require("last" not in self.rows["json"], "one optional address writer")
            file, idx, start, _ = self.resolve(self.locations["json"], r)
            require(start == 0, "label writer entry")
            rec, blob = private.project(self.funcs[file,idx])
            require(r["symbol"] in rec["symbols"], "address writer symbol")
            rec.update(code=blob.hex(), index=idx, caller_offset=r["offset"])
            rec["data"] = self.literals((file,idx),rec)
            self.rows["json"]["last"] = rec
        return private.serial(self.rows)

    def literals(self, location, obj):
        result = {}
        for r in obj["relocations"]:
            if r["kind"] == 2:
                file, idx, start, size = self.resolve(location, r)
                value = self.objects[file].section(idx)[start:start + size]
                result[str(r["offset"])] = value.hex()
        return result

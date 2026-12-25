"""Detach complete table methods from the postlink Rust objects. No #115 input."""
from pathlib import Path
import json
import sys

from capture41 import Object, digest, profile, require


class Units:
    def __init__(self, folder):
        self.objects = {p.name: Object(p.read_bytes()) for p in sorted(folder.glob("*.o"))}
        self.defs = {}
        self.names = {id(obj): name for name, obj in self.objects.items()}
        for obj in self.objects.values():
            for names, sec, at, size in obj.functions():
                for name in names:
                    self.defs.setdefault(name, []).append((obj, sec, at, size))

    def resolve(self, obj, i):
        _, kind, sec, at, _ = obj.syms[i]
        if sec:
            require(kind in (2, 3), "expected section or function")
            size, = [n for _, s, x, n in obj.functions() if (s, x) == (sec, at)]
            return obj, sec, at, size
        entry, = self.defs[obj.symbol(i)]
        return entry

    def code(self, obj, i):
        unit, sec, at, size = self.resolve(obj, i)
        b, fields = unit.body(sec, at, size)
        require(all(w == 4 and b[o:o+w] == bytes(4) for o, w in fields), "slot fields")
        result = dict(unit=self.names[id(unit)], section=sec, offset=at, size=size,
                      sha256=digest(b), symbol=obj.symbol(i), fields=[o for o, w in fields])
        return result, unit

    def table(self, obj, model):
        methods = {}
        for key, symbol in model["slots"].items():
            off = int(key)
            kind, idx, add = obj.relocations(model["table"])[off]
            require((kind, add) == (1, 0) and symbol == obj.symbol(idx), "outer method")
            if off == 40:
                continue
            method, unit = self.code(obj, idx)
            methods[key] = method
            if (off, method["size"]) in ((0, 16), (24, 6)):
                single, = method["fields"]
                k, i, delta = unit.relocations(method["section"])[method["offset"]+single]
                require((k, delta) == (4 if off == 0 else 9, -4), "drop or Debug child")
                method["child"] = self.code(unit, i)[0]
        return methods


def detach(main, extra):
    evidence = {}
    for label, folder in [("4", main/"main"), *[(n, extra/n) for n in ("6", "8", "12")]]:
        row = profile(folder)
        archive = Units(folder)
        unit = archive.objects[row["unit"]]
        tables = {tag: archive.table(unit, row["groups"][tag]["outer"]) for tag in ("format", "integer")}
        evidence[label] = dict(tables=tables, units={name: digest(obj.data) for name, obj in archive.objects.items()})
        if label != "4":
            evidence[label]["compiler"] = row
        print(label, "units", len(archive.objects), "drop", tables["format"]["0"]["size"],
              "io CFA", len(bytes.fromhex(row["methods"]["io"]["cfa"])))
    return evidence


if __name__ == "__main__":
    first, more, out = map(Path, sys.argv[1:])
    result = detach(first, more)
    out.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    print(out.name, digest(out.read_bytes()))

#!/usr/bin/env python3
"""For every reference of a counted bridge function: is the thing that the compiled function refers to also at the #115 destination?

  destinations.py             no build: decode each instruction of destinations.tsv in #115 and check its destination
  destinations.py OBJDIR...   compare the objects under OBJDIR/<packet> (kept by keep.py of
                              RE-011-i3917-bridge-unwind-objects) and write destinations.tsv
"""
import collections
import csv
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-node115-data-objects"))
import compare  # noqa: E402
import objects  # noqa: E402
import scan  # noqa: E402

INVENTORY = HERE.parent / "RE-011-i3917-bridge-function-inventory/inventory.tsv"
ORDER = ["different", "undefined", "open", "callee", "inside", "equal"]


def counted():
    return {int(r["start_va"], 16): int(r["size"]) for r in csv.DictReader(INVENTORY.open(), delimiter="\t") if r["set"] == "A"}


class References(compare.Comparer):
    def references(self, wanted, best):
        t, node = self.t, self.t.node
        for obj in self.objs:
            for _, s in obj.funcs:
                sec, value, size = s[3], s[4], s[5]
                if size not in wanted or not obj.secs[sec][2] & objects.EXEC:
                    continue
                rows = [r for r in obj.rela(sec) if value <= r[0] < value + size]
                body = obj.body(sec)[value:value + size]
                for va in set(t.pairs(body, compare.spans(rows, value, size))) & wanted[size]:
                    result = {}
                    for off, typ, sym, add in rows:
                        o = off - value
                        if typ not in (2, 4, 9, 41, 42):
                            result[o] = ("open", 0, obj.syms[sym][0])
                            continue
                        disp = struct.unpack_from("<i", t.start[va], o)[0]
                        place = va + o + disp - add
                        got = typ == 9 or (typ in (41, 42) and t.start[va][o - 2:o] == body[o - 2:o])
                        home, s2 = self.resolve(obj, sym)
                        name = s2[0] or (home.secs[s2[3]][0] if home else "")
                        if got:
                            row = t.rel.get(place + add + 4)
                            if row is None or row[1]:      # an import: the loader takes it by name
                                same = row is not None and row[1].split("@")[0] == s2[0]
                                result[o] = ("equal" if same else "undefined", 0, name)
                                continue
                            place, add = row[2], 0
                        if home is None:
                            result[o] = ("undefined", place, name)
                            continue
                        if home.secs[s2[3]][2] & objects.EXEC:
                            use = 0
                            if s2[1] == 3:                 # a section symbol: the function is at the addend
                                use = add + 4 if not got else 0
                            fn = self.function(home, s2[3], s2[4] + use)
                            at = place + use
                            v = "inside" if home is obj and s2[3] == sec and at == va - value + s2[4] + use else \
                                "open" if fn is None else "equal" if t.equal_at(*fn, at) else "callee"
                            result[o] = (v, at, name)
                            continue
                        target = None if got else t.operand(va + o)
                        if not got and target is None:
                            result[o] = ("open", place, name)
                            continue
                        use = 0 if got else target - place
                        v = self.symbol(obj, sym, use, place, (obj, sec, va - value))
                        result[o] = ({compare.EQUAL: "equal", compare.CALLEE: "callee", compare.OPEN: "open"}.get(v, "different"), place + use, name)
                    mine = best.setdefault(va, {})
                    for o, row in result.items():
                        if o not in mine or ORDER.index(row[0]) > ORDER.index(mine[o][0]):
                            mine[o] = (*row, self.tag)


def check():
    """Every destination column again, from the decoded instruction that holds the field."""
    import capstone
    functions, node, rows = counted(), scan.Node(), collections.defaultdict(list)
    for r in csv.DictReader((HERE / "destinations.tsv").open(), delimiter="\t"):
        rows[int(r["function"], 16)].append(r)
    rel, md, results, imports = node.relocations(), capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), collections.Counter(), 0
    text = node.by[".text"]
    for start, fields in rows.items():
        code = node.data[text["offset"] + start - text["address"]:][:functions[start]]
        listing = list(md.disasm_lite(code, start))
        for r in fields:
            results[r["result"]] += 1
            if r["offset"] == "-":
                continue
            at = start + int(r["offset"])
            address, size, _, ops = next(x for x in listing if x[0] <= at < x[0] + x[1])
            m = scan.RIP.search(ops)
            to = address + size + int(m[3], 0) * (-1 if m[2] == "-" else 1) if m else int(re.fullmatch(r"0x[0-9a-f]+", ops)[0], 16)
            slot = rel.get(to)
            if r["destination"] == "-":
                imports += 1
                if slot is None or not slot[1]:
                    raise SystemExit(f"{start:#x}+{r['offset']}: not an import")
            elif int(r["destination"], 16) not in (to, slot[2] if slot and not slot[1] else None):
                raise SystemExit(f"{start:#x}+{r['offset']}: goes to {to:#x}")
    whole = sum(all(r["result"] in ("equal", "inside", "no references") for r in f) for f in rows.values())
    print(len(rows), "functions,", sum(results.values()), "references,", imports, "imports: destinations agree with the decoded instructions")
    print(dict(results), "; all references equal in", whole, "functions")


def main():
    if len(sys.argv) == 1:
        return check()
    functions, best = counted(), {}
    wanted = collections.defaultdict(set)
    for a, n in functions.items():
        wanted[n].add(a)
    target = compare.Target(scan.Node())
    for path in [d for p in sys.argv[1:] for d in sorted(Path(p).iterdir()) if d.is_dir()]:
        c = References(target, path.name)
        for obj in objects.load([path]):
            c.add(obj)
        c.references(wanted, best)
        target.index.clear()
        print(path.name, len(c.objs), len(best), flush=True)
    with (HERE / "destinations.tsv").open("w") as out:
        print("function", "offset", "destination", "result", "harness", "symbol", sep="\t", file=out)
        for va in sorted(best):
            if not best[va]:
                print(hex(va), "-", "-", "no references", "-", "-", sep="\t", file=out)
            for o, (v, at, name, tag) in sorted(best[va].items()):
                print(hex(va), o, hex(at) if at else "-", v, tag, name[:160], sep="\t", file=out)
    n = collections.Counter(r[0] for f in best.values() for r in f.values())
    whole = sum(all(r[0] in ("equal", "inside") for r in f.values()) for f in best.values())
    print(len(functions), "counted;", len(best), "rebuilt here;", dict(n), "; all references equal in", whole)


if __name__ == "__main__":
    main()

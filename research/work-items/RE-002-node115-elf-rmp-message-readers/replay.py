"""RE-002 #3929. Match more MessagePack struct readers of #115, with the readers of their fields named."""
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
import argparse
import importlib.util
import json
import re
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "rmp_struct_readers", HERE.parent / "RE-002-node115-elf-rmp-struct-readers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
readers, match, require, SHA = base.readers, base.match, base.require, base.SHA

# Functions of other crates that are instantiated without one of our types are support code.
OWN = re.compile(base.OWN.pattern + r"|\b(Quantity|QuantityVisitor|ItemsVisitor|Unvalidated|Perp|Spot|ReserveIndex|Hip3Deployer"
                      r"|New|Read|ReadVisitor|Wrap|Dropped|TreeMap|InlineMap|GenericTree)\b")


def landed():
    """Addresses that the first packet matches."""
    rows = json.loads((base.HERE / "records.json").read_bytes())["records"]
    return {r["start"] for r in rows if r["own"]}


class Names:
    """Which direct calls #115 makes, and whether a function of #115 states the name of a struct."""

    def __init__(self, image, wanted):
        self.image, self.callers, self.known = image, defaultdict(set), {}
        text = next(s for s in image.sections if s["name"] == ".text")
        code, base_, starts = image.read(text["address"], text["size"], ".text"), text["address"], sorted(image.fdes)
        for m in re.finditer(rb"[\xe8\xe9]", code[:-4]):
            at = base_ + m.start()
            if (dest := at + 5 + struct.unpack_from("<i", code, m.start() + 1)[0]) in wanted:
                start = starts[bisect_right(starts, at) - 1]
                if at < image.fdes[start]:
                    self.callers[dest].add(start)

    def names(self, start):
        """Every NAME of a text `struct NAME with`, given by address or by a constant that points to it."""
        if start not in self.known:
            found, code = set(), self.image.read(start, self.image.fdes[start]-start, ".text")
            for m in re.finditer(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4}))", code, re.S):
                at = start + m.start() + 7 + struct.unpack("<i", m[1])[0]
                try:
                    text = self.image.read(self.image.relative.get(at, at), 80, ".rodata")
                except ValueError:
                    continue
                if name := re.match(rb"struct (\w+) with ", text):
                    found.add(name[1].decode())
            self.known[start] = found
        return self.known[start]


STRUCT = re.compile(r"<at_[0-9a-f]+::(\w+)(?:<.*?>)? as Deserialize>")


def replay(models):
    """As in the first packet, whose functions are support here. A function of a struct may
    also be one that a function of #115 calls that states the name of this struct."""
    proof = base.replay(models)
    image = readers.Image()
    text = next(s for s in image.sections if s["name"] == ".text")
    places, by_role = defaultdict(list), defaultdict(list)
    for start, end in image.fdes.items():
        if text["address"] <= start < text["address"] + text["size"]:
            places[end - start].append(start)
    for i, m in enumerate(models):
        by_role[m["role"]].append(i)

    def edges_of(i, start):
        size = image.fdes.get(start, start) - start
        return match(models[i], image.read(start, size, ".text"), start, image) if len(models[i]["body"]) == 2*size else None

    heads = defaultdict(lambda: defaultdict(list))
    for size, starts in places.items():
        for start in starts if size >= 100 else ():
            heads[size][image.read(start, 8, ".text")].append(start)
    index = {json.dumps(m, sort_keys=True): i for i, m in enumerate(models)}
    rows = {r["start"]: index[json.dumps(proof["models"][r["model"]], sort_keys=True)] for r in proof["records"]}
    extra = {r["start"]: {k: r[k] for k in ("title",) if k in r} for r in proof["records"]}
    callee = defaultdict(set, {(c["area"], c["role"]): set(c["targets"]) for c in proof["calls"]})
    found = [(start, i, name[1]) for i, m in enumerate(models) if len(m["body"]) >= 200 and (name := STRUCT.search(m["role"]))
             for start in heads[len(m["body"])//2][bytes.fromhex(m["body"][:16])] if start not in rows and edges_of(i, start) is not None]
    names, work = Names(image, {start for start, _, _ in found}), []
    for start, i, name in found:
        callers = [c for c in sorted(names.callers[start]) if name in names.names(c)]
        if callers and start not in rows:
            rows[start], extra[start] = i, dict(caller=callers[0])
            work.append(start)
    while work:
        start = work.pop()
        for role, dest in edges_of(rows[start], start):
            callee[base.area(start), role].add(dest)
            if dest not in rows and (i := next((i for i in by_role[role] if edges_of(i, dest) is not None), None)) is not None:
                rows[dest] = i
                work.append(dest)
    used, known, records = sorted(set(rows.values())), landed(), []
    position = {i: n for n, i in enumerate(used)}
    for start, i in sorted(rows.items()):
        m = models[i]
        body = bytes.fromhex(m["body"])
        code = image.read(start, len(body), ".text")
        fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
        records.append(dict(start=start, end=start+len(body), sha256=readers.digest(code), model=position[i],
                            own=bool(OWN.search(m["role"])) and start not in known, **extra.get(start, {}),
                            raw_equal=sum(a == b for a, b in zip(code, body)), outside=len(body)-len(fixed)))
    calls = [dict(area=k, role=r, targets=sorted(v)) for (k, r), v in sorted(callee.items())]
    return dict(target_sha256=SHA, models=[models[i] for i in used], records=records, calls=calls)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = base.extract(args.builds[0])
        for build in args.builds[1:]:
            require(base.extract(build) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = replay(compiled)
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(base.image_of(proof["models"]))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == base.image_of(proof["models"]),
            "packet drift")
    rows = [r for r in proof["records"] if r["own"]]
    print(HERE.name, SHA, "builds", len(args.builds))
    print("records", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows), "outside relocations",
          sum(r["outside"] for r in rows), "raw equal", sum(r["raw_equal"] for r in rows),
          "support", len(proof["records"]) - len(rows))
    print("called functions", len(proof["calls"]), "with one target", sum(len(c["targets"]) == 1 for c in proof["calls"]))


if __name__ == "__main__":
    main()

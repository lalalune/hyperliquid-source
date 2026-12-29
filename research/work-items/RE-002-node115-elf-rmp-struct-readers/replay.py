"""RE-002 #3929. Match MessagePack struct readers of #115 and the functions that they call."""
from collections import defaultdict
from pathlib import Path
import argparse
import importlib.util
import json
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "json_struct_readers", HERE.parent / "RE-002-node115-elf-json-struct-readers/replay.py")
readers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readers)
require, digest, match, SHA = readers.require, readers.digest, readers.match, readers.SHA

# Functions of other crates that are instantiated without one of our types are support code.
OWN = re.compile(r"\bat_[0-9a-f]+::|\b(Leverage|SetUsdcRouting|UsdcRouting|VoteGlobalAction|Time|Duration|Hash|HexVisitor|__FieldVisitor)\b")

# The formatter that writes "field identifier" is the same code for every struct. The compiler
# merges the copies, and whose name is left depends on the directory of the checkout.
MERGED = re.compile(r"^<(?!__FieldVisitor\b).+::__FieldVisitor as Expected>::fmt$")

UNNAMED = re.compile(r"::any_inner::<<at_[0-9a-f]+::(\w+) as Deserialize>::__Visitor>$")


def area(start):
    """The three parts of .text that hold a copy of rmp_serde each."""
    return "first" if start < 0x2c00000 else "second" if start < 0x4400000 else "third"


def settled(model):
    """The model with one name for merged formatters and panic locations that start at the crate."""
    for named in [model, *(w for f in model["fields"] for w in [f, *f.get("words", ())] if "role" in w)]:
        named["role"] = MERGED.sub("<__FieldVisitor as Expected>::fmt", named["role"])
    for f in model["fields"]:
        if "location" in f:
            f["location"][0] = re.sub(r"^.*/vendor/([^/]+?)-[\d.]+/", r"\1/", f["location"][0])
    return model


def extract(directory):
    """Distinct functions of a build."""
    rows = {json.dumps(m, sort_keys=True): m
            for m in map(settled, readers.Objects(directory / "objects").functions())}
    return [rows[k] for k in sorted(rows) if not any("unread" in f for f in rows[k]["fields"])]


def title_of(model):
    """The type that a reader names when a list is too short."""
    texts = {bytes.fromhex(w["bytes"]) for f in model["fields"] for w in f.get("words", ()) if "bytes" in w}
    found = {m[1].decode() for t in texts if (m := re.fullmatch(rb"(struct (?:variant )?[\w:]+) with \d+ elements?", t))}
    return found.pop() if len(found) == 1 else None


def written(model):
    """The text that a formatter of one constant writes."""
    texts = [bytes.fromhex(f["bytes"]) for f in model["fields"] if "bytes" in f]
    return texts[0].decode() if len(texts) == 1 and texts[0].startswith(b"struct ") else None


def replay(models):
    """Match every function that names one of the structs, then whatever the matched functions call."""
    image = readers.Image()
    text = next(s for s in image.sections if s["name"] == ".text")
    places = defaultdict(list)
    for start, end in image.fdes.items():
        if text["address"] <= start < text["address"] + text["size"]:
            places[end - start].append(start)
    by_role = defaultdict(list)
    for i, m in enumerate(models):
        by_role[m["role"]].append(i)

    def find(role, start):
        """Models of this role that match at an address, with their calls."""
        size = image.fdes.get(start, start) - start
        found = []
        for i in by_role[role]:
            if len(models[i]["body"])//2 == size:
                edges = match(models[i], image.read(start, size, ".text"), start, image)
                if edges is not None:
                    found.append((i, edges))
        return found

    rows, titles, callee, work = {}, {}, defaultdict(set), []
    for m in models:
        if title := title_of(m):
            size = len(m["body"])//2
            for start in places[size]:
                if match(m, image.read(start, size, ".text"), start, image) is not None:
                    require(titles.setdefault(start, title) == title, "one name")
                    work.append((m["role"], start))
    # With a default for every field there is no such text. Then a default method of the
    # visitor holds the vtable of the formatter that writes the name.
    for m in models:
        if title_of(m) or not (name := UNNAMED.search(m["role"])):
            continue
        size = len(m["body"])//2
        for start in places[size]:
            edges = match(m, image.read(start, size, ".text"), start, image) or ()
            names = {written(models[i]) for r, dest in edges for _, inner in find(r, dest)
                     for q, at in inner if q.endswith("__Visitor as Expected>::fmt") for i, _ in find(q, at)}
            if names == {"struct " + name[1]}:
                titles[start] = "struct " + name[1]
                work.append((m["role"], start))
    while work:
        role, start = work.pop()
        if start in rows:
            continue
        found = find(role, start)
        if not found:
            continue
        i, edges = found[0]
        rows[start] = i
        for r, dest in edges:
            callee[area(start), r].add(dest)
            if by_role[r]:
                work.append((r, dest))
    used = sorted(set(rows.values()))
    position = {i: n for n, i in enumerate(used)}
    records = []
    for start, i in sorted(rows.items()):
        m = models[i]
        body = bytes.fromhex(m["body"])
        code = image.read(start, len(body), ".text")
        fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
        records.append(dict(start=start, end=start+len(body), sha256=digest(code), model=position[i],
                            own=bool(OWN.search(m["role"])),
                            **({"title": titles[start]} if start in titles else {}),
                            raw_equal=sum(a == b for a, b in zip(code, body)), outside=len(body)-len(fixed)))
    calls = [dict(area=k, role=r, targets=sorted(v)) for (k, r), v in sorted(callee.items())]
    return dict(target_sha256=SHA, models=[models[i] for i in used], records=records, calls=calls)


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = replay(compiled)
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(proof["models"]))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(proof["models"]),
            "packet drift")
    rows = [r for r in proof["records"] if r["own"]]
    print(HERE.name, SHA, "builds", len(args.builds))
    print("records", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows), "outside relocations",
          sum(r["outside"] for r in rows), "raw equal", sum(r["raw_equal"] for r in rows),
          "support", len(proof["records"]) - len(rows))
    print("called functions", len(proof["calls"]), "with one target", sum(len(c["targets"]) == 1 for c in proof["calls"]))


if __name__ == "__main__":
    main()

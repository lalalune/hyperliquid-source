"""RE-001 #3914. Follow each L1 reader's actual object-file references one level."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE / "verify.py"))
uc, short, require, sha = V["uc"], V["lib"].short, V["require"], V["sha"]
READERS = HERE / "comparison.json"


def encoded(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


class Definitions:
    """Resolve local and section symbols by position, undefined symbols by full name."""

    def __init__(self, directory, build):
        self.positions, self.names, self.readers = {}, defaultdict(list), defaultdict(list)
        for file in sorted((directory / (build + ".objects")).glob("*.o")):
            o = uc.Object(file.read_bytes())
            for aliases, sec, start, n in o.functions():
                pos = (o, sec, start)
                require(pos not in self.positions, "conflicting extents")
                self.positions[pos] = (n, aliases)
                for name in aliases:
                    self.names[name].append(pos)
                    self.readers[short(name), n].append(pos)

    def resolve(self, o, idx):
        name, _, sec, start, _ = o.syms[idx]
        symbol = o.text(name)
        if sec:
            pos = (o, sec, start)
        elif self.names[symbol]:
            pos, = self.names[symbol]
        else:
            require(symbol in ("_rjem_sdallocx", "_Unwind_Resume"), "unknown external")
            return symbol, None
        n, aliases = self.positions[pos]
        require(not symbol or symbol in aliases, "callee name")
        return short(symbol or aliases[0]), (*pos, n)


def helper(o, sec, start, n):
    body, fields = o.body(sec, start, n)
    rel = [[at-start, kind, add] for at, (kind, _, add) in sorted(o.relocations(sec).items())
           if start <= at < start+n]
    require(fields == tuple((at, 4) for at, _, _ in rel), "unexpected relocation width")
    return dict(code=body.hex(), fields=rel, unwind=V["frame"](o.frame(sec, start)))


def extract(directory, funcs):
    helpers, readers = {}, {}
    for build in V["BUILDS"]:
        defs = Definitions(directory, build)
        cache = {}
        for key, f in funcs.items():
            if f["build"] != build:
                continue
            code = bytes.fromhex(f["code"])
            copies = []
            for o, s, b in defs.readers[f["symbol"], len(code)]:
                if o.body(s, b, len(code))[0] != code:
                    continue
                edges = []
                for off, kind, add, desc in f["fields"]:
                    if desc[0] != "call":
                        continue
                    k, idx, delta = o.relocations(s)[b+off]
                    require((k, delta) == (kind, add) and add == -4, "reader relocation")
                    name, pos = defs.resolve(o, idx)
                    if pos and pos not in cache:
                        record = helper(*pos)
                        digest = sha(encoded(record))
                        helpers[digest] = record
                        cache[pos] = digest
                    edges.append([off, name, cache.get(pos)])
                copies.append(edges)
            require(bool(copies), "missing compiled reader")
            readers[key] = sorted(copies)
    return dict(target_sha256=uc.SHA256, readers_sha256=sha(READERS.read_bytes()),
                copies=readers, helpers=helpers)


def compare(target, dest, record):
    body = bytes.fromhex(record["code"])
    last = 0
    for at, kind, _ in record["fields"]:
        require(kind in (2, 4, 9) and last <= at <= len(body)-4 and
                body[at:at+4] == bytes(4), "callee relocation")
        last = at+4
    end = target.fdes[dest]["end"]
    if end != dest+len(body):
        return "extent", []
    node = target.body(dest, len(body))
    skipped = {i for at, _, _ in record["fields"] for i in range(at, at+4)}
    delta = [i for i, (a, b) in enumerate(zip(body, node, strict=True)) if a != b and i not in skipped]
    if delta:
        return "body", delta
    require(V["frame"](target.frame(dest)) == record["unwind"], "callee frame")
    return "match", []


def destination(target, image, va, op, field):
    off, k, add, _ = field
    require((off, k, add) == (op["offset"], op["kind"], op["addend"]) and add == -4,
            "reader field")
    raw = target.body(va+off-3, 7)
    address = va+off+4+struct.unpack_from("<i", raw, 3)[0]
    require(address == op["destination"], "reader destination")
    if k == 9:
        require(raw[1:3] == b"\xff\x15" and image.section(address) == ".got", "indirect call")
        dest = image.got[address]
        require(target.slots[address] == hex(dest), "GOT relocation")
        return "indirect", dest
    if k == 2:
        require(raw[:3] == b"\x48\x8d\x05", "address load")
        return "address", address
    require(k == 4 and raw[2] in (232, 233), "direct branch")
    return ("tail" if raw[2] == 233 else "direct"), address


def replay(doc, funcs, target, image):
    require(doc["target_sha256"] == uc.SHA256 and doc["readers_sha256"] == sha(READERS.read_bytes())
            and doc["copies"].keys() == funcs.keys(), "reader provenance")
    helpers = doc["helpers"]
    require(all(sha(encoded(h)) == k for k, h in helpers.items()), "helper digest")
    seen, matched, verdicts, forms, edges = set(), {}, Counter(), Counter(), []
    for row in V["source"]():
        va, key = row["start"], row["compiled_body_sha256"]
        fields, copies = funcs[key]["fields"], doc["copies"][key]
        calls = [(op, field) for op, field in zip(row["placed"], fields, strict=True)
                 if field[3][0] == "call"]
        for (op, field), candidates in zip(calls, zip(*copies, strict=True), strict=True):
            form, dest = destination(target, image, va, op, field)
            forms[form] += 1
            results = set()
            for off, name, digest in candidates:
                require(off == field[0] and (name in field[3][1] or "?" in field[3][1]), "symbol")
                if digest is None:
                    if name == "_Unwind_Resume":
                        require(form == "direct" and image.plt[dest] == "import:" + name, "PLT")
                        results.add(("import", 0, ()))
                    else:
                        require(name == "_rjem_sdallocx" and form == "indirect" and
                                (op["destination"], dest) == (0x64df4a0, 0x635de30), "allocator")
                        results.add(("allocator", 0, ()))
                    continue
                seen.add(digest)
                h = helpers[digest]
                verdict, diff = compare(target, dest, h)
                results.add((verdict, len(h["code"])//2, tuple(diff)))
                if verdict == "match":
                    span = (len(h["code"])//2, len(h["fields"]), len(h["unwind"]["sites"] or []))
                    require(matched.setdefault(dest, span) == span, "contradictory match")
            require(len(results) == 1, "reader copies disagree")
            (status, size, diffs), = results
            verdicts[status] += 1
            extent = target.fdes[dest]["end"]-dest if dest in target.fdes else 0
            edges.append((hex(va), field[0], form, hex(op["destination"]), hex(dest),
                          status, size, extent, ",".join(map(str, diffs)) or "-"))
    require(seen == helpers.keys(), "unused helper")
    print("node #115", uc.SHA256)
    print(len(edges), "references", dict(sorted(forms.items())), dict(sorted(verdicts.items())))
    print(len(helpers), "distinct helper records", sum(map(len, doc["copies"].values())), "reader copies")
    n, rel, sites = map(sum, zip(*matched.values()))
    print(len(matched), "matched destinations", n, "bytes", n-4*rel, "fixed", rel, "fields", sites, "sites")
    header = "reader offset form address destination result object_bytes node_bytes differences".split()
    return "".join("\t".join(map(str, row))+"\n" for row in [header, *edges])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    args = parser.parse_args()
    funcs = json.loads(READERS.read_bytes())["functions"]
    doc = json.loads((HERE / "helpers.json").read_bytes())
    if args.objects:
        require(extract(args.objects, funcs) == doc, "fresh helper extraction")
    rows = replay(doc, funcs, uc.load_target(), V["R"]["E"].Image())
    require(rows == (HERE / "calls.tsv").read_text(), "edge results")

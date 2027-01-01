"""RE-001 #3929. Compare whole node #115 FDEs with functions of the repository's independent harnesses.

  census.py FIRST SECOND [--write]   verify targets.json against two separate builds
  census.py FIRST SECOND --register  verify, then put the windows in their registry shards

targets.json names the build subdirectory, object and symbol of every body. Every operand is
resolved in both files: data constants by content, panic locations by path suffix, line and column,
jump tables by code offset, functions by an equal compiled body. A function whose body
the builds do not reproduce is listed by symbol, address and size only.
Static only: neither file is executed.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"research/work-items/RE-002-node115-json-l1map-pair-seq")]
from byte_progress import compare, load_registry, relaxation_bytes
from compare import Target, SHA, require
import unwind_compare_115 as unwind

PACKET = HERE
MERGE = 1 << 4
UNWIND_RESUME = 0x63f0a50
FUNCTION, SECTION = 2, 3
CRATE = re.compile(r"^.*?/(?:registry/src/[^/]+|rustc/[0-9a-f]{40})/|^.*/(?=h2/src/|hyper-fork/src/|hyper-tls-fork/src/)"
                   r"|^.*/vendor/(?=[^/]+/src/)")


def sha(data):
    return sha256(data).hexdigest()


class Builds:
    """Objects of one build tree, with an index of the symbols of each crate build."""

    def __init__(self, root):
        self.root, self.objects, self.groups = root, {}, {}

    def object(self, path):
        if path not in self.objects:
            self.objects[path] = unwind.Object(path.read_bytes())
        return self.objects[path]

    def group(self, path):
        """Definitions by symbol name in the final link unit that owns this object."""
        key = (path.parent, path.name.split(".")[0])
        if key not in self.groups:
            index = defaultdict(list)
            for p in sorted(path.parent.glob(key[1] + ".*.o")):
                if not p.read_bytes().startswith(b"\x7fELF"):
                    continue
                o = self.object(p)
                for at, kind, shndx, value, size in o.syms:
                    name = o.text(at)
                    if name and kind != SECTION and 0 < shndx < len(o.sh):
                        index[name].append((o, shndx, value, size, kind))
            self.groups[key] = index
        return self.groups[key]


class Check:
    def __init__(self, t, image):
        self.t, self.image = t, image

    def function(self, index, name, to, defined=None):
        """How the function at a target address was identified."""
        if to not in self.t.fde:
            return dict(kind="no FDE")
        n = self.t.fde[to] - to
        for o, shndx, value, size, kind in ([defined] if defined else index.get(name, [])):
            if kind == FUNCTION and size == n:
                code, spans = o.body(shndx, value, n)
                if unwind.same_code(code, spans, self.t.read(to, n)):
                    return dict(kind="equal compiled body", bytes=n)
        return dict(kind="other function", bytes=n)

    def pointer(self, index, o, rel, slot, depth):
        kind, sym, add = rel
        require(kind == 1, ("data relocation", kind))
        entry = self.t.rela.get(slot)
        require(entry is not None, "data pointer without a dynamic relocation")
        if entry[0] == 6:
            require(o.symbol(sym) == self.t.dyn(entry[1]), "imported data pointer")
            return "import " + self.t.dyn(entry[1])
        require(entry[0] == 8, "RELATIVE")
        to = entry[2] - add
        name = o.symbol(sym)
        at, stype, shndx, value, size = o.syms[sym]
        found = (o, shndx, value, size, stype) if 0 < shndx < len(o.sh) else next(iter(index.get(name, [])), None)
        if found and found[0].sh[found[1]][2] & 4 or to in self.t.fde:
            if found and found[4] == SECTION:
                hit = [x for x in found[0].syms if x[1] == FUNCTION and x[2] == found[1] and x[3] == value + add]
                require(hit, "section function pointer")
                found, to = (found[0], found[1], value + add, hit[0][4], FUNCTION), entry[2]
            return self.function(index, name, to, found if found and found[3] else None)
        if found is None or depth == 0:
            return "undefined " + name
        return self.constant(index, found, to, depth - 1)

    def constant(self, index, place, to, depth=2):
        """Compare one named constant: raw bytes equal and every pointer resolved."""
        o, shndx, value, size, _ = place
        if o.sh[shndx][1] == 8:
            return dict(kind="zero-initialized static", bytes=size)
        body = o.section(shndx)[value:value+size]
        rels = {i - value: r for i, r in o.relocations(shndx).items() if value <= i < value + size}
        real = self.t.read(to, size)
        if size == 24 and list(rels) == [0]:
            loc = self.location(index, o, rels[0], body)
            if loc:
                got = self.t.location(to)
                require(got is not None, "location")
                short = lambda x: [CRATE.sub("", x[0])] + x[1:]
                if loc[0].startswith("src/"):
                    # A panic site in the harness's own code: the file differs by nature.
                    return dict(kind="location in project code", object=loc, target=got)
                require(loc[2] == got[2] and short(got)[0].endswith(short(loc)[0].split("/", 1)[-1]), ("location", loc, got))
                return dict(kind="location" if loc[1] == got[1] else "location on another line",
                            object=short(loc), target=short(got))
        pointers = {}
        for i, r in sorted(rels.items()):
            pointers[i] = self.pointer(index, o, r, to + i, depth)
        keep = [i for i in range(size) if not any(j <= i < j + 8 for j in rels)]
        differs = [i for i in keep if body[i] != real[i]]
        out = dict(kind="data" if not differs else "different data", bytes=size, compared=len(keep))
        if pointers:
            out["pointers"] = [dict(offset=i, to=p) for i, p in pointers.items()]
        if differs:
            out.update(object=body.hex(), target=real.hex())
        elif size <= 64 and not rels:
            out["value"] = body.hex()
        return out

    def location(self, index, o, rel, body):
        n, line, col = struct.unpack_from("<QII", body, 8)
        at, _, shndx, value, _ = o.syms[rel[1]]
        if not 0 < shndx < len(o.sh):
            found = index.get(o.symbol(rel[1]))
            if not found:
                return None
            o, shndx, value = found[0][:3]
        if not 8 <= n < 400:
            return None
        path = o.section(shndx)[value+rel[2]:value+rel[2]+n]
        return [path.decode(), line, col] if path.endswith(b".rs") else None

    def table(self, o, shndx, off, stop, text, base, start, to):
        """A PC-relative jump table: both sides must reach the same code offsets."""
        rels, cases = o.relocations(shndx), []
        for i in range(off, stop, 4):
            if i not in rels:
                break
            kind, sym, add = rels[i]
            _, _, sec, value, _ = o.syms[sym]
            if kind != 2 or sec != text:
                break
            here = value + add - (i - off) - base
            there = to + struct.unpack("<i", self.t.read(to + i - off, 4))[0] - start
            require(here == there, ("jump table", hex(to), i - off, here, there))
            cases.append(here)
        require(cases, "empty table")
        return dict(kind="jump table", entries=len(cases))

    def data(self, index, o, idx, addend, real, text, base, start, cuts):
        """real is the target address of the symbol plus its addend plus 4."""
        at, stype, shndx, value, size = o.syms[idx]
        name = o.symbol(idx)
        if not 0 < shndx < len(o.sh):
            found = index.get(name)
            if not found:
                return dict(kind="undefined symbol")
            if found[0][4] == FUNCTION:
                return self.function(index, name, real - addend - 4)
            return self.constant(index, found[0], real - addend - 4)
        if o.sh[shndx][2] & 4:
            place = value + addend + 4
            hit = [x for x in o.syms if x[1] == FUNCTION and x[2] == shndx and x[3] == place and x[4]]
            require(hit, "code address")
            return self.function(index, name, real, (o, shndx, place, hit[0][4], FUNCTION))
        if stype != SECTION and size:
            return self.constant(index, (o, shndx, value, size, stype), real - addend - 4)
        off = value + addend + 4
        if any(k == 2 for k, _, _ in o.relocations(shndx).values()):
            stop = min([c for c in cuts.get(shndx, []) if c > off] + [o.sh[shndx][5]])
            return self.table(o, shndx, off, stop, text, base, start, real)
        if o.sh[shndx][2] & MERGE:
            unit = o.sh[shndx][9]
            low = off - off % unit
            return self.constant(index, (o, shndx, low, unit, 1), real - off % unit)
        return self.constant(index, (o, shndx, off, o.sh[shndx][5] - off, 1), real)

    def record(self, builds, row, offset):
        a = int(row["start"], 16)
        n = self.t.fde[a] - a
        path = builds.root/row["object"]
        o, index = builds.object(path), builds.group(path)
        hits = [(s, x) for names, s, x, size in o.functions() if row["symbol"] in names and size == n]
        require(len(hits) == 1, ("function", row["start"]))
        (sc, base), = hits
        code, _ = o.body(sc, base, n)
        raw = self.t.read(a, n)
        rels = {i - base: r for i, r in o.relocations(sc).items() if base <= i < base + n}
        cuts = defaultdict(set)
        for kind, idx, add in rels.values():
            if kind == 2:
                cuts[o.syms[idx][2]].add(o.syms[idx][3] + add + 4)
        masks, refs, names = [], [], defaultdict(set)
        dest = lambda body, i: a + i + 4 + struct.unpack_from("<i", body, i)[0]
        for i, (kind, idx, add) in sorted(rels.items()):
            require(kind in (2, 4, 9, 19, 22, 23, 41, 42), ("relocation kind", kind))
            mask = dict(offset=i, width=4, kind=kind, addend=add)
            for form in unwind.RELAXATIONS_BY_KIND.get(kind, ()):
                if relaxation_bytes(code, raw, i, kind, form):
                    mask["relaxation"] = form
            to, name = dest(raw, i), o.symbol(idx)
            ref = dict(offset=i, symbol=name, destination=to)
            if kind in (19, 22):
                require(mask.get("relaxation") in ("tlsgd-gd-le", "gottpoff-ie-le") and add == -4, "TLS form")
                at = i + (8 if kind == 19 else 0)
                offsets = struct.unpack_from("<i", raw, at)[0]
                require(offsets < 0, "thread pointer offset")
                ref.update(kind="thread-local", target=offsets)
                del ref["destination"]
            elif kind == 23:
                offsets = struct.unpack_from("<i", raw, i)[0]
                require(offsets - add < 0, "thread pointer offset")
                ref.update(kind="thread-local", target=offsets - add)
                del ref["destination"]
            elif kind == 2:
                ref.update(self.data(index, o, idx, add, to, sc, base, a, cuts))
            elif kind == 4:
                if to in self.t.fde:
                    _, stype, shndx, value, size = o.syms[idx]
                    ref.update(self.function(index, name, to))
                else:
                    require((to, name) == (UNWIND_RESUME, "_Unwind_Resume"), ("no FDE", name, hex(to)))
                    ref["kind"] = "_Unwind_Resume"
            elif "relaxation" in mask:
                require(add == -4, "relaxed GOT addend")
                ref["target"] = to
                found = index.get(name)
                if to in self.t.fde:
                    ref.update(self.function(index, name, to))
                else:
                    ref.update(self.constant(index, found[0], to) if found and found[0][3] else dict(kind="undefined symbol"))
            else:
                require(add == -4, "GOT addend")
                rtype, dyn, add2 = self.t.rela[to]
                if rtype == 6:
                    require(self.t.dyn(dyn) == name, ("import", name))
                    ref["kind"] = "import"
                else:
                    require(rtype == 8, "GOT entry")
                    ref["target"] = add2
                    if add2 in self.t.fde:
                        ref.update(self.function(index, name, add2))
                    else:
                        found = index.get(name)
                        ref.update(self.constant(index, found[0], add2) if found and found[0][3] else dict(kind="undefined symbol"))
            if o.syms[idx][1] != SECTION:
                names[name].add(to - add if kind == 2 else ref.get("target", to))
            masks.append(mask)
            refs.append(ref)
        require(all(len(v) == 1 for v in names.values()), ("one address per symbol", row["start"], {k: v for k, v in names.items() if len(v) > 1}))
        metrics = compare(code, raw, masks)
        require(metrics["relocation_qualified"], ("comparison", row["start"]))
        fields = {i for m in masks for i in range(m["offset"], m["offset"]+4)}
        rewritten = set()
        for m in masks:
            if "relaxation" in m:
                rewritten |= relaxation_bytes(code, raw, m["offset"], m["kind"], m["relaxation"])
        for i in sorted(set(range(n)) - (rewritten - fields)):
            bad = bytearray(raw)
            bad[i] ^= 1
            if i not in fields:
                require(not compare(code, bad, masks)["relocation_qualified"], "byte control")
            else:
                at = max(m["offset"] for m in masks if m["offset"] <= i)
                require(dest(bad, at) != dest(raw, at), "operand control")
        f, g = o.frame(sc, base), self.image.frame(a)
        require(f and unwind.cause(dict(f, range=n-1), g) == "range", "extent control")
        wide = [r for r in refs if r["kind"] == "different data"]
        require(not wide, ("data", row["start"], wide))
        lines = [[r["offset"], r["object"][1], r["target"][1]] for r in refs if r["kind"] == "location on another line"]
        require(lines == row.get("other_lines", []), ("lines", row["start"], lines))
        own = [[r["offset"], *r["target"]] for r in refs if r["kind"] == "location in project code"]
        require(own == row.get("project_lines", []), ("project lines", row["start"], own))
        return dict(start=a, end=a+n, label=row["label"], component=row["component"], dependency=row["dependency"], symbol=row["symbol"],
                    object=row["object"], source_offset=offset, source_body_sha256=sha(code),
                    target_body_sha256=sha(raw), unwind=unwind.cause(f, g), comparison=metrics,
                    relocations=masks, references=refs), code


def prefix():
    return "node115-" + PACKET.name.split("node115-")[1] + "-"


def build_delta(records, bodies_sha, census_sha):
    src, ev = ((PACKET/x).relative_to(ROOT).as_posix() for x in ("bodies.bin", "census.json"))
    windows = []
    if len({r['start'] for r in records}) != len(records):
        raise ValueError('duplicate window start')
    for i, r in enumerate(records):
        w = dict(id=prefix() + f"{r['start']:x}", target="node115", component=r["component"])
        if r["dependency"]:
            w["dependency"] = r["dependency"]
        w.update(source_kind="Rust release object of an independent harness", label=f"{r['label']} ({r['start']:#x})",
                 boundary_basis="Whole .text FDE and object STT_FUNC with resolved operands",
                 start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"], evidence=ev,
                 source=dict(path=src, encoding="binary", offset=r["source_offset"], length=r["end"]-r["start"],
                             body_sha256=r["source_body_sha256"]),
                 relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        windows.append(w)
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def register(delta, shard):
    """Replace this packet's shard, leaving out extents that another packet already holds."""
    index = ROOT/"research/byte-windows.json"
    reg = json.loads(index.read_bytes())
    held = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(prefix())]
    rows = [w for w in delta["windows"] if not any(w["start"] < h["end"] and h["start"] < w["end"] for h in held)]
    print("registering", len(rows), "of", len(delta["windows"]), file=sys.stderr)
    if shard not in reg["shards"]:
        reg["shards"] = sorted(reg["shards"] + [shard]) if reg["shards"] == sorted(reg["shards"]) else reg["shards"] + [shard]
    owner = json.loads((ROOT/"research/byte-windows/harness-rematch-04.json").read_bytes())
    (ROOT/shard).write_text(json.dumps(dict(owner, windows=rows), separators=(",", ":")) + "\n")
    reg["evidence_sha256"].update(delta["evidence_sha256"])
    index.write_text(json.dumps(reg, separators=(",", ":")) + "\n")


def main(packet=HERE):
    global PACKET
    PACKET = packet
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "independent builds")
    plan = json.loads((packet/"targets.json").read_bytes())
    t = Target()
    check = Check(t, unwind.Image(t.b, unwind.TARGET_NAMES))
    results = []
    for root in (args.first, args.second):
        builds, rows, body = Builds(root), [], b""
        for row in plan["targets"]:
            r, code = check.record(builds, row, len(body))
            rows.append(r)
            body += code
        results.append((rows, body))
    require(results[0] == results[1], "two builds")
    rows, body = results[0]
    doc = dict(target_sha256=SHA, records=rows)
    text = (json.dumps(doc, indent=1) + "\n").encode()
    print("node115", SHA, "two builds identical")
    for r in rows:
        m = r["comparison"]
        kinds = Counter(x["kind"] for x in r["references"])
        print(hex(r["start"]), m["bytes"], "raw", m["raw_equal_bytes"], "outside fields", m["equal_non_relocation_bytes"],
              "/", m["non_relocation_bytes"], "fields", len(r["relocations"]), "unwind", r["unwind"], dict(sorted(kinds.items())))
    print("total", len(rows), "FDEs", len(body), "bytes", sum(r["comparison"]["raw_equal_bytes"] for r in rows), "raw equal",
          sum(r["comparison"]["non_relocation_bytes"] for r in rows), "outside fields")
    for name, data in (("bodies.bin", body), ("census.json", text)):
        if args.write:
            (packet/name).write_bytes(data)
        require((packet/name).read_bytes() == data, name)
        print(name, sha(data))
    delta = build_delta(rows, sha(body), sha(text))
    if args.register:
        register(delta, plan["shard"])
    print("windows", len(delta["windows"]), file=sys.stderr)


if __name__ == "__main__":
    main()

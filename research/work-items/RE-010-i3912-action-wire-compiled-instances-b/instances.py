#!/usr/bin/env python3
"""Which compiled function stands behind each of 44 reused action-wire windows of node #115, and is it the instance that #115 has there?

  instances.py --capture TAG OUT DIR   pair the compiled functions of one program (objects in DIR) with the windows -> OUT/TAG.json.gz
  instances.py --collect DIR           keep the best compiled function of every window -> graph.json.xz
  instances.py --write | --check       judge every compiled operand against #115 again -> instances.json, reused.tsv, placed.bin, rows.json
  instances.py --self-test             corruption controls
  instances.py --apply                 point the rows at placed.bin (only inside work/four/land.sh)

#115 is read as data and never run. See README.md; capture.py and judge.py are those of RE-011-i3917-bridge-compiled-instances.
"""
import collections
import csv
import gzip
import io
import json
import lzma
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture import ROOT, capture, engine  # noqa: E402
from judge import BODY, DIFFERS, EQUAL, FOLDER, NAME, Walk, contradicted, refuted  # noqa: E402
from pairs import Pairs  # noqa: E402

DEPTH = 30  # how far below an operand the compiled functions are kept; with 30 no callee is cut off
sha = engine.sha


def table(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


ROWS = {int(r["window"], 16): r for r in table("decisions.tsv")}
SOURCE = {a: int(r["source"], 16) for a, r in ROWS.items()}
PLACED = {a for a, r in ROWS.items() if r["row"] == "new body"}


def plain(symbol):
    """A v0 symbol without the numbers of its crates and units and without the crate that asked for the copy."""
    s = re.sub(r"Cs[0-9A-Za-z]+?_(?=\d)|\.llvm\.\d+$", "", symbol)
    return re.sub(r"(\d+)(alt_action_harness|alt_action_readers|direct|named|owned|wide|shared|compact|pretty|indented|containers2?|extra_writers|sd_only|vg_only|targets|token|orders|labels)$", "", s)


def operand(walk, n, a, path):
    """The judged operand (offset, class, note, functions below) at the end of a path of calls, or None if the bodies part before it."""
    path = path[:next((i for i, o in enumerate(path) if not isinstance(o, int)), len(path))]
    for i, off in enumerate(path):
        row = next((r for r in walk.step(n, a) or () if r[0] == off), None)
        if row is None or i == len(path) - 1:
            return row
        if len(row[3]) != 1:
            return None
        n, a = row[3][0]


def callee(walk, n, a, path):
    """The compiled function that is called at the end of a path of calls, if the bodies above it are equal."""
    if not all(isinstance(o, int) for o in path):
        return None
    if len(path) > 1:
        row = operand(walk, n, a, path[:-1])
        if row is None or len(row[3]) != 1:
            return None
        n, a = row[3][0]
    d = next((d for off, kind, d in walk.nodes[n][4] or () if off == path[-1]), None)
    while d and d[0] == "got":
        d = d[1]
    return walk.nodes[d[1]][0] if d and d[0] == "fn" else None


SAME, FORM, OPEN, OUTSIDE = "equal", "another compiled form of the same function", "open", "outside the compiled object"


def verdicts(walk, n, a, places, forms, source):
    """Per place that tells window a from its source window: does the compiled function n mean what #115 has at a?

    forms: address -> symbols of compiled functions that are equal to #115 there. The comparison of two windows of #115 does not know where
    a constant ends and reads into its neighbour; if the compiled object is equal at both windows, the place says nothing."""
    out = []
    for path, kind, x, y in places:
        row = operand(walk, n, a, path)
        if row and row[1] == EQUAL and (kind != "function body" or isinstance(path[-1], str)):
            there = operand(walk, n, source, path) if walk.same(n, source) else None
            out.append(OUTSIDE if there and there[1] == EQUAL else SAME)
        elif row and kind == "function body" and any(at == x for _, at in row[3]):  # the callee of this operand, not one reached elsewhere
            out.append(SAME)
        else:
            name = callee(walk, n, a, path) if kind == "function body" else None
            out.append(FORM if name and plain(name) in forms.get(x, ()) else OPEN)
    return out


def load(folder):
    out = []
    for f in sorted(Path(folder).glob("*.json.gz")):
        c = json.loads(gzip.decompress(f.read_bytes()))
        out.append({"build": f.name[:-8], "nodes": c["nodes"], "raw": c["raw"], "hits": {int(a): v for a, v in c["hits"].items()}})
    return out


def collect(folder):
    """The best compiled function per window: unwind record first, then the places that tell it from its source window, then all operands."""
    image, builds = engine.Image(), load(folder)
    pairs = Pairs(image)
    names = {r["build"] for r in table("builds.tsv")}
    forms = collections.defaultdict(dict)
    for i, b in enumerate(builds):
        engine.need(b["build"].split(".")[0] in names, b["build"] + " is not in builds.tsv")
        b["walk"] = Walk(image, b["nodes"])
        for a, found in b["hits"].items():
            for n, unwind in found:
                if not unwind:
                    forms[a].setdefault(plain(b["nodes"][n][0]), (i, n))
    keep = collections.defaultdict(list)
    for a, d in ROWS.items():
        places = pairs.differ(a, SOURCE[a])
        for role in ("symbol", "old"):
            best = None
            for i, b in enumerate(builds):
                for n, unwind in b["hits"].get(a, []) if d[role] else ():
                    if not re.search(d[role], b["nodes"][n][0]) or role == "symbol" and a in PLACED and str(n) not in b["raw"]:
                        continue
                    v = verdicts(b["walk"], n, a, places, forms, SOURCE[a])
                    c = collections.Counter(r[1] for r in b["walk"].step(n, a))
                    key = bool(unwind), v.count(OPEN), v.count(FORM), c[DIFFERS], c[BODY], b["build"], b["nodes"][n][0]
                    if best is None or key < best[0]:
                        best = key, i, n, unwind, v
            if best is None:
                for path, kind, x, y in places if role == "symbol" else ():  # no compiled function for the window: the named callees by themselves
                    for name, (j, m) in forms.get(x, {}).items():
                        if any(path == (int(off),) and re.search(what, name) for off, what in (v.split("=") for v in d["callees"].split())):
                            keep[j].append(["form", a, x, m, []])
                continue
            _, i, n, unwind, v = best
            keep[i].append([role, a, a, n, unwind])
            for (path, kind, x, y), verdict in zip(places, v):
                if verdict == FORM:
                    j, m = forms[x][plain(callee(builds[i]["walk"], n, a, path))]
                    if ["form", a, x, m, []] not in keep[j]:
                        keep[j].append(["form", a, x, m, []])
    out = [shrink(builds[i], found) for i, found in sorted(keep.items())]
    (HERE / "graph.json.xz").write_bytes(lzma.compress(json.dumps(out, separators=(",", ":")).encode(), preset=9))
    print("collect: %d builds of %d, %d functions kept" % (len(out), len(builds), sum(len(b["nodes"]) for b in out)))


def without_home(d):
    """A compiled Location without the folder of the machine that built it; the length in front of line and column follows."""
    if len(d[1]) != 48 or len(d[2]) != 1 or d[2][0][0] != 0 or d[2][0][1][0] != "bytes":
        return d
    size, line, col = struct.unpack("<QII", bytes.fromhex(d[1])[8:])
    path = bytes.fromhex(d[2][0][1][1])[:size]
    for folder in (str(ROOT) + "/", str(Path.home()) + "/"):
        if path.endswith(b".rs") and path.startswith(folder.encode()):
            path = path[len(folder):]
            return ["obj", struct.pack("<QQII", 0, len(path), line, col).hex(), [[0, ["bytes", path.hex()]]]]
    return d


def shrink(b, found):
    """Of one build only the functions that are used, with their operands down to DEPTH functions below the window."""
    nodes, new, raw, hits = [], {}, {}, []

    def add(n, depth):
        if new.get(n, (0, -1))[1] >= depth:
            return new[n][0]
        at = new[n][0] if n in new else len(nodes)
        if n not in new:
            nodes.append(None)
        new[n] = at, depth
        name, size, holes, code, fields = b["nodes"][n]
        nodes[at] = [name, size, holes, code, None if depth == 0 or fields is None else [[o, k, point(d, depth - 1)] for o, k, d in fields]]
        return at

    def point(d, depth):
        if d[0] == "fn":
            return ["fn", add(d[1], depth)]
        if d[0] == "got":
            return ["got", point(d[1], depth)]
        if d[0] == "obj":
            return without_home(["obj", d[1], [[o, point(s, depth)] for o, s in d[2]]])
        return d

    for role, a, x, n, unwind in found:
        hits.append([role, a, x, add(n, 0 if role == "form" else DEPTH), unwind])
        if role == "symbol" and a in PLACED:
            raw[str(a)] = b["raw"][str(n)]
    return {"build": b["build"], "hits": hits, "raw": raw, "nodes": nodes}


def graph():
    return json.loads(lzma.decompress((HERE / "graph.json.xz").read_bytes()))


def short(name):
    return name if len(name) < 320 else name[:200] + ".." + name[-110:]


class Result:
    def __init__(self, image, builds):
        self.image, self.pairs, self.at, self.old = image, Pairs(image), {}, {}
        self.forms = collections.defaultdict(lambda: collections.defaultdict(dict))
        for b in builds:
            w = Walk(image, b["nodes"])
            for role, a, x, n, unwind in b["hits"]:
                if role == "form":
                    engine.need(not unwind and w.same(n, x), "%#x: the form at %#x is not equal" % (a, x))
                    self.forms[a][x][plain(b["nodes"][n][0])] = b["build"], b["nodes"][n][0]
                else:
                    engine.need(w.same(n, a) and re.search(ROWS[a][role], b["nodes"][n][0]), "%#x: %s" % (a, role))
                    (self.at if role == "symbol" else self.old)[a] = b, w, n, unwind
        self.places = {a: self.pairs.differ(a, SOURCE[a]) for a in ROWS}

    def row(self, a):
        d, places = ROWS[a], self.places[a]
        out = {"window": "%#x" % a, "source window": d["source"], "decision": d["decision"], "row": d["row"], "type": d["type"], "why": d["why"]}
        engine.need(places, "%#x: no difference in #115" % a)
        found = []
        if a in self.at:
            b, w, n, unwind = self.at[a]
            found = verdicts(w, n, a, places, self.forms[a], SOURCE[a])
            judged = w.step(n, a)
            out.update({"build": b["build"], "symbol": short(b["nodes"][n][0]), "unwind record": unwind or "equal",
                        "operands": dict(sorted(collections.Counter(r[1] for r in judged).items())),
                        "operands not equal": [[r[0], r[1], r[2][-160:]] for r in judged if r[1] != EQUAL],
                        "another text, table or constant below": sorted([[">".join(map(str, p)), t[-120:]] for x in w.walk(n, a) for p, _, t in refuted(x)]),
                        "operands with another body or line below": [x.offset for x in w.walk(n, a) if x.verdict == EQUAL and contradicted(x) and not refuted(x)],
                        "operands with a callee that was not followed": [x.offset for x in w.walk(n, a) if x.stop]})
        out["places that tell the two windows apart"] = [
            [">".join(map(str, p)), kind, *("%#x" % v if isinstance(v, int) else v for v in (x, y)), found[i] if found else "no compiled function"]
            + (["%s in build %s" % (short(s), t) for t, s in self.forms[a][x].values()] if found and found[i] == FORM else [])
            if found or not self.forms[a][x] else
            [">".join(map(str, p)), kind, "%#x" % x, "%#x" % y, FORM, *("%s in build %s" % (short(s), t) for t, s in self.forms[a][x].values())]
            for i, (p, kind, x, y) in enumerate(places)]
        good = [i for i, v in enumerate(found) if v in (SAME, FORM)]
        if a in self.old:
            b, w, n, unwind = self.old[a]
            before = verdicts(w, n, a, places, {}, SOURCE[a])
            good = [i for i in good if before[i] == OPEN]
            out["function that the old body was compiled for"] = {"build": b["build"], "symbol": short(b["nodes"][n][0]), "places equal": before.count(SAME)}
        whole = [i for i in good if found[i] == SAME]
        at = " ".join(">".join(map(str, places[i][0])) for i in whole or good)
        there = "where the old body does not" if a in self.old else "where the source window has something else"
        alone = "" if found else " ".join(">".join(map(str, p)) for p, kind, x, y in places if self.forms[a][x])
        out["evidence"] = ("callee confirmed: at %s, %s, #115 calls a function that equals the one compiled for the payload named" % (alone, there) if alone else
                           "confirmed: the function compiled for this type equals #115 at %s, %s" % (at, there) if whole else
                           "callee confirmed: at %s, %s, #115 calls another compiled form of the function that the compiled body calls" % (at, there) if good else "read from #115 only")
        return out

    def place(self):
        """The compiled bodies with their fields filled from #115."""
        records, blob = [], b""
        for a in sorted(PLACED):
            b, w, n, unwind = self.at[a]
            code, relocations = b["raw"][str(a)]
            body, target = bytearray.fromhex(code), self.image.read(a, self.image.starts[a])
            engine.need(len(body) == len(target) and not unwind, "%#x: size or unwind record" % a)
            forms, judged, rows = engine.decode(target, a)[0], {r[0]: r for r in w.step(n, a)}, []
            for off, kind, symbol, addend in relocations:
                engine.need(kind in (2, 4, 9) and bytes(body[off:off + 4]) == bytes(4), "%#x+%d: relocation" % (a, off))
                form, end, _ = forms[off]
                engine.need(form == ("branch" if kind == 4 else "rip"), "%#x+%d: form" % (a, off))
                dest = a + end + struct.unpack_from("<i", target, off)[0]
                struct.pack_into("<i", body, off, dest - a - end)
                rows.append([off, kind, symbol, addend, "%#x" % dest, judged[off][1]] + ([judged[off][2][-160:]] if judged[off][2] else []))
            engine.need(bytes(body) == target, "%#x differs outside its fields" % a)
            records.append({"address": "%#x" % a, "build": b["build"], "name": b["nodes"][n][0], "type": ROWS[a]["type"], "size": len(body), "offset": len(blob),
                            "compiled": code, "compiled_sha256": sha(bytes.fromhex(code)), "placed_sha256": sha(bytes(body)), "fields": rows})
            blob += body
        return records, blob


def compute(builds=None, image=None):
    r = Result(image or engine.Image(), builds or graph())
    rows = [r.row(a) for a in ROWS]
    records, blob = r.place()
    said = {x["window"]: x["evidence"] for x in rows}
    for f in records:
        f["type_evidence"] = said[f["address"]]
    count = lambda key: dict(sorted(collections.Counter(key(x) for x in rows).items()))  # noqa: E731
    places = collections.Counter(p[4] for x in rows for p in x["places that tell the two windows apart"])
    doc = {"target_sha256": engine.SHA256, "windows": len(rows), "decisions": count(lambda x: x["decision"]), "rows": count(lambda x: x["row"]),
           "evidence": count(lambda x: x["evidence"].split(":")[0]), "with a compiled function": sum("build" in x for x in rows),
           "of these with an equal unwind record": sum(x.get("unwind record") == "equal" for x in rows), "places": dict(sorted(places.items())),
           "operands": dict(sorted(sum((collections.Counter(x.get("operands", {})) for x in rows), collections.Counter()).items())),
           "fields of the new bodies": dict(sorted(collections.Counter(f[5] for x in records for f in x["fields"]).items()))}
    columns = ["window", "source window", "decision", "evidence", "row", "build", "unwind record", "type", "why"]
    text = io.StringIO()
    for row in [columns, *([str(x.get(c, "")) for c in columns] for x in rows)]:
        text.write("\t".join(row) + "\n")
    lines = json.dumps(doc, indent=1)[:-2] + ',\n "records": [\n' + ",\n".join("  " + json.dumps(x) for x in rows) + "\n ]\n}\n"
    return r, {"instances.json": lines.encode(), "reused.tsv": text.getvalue().encode(), "placed.bin": blob,
               "rows.json": (json.dumps({"target_sha256": engine.SHA256, "functions": records}, indent=1) + "\n").encode()}


def summary(files):
    doc = json.loads(files["instances.json"])
    print(json.dumps({k: v for k, v in doc.items() if k != "records"}, indent=1))
    print("%d new bodies, %d bytes" % (len(json.loads(files["rows.json"])["functions"]), len(files["placed.bin"])))


def self_test():
    """Each control must be refused or change the verdict."""
    r, done = Result(engine.Image(), graph()), collections.Counter()
    for a, (b, w, n, _) in sorted(r.at.items()):  # an operand moved by 8 bytes
        for off, kind, d in b["nodes"][n][4] or ():
            va = w.operands(a)[off]
            if w.judge(d, va, a, [])[0] == EQUAL and d[0] not in ("bss", "tls") and not (d[0] == "bytes" and len(d[1]) < 8):  # one-letter keys repeat
                engine.need(w.judge(d, va + 8, a, [])[0] != EQUAL, "%#x+%d: moved operand accepted" % (a, off))
                done["moved operand refused"] += 1
                break
        hit = next((d[1] for off, k, d in b["nodes"][n][4] or () if d[0] == "fn" and w.judge(d, w.operands(a)[off], a, [])[0] == EQUAL), None)
        if hit is not None:  # a compiled callee with another body
            old = w.nodes[hit][3]
            w.nodes[hit][3] = "0" * 24
            engine.need(any(x[1] == BODY for x in Walk(r.image, w.nodes).step(n, a)), "%#x: changed callee accepted" % a)
            w.nodes[hit][3] = old
            done["changed callee noticed"] += 1
    for a, (b, w, n, _) in sorted(r.at.items()):  # the right function at the source window: the places must not be equal there
        s, places = SOURCE[a], r.pairs.differ(SOURCE[a], a)
        if a in r.old and w.same(n, s):
            here = [i for i, v in enumerate(verdicts(w, n, a, r.places[a], r.forms[a], s)) if v in (SAME, FORM)]
            engine.need(any(v == OPEN for v in verdicts(w, n, s, places, {}, a)), "%#x: fits the source window as well" % a)
            done["function of the right type refused at the source window"] += bool(here)
    for a, (b, w, n, _) in sorted(r.old.items()):  # the function that the old body was compiled for
        engine.need(OPEN in verdicts(w, n, a, r.places[a], {}, SOURCE[a]), "%#x: old function accepted" % a)
        done["function of the old type refused"] += 1
    for a, (b, w, n, _) in sorted(r.at.items()):  # a text changed in a callee: every operand that reaches it must show it, and no other place may hide it
        for off, _, _, below in w.step(n, a):
            hit = next(((m, i, f) for m, _ in below if m != n for i, f in enumerate(w.nodes[m][4] or ()) if f[2][0] == "bytes" and len(f[2][1]) >= 8), None)
            if hit:
                m, i, (o, kind, d) = hit
                callers = [x for x, _, _, under in w.step(n, a) if any(p == m for p, _ in under)]
                w.nodes[m][4][i] = [o, kind, ["bytes", "%02x" % (int(d[1][:2], 16) ^ 1) + d[1][2:]]]
                after = {x.offset: x for x in Walk(r.image, w.nodes).walk(n, a)}
                w.nodes[m][4][i] = [o, kind, d]
                engine.need(all(refuted(after[x]) for x in callers), "%#x+%d: changed text below accepted" % (a, off))
                done["changed text below a callee noticed by all its callers"] += 1
                break
    for a in sorted(PLACED)[:3]:  # a changed instruction byte
        for i in (0, 5):
            b = r.at[a][0]
            keep = b["raw"][str(a)][0]
            b["raw"][str(a)][0] = keep[:2 * i] + "%02x" % (int(keep[2 * i:2 * i + 2], 16) ^ 1) + keep[2 * i + 2:]
            try:
                r.place()
            except Exception:
                done["changed instruction refused"] += 1
            else:
                raise AssertionError("changed instruction accepted")
            b["raw"][str(a)][0] = keep
    print("self-test:", json.dumps(dict(done)))
    engine.need(len(done) == 6 and all(done.values()), "a control compared nothing")


KIND = ("Rust 1.95.0 thin LTO release build with overflow checks of this packet's harness, unedited libraries, no other flag except v0 symbol names (%s of build.sh); "
        "the relocation fields are read from #115; type %s")


def apply():
    rel = HERE.relative_to(ROOT).as_posix()
    engine.need(rel == "research/work-items/" + HERE.name, "apply only from research/work-items")
    records = {int(r["address"], 16): r for r in json.loads((HERE / "rows.json").read_text())["functions"]}
    top_text = (ROOT / engine.INDEX).read_text()
    top, docs, seen = json.loads(top_text), {}, set()
    for path in top["shards"]:
        text = (ROOT / path).read_text()
        if not any(str(a) in text for a in records):
            continue
        doc, hit = json.loads(text), False
        for i, w in enumerate(doc["windows"]):
            r = records.get(w["start"])
            if r is None or w["target"] != "node115":
                continue
            seen.add(w["start"])
            engine.need(w["end"] - w["start"] == r["size"] and w["target_body_sha256"] == r["placed_sha256"], r["address"])
            if w["source"]["path"].startswith(rel + "/"):
                w = w["prior_candidate"]  # landed before: the row that this packet replaced stays the prior one
            new = {k: v for k, v in w.items() if k not in engine.STALE and k not in ("relocations", "prior_candidate")}
            new.update(label="%s (%s)" % (r["type"], r["address"]),
                       source=dict(path=rel + "/placed.bin", encoding="binary", offset=r["offset"], length=r["size"], body_sha256=r["placed_sha256"]),
                       source_kind=KIND % (r["build"], r["type_evidence"]), evidence=rel + "/rows.json", prior_candidate=w)
            doc["windows"][i], hit = new, True
        if hit:
            docs[path] = doc, text
    engine.need(seen == set(records), "rows without a window: %s" % [hex(x) for x in set(records) - seen])
    pins = top["evidence_sha256"]
    for name in ("placed.bin", "rows.json"):
        pins[rel + "/" + name] = sha((HERE / name).read_bytes())
    for path, (doc, text) in [*sorted(docs.items()), (engine.INDEX, (top, top_text))]:
        engine.need(path == engine.INDEX or path not in pins or pins[path] == sha(text.encode()), path + ": other bytes are pinned")
        lines = text.strip().split("\n")
        indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
        new = json.dumps(doc, ensure_ascii=text.isascii(), **(dict(indent=indent) if indent else dict(separators=(",", ":")))) + ("\n" if text.endswith("\n") else "")
        (ROOT / path).write_text(new)
        if path in pins:
            pins[path] = sha(new.encode())
    print("registry: %d rows in %d files point at %s" % (len(seen), len(docs), rel))


def main(argv):
    if argv[:1] == ["--capture"]:
        image, pairs = engine.Image(), None
        pairs = Pairs(image)
        windows = set(ROWS) | set(SOURCE.values())
        for a in ROWS:
            windows |= {v for p, kind, x, y in pairs.differ(a, SOURCE[a]) for v in (x, y) if kind == "function body"}
        capture(argv[1], argv[2], argv[3:], sorted(windows & set(image.starts)), set(ROWS))
    elif argv[:1] == ["--collect"]:
        collect(argv[1])
    elif argv in (["--write"], ["--check"]):
        _, files = compute()
        for name, data in files.items():
            if argv == ["--write"]:
                (HERE / name).write_bytes(data)
            engine.need((HERE / name).read_bytes() == data, name + " differs")
        summary(files)
    elif argv == ["--self-test"]:
        self_test()
    elif argv == ["--apply"]:
        apply()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])

#!/usr/bin/env python3
"""Which compiled function stands behind each counted bridge window of node #115, and is it the instance that #115 has there?

  instances.py --capture TAG OUT DIR...  pair the compiled functions of a build (objects below DIR) with the windows -> OUT/TAG.json.gz
  instances.py --collect DIR...          keep the best compiled function of every window -> graph.json.xz
  instances.py --write | --check         judge every compiled operand against #115 again -> instances.json, reused.tsv, placed.bin, rows.json
  instances.py --self-test               corruption controls
  instances.py --apply                   point the rows with a wrong instance at placed.bin (only inside work/four/land.sh)

#115 is read as data and never run. The counted functions, the reused bodies and the support that the filled fields already
have are read from main (RE-011-i3917-bridge-identity-closure, RE-001-node115-operand-content-audit). See README.md.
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
from capture import ITEMS, ROOT, capture, digest, engine  # noqa: E402
from judge import BODY, DIFFERS, EQUAL, FOLDER, NAME, PATHLINE, TYPE, Walk, contradicted, reached, refuted  # noqa: E402

CLOSURE = ITEMS / "RE-011-i3917-bridge-identity-closure"
AUDIT = ITEMS / "RE-001-node115-operand-content-audit"
DEPTH = 30  # how far below an operand the compiled functions are kept; with 30 no callee is cut off
sha = engine.sha


def table(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def counted():
    """The counted functions as main has them now, by the rule of the closure."""
    sys.path.insert(1, str(CLOSURE))
    import closure
    return closure, sorted(int(r["start"], 16) for r in table(closure.LIST)
                           if r["decision"] == "bridge" or r["decision"] == "undecided" and r["owner_on_main"] == "bridge")


DECISIONS = {int(r["window"], 16): r for r in table(HERE / "decisions.tsv")}
BUILDS = {r["build"]: r["kind"] for r in table(HERE / "builds.tsv")}  # plain, extra LLVM flags, edited library
STANDIN = {a: r for a, r in DECISIONS.items() if r["decision"] == "stand-in type"}  # the row's body was compiled for a type or text of a packet's own making
WRONG = {a: r for a, r in DECISIONS.items() if r["decision"] == "wrong instance"}
REPLACED = {**dict(sorted(WRONG.items())), **dict(sorted(STANDIN.items()))}  # in the order of placed.bin
WITNESS = {int(x.split("=")[0], 16): x.split("=")[1] if "=" in x else "" for r in WRONG.values() for x in r["witness"].split()}


def types():
    """types.tsv: address -> [(type in words, pattern of the right symbol, pattern of a symbol that names such a type at all)]"""
    out = collections.defaultdict(list)
    for r in table(HERE / "types.tsv"):
        for a in r["addresses"].split():
            out[int(a, 16)].append((r["type"], r["right"], r["named"]))
    return dict(out)


TYPES = types()


def donors():
    """window -> window whose compiled body its row carried when the content audit was made (its reuse.tsv)."""
    return {a: int(r["source"], 16) for a, r in DECISIONS.items() if r["source"]}


# ---- the two places of #115 side by side ---------------------------------------------------------------------------------

class Pairs:
    """What distinguishes two windows with the same instructions: the operands followed in both, to the first pair that differs."""

    def __init__(self, image):
        sys.path.insert(1, str(AUDIT))
        import node
        self.i, self.nd, self.memo = image, node.Node(image), {}

    def info(self, a):
        if a not in self.memo:
            size = self.i.starts[a]
            code, fields = self.i.read(a, size), engine.decode(self.i.read(a, size), a)[0]
            ops = [(off, form, a + end + struct.unpack_from("<i", code, off)[0]) for off, (form, end, _) in sorted(fields.items()) if form in ("rip", "branch")]
            self.memo[a] = engine.masked(code, [(off, off + 4) for off, *_ in ops]), [(off, form, self.i.got.get(t, self.i.plt.get(t, t))) for off, form, t in ops]
        return self.memo[a]

    def jumps(self, t, f):
        out = []
        while self.i.section(t + 4 * len(out)) == ".rodata":
            v = t + struct.unpack("<i", self.i.read(t + 4 * len(out), 4))[0] - f
            if not 0 <= v < self.i.starts[f]:
                break
            out.append(v)
        return out

    def data(self, x, y, fx, fy, q, path, depth=0):
        i, nd = self.i, self.nd
        if x == y or 0 <= x - fx == y - fy < i.starts[fx]:  # the second: a jump to the same place inside both functions
            return []
        if x in i.starts and y in i.starts:
            q.append((x, y, path))
            return []
        a, b = i.section(x), i.section(y)
        if a != b or a == ".bss":
            return [(path, "static" if a == b else "section", x, y)]
        if a == ".rodata" and depth == 0:
            s, t = self.jumps(x, fx), self.jumps(y, fy)
            m = min(len(s), len(t))
            if m > 2:
                return [] if s[:m] == t[:m] else [(path, "jump table", x, y)]
        if a == ".rodata" or depth > 3:
            return [] if nd.show(x) == nd.show(y) else [(path, "text or constant", x, y)]
        if nd.loc(x) or nd.loc(y):
            return [] if nd.loc(x) == nd.loc(y) else [(path, "Location", x, y)]
        out = []
        for o in range(0, 64, 8):
            p, r = i.relative(x + o), i.relative(y + o)
            if o >= 32 and p in i.starts and r in i.starts and i.relative(x) in i.starts and i.starts[p] != i.starts[r]:
                break
            if p is None and r is None:
                if i.read(x + o, 8) == i.read(y + o, 8):
                    continue
                return out if o >= 24 else out + [(path, "text or constant", x, y)]
            if p is None or r is None:
                return out if o >= 24 else out + [(path, "text or constant", x, y)]
            out += self.data(p, r, fx, fy, q, path + ("*%d" % o,), depth + 1)
        return out

    def differ(self, a, b, depth=12):
        """[(path of operand offsets, kind, address here, address there)]"""
        seen, q, out = set(), collections.deque([(a, b, ())]), []
        while q:
            x, y, path = q.popleft()
            if x == y or (x, y) in seen:
                continue
            seen.add((x, y))
            (mx, rx), (my, ry) = self.info(x), self.info(y)
            if mx != my or [r[:2] for r in rx] != [r[:2] for r in ry]:
                out.append((path, "function body", x, y))
                continue
            for (o, _, s), (_, _, t) in zip(rx, ry):
                if s == t or (s, t) in seen:
                    continue
                if isinstance(s, str) or isinstance(t, str):
                    out.append((path + (o,), "import", s, t))
                elif s in self.i.starts and t in self.i.starts:
                    if len(path) < depth:
                        q.append((s, t, path + (o,)))
                else:
                    seen.add((s, t))
                    out += self.data(s, t, x, y, q, path + (o,))
        return out


# ---- the compiled side ---------------------------------------------------------------------------------------------------

def rank(rows):
    """Fewer contradictions first: in the operands themselves, then below them."""
    c = collections.Counter(x.verdict for x in rows)
    return (c[DIFFERS] + c[TYPE], sum(bool(refuted(x)) for x in rows), c[BODY], c[PATHLINE], c[FOLDER] + c[NAME],
            sum(bool(contradicted(x)) for x in rows), sum(bool(x.deep) for x in rows))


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


def collect(folders):
    """The best compiled function per window: unwind record first, then the fewest operands that disagree with #115."""
    image, pairs, donor, best = engine.Image(), None, donors(), {}
    wanted = set(counted()[1]) | set(DECISIONS) | set(donor.values()) | set(WITNESS)
    before = {int(a): b["build"] for b in graph() for a in b["hits"]}  # among equals the build of the last collection stays
    files = sorted(f for d in folders for f in ([Path(d)] if Path(d).is_file() else Path(d).glob("*.json.gz")))
    pairs = Pairs(image)
    apart = {a: {x for p, k, x, y in pairs.differ(a, b) if k == "function body"} for a, b in donor.items()}
    for f in files:
        engine.need(f.name[:-8] in BUILDS, f.name + " is not in builds.tsv")
        c = json.loads(gzip.decompress(f.read_bytes()))
        walk = Walk(image, c["nodes"], TYPES)
        for a in sorted(wanted & {int(x) for x in c["hits"]}):
            for n, unwind in c["hits"][str(a)]:
                if a in REPLACED and str(n) not in c.get("raw", {}) or not re.search(DECISIONS.get(a, {}).get("symbol") or WITNESS.get(a, ""), c["nodes"][n][0]):
                    continue
                rows, tag = walk.walk(n, a), f.name[:-8]
                key = bool(walk.contrary(n, a)), not walk.named(n, a), len(apart.get(a, set()) - reached(rows, a)), bool(unwind), BUILDS[tag] != "plain", *rank(rows), before.get(a) != tag, c["nodes"][n][0], f.name
                if a not in best or key < best[a][0]:
                    best[a] = key, f, n, unwind
    out = []
    for f in sorted({b[1] for b in best.values()}):
        c = json.loads(gzip.decompress(f.read_bytes()))
        keep, new, hits, raw = [], {}, {}, {}

        def add(n, depth):
            """Keep function n; its operands down to DEPTH functions below the window."""
            if new.get(n, (0, -1))[1] >= depth:
                return new[n][0]
            at = new[n][0] if n in new else len(keep)
            if n not in new:
                keep.append(None)
            new[n] = at, depth
            name, size, holes, code, fields = c["nodes"][n]
            keep[at] = [name, size, holes, code, None if depth == 0 or fields is None else [[o, k, point(d, depth - 1)] for o, k, d in fields]]
            return at

        def point(d, depth):
            if d[0] == "fn":
                return ["fn", add(d[1], depth)]
            if d[0] == "got":
                return ["got", point(d[1], depth)]
            if d[0] == "obj":
                return without_home(["obj", d[1], [[o, point(s, depth)] for o, s in d[2]]])
            return d
        for a, (_, g, n, unwind) in sorted(best.items()):
            if g == f:
                hits[str(a)] = [add(n, DEPTH), unwind]
                if a in REPLACED:
                    raw[str(a)] = c["raw"][str(n)]
        out.append({"build": f.name[:-8], "hits": hits, "raw": raw, "nodes": keep})
    (HERE / "graph.json.xz").write_bytes(lzma.compress(json.dumps(out, separators=(",", ":")).encode(), preset=9))
    print("collect: %d of %d windows, %d builds, %d functions kept" % (len(best), len(wanted), len(out), sum(len(b["nodes"]) for b in out)))


def graph():
    return json.loads(lzma.decompress((HERE / "graph.json.xz").read_bytes()))


def short(name):
    return name if len(name) < 300 else name[:180] + ".." + name[-110:]


class Result:
    def __init__(self, image, builds, support, starts, pairs):
        self.image, self.pairs = image, pairs
        self.at = {int(a): (b, Walk(image, b["nodes"], TYPES), n, unwind) for b in builds for a, (n, unwind) in b["hits"].items()}
        self.walked = {a: w.walk(n, a) for a, (b, w, n, _) in self.at.items()}
        self.support, self.starts = support, starts

    def refused(self, a):
        """Why the compiled function at a is not the one that #115 has there, or an empty text. No field of such a window counts as compiled."""
        b, w, n, _ = self.at[a]
        own = w.contrary(n, a)
        if own:
            return TYPE + ": " + own
        return "".join("%s at +%d: %s" % (x.verdict, x.offset, x.note[-200:]) for x in [x for x in self.walked[a] if x.verdict == DIFFERS][:1])

    def windows(self):
        rows, classes, gained, left, below = [], collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
        of = collections.defaultdict(dict)
        for (a, off), how in self.support.items():
            of[a][off] = how
        for a in self.starts:
            found, wrong = {}, ""
            if a in self.at:
                b, w, n, unwind = self.at[a]
                found, wrong = {x.offset: x for x in self.walked[a]}, self.refused(a)
                classes.update(x.verdict for x in found.values())
                equal = [x for x in found.values() if x.verdict == EQUAL]
                rows.append({"window": "%#x" % a, "build": b["build"], "symbol": short(b["nodes"][n][0]), "unwind": unwind or "equal", "refused": wrong,
                             "operands": dict(sorted(collections.Counter(x.verdict for x in found.values()).items())),
                             "equal functions below": len(reached(found.values(), a)) - 1,
                             "equal operands with another type, text or constant below": [x.offset for x in equal if refuted(x)],
                             "equal operands with another body or line below": [x.offset for x in equal if contradicted(x) and not refuted(x)],
                             "equal operands with a callee that was not followed": [x.offset for x in equal if x.stop],
                             "not equal": [[x.offset, x.verdict, x.note[-160:]] for x in found.values() if x.verdict != EQUAL]})
            for off, how in of[a].items():
                if how == "read":
                    x = found.get(off)
                    why = "window not compiled here" if a not in self.at else "no compiled operand" if x is None else x.verdict if x.verdict != EQUAL else \
                        "equal, but the window is compiled for another type or text" if wrong else "equal code, but below it another type, text or constant" if refuted(x) else ""
                    gained["still only the type" if why else "the compiled operand means the same"] += 1
                    if why:
                        left[why] += 1
                        continue
                    gained["of these, from a build of the kind: " + BUILDS[self.at[a][0]["build"]]] += 1
                    below["another body or line further below" if contradicted(x) else "no difference found, but a callee below was not followed" if x.stop else
                          "no difference found, but of something below only the name is known" if x.named else "equal in everything below"] += 1
        return rows, dict(sorted(classes.items())), dict(sorted(gained.items())), dict(sorted(left.items())), dict(sorted(below.items()))

    def reused(self, donor):
        """One row per window that carried the body of another window."""
        out = []
        for a, d in sorted(DECISIONS.items()):
            pairs = self.pairs.differ(a, donor[a]) if a in donor else []
            missing, name, unwind, build, refused = "", "", "no compiled function", "", ""
            if a in self.at:
                b, w, n, u = self.at[a]
                equal = reached(self.walked[a], a)
                bodies = [(p, x) for p, k, x, y in pairs if k == "function body"]
                missing = " ".join("%s:%#x" % (">".join(map(str, p)), x) for p, x in bodies if x not in equal)
                name, unwind, build, refused = short(b["nodes"][n][0]), "; ".join(map(str, u)) or "equal", b["build"], self.refused(a)
                agrees = len(bodies) - len(missing.split())
            distinct = " ".join("%s:%s" % (">".join(map(str, p)), "%#x/%#x" % (x, y) if isinstance(x, int) and isinstance(y, int) else "import") for p, k, x, y in pairs[:8])
            out.append({"window": "%#x" % a, "source window": "%#x" % donor[a] if a in donor else "", "decision": d["decision"], "differences in #115": len(pairs) if a in donor else "",
                        "compiled in": build, "unwind": unwind, "differing functions compiled equal": agrees if a in self.at else "", "not compiled equal": missing,
                        "where (here/source window)": distinct, "compiled symbol": name, "compiled for another type or text": refused, "type": d["type"], "why": d["why"]})
        return out

    def equal_at(self, w, n, a, apart):
        """Which of the places that tell the two windows apart does compiled function n meet at window a?"""
        rows = w.walk(n, a)
        same, equal = {x.offset for x in rows if x.verdict == EQUAL}, reached(rows, a)
        return {(p, x) for p, k, x, y in apart if (x in equal if k == "function body" else len(p) == 1 and p[0] in same)}

    def separated(self, donor):
        """window -> (yes | no, why): does the compiled right body meet #115 at a place where the compiled source body does not?

        The source body counts only if it is itself equal to its own window at that place; otherwise it is not of the type of the source."""
        out = {}
        for a in sorted(WRONG):
            d = donor[a]
            here, there = self.pairs.differ(a, d), self.pairs.differ(d, a)
            engine.need(here and [p[0] for p in here] == [p[0] for p in there], "%#x: no difference in #115" % a)
            _, w, n, _ = self.at[a]
            right = self.equal_at(w, n, a, here)
            if not right:
                out[a] = "no", "the right body is not equal at any place that differs in #115 either"
            elif d not in self.at:
                out[a] = "no", "the source window is not compiled here"
            else:
                _, w, m, _ = self.at[d]
                own = {p for p, x in self.equal_at(w, m, d, there)}
                good = {p for p, x in right - self.equal_at(w, m, a, here) if p in own}
                out[a] = ("yes", " ".join(">".join(map(str, p)) for p in sorted(good, key=str))) if good else ("no", "the compiled source body does not fit its own window there")
        return out

    def place(self):
        """The right compiled body for every row that had another instance, with its fields filled from #115."""
        records, blob = [], b""
        for a in REPLACED:
            b, w, n, unwind = self.at[a]
            engine.need(not self.refused(a), "%#x: %s" % (a, self.refused(a)))
            code, relocations = b["raw"][str(a)]
            body, target = bytearray.fromhex(code), self.image.read(a, self.image.starts[a])
            engine.need(len(body) == len(target) and not unwind, "%#x: size or unwind record" % a)
            forms, judged = engine.decode(target, a)[0], {x.offset: x for x in self.walked[a]}
            rows = []
            for off, kind, symbol, addend in relocations:
                engine.need(kind in (2, 4, 9) and bytes(body[off:off + 4]) == bytes(4), "%#x+%d: relocation" % (a, off))
                form, end, _ = forms[off]
                engine.need(form == ("branch" if kind == 4 else "rip"), "%#x+%d: form" % (a, off))
                dest = a + end + struct.unpack_from("<i", target, off)[0]
                struct.pack_into("<i", body, off, dest - a - end)
                rows.append([off, kind, symbol, addend, "%#x" % dest, judged[off].verdict] + ([judged[off].note[-160:]] if judged[off].note else []))
            engine.need(bytes(body) == target, "%#x differs outside its fields" % a)
            records.append({"address": "%#x" % a, "build": b["build"], "name": b["nodes"][n][0], "type": REPLACED[a]["type"], "size": len(body), "offset": len(blob),
                            "compiled": code, "compiled_sha256": sha(bytes.fromhex(code)), "placed_sha256": sha(bytes(body)), "fields": rows})
            blob += body
        return records, blob

    def reaches(self, a, x, depth=4):
        """Does the function at a reach x in #115 within so many calls?"""
        level = {a}
        for _ in range(depth):
            level = {t for f in level for _, _, t in self.pairs.info(f)[1] if t in self.image.starts}
            if x in level:
                return True
        return False

    def witnesses(self):
        """The functions of #115 that decide the type of a replaced row, each with the compiled function that is equal to it.

        Either the walk from the compiled body arrives there, or #115 calls it at an operand where the compiled body calls the same
        symbol, or the compiled witness has the type that decisions.tsv states (=pattern): then the compiled callee at that operand has this
        type too, or #115 reaches the witness from the window and the compiled body does not. The result says which."""
        out = []
        for a in sorted(WRONG):
            _, w, n, _ = self.at[a]
            for x, pattern in ((int(v.split("=")[0], 16), "=" in v) for v in WRONG[a]["witness"].split()):
                if x in reached(self.walked[a], a):
                    out.append(["%#x" % a, "%#x" % x, "reached by the walk"])
                    continue
                engine.need(x in self.at, "%#x: witness %#x is not compiled" % (a, x))
                b, v, m, unwind = self.at[x]
                engine.need(not unwind, "%#x: unwind" % x)
                called = {w.nodes[d[1]][0] for off, k, d in w.nodes[n][4] if d[0] == "fn" and w.operands(a).get(off) == x}
                if pattern:
                    engine.need(re.search(WITNESS[x], v.nodes[m][0]) and all(re.search(WITNESS[x], c) for c in called), "%#x: %#x is of another type" % (a, x))
                    engine.need(called or self.reaches(a, x), "%#x does not reach %#x" % (a, x))
                    how = "a function of the same type is called there" if called else "reached in #115 but not from the compiled body"
                    out.append(["%#x" % a, "%#x" % x, "%s; equal in build %s as %s" % (how, b["build"], short(v.nodes[m][0]))])
                    continue
                named = {plain(c) for c in called}
                engine.need(named == {plain(v.nodes[m][0])}, "%#x: %#x has another name" % (a, x))
                out.append(["%#x" % a, "%#x" % x, "the same symbol is called; equal in build " + b["build"]])
        return out


def plain(symbol):
    """A v0 symbol without the numbers of its crates and units."""
    return re.sub(r"Cs[0-9A-Za-z]+?_(?=\d)|\.llvm\.\d+$", "", symbol)


CONFIRMED = "confirmed: the compiled body equals #115 at operand %s, where the old body does not"
READ = "read from #115 only (%s)"
OWN = "compiled for this type: %d of %d operands are equal to #115 and nothing below them shows another type; the old body was compiled for a stand-in"


def compute(builds=None, image=None):
    image = image or engine.Image()
    closure, starts = counted()
    donor, pairs = donors(), Pairs(image)
    r = Result(image, builds or graph(), closure.supports(), starts, pairs)
    rows, classes, gained, left, below = r.windows()
    reuse = r.reused(donor)
    records, blob = r.place()
    apart = r.separated(donor)
    for f in records:
        a = int(f["address"], 16)
        good = [x for x in r.walked[a] if x.verdict == EQUAL and not refuted(x)]
        f["type_evidence"] = OWN % (len(good), len(r.walked[a])) if a in STANDIN else (CONFIRMED if apart[a][0] == "yes" else READ) % apart[a][1]
    kinds = collections.Counter(d["decision"] for d in DECISIONS.values())
    doc = {"target_sha256": engine.SHA256, "counted functions": len(starts), "with a compiled function here": len(rows),
           "of these compiled for another type or text than #115 has": [x["window"] for x in rows if x["refused"]],
           "of these with an equal unwind record": sum(x["unwind"] == "equal" for x in rows),
           "of these from a build of the kind": dict(sorted(collections.Counter(BUILDS[x["build"]] for x in rows).items())), "compiled operands": classes,
           "fields that had only their type": gained, "what lies below these compiled operands": below, "why the rest keeps only it": left, "decisions": dict(sorted(kinds.items())), "replaced rows whose type the compiled body confirms": sum(v[0] == "yes" for v in apart.values()),
           "replaced rows whose type is read from #115 only": ["%#x" % a for a, v in apart.items() if v[0] == "no"],
           "witnesses": r.witnesses(), "records": rows}
    columns = list(reuse[0])
    text = io.StringIO()
    for row in [columns, *([str(x[c]) for c in columns] for x in reuse)]:
        text.write("\t".join(row) + "\n")
    lines = json.dumps({k: v for k, v in doc.items() if k != "records"}, indent=1)[:-2] + ',\n "records": [\n' + ",\n".join("  " + json.dumps(x) for x in rows) + "\n ]\n}\n"
    return r, {"instances.json": lines.encode(), "reused.tsv": text.getvalue().encode(), "placed.bin": blob,
               "rows.json": (json.dumps({"target_sha256": engine.SHA256, "functions": records}, indent=1) + "\n").encode()}


def summary(files):
    doc = json.loads(files["instances.json"])
    print(json.dumps({k: v for k, v in doc.items() if k not in ("records", "witnesses")}, indent=1))
    rows = json.loads(files["rows.json"])["functions"]
    print("%d witnesses for %d replaced rows, %d bytes" % (len(doc["witnesses"]), len(rows), len(files["placed.bin"])))


def self_test():
    """Each control must be refused or change the verdict."""
    image, builds, done = engine.Image(), graph(), collections.Counter()
    closure, starts = counted()
    r, donor = Result(image, builds, {}, starts, Pairs(image)), donors()
    for a, (b, w, n, _) in sorted(r.at.items()):  # an operand moved by 8 bytes
        for off, kind, d in b["nodes"][n][4] or ():
            va = w.operands(a)[off]
            if w.judge(d, va, a, [])[0] == EQUAL and d[0] not in ("bss", "tls") and not (d[0] == "bytes" and not any(bytes.fromhex(d[1]))):
                engine.need(w.judge(d, va + 8, a, [])[0] != EQUAL, "%#x+%d: moved operand accepted" % (a, off))
                done["moved operand refused"] += 1
                break
    apart = r.separated(donor)
    for a in sorted(WRONG):  # the instance that the row had
        done["old instance refused where the right one is equal" if apart[a][0] == "yes" else "old instance, not decided by the compiled bodies: " + apart[a][1]] += 1
    for a in sorted(WRONG)[:3]:  # a changed instruction byte in the compiled body
        for i in (0, 5):
            b = r.at[a][0]
            keep = b["raw"][str(a)][0]
            b["raw"][str(a)][0] = keep[:2 * i] + "%02x" % (int(keep[2 * i:2 * i + 2], 16) ^ 1) + keep[2 * i + 2:]
            try:
                r.place()
            except ValueError:
                done["changed instruction refused"] += 1
            else:
                raise AssertionError("changed instruction accepted")
            b["raw"][str(a)][0] = keep
    for a, (b, w, n, _) in sorted(r.at.items()):  # a compiled callee of another body
        hit = next((d[1] for off, k, d in b["nodes"][n][4] or () if d[0] == "fn" and w.judge(d, w.operands(a)[off], a, [])[0] == EQUAL), None)
        if hit is not None:
            old = w.nodes[hit][3]
            w.nodes[hit][3] = "0" * 24
            other = Walk(image, w.nodes)
            engine.need(any(x[1] == BODY for x in other.step(n, a)), "%#x: changed callee accepted" % a)
            w.nodes[hit][3] = old
            done["changed callee noticed"] += 1
    for a, (b, w, n, _) in sorted(r.at.items()):  # two operands that call the same function, below which one body differs: both must show it
        calls = collections.defaultdict(list)
        for x, (off, c, _, below) in zip(r.walked[a], w.step(n, a)):
            if c == EQUAL and len(below) == 1:
                calls[below[0]].append(x)
        for (m, at), twins in sorted(calls.items()):
            hit = next((p for _, c, _, below in w.step(m, at) or () if c == EQUAL for p in below if p[0] not in (n, m)), None)
            if len(twins) > 1 and hit and not any(contradicted(x) for x in twins):
                old = w.nodes[hit[0]][3]
                w.nodes[hit[0]][3] = "0" * 24
                after = {x.offset: x for x in Walk(image, w.nodes, TYPES).walk(n, a)}
                w.nodes[hit[0]][3] = old
                engine.need(all(contradicted(after[x.offset]) for x in twins), "%#x: a difference below %#x is booked for one of its callers only" % (a, at))
                done["two operands, one callee with a difference below: both noticed"] += 1
                break
    for a, (b, w, n, _) in sorted(r.at.items()):  # a callee of equal code that was compiled for another type
        for off, c, _, below in w.step(n, a):
            hit = next(((m, at) for m, at in below if at in TYPES and m != n), None)
            if c == EQUAL and hit and not w.contrary(*hit):
                old = w.nodes[hit[0]][0]
                for name in OTHER:
                    w.nodes[hit[0]][0] = name
                    if w.contrary(*hit):
                        x = next(x for x in Walk(image, w.nodes, TYPES).walk(n, a) if x.offset == off)
                        engine.need(x.verdict == EQUAL and refuted(x), "%#x+%d: a callee for another type counts" % (a, off))
                        done["callee of equal code for another type refused"] += 1
                w.nodes[hit[0]][0] = old
    print("self-test:", json.dumps(dict(done)))
    engine.need(len([k for k in done if not k.startswith("old instance, not")]) == 6, "a control compared nothing")


# symbols of the three kinds of votes, for the last control
OTHER = ("drop<UniqueKeyState<UserUsd, ValueState<Validator, CValidator, ()>>>", "drop<UniqueKeyState<WithdrawalVote, ValueState<Validator, NoVoter, Signature>>>",
         "drop<UniqueKeyState<Hash32, ValueState<Validator, NoVoter, ()>>>")
KIND = ("Rust 1.95.0 ThinLTO release build with overflow checks of this packet's harness, no other flag except v0 symbol names (%s of build.sh); "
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
            text_of_type = dict(label="%s (%s)" % (r["type"], r["address"]), source_kind=KIND % (r["build"], r["type_evidence"]))
            if w["source"]["path"].startswith(rel + "/"):  # placed before: the body stays, what is said about its type follows rows.json
                engine.need((w["source"]["offset"], w["source"]["body_sha256"]) == (r["offset"], r["placed_sha256"]), r["address"] + ": another body")
                if any(w[k] != v for k, v in text_of_type.items()):
                    doc["windows"][i], hit = {**w, **text_of_type}, True
                continue
            new = {k: v for k, v in w.items() if k not in engine.STALE and k not in ("relocations", "prior_candidate")}
            new.update(text_of_type,
                       source=dict(path=rel + "/placed.bin", encoding="binary", offset=r["offset"], length=r["size"], body_sha256=r["placed_sha256"]),
                       evidence=rel + "/rows.json", prior_candidate=w)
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
        image = engine.Image()
        windows = sorted((set(counted()[1]) | set(DECISIONS) | set(donors().values()) | set(WITNESS)) & set(image.starts))
        capture(argv[1], argv[2], argv[3:], windows, windows)
    elif argv[:1] == ["--collect"]:
        collect(argv[1:])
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

#!/usr/bin/env python3
"""Do the bodies with the names of #115 also reach what #115 holds, at every operand? (#3912)

    operands.py --collect DIR   put the captures of build.sh together: captured.json.xz, operands.tsv.xz
    operands.py --check         judge every operand again against #115 and compare with operands.tsv.xz
    operands.py --self-test     corruption controls

capture.py wrote down what the compiled operands reach. judge.py reads the same places in #115, which is parsed as data and never run.
"""
import collections
import copy
import json
import lzma
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path[:0] = [str(HERE), str(ROOT / "research/work-items/RE-001-node115-relocation-engine")]
sys.dont_write_bytecode = True
import engine  # noqa: E402
import judge  # noqa: E402

need = engine.need
FIRST = ROOT / "research/work-items/RE-010-i3912-action-wire-named-variants-relocations-final/bodies.json"
SECOND = ROOT / "research/work-items/RE-010-i3912-action-wire-named-variants-2-relocations-final/bodies.json"
HEAD = "window\tfield\ttype\tclass\tcompiled content\tcontent of #115\tnote\tbelow"
CONTROLS = ("changed byte refused", "changed last byte refused", "moved jump table entry refused", "changed word refused", "changed text refused", "former name refused",
            "other method refused", "missing operand refused", "second operand on a differing function counted")
NAMES = ROOT / "research/work-items/RE-010-i3912-action-wire-named-variants-relocations-final/names.tsv"
TYPES = {"Hip3StarOperation": "StarOperation", "UnvalidatedTemplateRole": "TemplateRole", "OutcomeSubDeployerActionVariant": "SubDeployerVariant"}


def registered():
    """start -> SHA-256 of the unfilled compiled body behind the registry row."""
    return {r["start"]: r["source_body_sha256"] for p in (FIRST, SECOND) if p.is_file() for r in json.loads(p.read_text())["records"]}


def quoted(raw):
    try:
        text = raw.rstrip(b"\0").decode()
    except UnicodeDecodeError:
        text = ""
    return json.dumps(text) if text and text.isprintable() else "%d bytes %s" % (len(raw), raw.hex() if len(raw) <= 64 else raw[:64].hex() + "..")


def words(d, one, raw):
    """An object word by word; `one` says what a pointer reaches."""
    links, out, o = dict(map(tuple, ((k, i) for i, (k, _) in enumerate(d[2])))), [], 0
    while o + 8 <= len(raw):
        out.append(one(o, d[2][links[o]][1]) if o in links else "%#x" % struct.unpack_from("<Q", raw, o)[0])
        o += 8
    return "[%s]" % ", ".join(out + ([raw[o:].hex()] if o < len(raw) else []))


def cut(d, raw, o, sub):
    """The bytes behind the pointer of a &str, without what the linker of the object put after them."""
    if sub[0] == "bytes" and o + 16 <= len(raw) and o + 8 not in {k for k, _ in d[2]}:
        size = struct.unpack_from("<Q", raw, o + 8)[0]
        return ["bytes", sub[1][:2 * size] or sub[1]]
    return sub


def compiled(nodes, d):
    if d[0] == "bytes":
        return quoted(bytes.fromhex(d[1]))
    if d[0] == "obj":
        raw = bytes.fromhex(d[1])
        return words(d, lambda o, sub: compiled(nodes, cut(d, raw, o, sub)), raw)
    if d[0] == "fn":
        return "fn %s (%d B)" % tuple(nodes[d[1]][:2])
    if d[0] == "got":
        return "slot of " + compiled(nodes, d[1])
    return "table " + " ".join("%+d" % c for c in d[1]) if d[0] == "table" else " ".join(map(str, d))


def held(w, d, va, start):
    """The same reading of #115."""
    i = w.i
    try:
        if d[0] == "bytes":
            return "%#x %s" % (va, quoted(i.read(va, len(d[1]) // 2)))
        if d[0] == "obj":
            raw, mine = i.read(va, len(d[1]) // 2), bytes.fromhex(d[1])
            return "%#x %s" % (va, words(d, lambda o, sub: "no pointer" if i.relative(va + o) is None else held(w, cut(d, mine, o, sub), i.relative(va + o), start), raw))
        if d[0] == "table":
            return "%#x table %s" % (va, " ".join("%+d" % (va + c - start) for c in struct.unpack("<%di" % len(d[1]), i.read(va, 4 * len(d[1])))))
        if d[0] == "got":
            to = i.got.get(va)
            return "%#x slot of %s" % (va, held(w, d[1], to, start) if isinstance(to, int) else to)
    except (KeyError, ValueError, struct.error):
        return "%#x unmapped" % va
    to = i.plt.get(va, va)
    return "%#x fn (%d B)" % (to, i.starts[to]) if to in i.starts else str(to) if isinstance(to, str) else hex(to)


def former():
    """name in #115 -> name in the older harness, as the texts write them"""
    rows = [line.split("\t") for line in NAMES.read_text().splitlines()[1:]]
    return {**{"%s::%s with" % (enum, name): "%s::%s with" % (was, variant) for enum, was, _, variant, name in rows if (enum, name) != (was, variant)}, **TYPES}


def is_data(d):
    return d[0] in ("bytes", "obj", "table", "bss", "tls") or d[0] == "got" and is_data(d[1])


def rows_of(w, start, node):
    """One row per operand of a window, and the functions reached that are not equal below it."""
    first, _, deep, stop = w.walk(node, start)
    fields = {off: (kind, d) for off, kind, d in w.nodes[node][4]}
    need(set(fields) == {r[0] for r in first}, "an operand without a verdict")
    for off, verdict, note, _ in first:
        kind, d = fields[off]
        va = w.operands(start).get(off)
        yield off, kind, d, verdict, compiled(w.nodes, d), held(w, d, va, start) if va is not None else "", note
    yield None, deep, stop


def judged(image, doc):
    """[lines of operands.tsv, counts]; stops when a data operand differs or cannot be read."""
    lines, count, walks = [HEAD], collections.Counter(), {tag: judge.Walk(image, nodes) for tag, nodes in doc["nodes"].items()}
    for a, (build, node, unwind, sha, relocations) in doc["windows"].items():
        start, w = int(a, 16), walks[build]
        out = list(rows_of(w, start, node))
        below, open_ = out[-1][1:]
        need(len(out) - 1 == len(relocations), a + ": %d of %d relocations read" % (len(out) - 1, len(relocations)))
        count["windows"] += 1
        count["unwind " + ("equal" if not unwind else " ".join(unwind))] += 1
        for off, kind, d, verdict, want, have, note in out[:-1]:
            what = "data" if is_data(d) else "code"
            count[what, verdict] += 1
            found = collections.Counter(c for path, c, _ in below if path[0] == off)
            found["not followed"] = open_.count(off)
            found = +found
            if verdict == judge.EQUAL and what == "code" or found:
                count["below " + what, "equal" if not found else "differs" if found[judge.DIFFERS] or found[judge.BODY] else "equal but for names, folders or the allocator"] += 1
            lines.append("\t".join((a, "+%d" % off, engine.KIND_NAMES.get(kind, str(kind)), verdict, want, have, note, ", ".join("%d %s" % (n, c) for c, n in sorted(found.items())))))
        reached = {off for off, *_ in out[:-1]}
        for off in {path[0] for path, _, _ in below} - reached:
            raise ValueError("a difference below no operand")
    return lines, count


def load():
    return json.loads(lzma.decompress((HERE / "captured.json.xz").read_bytes()))


def collect(folder):
    import gzip
    body, image, nodes, windows = registered(), engine.Image(), {}, {}
    for path in sorted(Path(folder).glob("u*.json.gz"), key=lambda p: int(p.name[1:-8])):
        doc = json.loads(gzip.decompress(path.read_bytes()))
        nodes[doc["tag"]] = doc["nodes"]
        for a, hits in doc["hits"].items():
            for n, unwind, sha, relocations in hits:
                if body.get(int(a, 16)) == sha:
                    windows.setdefault(a, []).append([doc["tag"], n, unwind, sha, relocations])
    chosen, walks = {}, {tag: judge.Walk(image, n) for tag, n in nodes.items()}
    for a, found in windows.items():  # equal code can be two instances: take the one whose operands hold what #115 has
        def cost(hit):
            return sum(r[1] not in (judge.EQUAL, judge.NAME, judge.STANDIN) for r in walks[hit[0]].step(hit[1], int(a, 16))), len(hit[2])
        chosen[a] = min(found, key=cost)
    wanted = [a for a in (HERE / "windows.txt").read_text().split() if int(a, 16) in body]
    need(not (missing := [a for a in wanted if a not in chosen]), "no build has the registered body of " + ", ".join(missing))
    keep, small = {}, {}
    for tag in nodes:  # only the functions that these windows reach
        mine, todo = {}, [chosen[a][1] for a in wanted if chosen[a][0] == tag]

        def links(d):
            if d[0] == "fn":
                yield d
            elif d[0] == "got":
                yield from links(d[1])
            elif d[0] == "obj":
                for _, sub in d[2]:
                    yield from links(sub)
        order = []
        while todo:
            n = todo.pop()
            if n not in mine:
                mine[n] = len(order)
                order.append(n)
                todo += [x[1] for f in nodes[tag][n][4] or () for x in links(f[2])]
        for n in order:
            for f in nodes[tag][n][4] or ():
                for x in links(f[2]):
                    x.append(True)
        small[tag] = [nodes[tag][n] for n in order]
        for node in small[tag]:
            for f in node[4] or ():
                for x in links(f[2]):
                    if len(x) > 2:
                        x[1:] = [mine[x[1]]]
        keep[tag] = mine
    doc = {"target_sha256": engine.SHA256, "nodes": small, "windows": {a: [chosen[a][0], keep[chosen[a][0]][chosen[a][1]], *chosen[a][2:]] for a in wanted}}
    (HERE / "captured.json.xz").write_bytes(lzma.compress(json.dumps(doc, separators=(",", ":")).encode(), preset=9))
    lines, _ = judged(image, doc)
    (HERE / "operands.tsv.xz").write_bytes(lzma.compress(("\n".join(lines) + "\n").encode(), preset=9))


def check(show=print):
    image, doc, body = engine.Image(), load(), registered()
    need(doc["target_sha256"] == engine.SHA256, "another target")
    wanted = (HERE / "windows.txt").read_text().split()
    need(len(wanted) == 139 and set(doc["windows"]) == set(wanted), "captured windows are not the 139 of windows.txt")
    for a, row in doc["windows"].items():
        need(body[int(a, 16)] == row[3], a + ": captured from another body than the registered one")
    lines, count = judged(image, doc)
    need(lzma.decompress((HERE / "operands.tsv.xz").read_bytes()).decode() == "\n".join(lines) + "\n", "operands.tsv.xz is not what this gives")
    need(count["windows"] and count["data", judge.EQUAL], "nothing compared")
    other = collections.Counter()
    for line in lines[1:]:
        cells = line.split("\t")
        if cells[3] == judge.BODY:
            other[re.sub(r"17h[0-9a-f]{16}E.*$", "", cells[4])] += 1
    for k, v in other.most_common():
        show("other function body: %d x %s" % (v, k))
    bad = {k: v for k, v in count.items() if isinstance(k, tuple) and k[0] == "data" and k[1] != judge.EQUAL}
    for k, v in sorted(count.items(), key=str):
        show("%s: %d" % (", ".join(k) if isinstance(k, tuple) else k, v))
    need(not bad, "data operands differ: %s" % bad)
    return count


def twice(image, doc):
    """Give a function that two operands of one window call another text: both operands must show the difference below."""
    for a, (build, node, *_) in doc["windows"].items():
        nodes = doc["nodes"][build]
        calls = collections.defaultdict(list)
        for off, _, d in nodes[node][4]:
            if d[0] == "fn" and any(x[2][0] == "bytes" or x[2][0] == "obj" for x in nodes[d[1]][4] or ()):
                calls[d[1]].append(off)
        for callee, offs in calls.items():
            if len(offs) < 2:
                continue
            bad = copy.deepcopy(nodes)
            for x in bad[callee][4]:
                if x[2][0] in ("bytes", "obj"):
                    x[2] = ["bytes", "00ff00ff00ff00ff00ff"]
            _, _, deep, _ = judge.Walk(image, bad).walk(node, int(a, 16))
            hit = {path[0] for path, c, _ in deep if c == judge.DIFFERS}
            need(set(offs) <= hit, a + ": only one operand shows the difference below")
            return len(offs)
    return 0


def self_test(show=print):
    """Every changed content must be refused, and every former name."""
    image, doc, done = engine.Image(), load(), collections.Counter()

    walks, names = {tag: judge.Walk(image, nodes) for tag, nodes in doc["nodes"].items()}, former()

    def verdict(start, off, d, w):
        return w.judge(d, w.operands(start)[off], start, [])[0]

    def flip(text, at=0):
        return text[:at] + "%02x" % (int(text[at:at + 2], 16) ^ 1) + text[at + 2:]
    for a, (build, node, *_rest) in doc["windows"].items():
        nodes, start = doc["nodes"][build], int(a, 16)
        for off, kind, d in nodes[node][4]:
            if not is_data(d):
                continue
            d = d[1] if d[0] == "got" else d
            changed = []
            if d[0] == "bytes":
                changed.append(("changed byte", ["bytes", flip(d[1])]))
                changed.append(("changed last byte", ["bytes", flip(d[1], len(d[1]) - 2)]))
            elif d[0] == "table":
                changed.append(("moved jump table entry", ["table", [d[1][0] + 1, *d[1][1:]]]))
            elif d[0] == "obj":
                held_, free = {k for k, _ in d[2]}, None
                for o in range(0, len(d[1]) // 2 - 7, 8):
                    if o not in held_ and not any(d[2][i][0] == o - 8 and d[2][i][1][0] == "bytes" for i in range(len(d[2]))):
                        free = o
                if free is not None:
                    changed.append(("changed word", ["obj", flip(d[1], 2 * free), d[2]]))
                for i, (o, sub) in enumerate(d[2]):
                    if sub[0] == "bytes":
                        links = copy.deepcopy(d[2])
                        links[i][1][1] = flip(sub[1])
                        changed.append(("changed text", ["obj", d[1], links]))
                        text = bytes.fromhex(sub[1])
                        for name, was in names.items():
                            if name.encode() in text:
                                links = copy.deepcopy(d[2])
                                links[i][1][1] = text.replace(name.encode(), was.encode()).hex()
                                changed.append(("former name", ["obj", d[1], links]))
                    elif sub[0] == "fn":
                        other = next(n for n in range(len(nodes)) if nodes[n][1:4] != nodes[sub[1]][1:4])
                        links = copy.deepcopy(d[2])
                        links[i][1][1] = other
                        changed.append(("other method", ["obj", d[1], links]))
            for kind_, bad in changed:
                need(verdict(start, off, bad, walks[build]) != judge.EQUAL, "%s+%d: %s passes" % (a, off, kind_))
                done[kind_ + " refused"] += 1
    seen = twice(image, doc)
    done["second operand on a differing function counted"] += seen
    short = copy.deepcopy(doc)
    first = next(iter(short["windows"].values()))
    short["nodes"][first[0]][first[1]][4].pop()
    try:
        judged(image, short)
    except ValueError:
        done["missing operand refused"] += 1
    need(all(done[k] for k in CONTROLS), "a control did not run: %s" % [k for k in CONTROLS if not done[k]])
    for k, v in sorted(done.items()):
        show("%s: %d" % (k, v))
    return done


if __name__ == "__main__":
    if sys.argv[1:2] == ["--collect"]:
        collect(sys.argv[2])
        check()
    elif sys.argv[1:] == ["--check"]:
        check()
    elif sys.argv[1:] == ["--self-test"]:
        self_test()
    elif sys.argv[1:] == ["--check", "--self-test"]:
        check()
        self_test()
    else:
        sys.exit(__doc__)

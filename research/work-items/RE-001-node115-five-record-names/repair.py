#!/usr/bin/env python3
"""Windows of l1-shared, staking, vaults and assets whose harness had another record or field name than #115, compiled with the name of #115.

--pack DIR   objects of `harness.py DIR` -> objects/*.o.xz and windows.tsv (which function stands for which window)
--write      windows.tsv + objects/ + #115 -> placed.bin, comparison.json
--check      the same, compared with the stored files; then the corruption controls
"""
import collections
import csv
import hashlib
import json
import lzma
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "research/work-items" / p) for p in ("RE-001-node115-five-operand-audit", "RE-001-node115-relocation-engine", "RE-002-node115-data-objects")]
import capstone  # noqa: E402
import capstone.x86  # noqa: E402
import engine as E  # noqa: E402
import harness  # noqa: E402
import lib  # noqa: E402
import node as N  # noqa: E402
import objects  # noqa: E402

DATA, TLS = (".rodata", ".data.rel.ro", ".data", ".bss"), {19, 22, 23}
HEAD = ("start", "bytes", "component", "id", "build", "object", "symbol")


def sha(b): return hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit("repair: " + why)


def table(name):
    return list(csv.DictReader((HERE / name).read_text().splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE))


def fields():
    """{window: {operand: the text that #115 holds and the old harness did not}}"""
    out = collections.defaultdict(dict)
    for r in table("fields.tsv"):
        out[int(r["window"], 16)][int(r["operand"])] = r["text in #115"]
    return out


def tails(code):
    """{offset of an operand relative to rip: distance from it to the end of the instruction}"""
    md, out = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), {}
    md.detail = True
    for i in md.disasm(code, 0):
        if i.disp_offset and any(p.type == capstone.x86.X86_OP_MEM and p.mem.base == capstone.x86.X86_REG_RIP for p in i.operands):
            out[i.address + i.disp_offset] = i.size - i.disp_offset
    return out


class Compiled(lib.Compiled):
    """The objects of one build; notes which of them a referent leads to."""

    def home(self, o, sym):
        h, s = super().home(o, sym)
        if h is not None:
            self.seen.add(h.name)
        return h, s


class Built:
    """The functions in the objects of one build."""

    def __init__(self, parts):
        self.objs = [objects.Object(name, data) for name, data in parts]
        self.c = Compiled(self.objs)
        self.by, self.size, self.used = collections.defaultdict(list), collections.defaultdict(list), {}
        for o in self.objs:
            for _, f in o.funcs:
                self.by[f[0]].append((o, f))
                self.size[f[5]].append((o, f))

    def told(self, o, f, kind, sym, add, tail):
        """(what the operand refers to, names of the objects this needs)"""
        self.c.seen = set()
        h, s = self.c.home(o, sym)
        if kind in TLS or kind == lib.PLT32 or h is None or h.secs[s[3]][2] & objects.EXEC:
            return ["call", s[0]], set()
        d = ["got", s[0], self.c.referent(o, sym, 0)] if kind in lib.GOT else self.c.referent(o, sym, add + tail, (o, f))
        return d, self.c.seen

    def function(self, o, f):
        """(code, [(offset, kind, addend, descriptor)]); self.used keeps the objects that the descriptors need"""
        code, out, used = o.body(f[3])[f[4]:f[4] + f[5]], [], {o.name}
        end = tails(code)
        for at, kind, sym, add in sorted(o.rela(f[3])):
            if f[4] <= at < f[4] + f[5]:
                d, more = self.told(o, f, kind, sym, add, end.get(at - f[4], 4))
                out.append((at - f[4], kind, add, d))
                used |= more
        self.used[o.name, f[4], f[3]] = used
        return code, out

    def spans(self, o, f):
        return o.body(f[3])[f[4]:f[4] + f[5]], [(at - f[4], k, 0, None) for at, k, _, _ in o.rela(f[3]) if f[4] <= at < f[4] + f[5]]


def same_code(image, start, code, rel):
    holes = [lib.spans(k, at) for at, k, _, _ in rel]
    return image.starts.get(start) == len(code) and lib.mask(code, holes) == lib.mask(image.read(start, len(code)), holes)


def recorded(d):
    """The compiled content in the form that other packets use for theirs."""
    if d[0] in ("bytes", "table"):
        return {d[0]: d[1]}
    if d[0] == "obj":
        return {"object": d[1], "pointers": [[o, {"bytes": x[1]} if x[0] == "bytes" else x[0] + " " + str(x[1])] for o, x in d[2]]}
    return {}


def place(nd, start, code, rel, wanted):
    """(raw-equal body, records of the operands). Refuses a window whose code, length or data content differs from #115."""
    image, size = nd.i, len(code)
    need(image.starts.get(start) == size, "%#x: not a function of %d bytes" % (start, size))
    target, body, out = image.read(start, size), bytearray(code), []
    ops = E.decode(target, start)[0]
    for at, kind, addend, d in rel:
        body[at:at + 4] = target[at:at + 4]
        row = {"offset": at, "width": 4, "kind": kind, "addend": addend}
        if body[at - 2:at] != target[at - 2:at] or kind == 22 and body[at - 3:at] != target[at - 3:at]:
            row["relaxation"] = "gottpoff-ie-le" if kind == 22 else "gotpcrelx-call" if code[at - 2:at] == b"\xff\x15" else "gotpcrelx-mov-lea"
            need(kind in (22, 41, 42), "%#x+%d: the instruction differs" % (start, at))
            for i, b in E.rewrite(code, row).items():
                body[i] = b
        need(at in ops, "%#x+%d: no operand here in #115" % (start, at))
        form, end, _ = ops[at]
        need(E.allowed(row, form, ops[at][2]), "%#x+%d: relocation %d does not fit the instruction" % (start, at, kind))
        if kind in TLS:
            row["content"] = "thread-local offset, filled"
            out.append(row)
            continue
        va = start + end + struct.unpack_from("<i", target, at)[0]
        row["destination"], section = va, image.section(va)
        if section in DATA:
            need(d is not None and d[0] != "call", "%#x+%d: #115 has data here, the object does not" % (start, at))
            verdict, note = nd.judge(d, va, start)
            need(verdict in (N.EQUAL, N.PATHLINE), "%#x+%d: %s (%s): compiled %s, #115 %s" % (start, at, verdict, note, lib.show(d)[:120], nd.show(va)[:120]))
            row["content"], row["compiled"] = verdict, lib.show(lib.clean(d))[:160]
            row.update(recorded(lib.clean(d)))
        else:
            need(section in (".text", ".plt", ".got") and (section != ".text" or va in image.starts), "%#x+%d: %#x is no function" % (start, at, va))
            row["content"] = "filled: " + ("slot of the GOT" if section == ".got" else "entry of the PLT" if section == ".plt" else "function")
        out.append(row)
    need(bytes(body) == target, "%#x: code differs from #115 outside the operands" % start)
    for at, text in wanted.items():
        row = next((r for r in out if r["offset"] == at), None)
        need(row and row["content"] == N.EQUAL and text in row["compiled"] and text in nd.show(row["destination"]), "%#x+%d: the name is not %s" % (start, at, text))
        row["repaired"] = text
    return bytes(body), out


def pack(folder):
    nd, want, chosen = N.Node(E.Image()), fields(), collections.defaultdict(list)
    ident = {int(r["window"], 16): (r["component"], r["id"]) for r in table("fields.tsv")}
    data = {}
    for n, build in enumerate(harness.BUILDS):
        parts = [("%s-%02d" % (build, i), f.read_bytes()) for i, f in enumerate(sorted((folder / (build + ".objects")).iterdir()))]
        data.update(parts)
        b = Built(parts)
        for a in want:
            for o, f in b.size.get(nd.i.starts[a], ()):
                if not same_code(nd.i, a, *b.spans(o, f)):
                    continue
                try:
                    code, rel = b.function(o, f)
                    _, rows = place(nd, a, code, rel, want[a])
                except SystemExit:
                    continue
                chosen[a].append(((sum(r["content"] == N.PATHLINE for r in rows), n), build, o.name, f[0], frozenset(b.used[o.name, f[4], f[3]])))
    need(set(chosen) == set(want), "no function for " + ", ".join("%#x" % a for a in sorted(set(want) - set(chosen))))
    # of equally good functions, take those that need the fewest bytes of objects
    best, use = {a: [c for c in v if c[0] == min(x[0] for x in v)] for a, v in chosen.items()}, set()
    for a in sorted(best, key=lambda a: (len(best[a]), a)):
        pick = min(best[a], key=lambda c: (sum(len(data[x]) for x in c[4] - use), c[2], c[3]))
        best[a] = pick
        use |= pick[4]
    (HERE / "objects").mkdir(exist_ok=True)
    for old in (HERE / "objects").glob("*.xz"):
        old.unlink()
    for name in use:
        (HERE / "objects" / (name + ".o.xz")).write_bytes(lzma.compress(data[name], preset=9 | lzma.PRESET_EXTREME))
    lines = ["\t".join(HEAD)] + ["\t".join(["%#x" % a, str(nd.i.starts[a]), *ident[a], c[1], c[2], c[3]]) for a, c in sorted(best.items())]
    (HERE / "windows.tsv").write_text("\n".join(lines) + "\n")
    print("pack: %d windows, objects: %s" % (len(best), ", ".join("%s (%d bytes)" % (x, len(data[x])) for x in sorted(use))))


def load():
    data = {f.name.removesuffix(".o.xz"): lzma.decompress(f.read_bytes()) for f in sorted((HERE / "objects").glob("*.o.xz"))}
    return {b: Built([x for x in data.items() if x[0].rsplit("-", 1)[0] == b]) for b in harness.BUILDS}, {k: sha(d) for k, d in data.items()}


def compiled(built, row, nd, wanted):
    """The function that windows.tsv names; a symbol may stand for several bodies."""
    b, start, why = built[row["build"]], int(row["start"], 16), None
    for o, f in b.by[row["symbol"]]:
        if o.name == row["object"] and same_code(nd.i, start, *b.spans(o, f)):
            code, rel = b.function(o, f)
            try:
                place(nd, start, code, rel, wanted)
                return code, rel
            except SystemExit as e:
                why = e
    raise why or SystemExit("repair: %s: %s does not have this code" % (row["start"], row["symbol"]))


def rebuild(nd, built):
    placed, records, kept, want = bytearray(), [], [], fields()
    rows = table("windows.tsv")
    need({int(r["start"], 16) for r in rows} == set(want) and len(rows) == len(want), "windows.tsv and fields.tsv name different windows")
    for r in rows:
        start = int(r["start"], 16)
        code, rel = compiled(built, r, nd, want[start])
        body, ops = place(nd, start, code, rel, want[start])
        need(len(body) == int(r["bytes"]), r["start"] + ": another length")
        records.append({"id": r["id"], "component": r["component"], "start": start, "end": start + len(body), "build": r["build"], "object": r["object"], "symbol": r["symbol"],
                        "source_offset": len(placed), "source_body_sha256": sha(body), "compiled_body_sha256": sha(code), "names": sorted(set(want[start].values())),
                        "placed": ops, "raw_equal": True})
        kept.append((start, code, rel, want[start]))
        placed += body
    return bytes(placed), records, kept


def write(check=False):
    nd = N.Node(E.Image())
    built, digests = load()
    placed, records, kept = rebuild(nd, built)
    ops = [o for r in records for o in r["placed"]]
    doc = {"schema_version": 1, "target_sha256": E.SHA256, "object_sha256": digests, "windows": len(records), "bytes": len(placed),
           "by_component": dict(sorted(collections.Counter(r["component"] for r in records).items())),
           "operands": dict(sorted(collections.Counter(o["content"] for o in ops).items())),
           "repaired_operands": sum("repaired" in o for o in ops),
           "destinations": "read from #115; the content at every data destination is compared with the compiled one, calls and GOT slots are filled and not shown to be right here",
           "records": records}
    text = json.dumps(doc, separators=(",", ":"), sort_keys=True).replace('{"id"', '\n{"id"') + "\n"
    if not check:
        (HERE / "placed.bin").write_bytes(placed)
        (HERE / "comparison.json").write_text(text)
    need((HERE / "placed.bin").read_bytes() == placed and (HERE / "comparison.json").read_text() == text, "the stored files are stale")
    print("repair: %d windows, %d bytes, all raw-equal with their operands placed: %s" % (len(records), len(placed), json.dumps(doc["by_component"], sort_keys=True)))
    print("operands: %s; repaired names: %d" % (json.dumps(doc["operands"], sort_keys=True), doc["repaired_operands"]))
    if check:
        controls(nd, kept)


def controls(nd, kept):
    """Every wrong input must be refused by place()."""
    n = collections.Counter()

    def refused(name, *a):
        try:
            place(nd, *a)
        except (SystemExit, ValueError):
            n[name] += 1
            return
        raise SystemExit("repair: control accepted: " + name)

    old = collections.defaultdict(dict)
    for r in table("fields.tsv"):
        old[int(r["window"], 16)][int(r["operand"])] = r["text in the harness"].split(" or ")[0]

    def renamed(d, was, new):
        """The descriptor with one text replaced, and its length word where the object keeps one."""
        d = json.loads(json.dumps(d, sort_keys=True))
        parts = [d] if d[0] == "bytes" else [x[1] for x in d[2] if x[1][0] == "bytes"]
        for p in parts:
            raw = bytes.fromhex(p[1])
            if was.encode() in raw:
                p[1] = raw.replace(was.encode(), new.encode()).hex()
                return d

    for start, code, rel, wanted in kept:
        for at, text in wanted.items():
            d = next(x[3] for x in rel if x[0] == at)
            for name, new in (("the old name of the harness", old[start][at]), ("a run of x of the right length", "x" * len(text))):
                bad = renamed(d, text, new)
                need(bad is not None, "%#x+%d: no text to replace" % (start, at))
                refused(name, start, code, [x if x[0] != at else (*x[:3], bad) for x in rel], wanted)
        free = set(range(len(code))) - {i for at, k, _, _ in rel for i in range(at - 4, at + 5)}
        for i in (min(free), max(free)):
            bad = bytearray(code)
            bad[i] ^= 1
            refused("a flipped byte outside the operands", start, bytes(bad), rel, wanted)
        refused("a window moved by 16 bytes", start + 16, code, rel, wanted)
    print("controls refused: " + json.dumps(dict(sorted(n.items())), sort_keys=True))


if __name__ == "__main__":
    mode = sys.argv[1:]
    if mode == ["--write"]: write()
    elif mode == ["--check"]: write(True)
    elif len(mode) == 2 and mode[0] == "--pack": pack(Path(mode[1]).resolve())
    else: raise SystemExit(__doc__)

#!/usr/bin/env python3
"""Which copies of the unit-enum decoders of node #115 decode Chain or AwsName, and do they equal our build?

verify.py                                recompute records.json from the target, bodies.bin and the stored trees
verify.py --generate <target/release/deps>   rebuild records.json and bodies.bin from the harness objects

The outer decoder body only shows how many unit variants an enum has. So every function of #115 with the same
body is taken, and its calls are followed to the field visitor that reads the variant name. A copy belongs to
Chain or AwsName only if that visitor equals ours too. The target is read as data, never executed.
"""
import argparse
import bisect
import collections
import glob
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
MATCHER = ROOT / "research/work-items/RE-002-i3929-p01-api-secrets-readers/match.py"
MATCHER_SHA256 = "37a6d0421824db00d6b3d6bb131b632f72ad46a551dfc7a2f5bd95412f243eee"
assert hashlib.sha256(MATCHER.read_bytes()).hexdigest() == MATCHER_SHA256, "matcher changed"
spec = importlib.util.spec_from_file_location("re015_decoder_matcher", MATCHER)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)

OUTER = re.compile(r"Deserialize\$u20\$for\$u20\$global_constants\.\.(Chain|AwsName)\$GT\$(?:11deserialize|\.\.deserialize"
                   r"\.\.__Visitor\$u20\$as\$u20\$serde_core\.\.de\.\.Visitor\$GT\$10visit_enum)")
VISITOR = re.compile(r"for\$u20\$global_constants\.\.(Chain|AwsName)\$GT\$\.\.deserialize\.\.__FieldVisitor")
# AwsName field visitors of the MessagePack and constants-unit readers, registered under constants with their own packets.
OTHER_VISITORS = (0x14BF120, 0x14C12B0, 0x14C1CB0, 0x1774100)
MIN_BYTES = 300  # shorter decoders have shapes shared by many unrelated functions
NAME = re.compile(rb"[A-Za-z][A-Za-z0-9_]*")
FORMS = {  # reader by compiled size of the outer body
    710: "serde_json StrRead, unit that also unwraps serde_json errors", 3442: "serde_json StrRead, unit that also unwraps serde_json errors",
    684: "serde_json StrRead", 565: "rmp-serde VariantAccess", 643: "serde Content, owned", 406: "serde Content, borrowed"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def equal(ours, rels, theirs):
    return len(ours) == len(theirs) and M.blank(ours, rels) == M.blank(theirs, rels)


class Names:
    """Relocated {pointer, length} name tables of the target."""

    def __init__(self, t):
        self.t = t

    def cell(self, at):
        p, n = self.t.relative.get(at), self.t.read(at + 8, 8)
        if p is None or n is None or not 0 < struct.unpack("<Q", n)[0] <= 64:
            return None
        s = self.t.read(p, struct.unpack("<Q", n)[0])
        return s.decode() if s and NAME.fullmatch(s) else None

    def table(self, at):
        out = []
        while (s := self.cell(at + 16 * len(out))) is not None:
            out.append(s)
        return out

    def used(self, start):
        """Tables that a function loads together with their length: lea reg, [rip + table]; mov reg32, count."""
        code = list(M.DISASM.disasm(self.t.read(start, self.t.fdes[start] - start), start))
        found = {}
        for i, ins in enumerate(code):
            hit = re.fullmatch(r"\w+, \[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str) if ins.mnemonic == "lea" else None
            if not hit:
                continue
            at = ins.address + ins.size + int(hit[1] + hit[2], 16)
            names = self.table(at)
            for near in code[max(0, i - 3):i + 4]:
                count = re.fullmatch(r"\w+, (0x[0-9a-f]+|\d+)", near.op_str) if near.mnemonic == "mov" else None
                if count and 2 <= int(count[1], 0) <= len(names):
                    found[at] = names[:int(count[1], 0)]
        return found


def calls(t, start):
    out = []
    for ins in M.DISASM.disasm(t.read(start, t.fdes[start] - start), start):
        if ins.mnemonic in ("call", "jmp") and re.fullmatch(r"0x[0-9a-f]+", ins.op_str) and int(ins.op_str, 16) in t.fdes:
            out.append(int(ins.op_str, 16))
    return list(dict.fromkeys(out))


def names_below(t, names, start):
    """Name tables used by the functions at most two calls below a decoder."""
    first = calls(t, start)
    seen = list(dict.fromkeys([*first, *(c for f in first for c in calls(t, f))]))
    return sorted({tuple(v) for a in seen for v in names.used(a).values()}), seen


# ---- generation -------------------------------------------------------------------------------------------------

class Build:
    def __init__(self, deps, t):
        paths = sorted(glob.glob(str(deps) + "/decoders-*.rcgu.o"))
        self.objects = [M.Object(p) for p in paths if open(p, "rb").read(4) == b"\x7fELF"]
        self.t, self.follow = t, M.Follow(t, self.objects)

    def refs(self, o, sec, dest):
        """(relocation, symbol, destination, status, section of a callee) of one function placed at dest."""
        body, rels, out = o.body(sec), o.rels(sec), []
        stops = [i.address + i.size for i in M.DISASM.disasm(body, 0)]
        for r in rels:
            name, shn = o.syms[r[3]][:2]
            label, at, status = self.follow.field(o, body, dest, r, stops)
            there = (o, shn) if 0 < shn < len(o.secs) else self.follow.defs.get(name, (None, 0))
            code = at in self.t.fdes and there[1] and there[0].secs[there[1]][2] & 4
            out.append((r, label, at, status, there if code else None))
        return out

    def tree(self, o, sec, dest, seen, depth):
        """Functions from a decoder down to the field visitors, keeping only branches that reach one."""
        size = self.t.fdes.get(dest, dest) - dest
        same = equal(o.body(sec), o.rels(sec), self.t.read(dest, size) or b"")
        node = dict(o=o, sec=sec, va=dest, same=same, symbol=sorted(o.funcs[sec])[0], kids=[])
        if VISITOR.search(node["symbol"]):
            return node
        if not same or depth == 0:
            return None
        for r, _, at, _, there in self.refs(o, sec, dest):
            if there and there[0].funcs[there[1]] and at not in seen:
                seen.add(at)
                kid = self.tree(*there, at, seen, depth - 1)
                if kid:
                    node["kids"].append((r[0], kid))
        return node if node["kids"] else None


def generate(deps, t):
    b, by_size = Build(deps, t), collections.defaultdict(list)
    for a, e in t.fdes.items():
        by_size[e - a].append(a)
    bodies, stored, index, copies = bytearray(), [], {}, []

    def store(o, sec, dest):
        key = (o.body(sec), tuple(r[:3] for r in o.rels(sec)))
        if key not in index:
            index[key] = len(stored)
            rows = M.describe(o.body(sec), t.read(dest, len(o.body(sec))), o.rels(sec))
            stored.append(dict(symbol=re.sub(r"17h[0-9a-f]{16}E.*", "", sorted(o.funcs[sec])[0]), offset=len(bodies), length=len(o.body(sec)),
                               sha256=sha(o.body(sec)), relocations=rows))
            bodies.extend(o.body(sec))
        return index[key]

    def flat(node, parent, at, out):
        out.append(dict(va=hex(node["va"]), parent=parent, at=at, body=store(node["o"], node["sec"], node["va"]) if node["same"] else None))
        me = len(out) - 1
        for off, kid in node["kids"]:
            flat(kid, me, off, out)
        return out

    done = set()
    for o in b.objects:
        for sec, names in o.funcs.items():
            kind, body = OUTER.search(sorted(names)[0]), o.body(sec)
            if not kind or len(body) < MIN_BYTES or (body, kind[1]) in done:
                continue
            done.add((body, kind[1]))
            for a in by_size[len(body)]:
                if not equal(body, o.rels(sec), t.read(a, len(body))):
                    continue
                refs = b.refs(o, sec, a)
                bad = [r[1:4] for r in refs if r[3].split(":")[0] in M.BAD]
                assert not bad, (hex(a), bad)
                node = b.tree(o, sec, a, {a}, 3) or dict(o=o, sec=sec, va=a, same=True, kids=[])
                rows = flat(node, None, None, [])
                copies.append(dict(start=hex(a), end=hex(a + len(body)), outer_type=kind[1], tree=rows,
                                   references=[[r[1].split("17h")[0], hex(r[2]) if r[2] else None, r[3]] for r in refs]))
    return stored, bytes(bodies), sorted(copies, key=lambda c: int(c["start"], 16))


def variants():
    """Variant names of the two harness enums, in declaration order."""
    lib = (HERE / "harness/gc/src/lib.rs").read_text()
    out = {k: re.findall(r"^    (\w+) = \d+,", lib[lib.index("pub enum %s {" % k):].split("}")[0], re.M) for k in ("Chain", "AwsName")}
    assert [len(v) for v in out.values()] == [4, 79]
    return out


# ---- checks -----------------------------------------------------------------------------------------------------

def check(t, stored, bodies, copies, expected):
    """Verdict per copy, recomputed from the target and the stored bodies."""
    names, out = Names(t), []
    fetch = lambda i: bodies[stored[i]["offset"]:][:stored[i]["length"]]
    rels = lambda i: [(r["offset"], r["kind"], r["addend"], 0) for r in stored[i]["relocations"]]
    for i, s in enumerate(stored):
        assert sha(fetch(i)) == s["sha256"], i
    for c in copies:
        a, e = int(c["start"], 16), int(c["end"], 16)
        assert t.fdes[a] == e, c["start"]
        visitors = matched = 0
        for n in c["tree"]:
            va = int(n["va"], 16)
            if n["parent"] is not None:
                up = int(c["tree"][n["parent"]]["va"], 16) + n["at"]
                assert up + 4 + struct.unpack("<i", t.read(up, 4))[0] == va, (c["start"], n)
            if n["body"] is None:
                visitors += 1
                continue
            theirs, i = t.read(va, t.fdes[va] - va), n["body"]
            assert equal(fetch(i), rels(i), theirs), (c["start"], n["va"])
            assert M.compare(fetch(i), theirs, stored[i]["relocations"])["relocation_qualified"], n["va"]
            if VISITOR.search(stored[i]["symbol"]):
                visitors, matched = visitors + 1, matched + 1
        tables, below = names_below(t, names, a)
        outer = stored[c["tree"][0]["body"]]
        kind = OUTER.search(outer["symbol"])[1]
        ours = visitors > 0 and visitors == matched
        if ours:
            assert tables == [tuple(expected[kind])], (c["start"], tables)
        else:
            assert tuple(expected[kind]) not in tables, c["start"]
        out.append(dict(start=c["start"], end=c["end"], bytes=e - a, form=FORMS[e - a], visitors=visitors, visitors_equal=matched,
                        type=kind if ours else None, variants=len(tables[0]) if ours else [list(x) for x in tables],
                        target_body_sha256=sha(t.read(a, e - a)), source_body_sha256=outer["sha256"]))
    return out


def census(t, stored, bodies, copies):
    """Every FDE with one of the outer bodies, so that no copy is left out."""
    outer = {c["tree"][0]["body"] for c in copies}
    found = set()
    for a, e in t.fdes.items():
        for i in outer:
            s = stored[i]
            if e - a == s["length"] and equal(bodies[s["offset"]:][:s["length"]], [(r["offset"], r["kind"], r["addend"], 0) for r in s["relocations"]],
                                              t.read(a, e - a)):
                found.add(hex(a))
    return found


def callers(t, targets):
    """FDE starts that call one of the targets with a direct rel32 call or jump."""
    text, starts, out = t.text, sorted(t.fdes), collections.defaultdict(set)
    data = t.data[text["offset"]:text["offset"] + text["size"]]
    for op in (b"\xe8", b"\xe9"):
        at = -1
        while (at := data.find(op, at + 1)) >= 0 and at + 5 <= len(data):
            dest = text["address"] + at + 5 + struct.unpack_from("<i", data, at + 1)[0]
            if dest in targets:
                a = starts[bisect.bisect_right(starts, text["address"] + at) - 1]
                if dest in calls(t, a):
                    out[dest].add(a)
    return out


def closure(t, stored, copies, verdicts):
    """Upward: every function that reaches a Chain or AwsName field visitor through the library adapters."""
    kinds = {}
    ours = {v["start"] for v in verdicts if v["type"]}
    visitors, adapters = set(OTHER_VISITORS), set()
    for c in copies:
        if c["start"] in ours:
            for n in c["tree"][1:]:
                (visitors if VISITOR.search(stored[n["body"]]["symbol"]) else adapters).add(int(n["va"], 16))
    up = callers(t, visitors)
    first = set().union(*up.values())
    second = set().union(*callers(t, first).values())
    kinds["field_visitors"] = sorted(map(hex, visitors))
    kinds["adapters"] = sorted(map(hex, first))
    kinds["decoders_above"] = sorted(map(hex, second & {int(x, 16) for x in ours}))
    kinds["others_above"] = sorted(map(hex, second - {int(x, 16) for x in ours}))
    assert adapters <= first
    return kinds


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--generate", type=Path)
    args = ap.parse_args()
    t, path = M.Target(), HERE / "records.json"
    expected = variants()
    if args.generate:
        stored, bodies, copies = generate(args.generate, t)
        (HERE / "bodies.bin").write_bytes(bodies)
    else:
        doc = json.loads(path.read_text())
        stored, bodies, copies = doc["bodies"], (HERE / "bodies.bin").read_bytes(), doc["copies"]
    verdicts = check(t, stored, bodies, copies, expected)
    assert census(t, stored, bodies, copies) == {c["start"] for c in copies}
    doc = dict(schema_version=1, target=M.TARGET, target_sha256=M.TARGET_SHA256, bodies_sha256=sha(bodies),
               decoders=verdicts, closure=closure(t, stored, copies, verdicts), bodies=stored, copies=copies)
    text = json.dumps(doc, separators=(",", ":")) + "\n"
    if args.generate:
        path.write_text(text)
    elif path.read_text() != text:
        sys.exit("records.json differs from the recomputed one")
    for v in verdicts:
        print(v["start"], v["bytes"], v["type"] or "other", v["form"] if v["type"] else ",".join("/".join(x[:4]) for x in v["variants"])[:90],
              "visitors %d/%d" % (v["visitors_equal"], v["visitors"]))
    mine = [v for v in verdicts if v["type"]]
    print(len(verdicts), "functions share a decoder body;", len(mine), "decode Chain or AwsName,", sum(v["bytes"] for v in mine), "bytes")
    print("above the adapters but not among them:", *doc["closure"]["others_above"])


if __name__ == "__main__":
    main()

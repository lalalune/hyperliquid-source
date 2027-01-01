"""RE-005 #3912. Static placement of compiler relocations in alternate copies.

Select addresses from non-root FDEs, literal pools, GOT and previous independent
Rust witnesses. The measured FDEs are excluded until the comparison phase.
"""
import argparse
import collections
import json
import struct
import sys
from functools import lru_cache
from pathlib import Path

from audit import HERE, ROOT, PRIORITY, SHA, Image, baseline, digest, require, scope, source_bytes

from roles import TAGS, audit as audit_roles

LABELS = {
    **{s: label for s, (_, label) in TAGS.items()},
    0x14651B0: "JSON body rejection diagnostic Display (constant-message model)",
    0x25EACF0: "Tif Debug reference formatter, first length and pointer arrays",
    0x2914290: "CreateSubAccountAction compact JSON, arm 6",
    0x2F10D70: "OutcomeDeployOperation compact JSON",
    0x44B2AC0: "CValidatorAction owned named MessagePack",
    0x44B3E20: "CValidatorAction borrowed named MessagePack, middle copy",
    0x44C4CB0: "VoteAbciDigestAction owned named MessagePack",
    0x46C9B70: "CancelByCloidAction tagged named MessagePack",
    0x46D3550: "CreateSubAccountAction pretty JSON, arm 6",
    0x50C7B10: "OutcomeDeployOperation owned named MessagePack, two same-shape source instances",
    0x51AD190: "Tif Debug reference formatter, last length and pointer arrays",
    0x5382F60: "CValidatorAction borrowed named MessagePack, high copy",
    0x53AA8D0: "UnvalidatedReferenceOracleConfigChange borrowed named MessagePack",
    0x5A2FE40: "NodeIp owned named MessagePack",
    0x5C3EDF0: "rmp ValueWriteError Display formatter",
}
DEPENDENCIES = {0x14651B0, 0x5C3EDF0}
TIF = {0x25EACF0: 0, 0x51AD190: -1}
PEERS = {
    0x2914290: [0x2914500],
    0x46D3550: [0x36B6980, 0x2914500, 0x46CD0C0],
    0x44B2AC0: [0x44B1BE0], 0x44B3E20: [0x44B1BE0], 0x5382F60: [0x5382A50],
    0x53AA8D0: [0x53AA0E0, 0x4D72960],
    0x46C9B70: [0x46C9640, 0x44B9580, 0x46B4AC0],
    0x50C7B10: [0x50C88F0, 0x50C2E50, 0x2901C80],
    0x2F10D70: [0x2F12880, 0x2F10AB0, 0x2F12D50, 0x29032D0],
}
# Map-entry code differs only at the value serializer tail call in many cases.
# Select by its destination, never by first match or by length alone.
JSON_TAILS = {
    "namedOutcomeTemplateInstance": 0x2F129D0, "outcomeSettlements": 0x2EAC3B0,
    "questionNameAndDescription": 0x2EDEB20, "fallbackNameAndDescription": 0x2EDEB20,
    "nameAndDescription": 0x2EDEB20, "namedOutcomes": 0x2EBA8C0, "args": 0x2F12880,
    "questionTemplateInstance": 0x2F12730, "namedOutcomeTemplateInstances": 0x2EAD6C0,
    "questionTemplate": 0x2F10C20, "namedOutcomeTemplates": 0x2EB8200,
}
JSON_NAMES = {
    "format_escaped_str_contents": 0x2ECABD0, "OutcomeArgs$GT$9serialize": 0x2F12880,
    "OutcomeSettlement$GT$9serialize": 0x2F10AB0, "PricedTemplateInstance$GT$9serialize": 0x2F12730,
    "..Template$GT$9serialize": 0x2F10C20, "StructVariant$GT$3end": 0x2F12D50,
    "collect_seq": 0x2EAE2D0, "extend_from_slice": 0x2EE9E50, "do_reserve_and_handle": 0x2EF3770,
}
OUTCOME_NAMES = {
    "..OutcomeArgs$GT$": 0x50CA9D0, "..PricedTemplateInstance$GT$": 0x50C9FD0,
    "..OutcomeSettlement$GT$": 0x50C01D0, "..SettleQuestion2$GT$": 0x50C08F0,
    "..Template$GT$": 0x50C2E50, "..RegisterTokensAndQuestion$GT$": 0x50CAD30,
}
RMP = {
    0x44B2AC0: {"write_uint": 0x3D51450}, 0x44C4CB0: {"write_uint": 0x3D51450},
    0x5382F60: {"write_str": 0x57CF860, "write_uint": 0x57D00B0},
    0x53AA8D0: {"write_map_len": 0x57CE100, "write_array_len": 0x57CEBA0,
                "write_str": 0x57CF860, "write_uint": 0x57D00B0},
    0x46C9B70: {"write_str": 0x41C6110}, 0x50C7B10: {"write_uint": 0x57CFD20},
}


def one(values, why):
    values = set(values)
    require(len(values) == 1, f"{why}: {sorted(values)}")
    return next(iter(values))


def decoded(data):
    return json.loads((HERE / data).read_bytes())


def same_code(source, target, fields):
    if target is None or len(source) != len(target):
        return False
    cur = 0
    for field in fields:
        o = field["offset"]
        require(field["width"] == 4 and cur <= o <= len(source)-4 and field["kind"] in (2, 4, 9, 41, 42),
                "invalid or overlapping relocation")
        if source[cur:o] != target[cur:o]:
            return False
        cur = o + 4
    return source[cur:] == target[cur:]


def anchors(im):
    """Verify archived separately built code without depending on the live registry."""
    checked = {}
    for key, w in decoded("anchors.json").items():
        s = int(key, 16)
        require(s not in LABELS, key)
        if s == 0x3D517E0:
            b = (HERE / "pin3-uint.bin").read_bytes()
            require(digest(b) == w["source"]["body_sha256"], "unplaced 626-byte model")
            if (ROOT / w["source"]["path"]).exists():
                require(source_bytes(w["source"]) == b, "different pin3 writer")
        else:
            b = source_bytes(w["source"])
        target = im.read(s, im.frames[s]-s)
        fs = w.get("compiled_fields", [])
        require(same_code(b, target, fs), "anchor " + key)
        checked[s] = dict(id=w["id"], raw=b == target, sha256=digest(target), length=len(b))
    return checked


class Corpus:
    def __init__(self):
        ix = decoded("unlinked.json")
        require(ix["target_sha256"] == SHA, "source digest")
        self.records = ix["sections"]
        self.roots = ix["roots"]
        self.index = {}
        b = (HERE / "unlinked.bin").read_bytes()
        cursor = 0
        for i, r in enumerate(self.records):
            require(r["offset"] == cursor, "source sequence")
            end = cursor + r["length"]
            r["body"] = b[cursor:end]
            require(digest(r["body"]) == r["sha256"], r["symbol"])
            cursor = end
            key = (r["build"], r["symbol"])
            require(key not in self.index, key)
            self.index[key] = i
        require(cursor == len(b), "trailing source")

    def callee(self, i, name):
        return self.index.get((self.records[i]["build"], name))


class Plan:
    def __init__(self, im, corpus, checked):
        self.im, self.c, self.checked = im, corpus, checked
        self.sizes = collections.defaultdict(list)
        for k, v in sorted(im.frames.items()):
            if k not in LABELS:
                self.sizes[v-k].append(k)
        ro = next(x for x in im.sec if x["name"] == ".rodata")
        self.base = ro["address"]
        self.ro = im.read(self.base, ro["size"])
        self.peers = {}

    def refs(self, start):
        require(start not in LABELS, "measured FDE forbidden in placement")
        if start not in self.peers:
            _, rows, done = self.im.refs(start)
            require(done, f"partial peer {start:x}")
            self.peers[start] = {o: (k, addr) for o, k, addr, _ in rows}
        return self.peers[start]

    def peer(self, start, off, kind="c"):
        k, x = self.refs(start)[off]
        require(k == kind, f"peer kind {start:x}+{off}")
        return x

    def data_match(self, start, x, w):
        what, v = w
        if what == "bytes":
            b = bytes.fromhex(v)
            return self.im.read(x, len(b)) == b
        if what == "table":
            return self.im.read(x, len(v)*4) == b"".join(struct.pack("<i", start+t-x) for t in v)
        if what == "strings":
            return all(isinstance(y := self.im.rel.get(x+8*i), int)
                       and self.im.read(y, len(t)) == t.encode() for i, t in enumerate(v))
        return None

    def matches(self, index, start):
        if index is None:
            return False
        r = self.c.records[index]
        if self.im.frames.get(start, start)-start != r["length"]:
            return False
        t = self.im.read(start, r["length"])
        if not same_code(r["body"], t, [f for f, _ in r["fields"]]):
            return False
        for f, w in r["fields"]:
            if w[0] in ("bytes", "table", "strings"):
                o = f["offset"]
                x = start + o + 4 + struct.unpack_from("<i", t, o)[0]
                if self.data_match(start, x, w) is False:
                    return False
        return True

    @lru_cache(None)
    def scan(self, idx):
        r = self.c.records[idx]
        return tuple(x for x in self.sizes[r["length"]] if self.matches(idx, x))

    def positions(self, b, lo=0, hi=None):
        at = max(0, lo-self.base)
        stop = hi-self.base if hi else len(self.ro)
        while (at := self.ro.find(b, at, stop)) != -1:
            yield self.base+at
            at += 1

    @lru_cache(None)
    def tif(self):
        idx, = self.c.roots["0x25eacf0"]
        a, b = self.c.records[idx]["fields"]
        lengths = bytes.fromhex(a[1][1])
        names = b[1][1]
        require(names == ["Alo", "Ioc", "Gtc", "FrontendMarket", "LiquidationMarket"]
                and struct.unpack("<5Q", lengths) == tuple(map(len, names)), "Tif order")
        first = set(self.positions(names[0].encode()))
        lens = sorted(x for x in self.positions(lengths) if x % 8 == 0)
        tables = sorted(x for x, ptr in self.im.rel.items()
                        if ptr in first and self.data_match(0, x, b[1]))
        require(len(lens) == len(tables) == 3, (lens, tables))
        return lens, tables

    def table(self, s, entries):
        # Per-object PC32 jump table, relative to table base. No measured operands used.
        first = s + entries[0] - self.base
        words = memoryview(self.ro[:len(self.ro)//4*4]).cast("i")
        found = [self.base+4*i for i, v in enumerate(words) if v + 4*i == first
                 and self.data_match(s, self.base+4*i, ("table", entries))]
        return one(found, "jump table")

    def literal(self, s, f, w):
        b = bytes.fromhex(w[1])
        if s in DEPENDENCIES:
            return one(self.positions(b), "unique diagnostic"), "unique .rodata"
        if s in (0x2F10D70, 0x50C7B10):
            twin = {0x2F10D70: 0x29032D0, 0x50C7B10: 0x44BA320}[s]
            x = self.peer(twin, f["offset"], "d")
            if x < 0x460000 and self.im.read(x, len(b)) == b:
                return x, "global string also used by " + hex(twin)
        if s == 0x50C7B10 and b.startswith(b"namedOutcomeTemplateInstance"):
            parent = {b"namedOutcomeTemplateInstances": 0x51314E0,
                      b"namedOutcomeTemplateInstance": 0x5131410}[b]
            return self.peer(parent, 19, "d"), "name reference in " + hex(parent)
        if s == 0x2F10D70:
            # The alternate JSON instance's field names share its sibling payloads' pool.
            lo = self.peer(0x2F10AB0, 65, "d")
            hi = self.peer(0x2F12D50, 84, "d") + 40
            suffix = {b"namedOutcomeTemplateInstance": b"setSubDeployers",
                      b"namedOutcomeTemplateInstances": b"registerAndAssociateNamedOutcomeFromTemplate"}
            hits = list(self.positions(b + suffix.get(b, b""), lo, hi))
            if len(hits) == 1:
                return hits[0], "JSON pool delimited by OutcomeSettlement and end"
        bias = f["addend"] + 4
        for parent in PEERS[s]:
            # A string reference with a positive addend points into another complete literal.
            hits = {x+bias for k, x in self.refs(parent).values()
                    if k == "d" and self.im.read(x+bias, len(b)) == b}
            if len(hits) == 1:
                value, = hits
                return value, f"literal in {parent:#x} plus {bias}"
        raise ValueError(f"missing literal {s:x} {b!r}")

    def location(self, s, off):
        if s == 0x2F10D70:
            p = self.peer(0x2F12D50, 91, "d") - 24
            line, col = 747, 42
        else:
            p = self.peer(0x46CD0C0, off, "d")
            line, col = {521: (664, 42), 725: (2032, 9)}[off]
        n, l, c = struct.unpack("<QII", self.im.read(p+8, 16))
        path = self.im.read(self.im.rel[p], n)
        require(path.endswith(b"/serde_json/src/ser.rs") and (l, c) == (line, col), "panic site")
        vendor = ROOT / "src/node-runtime/vendor/serde_json-1.0.154/src/ser.rs"
        statement = vendor.read_text().splitlines()[l-1][c-1:]
        require(statement.startswith(("unreachable!()", "self.current_indent -= 1;")), "vendor line")
        return p, f"serde_json ser.rs {l}:{c}, peer location"

    def anchored(self, x):
        r = self.checked[x]
        return x, ("separate linked " if r["raw"] else "separate qualified ") + r["id"]

    def json_call(self, sym, key):
        for name, start in JSON_NAMES.items():
            if name in sym:
                return self.anchored(start)
        require("serialize_entry" in sym, sym)
        if key == "description":
            return self.anchored(0x2EC25A0)
        if key in ("outcome", "question", "quoteToken"):
            # Both sibling payloads have an Index (u64) key. Do not substitute
            # the neighboring 396-byte str/u64 map entry with another writer.
            v = one([self.peer(0x2F10AB0, 80), self.peer(0x2F12880, 77)], "Index siblings")
            child, = [i for i in self.c.roots["json-u64"] if self.matches(i, self.peer(v, 173))]
            require(self.peer(v, 103) == 0x2ECABD0 and self.peer(v, 173) == 0x2EE1EE0
                    and self.im.frames[v]-v == 387 and self.im.frames[0x2EBF720]-0x2EBF720 == 396
                    and set(x for k, x in self.refs(v).values() if k == "c") == {0x2ECABD0, 0x2EE1EE0, 0x2EF3770},
                    "Index graph")
            return v, f"two Index siblings and compiler section {child} write_u64, independent 387-byte OID witness"
        tail = JSON_TAILS[key]
        x = one((t for t, a in self.checked.items() if a["raw"] and a["length"] == 384
                 and self.peer(t, 187) == tail), key)
        return x, f"separate linked serialize_entry tail to {tail:#x}"

    def call(self, s, i, f, sym, last):
        off = f["offset"]
        if s in (0x2914290, 0x46D3550):
            peer = {0x2914290: 0x290D270, 0x46D3550: 0x46CD0C0}[s]
            return self.peer(peer, off), f"same serializer helpers in {peer:#x}, type and key excluded"
        if s == 0x2F10D70:
            return self.json_call(sym, last)
        if s == 0x50C7B10:
            for name, start in OUTCOME_NAMES.items():
                if name in sym:
                    return self.anchored(start)
        if s == 0x44B3E20 and "write_uint" in sym:
            # Registration profile has the same compiler symbol. Check the independently
            # reconstructed width graph rather than claiming an exact helper body.
            idx = self.c.callee(i, next(w[1] for r, w in self.c.records[i]["fields"] if r["offset"] == 757))
            require(self.matches(idx, 0x4226B30), "registration profile")
            fields = self.c.records[idx]["fields"]
            require(any(r["offset"] == 489 and w == ["symbol", sym] for r, w in fields),
                    "profile uint symbol")
            x = self.peer(0x4226B30, 489)
            graph = {y for k, y in self.refs(x).values() if k == "c"}
            require(graph == {0x3D51D10, 0x3D51F40, 0x3D520D0, 0x43BD550, 0x43BD910}
                    and self.im.frames[x]-x == 626, "layout-b uint graph")
            return x, "same profile uint symbol and RE-015 width graph, independent 626-byte FallibleWriter witness"
        for fragment, x in RMP.get(s, {}).items():
            if fragment in sym:
                return self.anchored(x)
        if "do_reserve_and_handle" in sym or "finish_grow" in sym:
            x = ((0x43BD550, 0x43BD910) if s < 0x4800000 else
                 (0x5963650, 0x5963A10))["do_reserve_and_handle" in sym]
            return self.anchored(x)

        idx = self.c.callee(i, sym)
        description = "same build"
        if s == 0x46C9B70 and "serialize_newtype_struct" in sym:
            idx = one((n for n in self.c.roots["cancel-list"] if self.c.records[n]["symbol"] == sym),
                      "cancel list symbol")
            description = f"separate action build, identical full symbol in section {idx}"
        require(idx is not None, sym)
        lo, hi = (0x3500000, 0x4800000) if s < 0x4800000 else (0x4D00000, 0x5C00000)
        possible = [t for t in self.scan(idx) if lo <= t < hi]
        if len(possible) == 1:
            return possible[0], description + ", unique body and literals within code region"
        if s == 0x50C7B10 and last in ("namedOutcomeTemplateInstance", "args"):
            leaf = 0x50CBD40 if last == "namedOutcomeTemplateInstance" else 0x50CA9D0
            expected = "..TemplateInstance$GT$" if last == "namedOutcomeTemplateInstance" else "..OutcomeArgs$GT$"
            require(any(r["offset"] == 51 and expected in w[1] for r, w in self.c.records[idx]["fields"]),
                    "wrong inner payload")
            x = one((x for x in possible if self.peer(x, 51) == leaf), "inner payload")
            return x, f"matching wrapper and nested call to separately compiled {leaf:#x}"
        if s == 0x50C7B10 and last == "namedOutcomeTemplateInstances":
            nested = next(w[1] for r, w in self.c.records[idx]["fields"] if r["offset"] == 63)
            child = self.c.callee(idx, nested)
            x = one((k for k in possible if self.matches(child, self.peer(k, 63))), "nested list")
            return x, f"two-level compiler match with nested section {child}"
        # Anonymous field instances can have equal linked bytes modulo the address.
        # Pick the role hypothesis from another serializer, and record alternatives.
        example = {0x44B2AC0: (0x46B5700, 2425), 0x44B3E20: (0x46B4AC0, 2202),
                   0x5382F60: (0x53AAFB0, 2202), 0x50C7B10: (0x53B52A0, 985)}.get(s)
        require(example and last in ("name", "description") and len(possible) == 2,
                (hex(s), off, sym, [hex(x) for x in possible]))
        x = self.peer(*example)
        require(x in possible, example)
        choices = "/".join(map(hex, possible))
        return x, f"non-unique {choices}, field hypothesis from {example[0]:#x}+{example[1]}"

    def place(self, s):
        ix = self.c.roots[hex(s)][0]
        r = self.c.records[ix]
        last = ""
        predictions = []
        for f, w in r["fields"]:
            off = f["offset"]
            require(f["width"] == 4 and r["body"][off:off+4] == bytes(4), "nonzero RELA site")
            if s in TIF:
                x = self.tif()[w[0] == "strings"][TIF[s]]
                why = "ranked Tif arrays"
            elif f["kind"] == 4:
                x, why = self.call(s, ix, f, w[1], last)
            elif f["kind"] == 9:
                twin = {0x2914290: 0x290D270, 0x46D3550: 0x46CD0C0, 0x2F10D70: 0x29032D0,
                        0x44C4CB0: 0x29ABA80}[s]
                x, why = self.peer(twin, off, "d"), f"shared GOT from {twin:#x}"
                if "to_hex_raw" in w[1]:
                    require(self.im.rel[x] == 0x2EABB50, "hex import")
                    why += ", separately compiled impl-serde"
            elif w[0] == "bytes":
                x, why = self.literal(s, f, w)
                last = bytes.fromhex(w[1]).decode("ascii")
            elif w[0] == "table":
                x, why = self.table(s, w[1]), "unique complete PC32 switch table"
            elif w[0] == "data":
                x, why = self.location(s, off)
            else:
                raise ValueError((hex(s), f, w))
            require(x is not None, off)
            predictions.append((x, why))
        return predictions


def helper(plan, idx, target, nested):
    """Keep negative body comparisons even where an independent peer selects the destination."""
    end = plan.im.frames.get(target)
    row = dict(target=hex(target), target_bytes=end-target if end else None, compiler_section=idx)
    if end:
        row["target_sha256"] = digest(plan.im.read(target, end-target))
    if idx is None:
        row["comparison"] = "not in selected compiler sections"
    else:
        r = plan.c.records[idx]
        row["source_bytes"] = r["length"]
        if not end:
            row["comparison"] = "not an FDE start"
        elif end - target != r["length"]:
            row["comparison"] = "size"
        elif not plan.matches(idx, target):
            row["comparison"] = "code or literal"
        else:
            row["comparison"] = "body and explicit data"
            if nested is not None:
                key = f"{idx}@{target:#x}"
                if key not in nested:
                    calls = []
                    for f, w in r["fields"]:
                        if f["kind"] != 4 or w[0] != "symbol":
                            continue
                        x = plan.peer(target, f["offset"])
                        calls.append(dict(offset=f["offset"], **helper(plan, plan.c.callee(idx, w[1]), x, None)))
                    nested[key] = calls
                row["nested"] = key
    return row


def controls(plan):
    negative, = plan.c.roots["single"]
    require(plan.c.records[negative]["length"] == 47 and all(not plan.matches(negative, s) for s in TIF),
            "one Debug use must reject both 47-byte FDEs")
    tif = plan.tif()
    table = list(plan.c.records[plan.c.roots["0x25eacf0"][0]]["fields"][1][1][1])
    table[0], table[1] = table[1], table[0]
    require(not any(plan.data_match(0, x, ("strings", table)) for x in tif[1]), "swapped Tif pointers")
    for s, parent in ((0x2914290, 0x290D270), (0x46D3550, 0x46CD0C0)):
        r = plan.c.records[plan.c.roots[hex(s)][0]]
        wrong = [f["offset"] for f, w in r["fields"] if w[0] == "bytes"
                 and not plan.data_match(parent, plan.peer(parent, f["offset"], "d"), w)]
        require(wrong == ([11, 93] if s == 0x2914290 else [20, 104]), "misleading donor")
    for s in (0x14651B0, 0x5C3EDF0):
        src = plan.c.records[plan.c.roots[hex(s)][0]]
        require(not plan.matches(plan.c.roots[hex(s)][0], 0x292C970 if s == 0x14651B0 else
                                 int(scope()[s]["twin"], 16)), src["symbol"])
    cancel, = plan.c.roots["0x46c9b70"]
    symbol = next(w[1] for f, w in plan.c.records[cancel]["fields"] if f["offset"] == 136)
    original = plan.c.callee(cancel, symbol)
    alternative = plan.c.callee(plan.c.roots["0x50c7b10"][0], symbol)
    require(plan.c.records[original]["length"] == 931 and not plan.matches(original, 0x419BF60)
            and plan.matches(alternative, 0x419BF60), "cancel collection")
    require(any("CancelByCloid$GT$9serialize" in w[1] and plan.matches(plan.c.callee(alternative, w[1]), 0x46C9F70)
                for f, w in plan.c.records[alternative]["fields"] if f["offset"] == 241), "cancel element")
    ip, = plan.c.roots["0x5a2fe40"]
    callee = plan.c.callee(ip, next(w[1] for f, w in plan.c.records[ip]["fields"] if f["offset"] == 82))
    old_ip = plan.peer(int(scope()[0x5A2FE40]["twin"], 16), 82)
    require(plan.matches(callee, 0x50A2C50) and not plan.matches(callee, old_ip), "IPv4 helper")
    return {"single_debug_use": negative, "tif_arrays": [[hex(x) for x in seq] for seq in tif],
            "cancel_list_sections": [original, alternative], "ipv4_original": hex(old_ip),
            "ipv4_actual": "0x50a2c50"}


def evaluate():
    from byte_progress import compare
    rows, corpus = scope(), Corpus()
    im = Image()
    checked = anchors(im)
    plan = Plan(im, corpus, checked)
    # Complete every predeclared selection before reading any measured body.
    projected = {s: plan.place(s) for s in LABELS if s not in TAGS}
    proof = audit_roles(im)
    pin = decoded("pin3.json")
    require(len(pin["active"]) == len(LABELS) and pin["live"] == len(rows)-len(pin["retired"])+len(pin["added"]),
            "pin3 population")
    for key, (ident, target_sha, source_sha) in pin["active"].items():
        old = rows[int(key, 16)]
        require([ident, target_sha, source_sha] == [old["id"], old["target_sha256"], old["prior_sha256"]],
                "active origin changed " + key)
    records, nested = [], {}
    for s, label in sorted(LABELS.items()):
        ids = corpus.roots[hex(s)]
        chosen = corpus.records[ids[0]]
        subject = im.read(s, im.frames[s]-s)
        require(digest(subject) == rows[s]["target_sha256"] and len(subject) == chosen["length"], label)
        fields = [f for f, _ in chosen["fields"]]
        result = compare(chosen["body"], subject, fields)
        require(result["relocation_qualified"] and not result["raw_equal"], label)
        require(not same_code(chosen["body"][:-1], subject, fields), "size control")
        bad = bytearray(chosen["body"])
        bad[0] ^= 1
        require(not compare(bytes(bad), subject, fields)["relocation_qualified"], "fixed-bit control")
        _, decoded_refs, complete = im.refs(s)
        actual = {o: (k, dest) for o, k, dest, _ in decoded_refs}
        require(complete and sorted(actual) == [f["offset"] for f in fields], "operand census")
        references = []
        selections = projected.get(s, [(None, "observed only, additional role evidence")]*len(fields))
        for n, ((x, reason), (f, w)) in enumerate(zip(selections, chosen["fields"], strict=True)):
            off = f["offset"]
            kind, y = actual[off]
            require((x is None or x == y) and (kind == "c") == (f["kind"] == 4), f"{s:#x}+{off} {x} {y:#x}")
            ref = dict(offset=off, prediction=hex(x) if x is not None else None, observed=hex(y), selection=reason)
            if f["kind"] in (4, 9):
                dest = im.rel.get(y) if f["kind"] == 9 else y
                if isinstance(dest, int):
                    same_build = corpus.callee(ids[0], w[1])
                    ref["direct"] = helper(plan, same_build, dest, nested)
                    if dest in checked:
                        ref["anchor"] = hex(dest)
                    if len(ids) > 1:
                        alt = corpus.records[ids[1]]["fields"][n][1]
                        ref["other_instance"] = helper(plan, corpus.callee(ids[1], alt[1]), dest, nested)
                else:
                    ref["dynamic"] = dest
            else:
                value = plan.data_match(s, y, w)
                require(value is not False, "literal or table")
                ref["data"] = w[0] if value is True else ("location open" if x is None else "peer source location")
            references.append(ref)
        for idx in ids:
            require(plan.matches(idx, s), f"compiler section {idx}")
        record = dict(start=s, end=im.frames[s], label=label, compiler_sections=ids,
                      target_body_sha256=digest(subject), source_offset=chosen["offset"],
                      source_body_sha256=chosen["sha256"],
                      prior_id=rows[s]["id"], prior_raw=int(rows[s]["prior_raw"]),
                      comparison=result, relocations=fields, references=references)
        records.append(record)
        print(hex(s), f'{result["raw_equal_bytes"]}/{len(subject)} raw, '
              f'{result["non_relocation_bytes"]} fixed, {len(references)} object relocations')
    return dict(target_sha256=SHA, records=records, nested=nested, roles=proof,
                anchors={hex(k): v for k, v in checked.items()}, controls=controls(plan))


def candidates(result, prior):
    """Only the unlinked object bytes and their complete relocation lists."""
    corpus = Corpus()
    out = []
    for i, row in enumerate(result["records"]):
        s = row["start"]
        src = corpus.records[row["compiler_sections"][0]]
        folder = str(HERE.relative_to(ROOT))
        ev = folder + "/comparison.json"
        origin = "archived" if src["build"].startswith("RE-") else "fresh"
        w = dict(id=f"node115-i3912-ledger-{s:x}", target="node115", start=s, end=row["end"],
                 component="foundation" if s in DEPENDENCIES else TAGS.get(s, ("action-wire",))[0],
                 label=f'{row["label"]} ({s:#x})',
                 source=dict(path=folder+"/unlinked.bin", encoding="binary", offset=src["offset"],
                             length=src["length"], body_sha256=src["sha256"]),
                 source_kind=origin + " Rust object section before placement, complete compiler RELA fields",
                 target_body_sha256=row["target_body_sha256"],
                 boundary_basis="Complete .eh_frame .text FDE, fully decoded and matched to a Rust object section",
                 evidence=ev, relocations=dict(path=ev, pointer=["records", i, "relocations"]),
                 prior_candidate=prior[s])
        if s in DEPENDENCIES:
            w["dependency"] = "vendored-crates"
        out.append(w)
    return dict(schema_version=1, windows=out)


def report(result):
    rs = result["records"]
    for group, items in (("all", rs), ("priorities", [r for r in rs if r["start"] in PRIORITY]),
                         ("dependencies", [r for r in rs if r["start"] in DEPENDENCIES])):
        stats = collections.Counter()
        for r in items:
            for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes"):
                stats[k] += r["comparison"][k]
            stats["prior_raw"] += r["prior_raw"]
            stats["fields"] += len(r["references"])
        print(group, len(items), dict(stats))
    compiled = [r for r in rs if r["start"] in PRIORITY and r["start"] != 0x2F10D70]
    direct = [a["direct"] for r in compiled for a, f in zip(r["references"], r["relocations"])
              if f["kind"] == 4]
    print("fresh priority direct PLT32", dict(collections.Counter(v["comparison"] for v in direct)))
    children = [entry for edges in result["nested"].values() for entry in edges]
    print("nested PLT32 by compiler section and target", dict(collections.Counter(v["comparison"] for v in children)))
    print("non-unique field selections", sum(a["selection"].startswith("non-unique") for r in rs for a in r["references"]))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--write", action="store_true")
    p.add_argument("--candidate", type=Path)
    p.add_argument("--prior-snapshot", type=Path, help="pin3 exact-copy prior records on an older checkout")
    options = p.parse_args()
    result = evaluate()
    report(result)
    filename = HERE / "comparison.json"
    data = json.dumps(result, separators=(",", ":"), sort_keys=True) + "\n"
    if options.write:
        filename.write_text(data)
    require(filename.read_text() == data, "comparison drift")
    print(digest(data.encode()), filename.name)
    if options.candidate:
        pin = decoded("pin3.json")
        if options.prior_snapshot:
            saved = json.loads(options.prior_snapshot.read_bytes())
            require(saved["revision"] == pin["revision"], "snapshot revision")
            prior = {int(s, 16): w for s, w in saved["prior"].items()}
        else:
            # The registered replacements retain the full original copy.
            # Check the same pin whether reading before or after integration.
            sys.path.insert(0, str(ROOT / "tests"))
            from replaced_rows import ReplacedRows
            replaced = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_bytes()))
            prior = {}
            for name in ("exact-copies-differing-callees.json", "aw-3912-node115.json"):
                path = ROOT / "research/byte-windows" / name
                if not path.exists():
                    continue
                for window in json.loads(path.read_bytes())["windows"]:
                    s = window["start"]
                    if s not in LABELS:
                        continue
                    old = window
                    while old and [old["id"], old["target_body_sha256"], old["source"]["body_sha256"]] != pin["active"][hex(s)]:
                        replaced.compare(old)  # a later body must equal #115 outside its relocation fields
                        old = old.get("prior_candidate")
                    require(old and s not in prior and all(old[k] == window[k] for k in
                            ("start", "end", "target", "target_body_sha256")), f"copy history at {s:#x}")
                    prior[s] = old
            require(prior.keys() == LABELS.keys(), "prior copy set")
        for s in LABELS:
            w = prior[s]
            require([w["id"], w["target_body_sha256"], w["source"]["body_sha256"]] == pin["active"][hex(s)],
                    f"prior at {s:#x} no longer matches pin")
        registry = candidates(result, prior)
        options.candidate.write_text(json.dumps(registry, indent=2, sort_keys=True) + "\n")
        print(digest(options.candidate.read_bytes()), options.candidate.name)


if __name__ == "__main__":
    main()

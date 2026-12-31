#!/usr/bin/env python3
"""Which enum type of node #115 owns each of the four name lists that 35 unit-enum decoders read?

verify.py            recompute records.json from the target and compare
verify.py --write    write records.json

The decoders name no type. The type comes from a second copy of the same derived code: serde also compiles each
struct reader for a sequence of bytes, and there an enum element fails with a message that says "enum T".
  1. text "enum T" -> its `expecting` function -> vtable -> `visit_u8` of T -> the struct reader that calls it (holder struct S)
  2. name-list decoder -> its callers -> the reader of the same struct S
S has exactly one enum element in step 1, so the list read in step 2 is the list of T. The target is read as data, never executed.
"""
import argparse
import collections
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
BASE = ROOT / "research/work-items/RE-015-node115-chain-awsname-decoders"
spec = importlib.util.spec_from_file_location("re001_unit_enum_base", BASE / "verify.py")
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
M = D.M

TYPES = ("ProposalCategory", "BoleOperation", "SignatureTrackerName", "DexDisabledState")
LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
HOLDER = re.compile(r"struct (?:variant )?([\w:]+) with \d+ elements?")
SMALL = 64  # an `expecting` function is one write_str call


class Code:
    """Functions, the texts and vtables they load, and their callers."""

    def __init__(self, t):
        self.t, self.memo = t, {}
        text = t.text
        data = t.data[text["offset"]:text["offset"] + text["size"]]
        self.lea = collections.defaultdict(list)
        for m in LEA.finditer(data):
            at = text["address"] + m.start()
            if m.start() + 7 <= len(data):
                self.lea[at + 7 + struct.unpack_from("<i", data, m.start() + 3)[0]].append(at)
        self.slots = collections.defaultdict(list)
        for at, to in t.relative.items():
            self.slots[to].append(at)
        self.starts = sorted(t.fdes)

    def owner(self, at):
        a = self.starts[D.bisect.bisect_right(self.starts, at) - 1]
        return a if at < self.t.fdes[a] else None

    def loads(self, start):
        """[(instruction, address)] of every lea reg, [rip + x] of one function, and its instructions."""
        if start not in self.memo:
            code = list(M.DISASM.disasm(self.t.read(start, self.t.fdes[start] - start), start))
            out = []
            for i in code:
                m = re.fullmatch(r"\w+, \[rip ([+-]) (0x[0-9a-f]+|\d+)\]", i.op_str) if i.mnemonic == "lea" else None
                if m:
                    out.append((i.address, i.address + i.size + int(m[1] + str(int(m[2], 0)))))
            self.memo[start] = out, code
        return self.memo[start]

    def loaders(self, address):
        """Functions that really load the address (the byte scan is checked against the disassembly)."""
        found = {self.owner(a) for a in self.lea.get(address, ())} - {None}
        return sorted(f for f in found if any(to == address for _, to in self.loads(f)[0]))

    def expecting(self, start):
        """Text of an `expecting` function: one string and its length in edx."""
        if self.t.fdes.get(start, start) - start > SMALL:
            return None
        loads, code = self.loads(start)
        size = [int(i.op_str.split(", ")[1], 0) for i in code if i.mnemonic == "mov" and re.fullmatch(r"edx, (0x[0-9a-f]+|\d+)", i.op_str)]
        if len(loads) != 1 or len(size) != 1:
            return None
        s = self.t.read(loads[0][1], size[0])
        return s.decode() if s and s.isascii() and s.decode().isprintable() else None

    def expected(self, start):
        """{vtable: text} for every serde `Expected` vtable (fmt in slot 3) that a function loads."""
        out = {}
        for _, to in self.loads(start)[0]:
            f = self.t.relative.get(to + 24)
            if f in self.t.fdes and (s := self.expecting(f)):
                out[to] = s
        return out

    def holders(self, start):
        """Texts "struct S with N elements" of the length errors in a function (relocated {pointer, length} cells)."""
        out = set()
        for _, to in self.loads(start)[0]:
            p, n = self.t.relative.get(to), self.t.read(to + 8, 8)
            n = struct.unpack("<Q", n)[0] if n and p else 0
            s = self.t.read(p, n) if 0 < n < 200 else None
            if s and s.isascii() and HOLDER.fullmatch(s.decode()):
                out.add(s.decode())
        return out

    def climb(self, targets, depth=3):
        """{target: {(functions between, holder function, holder text)}}: callers up to the first one that names a struct."""
        out, front = collections.defaultdict(set), {(a, (a,)) for a in targets}
        for _ in range(depth):
            up, new = D.callers(self.t, {p[-1] for _, p in front}), set()
            for a, p in front:
                for c in up.get(p[-1], ()):
                    held = self.holders(c)
                    out[a] |= {(p[1:], c, h) for h in held}
                    if not held and c not in p:
                        new.add((a, p + (c,)))
            front = new
        assert not front, front
        return out


def text_ties(c, kind):
    """Step 1 for one type: its byte-sequence readers and the expected texts of all their elements."""
    t, want, rows = c.t, ("enum " + kind).encode(), []
    ro = next(s for s in t.secs if s["name"] == ".rodata")
    data, base = t.data[ro["offset"]:ro["offset"] + ro["size"]], ro["address"]
    places = [base + m.start() for m in re.finditer(re.escape(want), data)]
    fns = [f for p in places for f in c.loaders(p) if c.expecting(f) == want.decode()]
    for f in fns:
        for slot in c.slots[f]:
            table = slot - 24
            for v in c.loaders(table):
                for via, reader, holder in sorted(c.climb([v])[v]):
                    texts = {}
                    for a in (reader, *D.calls(t, reader)):  # an enum rejects every byte, so an inlined one would load its text here too
                        for b in (a, *(D.calls(t, a) if t.fdes[a] - a < 200 and a != reader else ())):
                            texts.update({hex(b): s for s in c.expected(b).values()})
                    enums = sorted({s for s in texts.values() if s.startswith("enum ")})
                    assert enums == [want.decode()], (kind, hex(reader), enums)
                    rows.append(dict(expecting=hex(f), vtable=hex(table), visit_u8=hex(v), through=[hex(x) for x in via], reader=hex(reader),
                                     holder=holder, elements=dict(sorted(texts.items(), key=lambda kv: int(kv[0], 16)))))
    assert rows, kind
    return rows


def visitors(t, names, start):
    """Functions below a decoder that load its name list."""
    _, seen = D.names_below(t, names, start)
    return sorted(a for a in seen if names.used(a))


def compute(t, copies):
    c, names = Code(t), D.Names(t)
    ties = {k: text_ties(c, k) for k in TYPES}
    held = collections.defaultdict(set)  # holder struct -> enum types of its byte reader
    for k, rows in ties.items():
        for r in rows:
            held[r["holder"]].add(k)
    assert all(len(v) == 1 for v in held.values()), held
    up = c.climb([int(x["start"], 16) for x in copies])
    lists, rows = collections.defaultdict(set), []
    for x in copies:
        a = int(x["start"], 16)
        assert len(x["variants"]) == 1, x["start"]
        readers = sorted(up[a], key=lambda r: (r[1], r[2], r[0]))
        assert readers, x["start"]
        kinds = {k for _, _, h in readers for k in held.get(h, ())}
        assert len(kinds) <= 1, (x["start"], kinds)
        lists[tuple(x["variants"][0])] |= kinds
        rows.append(dict(start=x["start"], end=x["end"], bytes=x["bytes"], names=x["variants"][0], type=None,
                         basis="holder struct" if kinds else "shared name visitor", field_visitors=[hex(v) for v in visitors(t, names, a)],
                         target_body_sha256=x["target_body_sha256"],
                         readers=[dict(through=[hex(v) for v in via], reader=hex(r), holder=h) for via, r, h in readers]))
    assert all(len(v) == 1 for v in lists.values()) and len({next(iter(v)) for v in lists.values()}) == len(lists), lists
    direct = collections.defaultdict(list)  # name visitor -> decoders tied by their struct that call it
    for r in rows:
        for v in r["field_visitors"] if r["basis"] == "holder struct" else ():
            direct[v].append(r["start"])
    for r in rows:
        r["type"] = next(iter(lists[tuple(r["names"])]))
        if r["basis"] != "holder struct":  # the same derived name visitor as a decoder that is tied by its struct
            r["shared"] = {v: direct[v] for v in r["field_visitors"] if v in direct}
            assert r["shared"], r["start"]
    # no reader of a holder struct reaches a second list
    seen = collections.defaultdict(set)
    for r in rows:
        for q in r["readers"]:
            seen[q["reader"]].add(tuple(r["names"]))
    assert all(len(v) == 1 for v in seen.values())
    return ties, rows


EXPECTED_OFFLINE_LOG_EXACT = ['ProposalCategory 0x24205b0 0x241c860 -> 0x18344d0 struct Proposal with 7 elements | enum ProposalCategory; tuple struct VoteWeight; tuple struct User; a string; tuple struct Time; a map or a sequence of tuples', 'ProposalCategory 0x3c4d830 0x3c319f0 -> 0x2fba770 struct Proposal with 7 elements | a map or a sequence of tuples; a string; enum ProposalCategory; tuple struct VoteWeight; tuple struct Time; tuple struct User', 'ProposalCategory 0x4d9c840 0x4e16b80 -> 0x480c840 struct Proposal with 7 elements | tuple struct VoteWeight; enum ProposalCategory; tuple struct Time; tuple struct User; a string; a map or a sequence of tuples', 'BoleOperation 0x26a1c90 0x269ba70 -> 0x180c860 struct BoleAction with 3 elements | tuple struct Unvalidated; option; enum BoleOperation', 'BoleOperation 0x3d52900 0x3d4f2c0 -> 0x2f91610 struct BoleAction with 3 elements | option; enum BoleOperation; tuple struct Unvalidated', 'BoleOperation 0x57d1ab0 0x57cc760 -> 0x47e4010 struct BoleAction with 3 elements | tuple struct Unvalidated; enum BoleOperation; option', 'SignatureTrackerName 0x292d570 0x28dc9e0 -> 0x1870f80 struct variant VoteGlobalAction::SetHardPolicy with 3 elements | tuple struct Unvalidated; enum SignatureTrackerName', 'SignatureTrackerName 0x46de310 0x46aef60 -> 0x2ff9330 struct variant VoteGlobalAction::SetHardPolicy with 3 elements | tuple struct Unvalidated; enum SignatureTrackerName', 'SignatureTrackerName 0x53d6950 0x53a6cf0 -> 0x48458e0 struct variant VoteGlobalAction::SetHardPolicy with 3 elements | tuple struct Unvalidated; enum SignatureTrackerName', 'DexDisabledState 0x2c7ceb0 0x2bc4770 -> 0x17fcbe0 struct Hip3State with 5 elements | a boolean; tuple struct Time; enum DexDisabledState', 'DexDisabledState 0x44dc090 0x44a0e30 -> 0x2f80f30 struct Hip3State with 5 elements | a boolean; tuple struct Time; enum DexDisabledState', 'DexDisabledState 0x5616a10 0x549f1c0 -> 0x47d3dc0 struct Hip3State with 5 elements | tuple struct Time; enum DexDisabledState; a boolean', "ProposalCategory 10 decoders, 5804 bytes: accelerated/constitutional/ecosystem/electoral {'shared name visitor': 5, 'holder struct': 5}", "BoleOperation 10 decoders, 5804 bytes: borrow/supply/repay/withdraw {'holder struct': 10}", "SignatureTrackerName 10 decoders, 5804 bytes: d/v/l/a {'holder struct': 10}", "DexDisabledState 5 decoders, 3089 bytes: Na/UserDisabled/ValidatorDisabled/m {'holder struct': 5}"]

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    base = json.loads((BASE / "records.json").read_text())
    copies = [d for d in base["decoders"] if not d["type"]]
    t = M.Target()
    for x in copies:
        assert t.fdes[int(x["start"], 16)] == int(x["end"], 16)
        assert hashlib.sha256(t.read(int(x["start"], 16), x["bytes"])).hexdigest() == x["target_body_sha256"]
    ties, rows = compute(t, copies)
    doc = dict(schema_version=1, target=M.TARGET, target_sha256=M.TARGET_SHA256, ties=ties, decoders=rows)
    text, path = json.dumps(doc, indent=1) + "\n", HERE / "records.json"
    if args.write:
        path.write_text(text)
    elif path.read_text() != text:
        sys.exit("records.json differs from the recomputed one")
    for k, v in ties.items():
        for r in v:
            print(k, r["expecting"], r["visit_u8"], "->", r["reader"], r["holder"], "|", "; ".join(r["elements"].values()))
    for k in TYPES:
        mine = [r for r in rows if r["type"] == k]
        n = collections.Counter(r["basis"] for r in mine)
        print(k, len(mine), "decoders,", sum(r["bytes"] for r in mine), "bytes:", "/".join(mine[0]["names"]), dict(n))


if __name__ == "__main__":
    main()

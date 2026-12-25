"""Static input available during the two independent forecasts."""
from bisect import bisect_right
from collections import defaultdict
import json
import re
import struct

import capstone as cs

from capture import GROUP, HERE, TARGET, require, scope, sha, u


def one(values, label):
    values = list(values)
    require(len(values) == 1, f"{label}: {len(values)} candidates")
    return values[0]


def image(fill):
    require(fill in (0, 0xcc), "unapproved fill")
    e = u.load_target()
    require(u.SHA256 == TARGET, "Linux #115")
    data = bytearray(e.data)
    for a, (n, _, _) in scope().items():
        require(e.fdes[a]["end"] == a+n, "holdout extent")
        k = e._offset(".text", a)
        data[k:k+n] = bytes([fill])*n
    e.data = bytes(data)
    return e


class Outside:
    def __init__(self, fill):
        self.roots = scope()
        self.e = image(fill)
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.reads = {}
        self.rela, self.moved = {}, set()
        for slot, kind, val in struct.iter_unpack("<QQq", self.section(".rela.dyn")):
            self.moved.add(slot)
            if kind == 8:
                require(slot not in self.rela, "duplicate slot")
                self.rela[slot] = val
        self.desc = {}
        for p in sorted(v-24 for v in self.rela if v+8 in self.rela):
            if self.rela[p+24] not in self.e.fdes or self.rela[p+32] not in self.e.fdes:
                continue
            try:
                k = self.e._offset(".data.rel.ro", p)
                self.e._offset(".data.rel.ro", p+39)
            except ValueError:
                continue
            x, n, z, y, w = struct.unpack_from("<5Q", self.e.data, k)
            if x or y or w or z not in (1, 2, 4, 8, 16) or n >= 65536 or n % z:
                continue
            drop, v, c = self.rela.get(p), self.rela[p+24], self.rela[p+32]
            if (p in self.moved and drop not in self.e.fdes) or {p+8, p+16} & self.moved:
                continue
            if c != v and drop not in (c, v):
                self.desc[p] = (n, z, drop, v, c)
        self.groups = self.helpers()
        self.refs, self.calls = self.references()
        self.parents = {a: [p for p, t in self.desc.items() if t[3] == a] for a in self.roots}
        capture = (HERE / "sections.json").read_bytes()
        require(sha(capture) == "828199f914ce55232c5859ba106d3283a2f037e8e2299002f2e2cf60c00439c3",
                "visitor compiler records")
        models = json.loads(capture)["models"]
        self.models = {a: models[str(r[1])] for a, r in self.roots.items()}
        for a, row in self.models.items():
            require(self.parents[a] and all(self.desc[p][:2] == (row["size"], row["align"])
                                           for p in self.parents[a]), "receiver layout")
            require(len(bytes.fromhex(row["body"])) == self.roots[a][0], "model span")
        self.cache = {}

    def section(self, name):
        sec = self.e.secs[name]
        return self.e.data[sec["offset"]:sec["offset"]+sec["size"]]

    def code(self, a):
        end = self.e.fdes[a]["end"]
        require(all(a >= x+n or end <= x for x, (n, _, _) in self.roots.items()), "withheld body")
        data = self.e.body(a, end-a)
        self.reads[hex(a)] = sha(data)
        return data

    def helpers(self):
        # Discard all matched addresses. Only the independent group object
        # layouts are used, and no held visitor is inspected for a call.
        patterns = defaultdict(list)
        raw = json.loads((GROUP / "records.json").read_bytes())
        require(raw["target_sha256"] == TARGET, "helper target")
        for row in raw["models"]:
            body = bytes.fromhex(row["body"])
            rel = [(f["offset"], 4) for f in row["fields"]]
            patterns[len(body)].append((row, body, rel))
        result = {}
        for a, record in sorted(self.e.fdes.items()):
            n = record["end"] - a
            if a in self.roots or n not in patterns:
                continue
            data = self.code(a)
            for row, body, mask in patterns[n]:
                if not u.same_code(body, mask, data):
                    continue
                require(a not in result and bytes.fromhex("48837f10") + bytes([row["count"]]) in data[:64],
                        "helper count or duplicate")
                result[a] = dict(children=row["count"], payload=row["payload"], sha256=sha(data))
        require(len(result) == 22, "group family")
        return result

    def references(self):
        # Use every REX.W RIP-relative LEA, not just matched visitors. For
        # orphan status a false positive conservatively removes an option.
        text = self.section(".text")
        base = self.e.secs[".text"]["address"]
        boundary = sorted(self.e.fdes)
        refs, calls = defaultdict(list), defaultdict(list)
        for regex, universe, out in [
                (br"[\x48\x49\x4c\x4d]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", self.desc, refs),
                (br"\xe8", self.groups, calls)]:
            for hit in re.finditer(regex, text):
                j = hit.end()
                if j+4 > len(text):
                    continue
                pc = base + hit.start()
                dest = base + j + 4 + struct.unpack_from("<i", text, j)[0]
                if dest not in universe:
                    continue
                k = bisect_right(boundary, pc) - 1
                if k < 0 or self.e.fdes[boundary[k]]["end"] < base+j+4:
                    continue
                a = boundary[k]
                require(a not in self.roots, "holdout reference")
                out[dest].append((a, pc-a))
        return dict(refs), dict(calls)

    def near(self, a):
        if not a:
            return ()
        if a not in self.cache:
            data = self.code(a)
            seq = list(self.md.disasm(data, a))
            require(seq and seq[-1].address+seq[-1].size == a+len(data), "drop extent")
            self.cache[a] = tuple(i.operands[0].imm for i in seq
                                  if i.mnemonic in ("call", "jmp") and i.operands[0].type == cs.CS_OP_IMM
                                  and not a <= i.operands[0].imm < a+len(data)
                                  and i.operands[0].imm not in (0x63f0a50, 0x635de30, 0x1680cab, 0x1681da0))
        return self.cache[a]

    def widths(self, a):
        return [tuple(f["vtable"][1:]) for f in self.models[a]["fields"] if f["kind"] == 2]

    def possible(self, a, pos, unused=False):
        shape = self.widths(a)[pos]
        return [p for p, r in self.desc.items() if shape == r[:2] and (not unused or p not in self.refs)]

    def consecutive(self, a):
        widths = self.widths(a)
        return [p for p in self.desc if all(self.desc.get(p+40*i, ())[:2] == width
                                          for i, width in enumerate(widths))]

    def group(self, a):
        # FDEs for a count family occur in tight runs. Locate the run from
        # disjoint callers and count independently using the rebuilt layout.
        seed = 0x153e250 if a < 0x2000000 else 0x2457110 if a < 0x3000000 else 0x35c40d0
        origin = one((p for p, users in self.calls.items() if any(k == seed for k, _ in users)),
                     "external group call")
        require(any(i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM and
                    i.operands[0].imm == origin for i in self.md.disasm(self.code(seed), seed)),
                "group witness decode")
        population = sorted(self.groups)
        run = {origin}
        for _ in population:
            run.update(p for p in population if any(abs(p-x) <= 0x700 for x in run))
        n = self.models[a]["count"]
        value = one((p for p in run if self.groups[p]["children"] == n), "helper arity")
        return value, dict(seed=hex(seed), exterior_edge=hex(origin), siblings=list(map(hex, sorted(run))),
                           count=n, support={hex(p): len(self.calls.get(p, ())) for p in sorted(run)})

    def snapshot(self):
        return dict(descriptors=len(self.desc), referenced=len(self.refs),
                    calls=sum(map(len, self.calls.values())), helpers=self.groups,
                    read_fdes=len(self.reads), checks=self.reads)

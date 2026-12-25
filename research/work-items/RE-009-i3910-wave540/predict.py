"""Predict placements from unrelated text, compiler objects and data.

Input is a redacted Image. There is no historical linked candidate input.
"""
from collections import defaultdict
from struct import pack_into, unpack_from, iter_unpack
import json

import capstone as cs

from inputs import ROOT, HERE, NODE, sha, check

ARC, FRONT, MAKE = 0x38fe850, 0x14cbd30, 0x1696070
TX, MAP, ITEM, VEC = 0x23097b0, 0x26ad4f0, 0x26b1f80, 0x26b5ba0
TX2, ITEM2, OPT, OBJ, CLEAN = 0x3d8e650, 0x3d916f0, 0x3d93e60, 0x3f46c90, 0x4230e90
BASE = "research/work-items/RE-009-i3910-"


def one(seq, label):
    choices = set(seq)
    check(len(choices) == 1, "nonunique " + label)
    return choices.pop()


def frame(t, a):
    return {k: v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v
            for k, v in t.frame(a).items() if k in ("range", "personality", "cie", "cfa", "lsda", "types")}


def references(code, address):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    refs, size = {}, 0
    for ins in md.disasm(code, address):
        size += ins.size
        for op in ins.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                k, dest, mode = ins.disp_offset, ins.address+ins.size+op.mem.disp, "rip"
            elif op.type == cs.CS_OP_IMM and (ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP)):
                if address <= op.imm < address+len(code):
                    continue
                k, dest, mode = ins.imm_offset, op.imm, "direct"
            else:
                continue
            at = ins.address-address+k
            check(at not in refs, "duplicate field")
            refs[at] = dict(address=hex(ins.address), ins=ins.bytes.hex(), op=ins.mnemonic,
                            mode=mode, target=hex(dest), offset=at)
    check(size == len(code), "linear disassembly")
    return refs


def erased(code, offsets):
    out = bytearray(code)
    for k in offsets:
        check(0 <= k <= len(code)-4, "erase bounds")
        out[k:k+4] = bytes(4)
    return bytes(out)


def place(a, body, assignment):
    out = bytearray(body)
    for f in assignment:
        k = f["offset"]
        delta = int(f["destination"], 16) + f["addend"] - (a+k)
        check(delta == f["displacement"] and out[k:k+4] == bytes(4), "bad displacement")
        pack_into("<i", out, k, delta)
    return bytes(out)


class Search:
    def __init__(self, image, compiled):
        self.t, self.c = image, compiled
        self.choices = defaultdict(dict)
        self.notes = dict(target=NODE, code={}, evidence={}, files={})
        self.refs_cache = {}
        self.sizes = defaultdict(list)
        for a, r in sorted(image.fdes.items()):
            self.sizes[r["end"]-a].append(a)
        self.rel = {a: v for a, k, v in iter_unpack("<QQq", self.section(".rela.dyn")[1]) if k == 8}
        self.ro, self.literals = self.section(".rodata")
        self.dr, self.data = self.section(".data.rel.ro")
        self.row = self.read("row-link/objects.json")
        self.archive = self.read("maps36/compiler.json")["archive"]
        self.units = json.loads((HERE/"objects.json").read_bytes())["sections"]
        self.peers = {}
        self.frame_proof = {}

    def read(self, item):
        path = BASE+item
        data = (ROOT/path).read_bytes()
        self.notes["files"][path] = sha(data)
        return json.loads(data)

    def section(self, name):
        s = self.t.secs[name]
        return s["address"], self.t.data[s["offset"]:s["offset"]+s["size"]]

    def n(self, a):
        if a in self.c:
            return self.c[a]["length"]
        return self.t.fdes[a]["end"]-a if a in self.t.fdes else 0

    def body(self, a):
        check(a not in self.c and a in self.t.fdes, "outside bodies only")
        return self.t.body(a, self.n(a))

    def refs(self, a):
        if a not in self.refs_cache:
            self.refs_cache[a] = references(self.body(a), a)
        return self.refs_cache[a]

    def dest(self, a, k, mode="direct"):
        ref = self.refs(a).get(k)
        check(ref and ref["mode"] == mode, f"missing {mode} {a:#x}+{k}")
        d = int(ref["target"], 16)
        check(a+k+4+unpack_from("<i", self.body(a), k)[0] == d, "end-relative operand")
        return d

    def normalized(self, a):
        return erased(self.body(a), self.refs(a))

    def matches(self, raw, offsets):
        return [p for p in self.sizes[len(raw)] if erased(self.body(p), offsets) == raw]

    def bind(self, a, k, dest, why, alternatives=()):
        check(a in self.c and k not in self.choices[a], "duplicate prediction")
        self.choices[a][k] = (dest, why, set(alternatives))

    def family(self, exemplar):
        return [a for a in self.c if self.c[a] == self.c[exemplar]]

    def family_all(self, a):
        return self.peers[a] + self.family(a)

    def unwind_plt(self):
        syms, strings = self.section(".dynsym")[1], self.section(".dynstr")[1]

        def symbol(info):
            p, = unpack_from("<I", syms, 24*(info >> 32))
            return strings[p:strings.index(0, p)]

        rows = iter_unpack("<QQq", self.section(".rela.plt")[1])
        j, slot = one(((j, q) for j, (q, info, _) in enumerate(rows)
                       if info & 0xffffffff == 7 and symbol(info) == b"_Unwind_Resume"), "resume import")
        plt, data = self.section(".plt")
        k = 16*(j+1)
        check(data[k:k+2] == b"\xff\x25" and plt+k+6+unpack_from("<i", data, k+2)[0] == slot, "PLT stub")
        self.notes["evidence"]["resume"] = dict(slot=hex(slot), address=hex(plt+k))
        return plt+k

    def common(self):
        resume = self.unwind_plt()
        got = {}
        for a, row in self.c.items():
            raw = bytes.fromhex(row["raw"])
            ks = [k for k, _, _ in row["fields"]]
            peers = self.matches(raw, ks)
            check(len(peers) >= 2, "disjoint family")
            f = frame(self.t, peers[0])
            self.peers[a] = peers
            self.frame_proof[a] = f
            for p in peers:
                check(f == frame(self.t, p) and list(self.refs(p)) == ks, "peer unwind and fields")
            for k, kind, _ in row["fields"]:
                values = {self.dest(p, k, "direct" if kind == 4 else "rip") for p in peers}
                if kind == 9:
                    slot = one(values, "GOT consensus")
                    q = self.rel[slot]
                    check(self.n(q) and sum(v == q for v in self.rel.values()) == 1, "unique RELATIVE slot")
                    got[hex(slot)] = dict(destination=hex(q), length=self.n(q), body_sha256=sha(self.body(q)))
                    self.bind(a, k, slot, "peer GOT consensus with unique RELATIVE")
                elif kind == 4 and values == {resume}:
                    self.bind(a, k, resume, "peer PLT consensus and JUMP_SLOT")
                else:
                    check(len(values) > 1, "unexpected common reference")
        self.notes["evidence"]["got"] = got

    def typed(self):
        models = {MAP: self.row["map"]["body"], VEC: self.row["systems"]["body"],
                  ITEM: self.row["helper_models"]["item"]["raw"],
                  OPT: self.row["helper_models"]["optional"]["raw"]}
        for a, raw in models.items():
            check(raw == self.c[a]["raw"], "row compiler model")
            for p in self.peers[a]:
                check(self.normalized(p).hex() == raw, "row helper peer")
        check(self.archive["raw"] == models[MAP] and
              self.archive["unwind"] == self.frame_proof[MAP], "typed map unwind")
        for a, name in ((ITEM, "system"), (VEC, "systems"), (OPT, "optional")):
            o = self.units[name]
            check(o["raw"] == models[a] and o["unwind"] == self.frame_proof[a] and
                  [f[:3] for f in o["fields"]] == self.c[a]["fields"], "typed system unwind")
        for key in ("row", "pair"):
            syms = {k: name.removeprefix(".text.") for k, name, *_ in self.row[key]["fields"]}
            check(syms[657] == self.row["systems"]["symbol"] and syms[672] == self.row["map"]["symbol"],
                  "typed cleanup symbols")
            for dest, k, js in (("systems", 8, [133]), ("map", 150, [335]), ("map", 186, [366, 377, 454])):
                child = {j: s for j, s, *_ in self.row[dest]["fields"]}
                check(all(syms[j] == child[k] for j in js), "normal path and cleanup identity")

    def parents(self):
        # The normal release and the two cleanup edges belong to a single FDE.
        patterns = {555: [68, 267, 298, 309, 382], 620: [102, 301, 332, 343, 416],
                    696: [133, 335, 366, 377, 454], 792: [197, 425, 456, 467, 544],
                    904: [277, 505, 539, 550, 617]}
        notes = []
        seen = set()
        for length, ks in patterns.items():
            for x in self.sizes[length]:
                v, m = length-39, length-24
                code = self.body(x)
                if code[v-1] != 232 or code[m-1] != 232:
                    continue
                values = [x+k+4+unpack_from("<i", code, k)[0] for k in (v, m)]
                if values[0] not in self.family_all(VEC) or values[1] not in self.family_all(MAP):
                    continue
                vector, tree, s1, s2, s3, vec, outer = (self.dest(x, k) for k in ks+[v, m])
                check(s1 == s2 == s3 and (vec in self.c) == (outer in self.c), "paired release")
                check(self.normalized(vector).hex() in [self.row[z]["body"] for z in ("vector", "system")]
                      and self.normalized(tree).hex() == self.row["tree"]["body"]
                      and self.normalized(s1).hex() == self.row["slices"]["body"], "archive children")
                parent_model = [z for z in ("row", "pair", "writer", "guard_drop")
                                if self.row[z]["body"] == self.normalized(x).hex()]
                check(length != 696 or parent_model, "row shape")
                outside = vec not in self.c
                for a, k, val in ((vec, 8, vector), (outer, 150, tree), (outer, 186, s1),
                                  (outer, 197, s1), (outer, 259, s1)):
                    if outside:
                        check(self.dest(a, k) == val, "disjoint archive replication")
                    else:
                        self.bind(a, k, val, f"normal and cleanup arms of {x:#x}")
                    seen.add(a)
                notes.append(dict(caller=hex(x), length=length, parent_model=parent_model,
                                  witness_only=outside, fields={str(k): self.refs(x)[k] for k in ks+[v, m]}))
        check(set(self.family(MAP)+self.family(VEC)) <= seen and
              sum(item["witness_only"] for item in notes) >= 4, "all paired archive drops")
        self.notes["evidence"]["archive_callers"] = notes

    def switch(self):
        # Infer all four relative labels from disjoint copies, then enumerate
        # aligned .rodata locations using the first cell and test the other three.
        labels = one((tuple(v+tab-p for v in unpack_from("<4i", self.literals, tab-self.ro))
                      for p in self.peers[TX] for tab in [self.dest(p, 30, "rip")]), "transaction labels")
        check(len(set(labels)) == 4 and all(0 < k < self.n(TX) for k in labels), "local labels")
        starts = {i.address for i in cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(
            bytes.fromhex(self.c[TX]["raw"]), 0)}
        check(set(labels) <= starts, "transaction instruction starts")
        choices = {a: [] for a in self.family_all(TX)}
        shortlisted = defaultdict(list)
        for pos in range((-self.ro) % 4, len(self.literals)-15, 4):
            v, = unpack_from("<i", self.literals, pos)
            tab = pos+self.ro
            a = tab+v-labels[0]
            if a not in choices:
                continue
            seq = tuple(off+tab-a for off in unpack_from("<4i", self.literals, pos))
            shortlisted[hex(a)].append(dict(base=hex(tab), offsets=list(seq)))
            if seq == labels:
                choices[a].append(tab)
        report = {}
        for a, tabs in choices.items():
            selected = one(tabs, "full switch table")
            if a in self.c:
                self.bind(a, 30, selected, "four PC-relative transaction labels")
            else:
                check(self.dest(a, 30, "rip") == selected, "switch holdout")
            report[hex(a)] = dict(first_cell_hits=shortlisted[hex(a)], selected=hex(selected))
        self.notes["evidence"]["transaction"] = dict(labels=list(labels), cases=report)

    def system_vector(self):
        log_model = self.row["helper_models"]["log"]["raw"]
        model = self.row["vector"]
        syms = {k: s for k, s, *_ in model["fields"]}
        for k, expected in ((101, "TransactionWire"), (293, "ReceiptWire"), (400, "SystemTxWire")):
            check(expected in syms[k], "typed system vector")
        callers = self.matches(bytes.fromhex(model["body"]), [k for k, *_ in model["fields"]])
        notes = []
        for a in callers:
            tx, opt, log, item = (self.dest(a, k) for k in [101, 293, 334, 400])
            check(tx in self.family_all(TX) and opt in self.family_all(OPT)
                  and self.normalized(log).hex() == log_model and item in self.family_all(ITEM),
                  "system vector destinations")
            for d, k, p in [(item, 13, tx), (item, 187, opt), (item, 221, log), (opt, 173, log)]:
                if d in self.c:
                    self.bind(d, k, p, f"vector unwind and normal paths at {a:#x}")
                else:
                    check(self.dest(d, k) == p, "vector holdout")
            notes.append(dict(caller=hex(a), fields=[self.refs(a)[k] for k in (101, 293, 334, 400)],
                              holdout=item not in self.c))
        check(len(notes) == 2 and sum(r["holdout"] for r in notes) == 1, "vector controls")
        self.notes["evidence"]["long_vector"] = notes

    def system_local(self):
        # The local cleanup and the transaction visitor refer to the identical
        # promoted symbol. The visitor's other two drops use a distinct symbol.
        objects = self.units
        hits, symbols = {}, {}
        for name, spec in objects.items():
            raw = bytes.fromhex(spec["raw"])
            check(sha(raw) == spec["sha256"], "CGU1 extraction hash")
            hits[name] = self.matches(raw, [k for k, *_ in spec["fields"]])
            symbols[name] = {k: sym for k, ty, _, sym in spec["fields"] if ty == 4}
            for x in hits[name]:
                check(frame(self.t, x) == spec["unwind"] and self.normalized(x) == raw,
                      "CGU1 witness shape")
        for label, refs in {
                "system": [("array", 608), ("binary", 608)],
                "systems": [("array", 629), ("binary", 631)],
                "tx_local": [("system", 13), ("transactions", 582), ("standalone", 148)],
                "optional": [("system", 187), ("standalone", 344)],
                "logs": [("logs_array", 1036), ("logs_binary", 910)]}.items():
            check(all(symbols[s][k] == objects[label]["name"] for s, k in refs), "CGU1 "+label)
        one((symbols[s][k] for s, k in (("logs_array", 973), ("logs_binary", 845),
             ("system", 221), ("optional", 173), ("logs", 189), ("standalone", 381))), "shared log symbol")
        check(not hits["tx_local"] and not hits["standalone"], "losing shapes")
        tx_syms = symbols["transactions"]
        check(tx_syms[497] == tx_syms[624] != tx_syms[582], "distinct transaction symbols")
        arr, binary, logs_a, logs_b, receipts = (one(hits[k], k) for k in
            ("array", "binary", "logs_array", "logs_binary", "receipts_array"))
        vec = one([self.dest(arr, 629), self.dest(binary, 631)], "shared Vec")
        check(self.dest(arr, 608) == self.dest(binary, 608) == ITEM, "system cleanup")
        normal = one([self.dest(arr, 484), self.dest(binary, 502), self.choices[vec][8][0]], "shared vector")
        check(self.normalized(normal).hex() == self.row["system"]["body"], "typed vector")
        tx_shared = self.dest(normal, 68)
        check(tx_shared == TX, "normal transaction")
        receipt = one([self.dest(normal, k) for k in (81, 116)] +
                      [self.dest(receipts, k) for k in (398, 509)], "normal receipt")
        row_receipt = self.dest(receipts, 481)
        candidates = [p for p in hits["transactions"] if self.dest(p, 497) == self.dest(p, 624) == tx_shared]
        witness = one(candidates, "transaction visitor")
        tx_local = self.dest(witness, 582)
        check(tx_local in self.peers[TX] and tx_local != tx_shared, "local transaction alias")
        log_vec = one([self.dest(logs_a, 1036), self.dest(logs_b, 910)], "local log vector")
        check(len({receipt, row_receipt, log_vec}) == 3 and
              {receipt, row_receipt, log_vec} <= set(hits["logs"]), "disjoint receipt ambiguity")
        log = one([self.dest(logs_a, 973), self.dest(logs_b, 845)] +
                  [self.dest(p, 189) for p in (receipt, row_receipt, log_vec)], "log destination")
        check(self.normalized(log).hex() == self.row["helper_models"]["log"]["raw"], "log role")
        # Infer the promoted optional drop from its CGU, not a hidden call.
        # Both independent 279-byte copies have the matching 239-byte release
        # immediately before the 220-byte release, aligned to 16 bytes.
        options = [p for p in hits["optional"] if self.dest(p, 173) == log]
        check(len(options) > 1, "receipt ambiguity")
        compatible = [p for p in options if p-240 in hits["logs"] and self.dest(p-240, 189) == log]
        opt = one((p for p in compatible if p-240 == log_vec), "log pair alignment")
        check(opt == one((p for p in options if abs(p-ITEM) < 16384), "optional locality"),
              "independent optional rules")
        controls = []
        for p in self.peers[ITEM]:
            d = self.dest(p, 221)
            absent = [o for o in hits["optional"] if self.dest(o, 173) == d
                      and o-240 in hits["logs"] and self.dest(o-240, 189) == d]
            candidate = one((o for o in absent if abs(o-p) < 16384), "optional peer locality")
            check(self.dest(p, 187) == candidate, "optional holdout")
            controls.append(dict(system=hex(p), log=hex(d), candidates=list(map(hex, absent)),
                                 predicted_and_seen=hex(candidate)))
        self.bind(ITEM, 13, tx_local, "CGU1 local transaction symbol at Vec visitor +582", [tx_shared])
        self.bind(ITEM, 187, opt, "CGU1 local Vec<Log> pair and same log target", options)
        self.bind(ITEM, 221, log, "CGU1 common log symbol via two independent Vec<Log> visitors")
        self.notes["evidence"]["local"] = dict(
            outside={k: list(map(hex, v)) for k, v in hits.items()},
            transaction_caller=hex(witness), tx_local=hex(tx_local), tx_shared=hex(tx_shared),
            log=hex(log), logs=hex(log_vec), receipt=hex(receipt), receipt_local=hex(row_receipt),
            options=list(map(hex, options)), compatible=list(map(hex, compatible)), predicted=hex(opt),
            controls=controls, tx_compiler_bytes=len(objects["tx_local"]["raw"])//2,
            alternative_shared_symbol=tx_syms[497], local_symbol=tx_syms[582])

    def error_tables(self):
        # Identify the 6-method error table linked from each constructor.
        # None of these accesses reads the three 72/90/114-byte held-out drops.
        error_objs = set(self.family_all(OBJ))
        cleanups = set(self.family_all(CLEAN))
        small = set(self.family_all(FRONT))
        sets = {a: [p for p, q in self.rel.items() if q == a] for a in error_objs|cleanups|small}

        def table(base):
            return [self.rel.get(base+k, 0) for k in range(0, 48, 8)]

        def backtrace(drop):
            q = self.dest(drop, 18)
            check(self.n(q) == 316, "backtrace drop size")
            return q

        blocks = {}
        for p in sorted(cleanups):
            v, w = sorted(sets[p])
            check(v+32 == w and self.rel[w+40] == v and
                  all(unpack_from("<QQ", self.data, k+8-self.dr) == (80, 8) for k in [v, w]) and
                  [self.n(self.rel[w+i]) for i in [24, 32, 48, 56, 64, 72, 80]] == [6, 23, 14, 14, 13, 14, 1],
                  "Box error table shape")
            blocks[p] = w
        used = {}
        unrelated = []
        for x in self.peers[MAKE]:
            tab, cleanup = self.dest(x, 8, "rip"), self.dest(x, 149)
            if self.rel.get(tab) not in error_objs:
                unrelated.append(dict(constructor=hex(x), table=hex(tab), cleanup=hex(cleanup)))
                continue
            check(cleanup in cleanups and tab not in used, "one constructor per table")
            used[tab] = (x, cleanup)
        report, front_report, backtraces = [], [], set()
        for obj in sorted(error_objs):
            addr = one(sets[obj], "string object table")
            group = table(addr)
            check([self.n(q) for q in group] == [114, 12, 11, 33, 72, 3], "ErrorVTable layout")
            child = backtrace(group[4])
            backtraces.add(child)
            if addr in used:
                ctor, cleanup = used[addr]
            else:
                # Four preceding FDEs refer back to exactly this table.
                ctor = MAKE
                check([group[j] for j in [1, 5, 2, 3]] == [MAKE-d for d in (96, 80, 64, 48)],
                      "constructor neighboring methods")
                cleanup = one((p for p in cleanups-self.c.keys() if backtrace(p) == child),
                              "corresponding Box drop")
                check(set(blocks)-{r for _, r in used.values()} == {cleanup} and
                      blocks[cleanup]+88 == addr, "unused cleanup adjacent to ErrorVTable")
                self.bind(MAKE, 8, addr, "preceding four methods, unique unused table", used.keys())
                self.bind(MAKE, 149, cleanup, "Box and object drops agree and have adjacent tables", cleanups)
            check(one((q for q in blocks if blocks[q] < addr and addr-blocks[q] <= 512),
                      "nearby Box error table") == cleanup, "disjoint table pairing")
            for p in [obj, cleanup]:
                if p in self.c:
                    self.bind(p, 18, child, f"error constructor {ctor:#x} front-drop sibling")
                else:
                    check(backtrace(p) == child, "backtrace holdout")
            report.append(dict(ctor=hex(ctor), table=hex(addr), members=list(map(hex, group)),
                               cleanup=hex(cleanup), box_table=hex(blocks[cleanup]), child=hex(child)))
        check(len(used) == 5 and len(report) == len(backtraces) == 6, "six constructor partitions")
        check(len({self.normalized(q) for q in backtraces}) == 1, "backtrace bodies")
        for obj in sorted(small):
            for addr in sets[obj]:
                group = table(addr)
                if group[4] not in small:
                    continue
                check([self.n(q) for q in group] == [72, 12, 11, 33, 72, 3], "small error shape")
                child = backtrace(obj)
                check(child in backtraces, "small error backtrace shape")
                if group[4] in self.c:
                    if 18 not in self.choices[FRONT]:
                        self.bind(FRONT, 18, child, "front drop shares error table with sibling", backtraces)
                    check(self.choices[FRONT][18][0] == child, "front agreement")
                else:
                    check(backtrace(group[4]) == child, "small front holdout")
                front_report.append(dict(table=hex(addr), members=list(map(hex, group)), child=hex(child)))
        check(len(front_report) == 5, "front table controls")
        self.notes["evidence"]["error"] = dict(constructors=report, small=front_report,
            other_shapes=unrelated, backtrace_shape=sha(self.normalized(next(iter(backtraces)))))

    def once(self):
        journal = self.read("journal-placement/compiler.json")["decode"]
        methods = [r for r in journal["relocations"] if "BytecodeInner" in r["symbol"]]
        check([x["offset"] for x in methods] == [797, 816] and all(
              x["helper"]["raw"] == self.c[ARC]["raw"] and self.dest(0x3916520, x["offset"]) == ARC
              for x in methods), "typed ArcInner paths")
        tx = self.read("journal-placement/anchors.json")["tx_drop"]
        spec = tx["source"]
        buf = (ROOT/spec["path"]).read_bytes()
        self.notes["files"][spec["path"]] = sha(buf)
        raw = buf[spec["offset"]:spec["offset"]+spec["length"]]
        check(sha(raw) == spec["body_sha256"], "envelope drop anchor")
        matches = self.matches(raw, tx["mask"])
        chosen = one((p for p in matches if abs(p-ARC) < 4096), "local envelope")
        lit = b"internal error: entered unreachable code: invalid Once state"
        path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/sync/once/futex.rs"

        def validate(msg, desc):
            p = self.rel[desc]
            check(self.literals[msg-self.ro:msg-self.ro+len(lit)] == lit and
                  self.literals[p-self.ro:p-self.ro+len(path)] == path and
                  unpack_from("<QII", self.data, desc+8-self.dr) == (len(path), 91, 18), "Once location")

        pairs = {}
        for p in matches+self.peers[ARC]:
            fields = [749, 800, 862, 916, 967, 1026] if p in matches else [78, 150]
            pair = one(((self.dest(p, j, "rip"), self.dest(p, j+7, "rip")) for j in fields),
                       "repeated Once data")
            validate(*pair)
            pairs[p] = pair
        check(len(matches) == 6 and len(set(pairs.values())) == 9, "ambiguous content")
        nearby = []
        for x in sorted(self.t.fdes):
            if abs(x-ARC) > 16384:
                continue
            for k, r in self.refs(x).items():
                if r["mode"] != "rip":
                    continue
                q = int(r["target"], 16)
                if self.literals[q-self.ro:q-self.ro+len(lit)] == lit:
                    nearby.append((x, k, q))
        check(len(nearby) == 6 and {p for p, k, _ in nearby} == {chosen}, "single neighboring Once family")
        for k in (78, 85, 150, 157):
            j = int(k in (85, 157))
            self.bind(ARC, k, pairs[chosen][j], "local envelope reuses Once data",
                      [pair[j] for pair in pairs.values()])
        self.notes["evidence"]["once"] = dict(
            pairs={hex(p): list(map(hex, v)) for p, v in pairs.items()}, selected=hex(chosen),
            literal=lit.decode(), path=path.decode(), other_literals=self.literals.count(lit)-1,
            envelope_sites=[k for _, k, _ in nearby], assumption="local diagnostic pooling")

    def finish(self):
        bodies = {}
        for a, row in self.c.items():
            assignment = []
            check(set(self.choices[a]) == {k for k, *_ in row["fields"]}, "full field coverage")
            for k, kind, ad in row["fields"]:
                dest, why, candidates = self.choices[a][k]
                mode = "direct" if kind == 4 else "rip"
                peers = {p: self.dest(p, k, mode) for p in self.peers[a]}
                alts = (candidates | set(peers.values())) - {dest}
                assignment.append(dict(offset=k, kind=kind, addend=ad, destination=hex(dest), rule=why,
                                       displacement=dest+ad-a-k, alternatives=list(map(hex, sorted(alts))),
                                       peer_targets={hex(p): hex(q) for p, q in peers.items()}))
            bodies[a] = place(a, bytes.fromhex(row["raw"]), assignment)
            self.notes["code"][hex(a)] = dict(compiled=sha(bytes.fromhex(row["raw"])),
                proposed=sha(bodies[a]), fields=assignment, peer_frame=self.frame_proof[a])
        return bodies, self.notes

    def run(self):
        self.common()
        self.typed()
        self.parents()
        self.switch()
        self.system_vector()
        self.system_local()
        self.error_tables()
        self.once()
        return self.finish()

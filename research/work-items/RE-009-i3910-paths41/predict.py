"""Predict placements from unrelated text, compiler objects and data.

Input is a redacted Image. There is no historical linked candidate input.
"""
from collections import defaultdict
from struct import pack_into, unpack_from, iter_unpack
import json

import capstone as cs

from inputs import ROOT, HERE, NODE, sha, check

MSG, LIMIT, CONFIG, SHOW, BULK, SPAWN, WAIT = 0x14cbdd0, 0x14ce760, 0x14fcb40, 0x1531e10, 0x1539de0, 0x1536620, 0x15366a0
ROLL, APPEND, CONTENT = 0x51c3960, 0x14c3950, 0x2009c20
RECEIPT, PAIRS, ITER = 0x26b3210, 0x26a7a70, 0x1769c30
DAILY, HEIGHT, LOOKUP, INDEX = 0x4e39e40, 0x4e3a980, 0x4e3ab60, 0x4e3c1e0
ERROR, FLUSH, FAMILY = 0x14cb740, 0x1533e80, 0x38f8cd0
TYPED = {BULK: "tree", FLUSH: "flush", APPEND: "append", FAMILY: "family", SHOW: "string", CONFIG: "string"}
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
        self.notes["evidence"]["models"] = {}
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


    def file(self, path):
        data = (ROOT/path).read_bytes()
        self.notes["files"][path] = sha(data)
        return data

    def take(self, path):
        return json.loads(self.file("research/work-items/"+path))

    def model(self, name):
        model = self.units[name]
        raw = bytes.fromhex(model["raw"])
        check(sha(raw) == model["sha256"], "object "+name)
        hits = self.matches(raw, [f[0] for f in model["fields"]])
        self.notes["evidence"]["models"][name] = list(map(hex, hits))
        return hits

    def sites(self, seq):
        found = []
        i = self.literals.find(seq)
        while i >= 0:
            found.append(self.ro+i)
            i = self.literals.find(seq, i+1)
        return found

    def local(self, a, candidates, tag):
        span = min(abs(x-a) for x in candidates)
        return one((x for x in candidates if abs(a-x) == span), tag)

    def add(self, a, mapping, why):
        for k, d in mapping.items():
            self.bind(a, k, d, why)

    def constant(self, name, k):
        item = self.units[name]["data"][str(k)]
        buf = bytes.fromhex(item["raw"])
        lit = bytes.fromhex(item["refs"]["0"])
        ptrs = set(self.sites(lit))
        return sorted(a for a, p in self.rel.items() if p in ptrs and a >= self.dr and
                      self.data[a-self.dr:a-self.dr+len(buf)] == buf)

    def slot(self, addr):
        return one((p for p, q in self.rel.items() if q == addr), "unique slot")

    def initialize(self):
        self.resume = self.unwind_plt()
        self.common = {}
        for a, row in self.c.items():
            raw = bytes.fromhex(row["raw"])
            ks = [k for k, _, _ in row["fields"]]
            peers = self.matches(raw, ks)
            self.peers[a] = peers
            if peers:
                f = frame(self.t, peers[0])
                check(all(frame(self.t, p) == f and list(self.refs(p)) == ks for p in peers), "peer frame")
                self.frame_proof[a] = f
            if a in TYPED:
                model = self.units[TYPED[a]]
                check(model["raw"] == row["raw"] and [v[:3] for v in model["fields"]] == row["fields"],
                      "whole compiler model")
                check(self.frame_proof.get(a, model["unwind"]) == model["unwind"], "model frame")
                self.frame_proof[a] = model["unwind"]
            if a in (PAIRS, ITER):
                other = self.take("RE-001-node115-foundation-vec-drop-variants/bodies.json")["bodies"]
                spec, = [r for r in other if r["body_sha256"] == sha(raw)]
                check((spec["element_size"], spec["field_offset"]) ==
                      ((1000, 8) if a == PAIRS else (304, 0)), "outer vector geometry")
                # Different strides can preserve the complete unwind program.
                forms = []
                data = self.file("research/work-items/RE-001-node115-foundation-vec-drop-variants/bodies.bin")
                for obj in other:
                    if obj["kind"] != spec["kind"] or obj["length"] != len(raw):
                        continue
                    off = obj["offset"]
                    compiled = data[off:off+obj["length"]]
                    if [r["offset"] for r in obj["relocations"]] == ks:
                        forms.extend(self.matches(compiled, ks))
                check(forms and all(frame(self.t, p) == frame(self.t, forms[0]) for p in forms),
                      "stride family unwind")
                self.frame_proof[a] = frame(self.t, forms[0])
                self.notes["evidence"]["stride_"+hex(a)] = list(map(hex, forms))
            check(a in self.frame_proof, "frame basis")
            self.common[a] = {}
            if not peers:
                continue
            for k, kind, _ in row["fields"]:
                vals = {self.dest(p, k, "direct" if kind == 4 else "rip") for p in peers}
                if len(vals) == 1:
                    self.common[a][k] = next(iter(vals))
            if a != FLUSH:
                self.add(a, self.common[a], "unanimous full-shape peers")
        self.native = {}
        templates = self.read("maps36/compiler.json")["native"]
        for name, item in templates.items():
            x = item["source"]
            data = self.file(x["path"])[x["offset"]:x["offset"]+x["length"]]
            check(sha(data) == item["sha256"] and item["offsets"] == [], "independent native bytes")
            self.native[name] = self.slot(one(self.matches(data, []), name))
        self.notes["evidence"]["native"] = {k: hex(v) for k, v in self.native.items()}
        self.free = self.native["_rjem_sdallocx"]
        self.panic = self.native["panic_in_cleanup"]
        self.malloc = self.dest(0x14cc590, 66, "rip")
        self.alloc_fail = self.dest(0x14cc590, 136, "rip")
        check(self.n(self.rel[self.malloc]) == 194 and self.n(self.rel[self.alloc_fail]) == 19,
              "malloc and allocation failure")
        self.notes["evidence"]["allocation"] = [hex(self.malloc), hex(self.alloc_fail)]

    def error(self):
        p = self.peers[MSG]
        ctors = self.matches(self.normalized(self.dest(p[0], 66)), list(self.refs(self.dest(p[0], 66))))
        # Select the first matching constructor within the same method cluster.
        candidates = [q for q in ctors if 0 < q-MSG < 4096]
        ctor = one(candidates, "nearby error constructor")
        for x in p:
            check(self.dest(x, 66) in ctors and 0 < self.dest(x, 66)-x < 4096, "error constructor peers")
        self.bind(MSG, 66, ctor, "only subsequent local constructor", ctors)
        tables = [x for x, q in self.rel.items() if q == ERROR]
        check(len(tables) == 3 and all([self.n(self.rel[x+i]) for i in range(0, 48, 8)] ==
              [72, 12, 11, 33, 72, 3] for x in tables), "error tables")
        front = one((self.rel[x+32] for x in tables), "front method")
        check(front in self.peers[ERROR], "paired front")
        release = self.dest(front, 18)
        other = self.rel[self.dest(ctor, 8, "rip")]
        check(self.n(release) == 316 and self.dest(other, 18) == release, "common backtrace drop")
        self.bind(ERROR, 18, release, "same vtable front and constructor object")
        self.notes["evidence"]["error"] = dict(constructors=list(map(hex, ctors)),
            tables=list(map(hex, tables)), front=hex(front), constructor=hex(ctor), object=hex(other))

    def display(self):
        # The indirect formatter differs from the direct one only in the
        # six-byte call. Exact direct copies bracket the hidden variant.
        subjects = self.model("display")
        left, right = LIMIT-128, LIMIT+128
        check(left in subjects and right in subjects, "direct formatting neighbors")
        raw = bytes.fromhex(self.units["display"]["raw"])
        other = bytes.fromhex(self.c[LIMIT]["raw"])
        check(raw[:24] == other[:24] and raw[30:] == other[30:], "direct and indirect call form")
        nearby = [x for x in subjects if abs(x-LIMIT) <= 1280]
        check(len(nearby) >= 5, "local direct cluster")
        tab = one((self.dest(x, 38, "rip") for x in nearby), "formatter vtable")
        ellipsis = one((self.dest(x, 103, "rip") for x in nearby), "formatter suffix")
        literals = self.sites(b"[...]")
        check(ellipsis in literals and len(literals) > 1, "formatter spelling")
        table_methods = [self.rel[tab+k] for k in (24, 32, 40)]
        check([self.n(x) for x in table_methods] == [73, 251, 19] and
              self.dest(table_methods[2], 9, "rip") == tab, "LimitedWriter self reference")
        self.bind(LIMIT, 38, tab, "bracketing LimitedWriter table and write_fmt")
        self.bind(LIMIT, 103, ellipsis, "matching local formatting suffix", literals)
        self.notes["evidence"]["display"] = dict(nearby=list(map(hex, nearby)),
            methods=list(map(hex, table_methods)), spellings=list(map(hex, literals)))

    def shell(self):
        parent = 0x1535fd0
        check(self.dest(parent, 54, "rip") == SHOW and self.dest(parent, 729) == SPAWN and
              self.dest(parent, 837) == WAIT, "same shell parent")
        spawn, wait = self.dest(parent, 707), self.dest(parent, 811)
        check(self.n(spawn) == 9849 and self.n(wait) == 304 and self.dest(spawn, 6251) == wait,
              "spawn and child wait")
        diagnostic = self.dest(spawn, 8042, "rip")
        check(self.literals[diagnostic-self.ro:].startswith(b"pidfd_spawnp succeeded"), "spawn anchor")
        sibling = one((p for p in self.peers[SPAWN] if self.dest(p, 18, "rip") == SHOW), "local shell display")
        fmt = one([self.dest(parent, 1203), self.dest(parent, 1361), self.dest(sibling, 62)], "format_err")
        io = one([self.dest(sibling, k) for k in (75, 97)], "local error drop")
        check(io in self.model("io") and self.n(fmt) == 58, "diagnostic releases")
        for a, field in [(SPAWN, b"spawn error "), (WAIT, b"wait error ")]:
            message = bytes([len(field)])+field+b"\xc0\x02: \xc0\0"
            literal = one(self.sites(message), "shell diagnostic literal")
            self.add(a, {18: SHOW, 52: literal, 62: fmt, 75: io, 97: io},
                     "ordered process calls and neighboring output diagnostic")
        self.notes["evidence"]["shell"] = dict(parent=hex(parent), spawn=hex(spawn), wait=hex(wait),
            sibling=hex(sibling), formatter=hex(fmt), io_drop=hex(io))

    def writer(self):
        models = self.take("RE-012-node115-node-runtime-rejection-task/compiled.json")
        check(models["writer"]["body"] == self.c[ROLL]["raw"], "rejection writer model")
        files, guards = [self.matches(bytes.fromhex(models[key]["body"]),
                         [r["offset"] for r in models[key]["relocations"]]) for key in ("file", "registration")]
        check(len(files) == 29 and len(guards) == 31, "nested candidate sets")
        records = []
        for x in self.family_all(ROLL):
            f, r = self.local(x, files, "file cleanup"), self.local(x, guards, "registration")
            nested = {80: self.dest(f, 23), 284: f, 336: r}
            check(self.dest(f, 43, "rip") == self.free and
                  self.dest(r, 9, "rip") == self.common[ROLL][163], "file and registration")
            if x == ROLL:
                self.bind(x, 284, f, "closest compiled file cleanup", files)
                self.bind(x, 336, r, "closest compiled registration release", guards)
                self.bind(x, 80, nested[80], "file sibling flush")
            else:
                check(all(self.dest(x, k) == p for k, p in nested.items()), "outside nearest rule")
            records.append(dict(writer=hex(x), nested={str(k): hex(p) for k, p in nested.items()}))
        check(self.common[ROLL][27] == APPEND and self.common[ROLL][35] == FLUSH and
              self.common[ROLL][52] in self.model("io"), "record stream cleanup")
        self.notes["evidence"]["rolling"] = records

    def receipt(self):
        row = self.row
        callers = []
        for n, (first, second, third) in ((696, (78, 575, 605)), (792, (142, 665, 701))):
            for a in self.sizes[n]:
                code = self.body(a)
                if code[second-1] != 232:
                    continue
                dst = a+second+4+unpack_from("<i", code, second)[0]
                if dst not in self.family_all(RECEIPT):
                    continue
                release = one([self.dest(a, k) for k in (first, third)], "receipt normal and unwind")
                check(self.dest(a, second) == dst and self.normalized(release).hex() == row["receipt"]["body"],
                      "receipt identity")
                check(self.c[RECEIPT]["raw"] == row["receipts"]["body"], "receipt vector model")
                if dst in self.c:
                    self.add(dst, {46: release, 142: release}, "receipt drop shared by enclosing archive arms")
                else:
                    check(self.dest(dst, 46) == self.dest(dst, 142) == release, "receipt control")
                callers.append([hex(a), hex(dst), hex(release)])
        check(len(callers) >= 4, "outside receipt example")
        self.notes["evidence"]["receipt"] = callers

    def cohort(self, a):
        return self.matches(self.normalized(a), self.refs(a).keys())

    def serde(self):
        parent = 0x1fba100
        check(self.dest(parent, 1801) == self.dest(parent, 3461) == CONTENT, "state decoder calls")
        drop = one((self.dest(parent, k) for k in (1500, 1631, 1701, 1935, 2033)), "Content drop")
        check(self.normalized(drop).hex() == self.read("serde35/compiler.json")["functions"]["short_drop"]["raw"],
              "typed Serde content")
        # The option and sequence adapters each have both variant visitors
        # per Content drop. The six unrelated 379/381-byte conversions are
        # distinguished from this 401-byte conversion and its two visitors.
        copies = self.cohort(0x200c020)
        check(len(copies) == 4, "sequence family")
        seq, opts, outside = {}, {}, []
        for x in copies:
            obj = self.dest(x, 52)
            visit = one((self.dest(x, k) for k in (127, 203, 253, 287)), "sequence visitor")
            value = self.dest(visit, 84)
            check(self.n(value) == 401 and self.dest(value, 249) == self.dest(value, 383) == obj,
                  "401-byte conversion")
            seq.setdefault(obj, set()).add(visit)
        for x in self.peers[CONTENT]:
            obj = self.dest(x, 45)
            visit = one([self.dest(x, 85), self.dest(x, 129)], "option arms")
            opts.setdefault(obj, set()).add(visit)
            outside.append([hex(x), hex(obj), hex(visit), self.n(self.dest(visit, 84))])
        check(set(seq) == set(opts) and all({self.n(v) for v in group} == {344, 400}
              for group in seq.values()), "replicated visitor pairs")
        other = one(set(seq)-{drop}, "other serde family")
        check(seq[other] <= opts[other] and len(opts[other]) == 4 and len(opts[drop]) == 3,
              "complete counterpart")
        missing = one(seq[drop]-opts[drop], "remaining option visitor")
        check(self.n(missing) == 344 and self.cohort(missing) == sorted(v for group in seq.values()
              for v in group if self.n(v) == 344), "unique short pair")
        self.add(CONTENT, {45: drop, 85: missing, 129: missing}, "complement of replicated option visitor pairs")
        self.notes["evidence"]["content"] = dict(sequences=list(map(hex, copies)),
            matrix={hex(k): list(map(hex, sorted(v))) for k, v in seq.items()}, outside=outside)

    def vector(self):
        projection = self.dest(0x2698000, 1221)
        check(self.dest(0x2698000, 1460) == PAIRS and self.normalized(projection).hex() ==
              self.row["projection"]["body"], "1000-byte pair feeder")
        row = one((self.dest(projection, k) for k in (273, 464)), "projected row")
        pair = self.dest(0x2698000, 1273)
        check(self.normalized(pair).hex() == self.row["pair"]["body"]
              and self.normalized(row).hex() == self.row["row"]["body"], "8-byte tuple prefix")
        iterator = self.dest(projection, 404)
        check(self.dest(iterator, 65) == self.dest(iterator, 144) == row, "owning iterator")
        for k in (49, 145):
            self.bind(PAIRS, k, row, "owning iterator and projection release row at +8", [pair]+self.cohort(row))
        parent = 0x176ef00
        check(all(self.dest(parent, k) == ITER for k in (295, 380, 409)), "304-byte input loop")
        convert = self.rel[self.dest(parent, 229, "rip")]
        output = self.dest(parent, 390)
        check(self.n(convert) == 5588 and self.n(output) == 194 and self.n(self.dest(output, 49)) == 1056,
              "converter and 336-byte output")
        loops = []
        for x in self.t.fdes:
            if abs(x-ITER) >= 16384 or self.n(x) not in (135, 190):
                continue
            buf = self.body(x)
            if buf.count((304).to_bytes(4, "little")) < 2:
                continue
            fields = [int(r["target"], 16) for r in self.refs(x).values()
                      if r["mode"] == "direct" and self.n(int(r["target"], 16)) == 637]
            if len(fields) == 2 and fields[0] == fields[1]:
                loops.append([x, fields[0]])
        check({self.n(x) for x, _ in loops} == {135, 190}, "two separate 304-byte releases")
        tx = one((v for _, v in loops), "common 304-byte element")
        candidates = self.cohort(tx)
        check(tx == self.local(ITER, candidates, "local 304-byte element"), "locality corroboration")
        for k in (65, 144):
            self.bind(ITER, k, tx, "two other local 304-byte loops and nearest matching drop", candidates)
        for a, free in ((PAIRS, 94), (ITER, 106)):
            self.add(a, {free: self.free, 176: self.free, 184: self.resume, 190: self.panic}, "shared allocator and unwind")
        self.notes["evidence"]["vectors"] = dict(projection=hex(projection), iterator=hex(iterator),
            pair=hex(pair), row=hex(row), conversion=hex(convert), output=hex(output),
            loops=[list(map(hex, v)) for v in loops])

    def family_map(self):
        clear = self.dest(0x38fbf60, 20)
        check(self.dest(0x38fbf60, 38) == self.dest(0x38fbf60, 197) == FAMILY and
              self.dest(clear, 137, "rip") == self.native["rocksdb_column_family_handle_destroy"],
              "same handle destruction in clear")
        self.add(FAMILY, {59: self.free, 97: self.dest(clear, 137, "rip"), 801: self.free,
                         891: self.free, 931: self.free}, "same native releases as sibling clear")
        sets = {k: self.constant("family", k) for k in (938, 953)}
        refs = []
        for x in self.t.fdes:
            if abs(x-FAMILY) > 32768:
                continue
            for k, r in self.refs(x).items():
                v = int(r["target"], 16)
                if v in sets[938]:
                    refs.append((x, k, v, self.dest(x, k+6, "rip")))
        check(len(refs) >= 3, "nearby navigator failures")
        first = one((v for _, _, v, _ in refs), "local navigator location")
        unwrap = one((q for _, _, _, q in refs), "unwrap failure")
        check(self.n(self.rel[unwrap]) > 0, "unwrap slot")
        second = one((p for p in sets[953] if 0 < p-first <= 192), "corresponding second location")
        self.bind(FAMILY, 938, first, "local B-tree navigation failure", sets[938])
        self.bind(FAMILY, 953, second, "paired local navigation locations", sets[953])
        self.add(FAMILY, {944: unwrap, 959: unwrap}, "common unwrap_fail")
        self.notes["evidence"]["family"] = dict(clear=hex(clear),
            nearby=[[hex(x), k, hex(v), hex(q)] for x, k, v, q in refs], other_location=hex(second))

    def external(self, symbol):
        syms, names = self.section(".dynsym")[1], self.section(".dynstr")[1]
        choices = []
        for p, kind, _ in iter_unpack("<QQq", self.section(".rela.dyn")[1]):
            if kind & 0xffffffff != 6:
                continue
            start, = unpack_from("<I", syms, 24*(kind >> 32))
            if names[start:names.index(0, start)].decode() == symbol:
                choices.append(p)
        return one(choices, "import "+symbol)

    def liner(self):
        # The one-unit build matches the flush and optional cleanup.
        # The sixteen-unit build independently matches the writer and open.
        variants = {}
        for key in ("append_alternate", "flush_alternate", "option_alternate"):
            variants[key] = dict(bytes=len(self.units[key]["raw"])//2,
                                 outside=list(map(hex, self.model(key))))
        append, flush = self.units["append"], self.units["flush"]
        syms = {k: name for k, _, _, name in append["fields"]}
        check(syms[166] == self.units["open"]["symbol"] and
              syms[264] == self.units["panic"]["symbol"] and
              "Option" in syms[204] and syms[342] == "close" and syms[123] == "memcpy",
              "typed writer references")
        options = self.model("option")
        check(len(options) == 2 and all(self.dest(p, 36) == FLUSH for p in options),
              "two option flushes")
        io = one((self.dest(p, 53) for p in options), "option error")
        check(io in self.model("io"), "local error method")
        opened = one(self.model("open"), "OpenOptions::open")
        selected_opt = self.local(APPEND, options, "option")
        check(selected_opt == self.dest(0x14c3b30, 272), "option called by adjacent preparation")
        closures = self.model("panic")
        closure = one((p for p in closures if p == (APPEND+self.n(APPEND)+15) & ~15), "adjacent closure")
        check(self.dest(closure, 85) == self.common[ROLL][52], "writer io method")
        loc = self.dest(closure, 59, "rip")
        check(self.literals[self.rel[loc]-self.ro:].startswith(b"base/src/liner.rs"), "liner source")
        handler = self.read("dirs36/compiler.json")["functions"]["handle_error"]
        fail = self.slot(one(self.matches(bytes.fromhex(handler["raw"]), [f[0] for f in handler["fields"]]),
                             "raw_vec handle_error"))
        self.add(APPEND, {96: self.malloc, 123: self.external("memcpy"), 166: opened,
                         188: self.malloc, 280: fail, 296: fail, 331: self.resume,
                         342: self.external("close"), 350: self.resume}, "typed writer and unique imports")
        self.bind(APPEND, 204, selected_opt, "option used in adjacent preparation", options)
        self.bind(APPEND, 264, closure, "local panic closure carrying liner source", closures)
        # The fixed std source locations are global across five buffer
        # specializations. The local error object, however, is duplicated.
        assignments = self.common[FLUSH].copy()
        copies = []
        errors = self.constant("flush", 189)
        for writer in self.peers[ROLL]:
            other = self.dest(writer, 80)
            if other in copies:
                continue
            copies.append(other)
            fields = [int(r["target"], 16) for r in self.refs(other).values()]
            check(all(assignments[k] in fields for k in (43, 50, 238, 272, 284, 293, 304, 328))
                  and len(set(fields)&set(errors)) == 1, "common buffer diagnostics")
        check(len(errors) == 10 and len(copies) >= 4, "buffer alternatives")
        left, right = self.dest(0x15322e0, 105, "rip"), self.dest(0x1533fe0, 86, "rip")
        check(right == self.dest(0x1534050, 35, "rip") and 0 < right-left <= 256,
              "local read-only data cluster")
        error = one((x for x in errors if left < x < right), "local WriteZero descriptor")
        for k in [167, 189]:
            assignments.pop(k)
        check(all(assignments[k] == self.external(name)
                  for k, name in ((43, "write"), (50, "__errno_location"), (238, "memmove"))),
              "buffer imports")
        self.add(FLUSH, assignments, "other flush and five specializations")
        self.bind(FLUSH, 167, io, "both optional releases share the same error cleanup", self.model("io"))
        self.bind(FLUSH, 189, error, "24-byte WriteZero record in neighboring data", errors)
        self.notes["evidence"]["liner"] = dict(alternates=variants, ingress=list(map(hex, options)),
            closures=list(map(hex, closures)), error=hex(error), data_bounds=[hex(left), hex(right)],
            flushes=list(map(hex, sorted(copies))), selected=hex(io))

    def lines(self):
        # Read unplaced function sections and relocation offsets only.
        # No historical route map, linked destination or writer operand enters this search.
        path = BASE+"archive-lines/"
        records = json.loads(self.file(path+"records.json"))["records"]
        data = self.file(path+"bodies.bin")
        shapes = {}
        for r in records:
            n = r["end"]-r["start"]
            if n not in [324, 213, 819, 712, 578, 679, 355, 278]:
                continue
            buf = data[r["source_offset"]:r["source_offset"]+n]
            check(sha(buf) == r["source_body_sha256"], "archive compiler section")
            offsets = [f["offset"] for f in r["relocations"]]
            check(all(buf[k:k+4] == bytes(4) for k in offsets), "archive unlinked operand")
            shapes[n] = self.matches(buf, offsets)
        block, lookup = one(shapes[355], "block schema"), one(shapes[278], "lookup schema")
        for schema, fields in ((block, {55: b"block", 107: b"receipts", 156: b"system_txs",
                                        197: b"read_precompile_calls", 238: b"highest_precompile_address"}),
                               (lookup, {55: b"blockNumber", 96: b"index"})):
            for off, lit in fields.items():
                check(self.dest(schema, off, "rip") in self.sites(lit), "schema literal")
        # Use the bare writer's serializer and its independently emitted body.
        # One other 578-byte function calls a different payload printer.
        daily = one((p for p in shapes[578] if self.dest(p, 162) == block), "daily payload")
        height = one((p for p in shapes[679] if self.dest(p, 207) == block), "height payload")
        pair = one((p for p in shapes[712] if self.dest(p, 226) == lookup), "transaction payload")
        index = one((p for p in shapes[819] if self.dest(p, 85) == self.dest(pair, 82) and
                     self.dest(p, 255) == self.dest(height, 100)), "block index")
        check(self.dest(index, 85) in shapes[324] and len(shapes[578]) == 2, "hex key and daily control")
        producers = {}
        for n, k, dst, put in ((1840, 873, INDEX, index), (1967, 839, LOOKUP, pair),
                               (1355, 403, HEIGHT, height), (406, 90, DAILY, daily)):
            sources = []
            for x in self.sizes[n]:
                buf = self.body(x)
                if buf[k-1] == 232 and x+k+4+unpack_from("<i", buf, k)[0] == dst:
                    sources.append(x)
            producer = one(sources, "external archive producer")
            check(self.dest(producer, k) == dst, "rolling call site")
            producers[dst] = producer
            self.bind(dst, 317, put, "disjoint producer and typed bare serializer",
                      set().union(*(shapes[w] for w in (578, 679, 712, 819))))
        # Both MessagePack map keys equal the JSON fields. The block index
        # path instead takes a single u64 through the same compact encoder.
        value = self.dest(producers[LOOKUP], 985)
        scalar = self.dest(producers[INDEX], 991)
        check(self.dest(value, 157) == self.dest(value, 218) == scalar and
              all(self.dest(value, i, "rip") == self.dest(lookup, j, "rip")
                  for i, j in [(124, 55), (185, 96)]), "two index roles")
        mp = self.dest(producers[HEIGHT], 549)
        check(self.n(mp) == 533 and self.dest(producers[DAILY], 170) == producers[INDEX] and
              all(self.dest(mp, i, "rip") == self.dest(block, j, "rip")
                  for i, j in [(127, 55), (196, 107), (264, 156), (332, 197), (392, 238)]),
              "height and daily producers")
        # Every other local wrapper casts its stream to the same local Liner.
        local = [x for x in self.peers[DAILY] if abs(x-DAILY) < 32768]
        stream = one((self.dest(x, 205) for x in local), "local liner release")
        check(len(local) == 29 and stream in shapes[213] and self.dest(stream, 13) == APPEND
              and self.dest(stream, 21) == FLUSH, "writer release")
        for a in producers:
            self.bind(a, 205, stream, "29 disjoint local wrappers", shapes[213])
        self.notes["evidence"]["lines"] = dict(producers={hex(k): hex(v) for k, v in producers.items()},
            sections={str(k): list(map(hex, v)) for k, v in shapes.items()},
            release=hex(stream), witnesses=list(map(hex, local)), value=hex(value), scalar=hex(scalar))

    def bulk(self):
        # The sorted-only instantiation inlines the left transfer in bulk_push.
        # Explicit retention of split and removal also emits an outlined version.
        obj = self.units
        ids = ["tree", "tree_shared", "tree_sorted-16"]
        compare = {key: {k: name for k, _, _, name in obj[key]["fields"]} for key in ids}
        check(all(compare[key][135] == obj["bulk_shared"]["symbol"] == obj["bulk"]["symbol"]
                  and compare[key][195] == obj["iter"]["symbol"] for key in ids), "B-tree symbols")
        check(obj["tree"]["raw"] == self.c[BULK]["raw"] and
              {len(obj[k]["raw"])//2 for k in ids} == {207, 213}, "bulk variants")
        shared = one(self.model("bulk_shared"), "outlined bulk")
        steal = one(self.model("steal"), "outlined transfer")
        other = one(self.model("bulk"), "inlined transfer")
        match = one(self.model("tree_shared"), "disjoint 213-byte caller")
        check(self.dest(shared, 1436) == steal and self.dest(match, 135) == other and
              self.dest(match, 23, "rip") == self.malloc and
              self.dest(match, 182, "rip") == self.alloc_fail, "corroborating bulk chain")
        dedup = self.model("dedup")
        check({self.dest(shared, 1648), self.dest(other, 2041)} == set(dedup), "dedup pair")
        candidates = self.model("iter")
        aliases = [key for key in obj if key.startswith("iter_")]
        check(len(aliases) == 6 and all(obj[k]["raw"] == obj["iter"]["raw"] for k in aliases),
              "materially different iterator aliases")
        nearest = self.local(BULK, candidates, "iterator proximity")
        check(self.dest(match, 195) == self.local(match, candidates, "replica iterator"),
              "outside nearest iterator")
        self.add(BULK, {23: self.malloc, 182: self.alloc_fail, 203: self.resume}, "other tree builder")
        self.bind(BULK, 135, shared, "outlined transfer and complementary live builder", [other])
        self.bind(BULK, 195, nearest, "trial nearest iterator with identical aliases", candidates)
        self.notes["evidence"]["bulk"] = dict(sibling=hex(match), outlined=hex(shared),
            steal=hex(steal), inlined=hex(other), alternatives=list(map(hex, candidates)), aliases=aliases)

    def run(self):
        self.initialize()
        self.error()
        self.display()
        self.shell()
        self.writer()
        self.receipt()
        self.serde()
        self.vector()
        self.family_map()
        self.liner()
        self.bulk()
        self.lines()
        return self.finish()

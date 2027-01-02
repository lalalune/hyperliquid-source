"""Disjoint forecasts for #3910. No prior destinations or subject text are inputs."""
import argparse
import bisect
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs

sys.path.insert(0, str(Path.cwd() / "tools"))
import unwind_compare_115 as u

HERE = Path(__file__).resolve().parent
RAY = Path("research/work-items/RE-009-i3910-rayon41")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Original registry compiler section indices, identified before placing any fields.
SUBJECTS = {
    0x15d1540: 49, 0x22a0fa0: 46, 0x22a11e0: 47, 0x22a1740: 53,
    0x22a1970: 51, 0x22a1cc0: 46, 0x2739190: 55, 0x2739240: 55,
    0x43086b0: -43, 0x4513370: 9, 0x4513970: 12, 0x45147f0: 7,
    0x4514870: 16, 0x4514d70: 7, 0x46f4560: -72,
}
TOP = 0x2b7f5b0
OTHER = 0x54423c0


def need(ok, label):
    if not ok:
        raise ValueError(label)


def one(items, label):
    xs = list(items)
    need(len(xs) == 1, (label, xs[:10], len(xs)))
    return xs[0]


def dump(x):
    return (json.dumps(x, sort_keys=True, indent=2) + "\n").encode()


def sha(b):
    return sha256(b).hexdigest()


def family(index):
    return "enums" if index < 0 else "shapes"


def models():
    corpus = json.loads((HERE / "compiler.json").read_bytes())
    selected = {}
    for a, idx in SUBJECTS.items():
        obj, = corpus[family(idx)]["selected"][str(abs(idx))]
        code = bytes.fromhex(obj["model"]["body"])
        fields = obj["model"]["fields"]
        need([(r["offset"], r["kind"], r["addend"]) for r in fields] ==
             [tuple(r[:3]) for r in obj["relocations"]], "raw compiler fields")
        need(all(r["kind"] in (2, 4, 9) and r["addend"] == -4
                 and code[r["offset"]:r["offset"]+4] == bytes(4) for r in fields),
             "expected unfilled rel32 fields")
        selected[a] = obj
    return selected


def stripped(code, fields):
    body = bytearray(code)
    for f in fields:
        k = f["offset"]
        body[k:k+4] = bytes(4)
    return bytes(body)


def place(model, a, destinations):
    result = bytearray.fromhex(model["body"])
    for f, addr in zip(model["fields"], destinations, strict=True):
        struct.pack_into("<i", result, f["offset"], addr + f["addend"] - a - f["offset"])
    return bytes(result)


class Blind:
    def __init__(self, fill, inputs):
        image = u.load_target()
        need(u.SHA256 == TARGET, "target")
        data = bytearray(image.data)
        for a, obj in inputs.items():
            size = obj["frame"]["range"]
            need(image.fdes[a]["end"] == a+size, (hex(a), "extent"))
            p = image._offset(".text", a)
            data[p:p+size] = bytes([fill])*size
        image.data = bytes(data)
        self.image = image
        self.excluded = set(inputs)
        self.starts = sorted(image.fdes)
        self.fdes = image.fdes
        self.decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.decoder.detail = True
        self.relative = {}
        counts = Counter()
        for p, k, v in struct.iter_unpack("<QQq", self.section(".rela.dyn")):
            counts[p] += 1
            if k == 8:
                self.relative[p] = v
        need(all(n == 1 for n in counts.values()), "ambiguous slot")
        self.indata = Counter(self.relative.values())
        self.desc = {}
        for p, visit in self.relative.items():
            if not self.inside(".data.rel.ro", p-24, 40) or visit not in self.fdes:
                continue
            create = self.relative.get(p+8)
            if create not in self.fdes or counts.get(p-16) or counts.get(p-8):
                continue
            if counts.get(p-24) and self.relative.get(p-24) not in self.fdes:
                continue
            drop, size, align, x, y = struct.unpack("<5Q", self.read(".data.rel.ro", p-24, 40))
            if drop or x or y or align not in (1, 2, 4, 8, 16, 32, 64):
                continue
            self.desc[p-24] = (size, align, visit, create)
        self.incoming = self.xrefs()
        self.reused = {}

    def size(self, a):
        return self.fdes[a]["end"] - a

    def inside(self, name, a, n):
        sec = self.image.secs[name]
        return sec["address"] <= a and a+n <= sec["address"]+sec["size"]

    def section(self, name):
        s = self.image.secs[name]
        return self.read(name, s["address"], s["size"])

    def read(self, name, a, n):
        need(self.inside(name, a, n), (name, hex(a), n))
        p = self.image._offset(name, a)
        return self.image.data[p:p+n]

    def body(self, a):
        need(a not in self.excluded, ("subject access", hex(a)))
        return self.image.body(a, self.size(a))

    def instructions(self, a):
        return self.decoder.disasm(self.body(a), a)

    def xrefs(self):
        """Conservative RIP-addressed loads/LEAs, call/jmp slots, E8/E9 immediates."""
        by = defaultdict(list)
        text = self.section(".text")
        base = self.image.secs[".text"]["address"]
        # A false positive can exclude a candidate. An absence is only in this census.
        pat = rb"(?=[\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25]|\xe8|\xe9)"
        keys = set(self.desc) | {p for p in self.relative if self.inside(".got", p, 8)}
        keys |= {a for a in self.starts if self.size(a) in (77, 101, 163, 164, 273)}
        for m in re.finditer(pat, text):
            pos = m.start()
            at = pos + (1 if text[pos] in (0xe8, 0xe9) else 2)
            if at+4 > len(text):
                continue
            addr = base+at+4+struct.unpack_from("<i", text, at)[0]
            if addr not in keys:
                continue
            owner = self.starts[bisect.bisect_right(self.starts, base+pos)-1]
            if owner not in self.excluded and owner <= base+pos and base+at+4 <= self.fdes[owner]["end"]:
                by[addr].append((owner, base+at))
        return by

    def disp(self, a, k):
        return a+k+4+struct.unpack_from("<i", self.body(a), k)[0]

    def methods(self, a):
        return [(ins.address, ins.mnemonic, self.disp(a, ins.address+ins.disp_offset-a))
                for ins in self.instructions(a) if ins.disp_size == 4 and any(
                    op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                    for op in ins.operands)]

    def descs(self, a):
        return [p for _, op, p in self.methods(a) if op == "lea" and p in self.desc]

    def same(self, model):
        b = bytes.fromhex(model["body"])
        return [a for a in self.starts if a not in SUBJECTS and self.size(a) == len(b)
                and stripped(self.body(a), model["fields"]) == b]

    def same_at(self, a, model):
        return stripped(self.body(a), model["fields"]) == bytes.fromhex(model["body"])

    def holes(self, seq):
        return [p for p in seq if not self.incoming[p] and not self.indata[p]]

    def tail(self, a):
        raw = self.body(a)
        need(len(raw) == 6 and raw[:2] == b"\xff\x25", ("tail", hex(a)))
        p = self.disp(a, 2)
        need(self.inside(".got", p, 8), ("GOT", hex(a)))
        return p

    def target(self, a, f):
        p = self.disp(a, f["offset"])
        if f["kind"] == 9:
            need(self.inside(".got", p, 8) and self.relative[p] in self.fdes, "GOT call")
        if f["kind"] == 4:
            need(p in self.fdes, "direct call")
        return p

    def witnesses(self, tabs, nested):
        left, right = self.descs(TOP), self.descs(OTHER)
        need(len(left) == len(right) == 45 and len(tabs) == 59, "descriptor counts")
        need(set(left) == {int(r["descriptor"], 16) for r in tabs}, "primary table")
        twins = {}
        for j, (p, q) in enumerate(zip(left, right)):
            need(p == left[0]+40*j and q == right[0]+40*j, "descriptor sequence")
            need(self.desc[p][:2] == self.desc[q][:2], "descriptor layout")
            twins[p] = q
        refs = []
        for top, path, visit, create in [(True, tabs, "visit", "constructor"),
                                         (False, nested, "visit", "create")]:
            for r in path:
                if not top and r['table'] == '-':
                    continue
                if not r[visit].startswith("0x"):
                    continue
                a = int(r[visit], 16)
                if a not in SUBJECTS:
                    continue
                p = int(r["descriptor" if top else "table"], 16)
                q = twins.get(p)
                need(self.desc[p][2:] == (a, int(r[create], 16)), "binding")
                refs.append(dict(slot=int(r["slot"]), child=None if top else int(r["child"]),
                                 start=a, table=p, methods=self.desc[p][2:],
                                 peer=q, peer_methods=self.desc[q][2:] if q else None))
        need({r["start"] for r in refs} == set(SUBJECTS), "reachability")
        return twins, refs


def project_options(b, models, evidence):
    """Project only repeated fields shared by independent Option codegen siblings."""
    pools = defaultdict(list)
    siblings = {}
    for idx in sorted({v for v in SUBJECTS.values() if v > 0 and v != 55}):
        a = next(k for k, v in SUBJECTS.items() if v == idx)
        m = models[a]
        hits = b.same(m)
        siblings[str(idx)] = list(map(hex, hits))
        for x in hits:
            for f in m["fields"]:
                if "list" in f:
                    key = "list-" + str(f["list"][0])
                elif "value" in f:
                    key = "word-" + str(f["value"])
                elif f.get("of") == "u64" or f.get("role") == "group":
                    key = f["role"]
                else:
                    continue
                pools[key].append((x, f["offset"], b.target(x, f)))
    out = {}
    for key, rows in sorted(pools.items()):
        need(len({x for x, _, _ in rows}) >= 3, "too few peers")
        out[key] = one({p for _, _, p in rows}, key)
    for k in range(2):
        word, pair = out[f"word-{k}"], out[f"list-{k}"]
        need(int.from_bytes(b.read(".rodata", word, 8), "little") == k, "constant")
        need(b.relative[pair] == word, "one-element list")
        vt = b.relative[pair+8]
        need(b.desc[vt] == (8, 8, b.relative[out["visit"]], b.relative[out["children"]]), "u64")
    need(b.relative[out["visit"]] == 0x14199b0 and b.relative[out["children"]] == 0x14196d0,
         "leaf roles")
    need(b"\x48\x83\x7f\x10\x02" in b.body(out["group"])[:64], "two-child group")
    evidence["options"] = dict(candidates=siblings, fields=pools, agreement=out)
    return out


def table_run(b, models, evidence):
    """Fit an increasing emission order to 52 independently referenced descriptors."""
    first, last = 0x648e5f8, 0x648eeb8
    block = list(range(first, last+40, 40))
    need(len(block) == 57 and all(p in b.desc for p in block), "descriptor run")
    fresh = {}
    for p in block:
        if b.incoming[p]:
            a, off = one(b.incoming[p], "independent caller")
            need(p in b.descs(a) and b.disp(a, off-a) == p and not b.indata[p], "LEA")
            fresh[p] = a
    need(len(fresh) == 52 and list(fresh.values()) == sorted(set(fresh.values())), "first-use order")
    holes = b.holes(block)
    ids = [a for a in SUBJECTS if 0x4512df0 <= a <= 0x4514df0]
    need(len(holes) == len(ids) == 5, "remaining descriptors")
    completed = {**fresh, **dict(zip(holes, ids))}
    need([completed[p] for p in block] == sorted(completed.values()), "order")
    for p, a in zip(holes, ids):
        item = one([f["leaf"] for f in models[a]["fields"] if "leaf" in f], "item")
        need(tuple(item[1:]) == b.desc[p][:2], "leaf ABI")
    # Leave out each observed edge. Keep only the order and layout constraints.
    controls = []
    for victim, source in fresh.items():
        known = {p: a for p, a in fresh.items() if p != victim}
        remaining = [p for p in block if p not in known]
        ordered = sorted(ids+[source])
        q = remaining[ordered.index(source)]
        need(q == victim and b.desc[q][:2] == b.desc[victim][:2], "held-out descriptor")
        controls.append([source, victim, q])
    # Explicitly show the collisions using the same multiple of 40.
    need(len({b.desc[p][:2] for p in holes}) == 4, "size alias")
    evidence["ordered_descriptors"] = dict(controls=controls, withheld=holes,
        derived=dict(zip(map(hex, ids), holes)), visited=[[p, *b.desc[p]] for p in block])
    return dict(zip(ids, holes))


def local_quantity(b, m, twin, result):
    """The initial direct-call hypothesis and a second, shape/liveness constrained one."""
    need(b.same_at(twin, m), "quantity peer")
    peers = b.same(m)
    p = one([x for x in peers if x < TOP], "direct option local peer")
    pilot = [b.target(p, f) for f in m["fields"][:2]]
    raw = [b.target(twin, f) for f in m["fields"][:2]]
    # The compact visitor is an inline pair, qword then a status-only zero-input leaf.
    ct, vt = raw
    got = [cell for _, op, cell in b.methods(vt) if op == "call"]
    leaves = [b.relative[p] for p in got]
    need(leaves == [0x14196d0, 0x14199b0], "compact quantity")
    calls = [x.operands[0].imm for x in b.instructions(vt)
             if x.mnemonic == "call" and x.operands[0].type == cs.CS_OP_IMM]
    need(len(calls) == 2 and b.size(calls[1]) == 12, "unit leaf")
    # Search all non-subject grouped pairs with these same two child roles.
    pairs = []
    for a in b.starts:
        if a in SUBJECTS or b.size(a) != 101:
            continue
        ps = b.descs(a)
        if len(ps) != 2:
            continue
        first, second = [b.desc[v] for v in ps]
        if first != (8, 8, leaves[1], leaves[0]) or second[:2] != (0, 1):
            continue
        if b.size(second[2]) != 12 or b.body(second[2]) != b.body(calls[1]):
            continue
        helper = b.disp(a, 92)
        need(b.body(a)[91] == 0xe8 and helper in b.fdes, "group")
        pairs.append(dict(start=a, descs=ps, helper=helper, relative=b.indata[a],
                          callers=b.incoming[a], leaf=second[2]))
    orphan = one([r for r in pairs if not r["relative"] and not r["callers"]], "quantity hole")
    v = orphan["start"]
    # The immediately preceding sibling uses the same first descriptor, the same unit
    # methods and the same group helper. Its descriptor binds a two-child initializer.
    before = b.starts[b.starts.index(v)-1]
    adjacent = one([r for r in pairs if r["start"] == before], "preceding quantity")
    need(adjacent["helper"] == orphan["helper"] and adjacent["descs"][0] == orphan["descs"][0]
         and b.desc[adjacent["descs"][1]] == b.desc[orphan["descs"][1]], "sibling roles")
    t, c = one([(q, r[3]) for q, r in b.desc.items() if r[:3] == (8, 8, before)], "initializer")
    need(c == b.starts[b.starts.index(before)-1] and b.descs(before) == adjacent["descs"],
         "constructor adjacent")
    constructor_pair(b, c, ct)
    result["quantity"] = dict(inline_peer=twin, peer_children=raw, direct_option_peer=p,
                              pilot=pilot, disjoint_pairs=pairs, selected=[c, v],
                              sibling_table=t, zero_input_calls=calls)
    return pilot, [c, v]


def constructor_pair(b, left, right):
    for a in (left, right):
        need(b.size(a) == 77 and b.body(a).startswith(bytes.fromhex("534889fbbf30000000")),
             "two-child allocation")
    points = [[b.disp(a, k) for k in (11, 73)] for a in (left, right)]
    fs = [{"offset": k} for k in (11, 73)]
    need(points[0] == points[1] and stripped(b.body(left), fs) == stripped(b.body(right), fs),
         "two-child constructors")


def local_pairs(b, twins, m, simple, evidence):
    """Map both distinct final fields via disjoint parent and visitor references."""
    candidates = [a for a in b.same(simple) if a < TOP]
    cands = [x for x in b.starts if x not in SUBJECTS and b.size(x) == 77 and
             b.body(x).startswith(bytes.fromhex("534889fbbf30000000"))]
    ctor = one(b.holes(cands), "two-child orphan")
    siblings = {}
    out = {}
    for table in (0x644b960, 0x644b988):
        owner, mirror = b.desc[table][2], b.desc[twins[table]][2]
        child, other = b.descs(owner), b.descs(mirror)
        need(len(child) == len(other) == 6, "six parts")
        need([b.desc[x][:2] for x in child] == [b.desc[x][:2] for x in other], "receiver roles")
        shape = [{"offset": k} for k in (18, 39, 63, 84, 108, 132, 291)]
        need(stripped(b.body(owner), shape) == stripped(b.body(mirror), shape), "slot twin")
        a, peer = b.desc[child[5]][2], b.desc[other[5]][2]
        need(b.same_at(peer, m), "final pair")
        u, v, make, visit = [b.target(peer, f) for f in m["fields"]]
        constructor_pair(b, ctor, make)
        need(b.same_at(visit, simple), "Option item type")
        # Match every nonlocal option import and both constant fields. No rel32
        # displacement is borrowed, only independently linked equal symbol addresses.
        anchors = lambda x: [b.target(x, f) for f in simple["fields"]]
        hits = [x for x in candidates if anchors(x) == anchors(visit)]
        local = one(hits, "option inside final pair")
        need(not b.indata[local] and not b.incoming[local], "direct-only near sibling")
        siblings[hex(a)] = dict(owner=owner, mirror=mirror, item=child[5], counterpart=other[5],
                                peer=peer, peer_constructor=make, peer_option=visit, local=local,
                                candidates=candidates, anchors=anchors(visit), local_ctor=ctor)
        out[a] = [u, v, ctor, local]
    need(out.keys() == {0x2739190, 0x2739240} and len({xs[-1] for xs in out.values()}) == 2,
         "distinct option types")
    evidence["nested_pair"] = dict(constructors=len(cands), siblings=siblings)
    return out


def time_pair(b, payload_descriptor, evidence):
    """Use the independently placed 12-byte time descriptor to identify the visit ABI."""
    size, align, v, c = b.desc[payload_descriptor]
    need((size, align) == (12, 4), "packed 12-byte receiver")
    tail = b.tail(v)
    got = [p for p, v in b.relative.items() if b.inside(".got", p, 8) and v in b.fdes]
    leaves = [p for p in got if b.size(b.relative[p]) == 6 and b.body(b.relative[p])[:2] == b"\xff\x25"]
    visits = [p for p in leaves if b.tail(b.relative[p]) == tail]
    visit = one(b.holes(visits), "packed time GOT")
    left = visit-8
    need(left in leaves and b.holes([left]) == [left] and b.relative[left] + 16 == b.relative[visit],
         "adjacent creation wrapper")
    need(b.relative[b.tail(b.relative[left])] == 0x141a020, "empty leaf")
    evidence["packed_time"] = dict(payload=payload_descriptor, item=[c, v], wrapper_dest=tail,
                                   candidate_visits=visits, callers={hex(p): b.incoming[p] for p in visits},
                                   selected=[left, visit], targets=[b.relative[left], b.relative[visit]])
    return [left, visit]


def history(b, nested, m, evidence):
    """The other five-child history in the same group supplies the trailing slots."""
    captures = {int(r["child"]): int(r["table"], 16) for r in nested if r["slot"] == "10"
                and r["table"].startswith("0x")}
    first, peer = [b.desc[captures[j]][2] for j in (0, 8)]
    need(first == 0x43086b0 and b.starts[b.starts.index(first)-1] == peer,
         "history neighbors")
    need(b.size(peer) == b.size(first), "same five-field length")
    ps = b.descs(peer)
    need(len(ps) == 5 and [b.desc[p][:2] for p in ps[2:]] == [(8, 8)]*3, "metadata layout")
    base = max(ps)
    demand = [tuple(f["leaf"][1:]) for f in m["fields"][:2]]
    # Two adjacent previously unreferenced descriptors of new shapes.
    holes = b.holes([p for p in b.desc if b.desc[p][:2] in demand])
    need([base+40, base+80] == sorted(holes), "history descriptor holes")
    need([b.desc[p][:2] for p in sorted(holes)] == demand, "history first-use layouts")
    final = b.target(peer, m["fields"][-1])
    need(b"\x48\x83\x7f\x10\x05" in b.body(final)[:64], "five-child group")
    need(b.desc[ps[3]][2:] == (0x14199b0, 0x14196d0), "middle word")
    before, after = b.tail(b.desc[ps[2]][2]), b.tail(b.desc[ps[4]][2])
    need(b.relative[before] == 0x141b3c0 and b.relative[after] == 0x14199b0,
         "nonzero and ordinary wrappers")
    evidence["history"] = dict(peer=peer, descriptors=ps, peer_layouts=[b.desc[p] for p in ps],
                               adjacent=sorted(holes), child_calls=[before, after], group=final)
    return sorted(holes) + ps[2:] + [final]


def guard(b, options, evidence):
    # Two distinct constructor contracts. A stored value plus a receiver-free
    # initializer. The selected NonZeroU64 role also occurs in a history.
    a, c = evidence["history"]["child_calls"]
    h = evidence["history"]["descriptors"]
    blank = b.tail(b.desc[h[2]][3])
    direct = b.tail(b.desc[h[4]][3])
    need(b.relative[blank] == 0x141a020 and b.relative[direct] == 0x14196d0, "guard initializers")
    peer = 0x26e6d40
    qword = [addr for _, op, addr in b.methods(peer) if op == "call"]
    need(qword == [direct, c], "qword wrappers")
    generic = [options["children"], options["visit"]]
    need(generic != qword and [b.relative[p] for p in generic] == [b.relative[p] for p in qword],
         "two equal logical roles, different GOT aliases")
    nonzero = [addr for _, op, addr in b.methods(b.starts[b.starts.index(peer)-1]) if op == "call"]
    need(nonzero[-1] == a and b.tail(b.relative[nonzero[0]]) == blank, "nonzero pair")
    equivalents = [p for p, target in b.relative.items()
                   if b.inside(".got", p, 8) and target == b.relative[a]]
    evidence["guard"] = dict(qword=qword, other_qword=generic, blank=blank,
                             nonzero_pair=nonzero, aliases=sorted(equivalents))
    return qword+[blank, a]


def match_controls(b, models):
    checks = []
    for a in (0x22a0fa0, 0x22a1740, 0x22a1970):
        m = models[a]
        rows = b.same(m)
        signature = lambda x: [b.target(x, f) for f in m["fields"]]
        for x in (p for p in rows if p < TOP):
            matches = [p for p in rows if p > TOP and signature(p) == signature(x)]
            counterpart = one(matches, "peer import signature")
            checks.append(dict(local=x, other=counterpart, imports=signature(x),
                               rejected=[v for v in rows if v > TOP and v != counterpart]))
    return checks


def project(fill):
    objects = models()
    b = Blind(fill, objects)
    templates = {a: obj["model"] for a, obj in objects.items()}
    refs = json.loads((HERE/"anchors.json").read_bytes())
    top, nested = refs["top"], refs["nested"]
    for r in nested:
        for k in ("visit_site", "create_site"):
            for x in r[k].split(","):
                if x.startswith("0x"):
                    need(not any(a <= int(x, 16) < b.fdes[a]["end"] for a in SUBJECTS),
                         "nested reference from a subject")
    twins, refs = b.witnesses(top, nested)
    evidence = dict(target=TARGET, callers=refs, tables=twins, roots=[TOP, OTHER],
                    compiler_sha256=sha((HERE/"compiler.json").read_bytes()))
    options = project_options(b, templates, evidence)
    large = table_run(b, templates, evidence)
    evidence["peer_controls"] = match_controls(b, templates)
    pairs = local_pairs(b, twins, templates[0x2739190], templates[0x22a1970], evidence)
    pairs[0x43086b0] = history(b, nested, templates[0x43086b0], evidence)
    pairs[0x46f4560] = guard(b, options, evidence)
    imports = {0x15d1540: time_pair(b, large[0x4513370], evidence)}
    for a in (0x22a0fa0, 0x22a11e0, 0x22a1740, 0x22a1970, 0x22a1cc0):
        twin = one({r["peer_methods"][0] for r in refs if r["start"] == a and r["peer"]},
                   "shared-slot twin")
        m = templates[a]
        need(b.same_at(twin, m), "counterpart")
        if a == 0x22a11e0:
            pilot, imports[a] = local_quantity(b, m, twin, evidence)
        else:
            imports[a] = [b.target(twin, f) for f in m["fields"] if f.get("of") == "far"]
            need(len(imports[a]) == 2, "far item")
    records, initial, revised = [], b"", b""
    for a, idx in SUBJECTS.items():
        m = templates[a]
        for r in refs:
            if r["start"] == a:
                need(list(b.desc[r["table"]][:2]) == m["receiver"][:2], "receiver ABI")
        entries, plan = [], []
        for j, f in enumerate(m["fields"]):
            if a in pairs:
                p = pairs[a][j]
                strategy = "history" if idx == -43 else "guard" if idx == -72 else "nested-pair"
            elif "leaf" in f:
                p, strategy = large[a], "ordered-descriptor"
            elif f.get("of") in ("far", "near"):
                p = imports[a][int(f["role"] == "visit")]
                strategy = {0x15d1540: "packed-time", 0x22a11e0: "quantity"}.get(a, "slot-twin")
            else:
                key = ("word-" + str(f["value"]) if "value" in f else
                       "list-" + str(f["list"][0]) if "list" in f else f["role"])
                p, strategy = options[key], "consensus-" + key
            other = pilot[j] if a == 0x22a11e0 and j < 2 else p
            entries.append(dict(index=j, offset=f["offset"], kind=f["kind"], addend=f["addend"],
                                strategy=strategy, address=p, pilot=other,
                                binding=b.relative.get(p) if f["kind"] == 9 else None))
            plan.append(p)
        first = place(m, a, [row["pilot"] for row in entries])
        second = place(m, a, plan)
        records.append(dict(start=a, index=idx, candidate_offset=len(revised), length=len(second),
                            first_sha256=sha(first), final_sha256=sha(second), fields=entries))
        initial += first
        revised += second
    need(len(initial) == len(revised) == 2958 and sum(len(r["fields"]) for r in records) == 92,
         "population")
    evidence.update(records=records, initial_sha256=sha(initial), revised_sha256=sha(revised))
    return {"forecast.json": dump(evidence), "initial.bin": initial, "placed.bin": revised}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--export", type=Path)
    args = ap.parse_args()
    baseline = project(0)
    for fill in (0xcc,):
        need(project(fill) == baseline, "subject contamination")
    print("15 complete FDEs (2958 B) replaced with 0x00 and 0xcc, identical forecasts")
    print("92 compiler fields, 45 paired descriptors, 52 ordered-descriptor holdout checks")
    for name, content in baseline.items():
        if args.export:
            (args.export/name).write_bytes(content)
        else:
            need((HERE/name).read_bytes() == content, name)
        print(name, sha(content))

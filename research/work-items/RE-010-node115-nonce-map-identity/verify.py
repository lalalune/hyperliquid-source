#!/usr/bin/env python3
"""RE-010 #3914: the nonce map of the five admission callers is the decoded address_to_nonce_set.

Static evidence read from the #115 ELF bytes with the shared decoder in tools/x86_115.py. Nothing is
executed. The script derives five groups of facts, compares them with the expectations written below
and with facts.json, and checks that each of six one-byte patches of the analysed code changes them.

1. The five callers of slot 0x64e7ef0 pass it the row returned by slot 0x64e7ee8 for the tracker at
   context +0x3af0 or +0x4660.
2. The row lookup 0x3be7e80 reads and passes only tracker +0xd8..+0x120.
3. The AgentTracker serializer 0x4d6fce0 writes "address_to_nonce_set" from tracker +0xd8, and both
   exchange serializers write "agent_tracker" from exchange +0x3af0 or +0x4660.
4. Direct calls link the AgentTracker deserializer 0x1ed1180 to the member decoder 0x1e2e860, its
   sequence visitor 0x2b54560 and the tuple reader 0x1ddf3b0.
5. Along the success path of 0x1ed1180, symbolic data flow moves the decoded member (or, when the
   member is absent, an empty map) to output +0xd8..+0x120.

    python3 verify.py            derive, compare and run the patch controls
    python3 verify.py --write    rewrite facts.json
"""
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOOKUP_SLOT, ADMIT_SLOT, MEMCPY_SLOT = 0x64E7EE8, 0x64E7EF0, 0x64DF508
LOOKUP, ADMIT, STR_KEY = 0x3BE7E80, 0x4228310, 0x57CF860
TRACKER_SER, DESER = 0x4D6FCE0, 0x1ED1180
FDES = {  # start: exact FDE end
    0x2C766E0: 0x2C767C9, 0x54848E0: 0x548519F, 0x54851A0: 0x5485A5F, 0x560DBB0: 0x560DC99,
    0x560DCA0: 0x560DD89, LOOKUP: 0x3BE7FB9, TRACKER_SER: 0x4D6FED9, 0x5480950: 0x548168C,
    0x5481900: 0x548263C, DESER: 0x1ED3F0E, 0x1E2E860: 0x1E2EBB3, 0x2B54560: 0x2B548C3,
    0x1DDF3B0: 0x1DDF7BF, 0x1D7F620: 0x1D9243F, 0x1F2BD40: 0x1F2F2AE,
}
# caller function: (lea rdi, lookup call, admission call)
CALLERS = {0x2C766E0: (0x2C76718, 0x2C76722, 0x2C7674C), 0x54848E0: (0x5484B99, 0x5484BA8, 0x5484BE0),
           0x54851A0: (0x5485459, 0x5485468, 0x54854A0), 0x560DBB0: (0x560DBE8, 0x560DBF2, 0x560DC1C),
           0x560DCA0: (0x560DCD8, 0x560DCE2, 0x560DD0C)}
EXCHANGE = {0x5480950: (0x5480E0B, 0x5480E3B), 0x5481900: (0x5481DBB, 0x5481DEB)}
EDGES = [(0x1D81D5F, DESER), (0x1F2C2FD, DESER), (0x1ED1953, 0x1E2E860), (0x1ED2A5B, 0x1E2E860),
         (0x1E2E925, 0x2B54560), (0x2B54606, 0x1DDF3B0), (0x2B546A7, 0x2B6C660)]
SAVE = [(0x1ED1958, 0x1ED19FA)]   # map path: store the member decoded at rsp+0x240 into rsp+0x3b8
MEMBER = {"present": [(0x1ED27BC, 0x1ED2800)], "absent": [(0x1ED2579, 0x1ED25C5)]}
REMOVALS = {"present": [(0x1ED2800, 0x1ED2811), (0x1ED284D, 0x1ED2892)],
            "absent": [(0x1ED2800, 0x1ED284B)]}
TAIL = [(0x1ED2892, 0x1ED2A38), (0x1ED2067, 0x1ED2078), (0x1ED2078, 0x1ED20B8), (0x1ED2106, 0x1ED210B),
        (0x1ED2136, 0x1ED218D)]
NAMES = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + ["r%d" % n for n in range(8, 16)]
VOLATILE = (0, 1, 2, 6, 7, 8, 9, 10, 11)
OUT = 14        # 0x1ed1191 keeps the output pointer in r14
PATCHES = [
    (0x5484B99 + 3, 0xF0, 0xF8, "caller tracker +0x3af0 -> +0x3af8"),
    (0x3BE7E93 + 3, 0x10, 0x28, "lookup hasher key +0x110 -> +0x128"),
    (0x4D6FE40 + 3, 0xD8, 0x90, "serializer field pointer +0xd8 -> +0x90"),
    (0x5481DD9 + 3, 0x60, 0x68, "exchange B tracker +0x4660 -> +0x4668"),
    (0x1ED19B3 + 4, 0xB8, 0xB0, "member save rsp+0x3b8 -> rsp+0x3b0"),
    (0x1ED29BE + 4, 0x18, 0xD0, "final copy rsp+0x318 -> rsp+0x3d0"),
]


def require(test, message):
    if not test:
        raise SystemExit("verify failed: " + message)


class Code:
    def __init__(self, image, patches=None):
        self.image, self.blob = image, bytearray(image.blob)
        for va, value in (patches or {}).items():
            self.blob[image.offset(va)] = value

    def read(self, va, count):
        at = self.image.offset(va)
        return bytes(self.blob[at:at + count])

    def block(self, start, end):
        rows, va = [], start
        while va < end:
            row = x.decode(self.read, va)
            rows.append(row)
            va = row.next
        require(va == end, "block %#x..%#x ends at an instruction boundary" % (start, end))
        return rows

    def cstr(self, va, length):
        return self.read(va, length).decode("ascii")


def mem(op):
    require(op[0] == "m" and op[2] is None, "plain memory operand")
    return op[1], op[4]


def callers(code):
    out = []
    for function, (lea, lookup, admit) in CALLERS.items():
        rows = code.block(lea, admit + 6)
        first = rows[0]
        require(first.op == "lea" and first.a == ("r", 7), "%#x starts with lea rdi" % lea)
        base, disp = mem(first.b)
        calls = [r for r in rows if r.op == "calli"]
        require([r.va for r in calls] == [lookup, admit], "two slot calls at %#x" % function)
        slots = [mem(r.a)[1] for r in calls]
        before = rows[1:rows.index(calls[0])]
        after = rows[rows.index(calls[0]) + 1:rows.index(calls[1])]
        rdi_kept = all(r.a != ("r", 7) for r in before)
        moves = [r for r in after if r.a == ("r", 6)]
        row_in_rsi = (len(moves) == 1 and moves[0].op == "mov" and moves[0].b == ("r", 0)
                      and all(r.a != ("r", 0) for r in after[:after.index(moves[0])]))
        out.append(dict(function="%#x" % function, tracker="%s+%#x" % (NAMES[base], disp),
                        slots=["%#x" % s for s in slots], rdi_kept=rdi_kept, row_in_rsi=row_in_rsi))
    return out


def lookup(code):
    tracked, loads, args, shifts, value = {7: 0}, set(), [], [], []
    for r in code.block(LOOKUP, FDES[LOOKUP]):
        for op in (r.a, r.b):
            if op and op[0] == "m" and op[1] in tracked and r.op != "lea":
                loads.add(tracked[op[1]] + op[4])
        if r.op in ("call", "calli"):
            args.append(["%#x" % (r.target or 0)] + ["%s=+%#x" % (NAMES[g], tracked[g])
                                                     for g in (7, 6, 2, 1, 8, 9) if g in tracked])
            for g in VOLATILE:
                tracked.pop(g, None)
            continue
        if r.op == "shl" and r.b and r.b[0] == "i":
            shifts.append(r.b[1])
        if r.va in (0x3BE7F3A, 0x3BE7F42, 0x3BE7F4B, 0x3BE7F4E):
            value.append([r.op, str(r.a), str(r.b)])
        if not r.a or r.a[0] != "r":
            continue
        dst = r.a[1]
        if r.op == "mov" and r.b and r.b[0] == "r" and r.b[1] in tracked:
            tracked[dst] = tracked[r.b[1]]
        elif r.op == "lea" and r.b[1] in tracked:
            tracked[dst] = tracked[r.b[1]] + r.b[4]
        elif r.op == "add" and dst in tracked and r.b[0] == "i":
            tracked[dst] += r.b[1]
        elif r.op not in ("cmp", "test", "push"):
            tracked.pop(dst, None)
    return dict(loads=["%#x" % v for v in sorted(loads)], calls=args, shifts=shifts, miss_value=value)


def tracker_serializer(code):
    tracked, consts, pairs, name = {6: 0}, {}, [], None
    for r in code.block(TRACKER_SER, FDES[TRACKER_SER]):
        if r.op == "call":
            if r.target == STR_KEY:
                name = code.cstr(consts[6], consts[2])
            elif name is not None:
                pairs.append([name, "%#x" % tracked[2] if 2 in tracked else None, "%#x" % r.target])
                name = None
            for g in VOLATILE:
                tracked.pop(g, None)
            continue
        if not r.a or r.a[0] != "r":
            continue
        dst = r.a[1]
        if r.op == "lea" and r.b[1] is None:
            consts[dst] = r.b[4]
        elif r.op == "mov" and r.b[0] == "i":
            consts[dst] = r.b[1]
        if r.op == "mov" and r.b[0] == "r" and r.b[1] in tracked:
            tracked[dst] = tracked[r.b[1]]
        elif r.op == "lea" and r.b[1] in tracked:
            tracked[dst] = tracked[r.b[1]] + r.b[4]
        elif r.op == "add" and dst in tracked and r.b[0] == "i":
            tracked[dst] += r.b[1]
        elif r.op not in ("cmp", "test", "push"):
            tracked.pop(dst, None)
    return pairs


def exchange(code):
    out = []
    for function, (start, end) in EXCHANGE.items():
        rows = code.block(start, end)
        name = code.cstr(rows[0].b[4], rows[1].b[1])
        field = rows[-4].b
        out.append(dict(function="%#x" % function, name=name, field="%s+%#x" % (NAMES[field[1]], field[4]),
                        first=[rows[0].op, rows[1].op, rows[3].target == STR_KEY],
                        serializer="%#x" % rows[-1].target, rsi=rows[-4].a == ("r", 6)))
    return out


def edges(code, image):
    out = []
    for site, target in EDGES:
        row = x.decode(code.read, site)
        out.append(["%#x" % site, "%#x" % (row.target or 0), "%#x" % image.fde(site)[0]])
    return out


class Flow:
    """Word-granular symbolic moves over rsp-relative and output-relative storage."""

    def __init__(self):
        self.regs, self.xmm, self.store = {}, {}, {}

    def reg(self, n):
        return self.regs.get(n, "in:%s" % NAMES[n])

    def where(self, op):
        base, disp = mem(op)
        if base is None:
            return ("abs", disp)
        if base == 4:
            return ("rsp", disp)
        held = self.reg(base)
        if held == "in:%s" % NAMES[OUT]:
            return ("out", disp)
        if isinstance(held, tuple):
            return (held[0], held[1] + disp)
        return ("*" + held, disp)

    def load(self, place, word=0):
        key = (place[0], place[1] + 8 * word)
        if key in self.store:
            return self.store[key]
        if place[0] == "abs":
            return "const:%#x" % key[1]
        return "at:%s+%#x" % key

    def run(self, code, blocks, tag):
        for start, end in blocks:
            for r in code.block(start, end):
                self.step(r, tag)

    def step(self, r, tag):
        a, b = r.a, r.b
        if r.op == "call":
            for g in VOLATILE:
                self.regs[g] = "ret:%#x@%#x:%s" % (r.target, r.va, NAMES[g])
            return
        if r.op == "calli":
            slot = mem(a)[1]
            if slot == MEMCPY_SLOT:
                dst, src, size = self.reg(7), self.reg(6), self.reg(2)
                require(isinstance(dst, tuple) and isinstance(src, tuple) and size.startswith("imm:"),
                        "memcpy arguments at %#x" % r.va)
                words = int(size[4:], 16) // 8
                moved = [self.load(src, i) for i in range(words)]
                for i, v in enumerate(moved):
                    self.store[(dst[0], dst[1] + 8 * i)] = v
            for g in VOLATILE:
                self.regs[g] = "ret:*%#x@%#x:%s" % (slot, r.va, NAMES[g])
            return
        if r.op in ("cmp", "test", "jcc", "jmp", "push", "pop"):
            return
        if r.op == "movx":
            if a[0] == "x" and b[0] == "m":
                place = self.where(b)
                self.xmm[a[1]] = (self.load(place, 0), self.load(place, 1))
            elif a[0] == "m" and b[0] == "x":
                place = self.where(a)
                for i, v in enumerate(self.xmm.get(b[1], ("x?", "x?"))):
                    self.store[(place[0], place[1] + 8 * i)] = v
            elif a[0] == "x" and b[0] == "x":
                self.xmm[a[1]] = self.xmm.get(b[1], ("x?", "x?"))
            return
        if r.op == "xorps" and a == b:
            self.xmm[a[1]] = ("imm:0x0", "imm:0x0")
            return
        if r.op == "lea":
            self.regs[a[1]] = self.where(b)
            return
        if r.op in ("mov", "movzx"):
            if b[0] == "i":
                value = "imm:%#x" % (b[1] & ((1 << 64) - 1))
            elif b[0] == "r":
                value = self.reg(b[1])
            else:
                value = self.load(self.where(b))
            if r.width < 8 and not (r.width == 4 and a[0] == "r" and b[0] == "i"):   # mov r32, imm zero-extends
                value = "w%d:%s" % (r.width, value)
            if a[0] == "r":
                self.regs[a[1]] = value
            else:
                self.store[self.where(a)] = value
            return
        if a and a[0] == "r":
            if r.op == "xor" and a == b:
                self.regs[a[1]] = "imm:0x0"
            else:
                self.regs[a[1]] = "%s@%#x" % (r.op, r.va)


def deserializer(code):
    save = Flow()
    save.run(code, SAVE, "save")
    saved = [save.load(("rsp", 0x3B8), i) for i in range(9)] + [save.load(("rsp", 0x120))]
    paths = {}
    for member, first in MEMBER.items():
        for removals, middle in REMOVALS.items():
            flow = Flow()
            flow.run(code, first + middle + TAIL, member)
            words = [flow.load(("out", 8 * i)) for i in range(45)]
            fields = [words[9 * f:9 * f + 9] for f in range(5)]
            paths["member %s, removals %s" % (member, removals)] = dict(
                field_0xd8=fields[3], first_words=[f[0] for f in fields], rax=flow.reg(0) == "in:r14",
                other_fields_use_0xd8_sources=any(w in fields[3] for f in (0, 1, 2, 4) for w in fields[f]
                                                  if w.startswith("at:")))
    return dict(saved_from_decoder=saved, paths=paths)


def analyse(image, patches=None):
    code = Code(image, patches)
    return dict(callers=callers(code), lookup=lookup(code), tracker_serializer=tracker_serializer(code),
                exchange_serializers=exchange(code), edges=edges(code, image), deserializer=deserializer(code))


def expectations(facts):
    """The claims of the packet, as predicates over the derived facts."""
    yield "callers", all(c["slots"] == ["%#x" % LOOKUP_SLOT, "%#x" % ADMIT_SLOT] and c["rdi_kept"]
                         and c["row_in_rsi"] for c in facts["callers"]) and sorted(
        c["tracker"].split("+")[1] for c in facts["callers"]) == ["0x3af0"] * 3 + ["0x4660"] * 2
    yield "lookup", (facts["lookup"]["loads"] == ["0xe0", "0xe8", "0x110", "0x118"]
                     and ["0x3ee6e80", "rdi=+0xf0"] in facts["lookup"]["calls"]
                     and ["0x3ec72b0", "rdx=+0xd8", "rsi=+0xf0"] in [[c[0]] + sorted(c[1:])
                                                                    for c in facts["lookup"]["calls"]]
                     and facts["lookup"]["shifts"] == [6, 6]
                     and [v[0] for v in facts["lookup"]["miss_value"]] == ["mov", "mov", "xorps", "movx"]
                     and [v[2] for v in facts["lookup"]["miss_value"][:2]] == ["('i', 0)", "('i', 8)"])
    yield "tracker serializer", facts["tracker_serializer"] == [
        ["user_to_main_agent", "0x0", "0x52c9980"], ["user_to_extra_agents", "0x48", "0x5272000"],
        ["agent_to_user", "0x90", "0x52a0ac0"], ["address_to_nonce_set", "0xd8", "0x52d8d30"],
        ["user_to_pending_agent_removals", "0x120", "0x52a7fc0"]]
    yield "exchange serializers", [(e["name"], e["field"], e["serializer"], e["rsi"]) for e in
                                   facts["exchange_serializers"]] == [
        ("agent_tracker", "r15+0x3af0", "%#x" % TRACKER_SER, True),
        ("agent_tracker", "r15+0x4660", "%#x" % TRACKER_SER, True)]
    yield "edges", all(e[1] == "%#x" % t for e, (s, t) in zip(facts["edges"], EDGES))
    saved = ["at:rsp+%#x" % (0x240 + 8 * i) for i in range(9)] + ["at:rsp+0x240"]
    empty = ["imm:0x0", "imm:0x8", "imm:0x0", "const:0x6422a30", "const:0x6422a38", "const:0x6422a40",
             "const:0x6422a48", "ret:0x29af3c0@0x1ed2580:rax", "ret:0x29af3c0@0x1ed2580:rdx"]
    paths = facts["deserializer"]["paths"]
    yield "deserializer", (facts["deserializer"]["saved_from_decoder"] == saved and all(
        p["field_0xd8"] == (["at:rsp+%#x" % (0x3B8 + 8 * i) for i in range(9)] if k.startswith("member present")
                            else empty) and p["rax"] and not p["other_fields_use_0xd8_sources"]
        for k, p in paths.items()) and len(paths) == 4)


def main():
    image = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE extent %#x" % start)
    rel = image.relative()
    require(rel.get(LOOKUP_SLOT) == LOOKUP and rel.get(ADMIT_SLOT) == ADMIT, "slot relocations")
    for function, (lea, lookup_call, admit_call) in CALLERS.items():
        require(image.fde(admit_call)[0] == function, "caller FDE %#x" % function)
    facts = analyse(image)
    failed = [name for name, ok in expectations(facts) if not ok]
    require(not failed, "expectations not met: %s" % failed)
    controls = []
    for va, before, after, what in PATCHES:
        require(image.blob[image.offset(va)] == before, "patch site %#x (%s)" % (va, what))
        try:
            patched = analyse(image, {va: after})
            broken = [name for name, ok in expectations(patched) if not ok]
        except (SystemExit, x.EvidenceError) as err:
            broken = ["halt: %s" % err]
        require(broken, "patch control not detected: " + what)
        controls.append(dict(va="%#x" % va, bytes="%02x->%02x" % (before, after), what=what, broken=broken))
    result = dict(target=TARGET, facts=facts, patch_controls=controls)
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "facts.json").write_text(text)
    require((HERE / "facts.json").read_text() == text, "facts.json differs from the derived facts")
    print("verified: %d callers, %d serializer fields, %d deserializer paths, %d patch controls detected"
          % (len(facts["callers"]), len(facts["tracker_serializer"]), len(facts["deserializer"]["paths"]),
             len(controls)))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""RE-010 #3914: the sequence form of the #115 AgentTracker decoder 0x1ed1180.

Static evidence read from the #115 ELF bytes. Paths are decoded by tools/x86_115.py and the census uses
capstone. Nothing is executed. The word-level engine (Flow, walk, Code) is the one in
RE-010-node115-agent-tracker-restore-link/verify.py, loaded by path and pinned by its SHA-256. The script

1. checks the digest, the exact FDE extent of 0x1ed1180 and the memcpy slot;
2. walks four explicit paths from the entry 0x1ed1180 through the '[' arm (0x1ed19ff) to the return, one
   for each combination of element 3 and element 4 present or absent. Every conditional branch on a path
   has a stated outcome. The element decoders and has_next are modelled by their result sizes;
3. derives the source of each of the 45 output words (0x168 bytes at the output pointer, rdi), and the
   words in the intermediate slots;
4. records the element arms (required elements 0 and 2; elements 1, 3 and 4 defaulted), the default
   constants, the decoder call sites of both forms and the object form's "missing field" arms;
5. compares everything with the claims below and with facts.json, and checks that each of fourteen
   one-byte patches breaks a claim.

    python3 verify.py            derive, compare and run the patch controls
    python3 verify.py --write    rewrite facts.json
"""
import hashlib
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ENGINE = HERE.parent / "RE-010-node115-agent-tracker-restore-link" / "verify.py"
ENGINE_SHA256 = "99663a9db0c4d5b19f72dd5355a60cdf92a420d819c2761d3ffd4cd5f9ed3cff"


def load_engine():
    digest = hashlib.sha256(ENGINE.read_bytes()).hexdigest()
    if digest != ENGINE_SHA256:
        raise SystemExit("verify failed: engine digest %s" % digest)
    spec = importlib.util.spec_from_file_location("agent_tracker_restore_link", ENGINE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


link = load_engine()
x, cx, require, NAMES = link.x, link.cx, link.require, link.NAMES

TARGET = link.TARGET
FN, FN_END = 0x1ED1180, 0x1ED3F0E
WORDS = 45
HAS_NEXT, END_SEQ, KEYS, INVALID_LENGTH, CUSTOM = 0x1DBE700, 0x1D77CF0, 0x29AF3C0, 0x2CF1300, 0x2E31FB0
MISSING_TEMPLATE, NAME_TABLE, EMPTY_TABLE, KEYS_ARG = 0x4325C4, 0x5D2E07, 0x6422A30, 0x6420040
# The '[' arm calls one decoder per element, in this order: (call site, decoder).
ELEMENTS = [(0x1ED1B05, 0x1E363C0), (0x1ED21BD, 0x1E2C090), (0x1ED236A, 0x1E30F40), (0x1ED2A5B, 0x1E2E860),
            (0x1ED2E87, 0x1E33CD0)]
DECODERS = {decoder for _, decoder in ELEMENTS}
FIELD_NAMES = ["user_to_main_agent", "user_to_extra_agents", "agent_to_user", "address_to_nonce_set",
               "user_to_pending_agent_removals"]

# Branch outcomes shared by the four paths: input starts with '[', the depth guard passes (mode 0),
# elements 0..2 are present and decode, has_next succeeds, the depth is restored, end_seq succeeds.
BASE = {
    0x1ED11A4: "fall", 0x1ED11C9: "taken", 0x1ED1221: "taken",
    0x1ED1A08: "fall", 0x1ED1A10: "fall", 0x1ED1A1B: "fall", 0x1ED1A24: "fall",
    0x1ED1A60: "taken", 0x1ED1AEF: "fall", 0x1ED1B27: "taken",
    0x1ED1C55: "taken", 0x1ED21A7: "fall", 0x1ED21DF: "fall",
    0x1ED233D: "taken", 0x1ED2354: "fall", 0x1ED238C: "fall",
    0x1ED2407: "taken", 0x1ED2DFE: "taken",
    0x1ED1B50: "fall", 0x1ED1B58: "fall", 0x1ED1BA3: "taken", 0x1ED1BC9: "fall", 0x1ED2166: "fall",
}
ELEMENT3 = {"present": {0x1ED2A45: "fall", 0x1ED2A7D: "fall"}, "absent": {0x1ED2A45: "taken"}}
ELEMENT4 = {"present": {0x1ED2E71: "fall", 0x1ED2EA9: "fall"}, "absent": {0x1ED2E71: "taken"}}
STOP = 0x1ED218D                    # after `mov rax, r14`, before the epilogue
# Slots read at these instructions (before they execute): name -> (va, region offset, words)
WATCH = {
    "element 3 saved": (0x1ED2AD2, 0x40, 9),
    "elements 0..3 assembled": (0x1ED30E2, 0x240, 36),
    "result before end_seq": (0x1ED3125, 0x578, WORDS),
    "result after end_seq": (0x1ED1B86, 0x240, WORDS),
    "final copy source": (0x1ED216C, 0x6E0, WORDS - 2),
}
PATCHES = [
    (0x1ED2AC3 + 4, 0x40, 0x38, "element 3 save word 0 rsp+0x40 -> rsp+0x38"),
    (0x1ED30AA + 5, 0x40, 0x48, "assembly reads element 3 from rsp+0x48"),
    (0x1ED30D9 + 5, 0x18, 0x10, "assembly writes element 3 at rsp+0x310 (+0xd0)"),
    (0x1ED30F2 + 1, 0x20, 0x18, "assembly copy 0x120 -> 0x118 bytes"),
    (0x1ED30FD + 4, 0x98, 0x90, "element 4 word 0 at rsp+0x690"),
    (0x1ED1B7B + 1, 0x68, 0x60, "end_seq copy 0x168 -> 0x160 bytes"),
    (0x1ED2170 + 4, 0xE0, 0xE8, "final copy source rsp+0x6e0 -> rsp+0x6e8"),
    (0x1ED2D95 + 5, 0x08, 0x09, "element 3 default word 1: 8 -> 9"),
    (0x1ED2F82 + 2, 0x08, 0x09, "element 4 default word 1: 8 -> 9"),
    (0x1ED2A45 + 1, 0x85, 0x84, "element 3 presence test jne -> je"),
    (0x1ED2A5B + 1, 0x00, 0x01, "element 3 decoder 0x1e2e860 -> 0x1e2e861"),
    (0x1ED1C28 + 4, 0xB8, 0xB0, "element 0 save word 0 rsp+0x3b8 -> rsp+0x3b0"),
    (0x1ED2229 + 4, 0xF8, 0xF0, "element 1 save word 0 rsp+0x1f8 -> rsp+0x1f0"),
    (0x1ED23DA + 4, 0x80, 0x88, "element 2 save word 0 rsp+0x180 -> rsp+0x188"),
]


class SeqFlow(link.Flow):
    """The engine's Flow with result models for the element decoders and has_next.

    A decoder writes its 9-word result at rdi; has_next writes its 2-word result at rdi and may change the
    `first` flag word of the SeqAccess at rsi (+8), not its deserializer pointer (+0). Loads and lea through
    an index register give an unknown register value."""

    def __init__(self):
        super().__init__()
        self.seen = {}

    def call(self, r, label):
        rdi, rsi = self.reg(7), self.reg(6)
        super().call(r, label)
        if r.op != "call":
            return
        if r.target in DECODERS:
            require(isinstance(rdi, tuple), "decoder result pointer at %#x" % r.va)
            self.write(rdi, 0x48, ["%#x@%#x:w%d" % (r.target, r.va, k) for k in range(9)], r.va)
        elif r.target == HAS_NEXT:
            require(isinstance(rdi, tuple) and isinstance(rsi, tuple), "has_next pointers at %#x" % r.va)
            self.write(rdi, 0x10, ["has_next@%#x:w%d" % (r.va, k) for k in range(2)], r.va)
            self.write((rsi[0], rsi[1] + 8), 8, None, r.va)

    def step(self, r):
        for name, (va, base, count) in WATCH.items():
            if r.va == va:
                self.seen[name] = [self.load(("rsp", base), k) for k in range(count)]
        if any(o is not None and o[0] == "m" and o[2] is not None for o in (r.a, r.b)):
            require(r.a is not None and r.a[0] == "r", "indexed store at %#x" % r.va)
            self.regs[r.a[1]] = "indexed@%#x" % r.va
            return
        super().step(r)


def element(i):
    site, decoder = ELEMENTS[i]
    return ["%#x@%#x:w%d" % (decoder, site, k) for k in range(9)]


def default(site):
    return (["imm:0x0", "imm:0x8", "imm:0x0"] + ["const:%#x" % (EMPTY_TABLE + 8 * k) for k in range(4)]
            + ["ret:%#x@%#x:%s" % (KEYS, site, g) for g in ("rax", "rdx")])


def slot_expect(name, want):
    if name == "element 3 saved":
        return element(3)
    if name == "final copy source":
        return want[2:]
    return want[:WATCH[name][2]]


def expected(e3, e4):
    head = element(0) + element(1) + element(2)
    return (head + (element(3) if e3 == "present" else default(0x1ED2D87))
            + (element(4) if e4 == "present" else default(0x1ED2F77)))


def paths(code):
    out = {}
    for e3 in ("present", "absent"):
        for e4 in ("present", "absent"):
            decisions = {**BASE, **ELEMENT3[e3], **ELEMENT4[e4]}
            flow = SeqFlow()
            branches = link.walk(code, FN, decisions, STOP, flow)
            output = [flow.load(("*in:rdi", 0), k) for k in range(WORDS)]
            want = expected(e3, e4)
            calls = [["%#x" % va, label] + [str(p[g]) for g in ("rdi", "rsi")] for va, label, p in flow.calls]
            slots = {name: link.match(words, slot_expect(name, want)) for name, words in flow.seen.items()}
            out["element 3 %s, element 4 %s" % (e3, e4)] = dict(
                branches=len(branches), output=link.match(output, want), rax=flow.reg(0), r14=flow.reg(14),
                calls=calls, slots=slots)
    return out


def show(code, va):
    r = x.decode(code.read, va)
    out = ["%#x" % va, r.op if r.op != "jcc" else {4: "je", 5: "jne", 7: "ja"}.get(r.cc, "jcc%d" % r.cc)]
    for o in (r.a, r.b):
        if o is None:
            continue
        if o[0] == "r":
            out.append(NAMES[o[1]])
        elif o[0] == "m":
            out.append("[abs %#x]" % o[4] if o[1] is None else "[%s%+#x]" % (NAMES[o[1]], o[4]))
        else:
            out.append("%#x" % (o[1] & ((1 << 64) - 1)))
    if r.target is not None:
        out.append("%#x" % r.target)
    return out


LABELS = {
    "sequence opener": (0x1ED121E, 0x1ED1221), "object opener": (0x1ED1227, 0x1ED122A),
    "element 0 absent": (0x1ED1AE7, 0x1ED1AEF, 0x1ED25D8, 0x1ED25DA),
    "element 1 absent": (0x1ED219F, 0x1ED21A7, 0x1ED22C2, 0x1ED22CE, 0x1ED22DA),
    "element 2 absent": (0x1ED234C, 0x1ED2354, 0x1ED25F5, 0x1ED25FA),
    "element 3 absent": (0x1ED2A3D, 0x1ED2A45, 0x1ED2D80, 0x1ED2D87),
    "element 4 absent": (0x1ED2E69, 0x1ED2E71, 0x1ED2F70, 0x1ED2F77),
    "object missing 0x12": (0x1ED1D8E, 0x1ED1D9A, 0x1ED1DC2, 0x1ED1DD4),
    "object missing 0xd": (0x1ED24DD, 0x1ED24E9, 0x1ED250E, 0x1ED251D),
}


def labels(code):
    return {name: [show(code, va) for va in sites] for name, sites in LABELS.items()}


def census(image):
    """Direct calls and template uses in the whole of 0x1ed1180."""
    rows = link.sweep(image, FN, FN_END)
    calls, template = {}, []
    for ins in rows:
        if ins.mnemonic == "call" and ins.operands[0].type == cx.X86_OP_IMM:
            calls.setdefault("%#x" % ins.operands[0].imm, []).append("%#x" % ins.address)
        for op in ins.operands:
            if (op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RIP
                    and ins.address + ins.size + op.mem.disp == MISSING_TEMPLATE):
                template.append("%#x" % ins.address)
    keep = ["%#x" % d for d in sorted(DECODERS)] + ["%#x" % HAS_NEXT, "%#x" % INVALID_LENGTH, "%#x" % KEYS]
    tls = [["%#x" % i.address, i.mnemonic, i.op_str] for i in rows if 0x1ED22B0 <= i.address < 0x1ED2320]
    return dict(calls={k: calls.get(k, []) for k in keep}, missing_template=template, element1_default_arm=tls)


def data(image):
    rel = image.relative()
    blob = image.blob
    names = blob[image.offset(NAME_TABLE):image.offset(NAME_TABLE) + sum(map(len, FIELD_NAMES))].decode()
    at = lambda va, n: blob[image.offset(va):image.offset(va) + n]
    table = [["%#x" % (EMPTY_TABLE + 8 * k), at(EMPTY_TABLE + 8 * k, 8).hex(), "%#x" % rel.get(EMPTY_TABLE + 8 * k, 0)]
             for k in range(4)]
    template = at(MISSING_TEMPLATE, 20).hex()
    return dict(names=names, empty_table=table, missing_template=template)


def analyse(image, patches=None):
    code = link.Code(image, patches)
    return dict(paths=paths(code), labels=labels(code))


def expectations(facts):
    for name, p in facts["paths"].items():
        e3, e4 = ("present" in part for part in name.split(", "))
        ok = (p["output"]["all"] and all(s["all"] for s in p["slots"].values())
              and set(p["slots"]) == set(WATCH) - (set() if e3 else {"element 3 saved"})
              and p["rax"] == "in:rdi" and p["r14"] == "in:rdi")
        modelled = [c for c in p["calls"] if c[1] in ["%#x" % d for d in DECODERS]]
        sites = [i for i in range(5) if (i != 3 or e3) and (i != 4 or e4)]
        ok = ok and modelled == [["%#x" % ELEMENTS[i][0], "%#x" % ELEMENTS[i][1], "('rsp', 576)", "in:rsi"]
                                 for i in sites]
        others = {c[1] for c in p["calls"]} - {"%#x" % d for d in DECODERS}
        ok = ok and others == {"%#x" % HAS_NEXT, "%#x" % END_SEQ, "memcpy"} | (
            {"%#x" % KEYS} if not (e3 and e4) else set())
        ok = ok and all(c[2:] == ["('rsp', 576)", "('rsp', 464)"] for c in p["calls"] if c[1] == "%#x" % HAS_NEXT)
        ok = ok and all(c[2] == "('abs', %d)" % KEYS_ARG for c in p["calls"] if c[1] == "%#x" % KEYS)
        yield name, ok
    lab = facts["labels"]
    tail = lambda name: [row[1:] for row in lab[name]]
    yield "labels", (
        tail("sequence opener") == [["cmp", "rsi", "0x5b"], ["je", "0x1ed19ff"]]
        and tail("object opener") == [["cmp", "rsi", "0x7b"], ["jne", "0x1ed32bd"]]
        and tail("element 0 absent") == [["cmp", "[rsp+0x241]", "0x1"], ["jne", "0x1ed25ca"], ["xor", "rdi", "rdi"],
                                         ["call", "0x2cf1300"]]
        and tail("element 1 absent") == [["cmp", "[rsp+0x241]", "0x1"], ["jne", "0x1ed22b0"],
                                         ["mov", "[rsp+0x1f8]", "0x0"], ["mov", "[rsp+0x200]", "0x8"],
                                         ["mov", "[rsp+0x208]", "0x0"]]
        and tail("element 2 absent") == [["cmp", "[rsp+0x241]", "0x1"], ["jne", "0x1ed25e7"], ["mov", "rdi", "0x2"],
                                         ["call", "0x2cf1300"]]
        and tail("element 3 absent") == [["cmp", "[rsp+0x241]", "0x1"], ["jne", "0x1ed2d80"],
                                         ["lea", "rdi", "[abs 0x6420040]"], ["call", "0x29af3c0"]]
        and tail("element 4 absent") == [["cmp", "[rsp+0x241]", "0x1"], ["jne", "0x1ed2f70"],
                                         ["lea", "rdi", "[abs 0x6420040]"], ["call", "0x29af3c0"]]
        and tail("object missing 0x12") == [["lea", "rax", "[abs 0x5d2e07]"], ["mov", "[rsp+0x48]", "0x12"],
                                            ["lea", "rdi", "[abs 0x4325c4]"], ["call", "0x2e31fb0"]]
        and tail("object missing 0xd") == [["lea", "rax", "[abs 0x5d2e2d]"], ["mov", "[rsp+0x48]", "0xd"],
                                           ["lea", "rdi", "[abs 0x4325c4]"], ["call", "0x2e31fb0"]])


CLAIMED_CENSUS = {
    "calls": {"0x1e2c090": ["0x1ed16e3", "0x1ed21bd"], "0x1e2e860": ["0x1ed1953", "0x1ed2a5b"],
              "0x1e30f40": ["0x1ed176a", "0x1ed236a"], "0x1e33cd0": ["0x1ed1877", "0x1ed2e87"],
              "0x1e363c0": ["0x1ed17f0", "0x1ed1b05"],
              "0x1dbe700": ["0x1ed1a53", "0x1ed1c48", "0x1ed2330", "0x1ed23fa", "0x1ed2df1"],
              "0x2cf1300": ["0x1ed25da", "0x1ed25fa"],
              "0x29af3c0": ["0x1ed2251", "0x1ed2580", "0x1ed2818", "0x1ed2d87", "0x1ed2f77"]},
    "missing_template": ["0x1ed1dc2", "0x1ed250e"],
}


def main():
    image = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    require(image.exact_fde(FN) == (FN, FN_END), "FDE extent %#x" % FN)
    names = link.slots(image)
    require(names["%#x" % link.MEMCPY_SLOT] == "memcpy", "memcpy slot")
    facts = analyse(image)
    failed = [name for name, ok in expectations(facts) if not ok]
    require(not failed, "expectations not met: %s" % failed)
    counted = census(image)
    require({k: counted[k] for k in CLAIMED_CENSUS} == CLAIMED_CENSUS, "census %s" % counted)
    tables = data(image)
    require(tables["names"] == "".join(FIELD_NAMES), "name table %r" % tables["names"])
    require(NAME_TABLE + len(FIELD_NAMES[0]) + len(FIELD_NAMES[1]) == 0x5D2E2D, "agent_to_user name address")
    require(tables["empty_table"] == [["0x6422a30", "0" * 16, "0x450150"], ["0x6422a38", "0" * 16, "0x0"],
                                      ["0x6422a40", "0" * 16, "0x0"], ["0x6422a48", "0" * 16, "0x0"]], "empty table")
    require(tables["missing_template"] == b"\x0fmissing field `\xc0\x01`\x00".hex(), "missing field template")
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
    result = dict(target=TARGET, engine=ENGINE_SHA256, facts=facts, census=counted, data=tables,
                  patch_controls=controls)
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "facts.json").write_text(text)
    require((HERE / "facts.json").read_text() == text, "facts.json differs from the derived facts")
    print("verified: %d paths x %d words, %d labelled arms, %d decoder call pairs, %d patch controls detected"
          % (len(facts["paths"]), WORDS, len(LABELS), len(DECODERS), len(controls)))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""RE-010 #3914: the object form of the #115 AgentTracker decoder 0x1ed1180.

Static evidence read from the #115 ELF bytes. Paths are decoded by tools/x86_115.py and the census uses
capstone. Nothing is executed. The word-level engine (Flow, Code, match, sweep, terminals) is the one in
RE-010-node115-agent-tracker-restore-link/verify.py, loaded by path and pinned by its SHA-256. The script

1. checks the digest, the exact FDE extent of 0x1ed1180, the memcpy slot and the key-scanner slot;
2. reads the field names that each '{' arm compares a key with (two movabs immediates or rip-relative
   16-byte constants per name) and the key-length jump table at 0x5d0e1c;
3. walks explicit paths from the entry through the '{' arm and its key loop (0x1ed12d0, one key per
   iteration) to the return, or to the call that builds a "missing field" error. A branch met more than
   once has one stated outcome per visit. The key-length jump 0x1ed136b takes the table entry of the
   stated key length; base, bias and bound are decoded from the analysed bytes. The field decoders,
   has_next_key, the key scanner and the two drops are modelled by what they write;
4. derives the source of each of the 45 output words (0x168 bytes at the output pointer, rdi), the value
   each presence test reads, and the words of each saved field when the map ends;
5. takes a census of every store to the presence and word-1 slots and checks that the stores outside the
   object arm cannot reach the presence tests;
6. compares everything with the claims below and with facts.json, and checks that each of fourteen
   one-byte patches breaks a claim.

    python3 verify.py            derive, compare and run the patch controls
    python3 verify.py --write    rewrite facts.json
"""
import hashlib
import importlib.util
import json
import pathlib
import struct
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
CS = link.capstone.Cs(link.capstone.CS_ARCH_X86, link.capstone.CS_MODE_64)
CS.detail = True
FN, FN_END = 0x1ED1180, 0x1ED3F0E
WORDS = 45
NICHE = "imm:0x8000000000000000"
HAS_KEY, END_MAP, KEYS, CUSTOM = 0x1DB9350, 0x1D77B70, 0x29AF3C0, 0x2E31FB0
SCAN_SLOT, SCANNER = 0x64E08F8, 0x5C56B60
DROPS = {0x1DA4FA0: 0x48, 0x1D9A6F0: 0x48}       # drop_in_place of the removals / nonce-set slot
MISSING_TEMPLATE, EMPTY_TABLE, KEYS_ARG = 0x4325C4, 0x6422A30, 0x6420040
LOOP, DISPATCH, TABLE_LEA, BIAS_ADD, BOUND_CMP = 0x1ED12D0, 0x1ED136B, 0x1ED12AE, 0x1ED1356, 0x1ED135A
STOP = 0x1ED218D                    # after `mov rax, r14`, before the epilogue

# Name-table order. call: the object-form call of the decoder; save: its store of word 0 into the
# presence slot `slot`; places: where the nine result words are kept when the map ends (the words the
# assembly at 0x1ed2892..0x1ed2a21 reads, directly or through the map-end moves 0x1ed1d2e..0x1ed1d73).
FIELDS = [
    dict(name="user_to_main_agent", decoder=0x1E363C0, call=0x1ED17F0, save=0x1ED180F, slot=0x10,
         places=[0x10, 0x28] + [0xE8 + 8 * k for k in range(7)]),
    dict(name="user_to_extra_agents", decoder=0x1E2C090, call=0x1ED16E3, save=0x1ED1702, slot=0x8,
         places=[0x8, 0x20] + [0xA0 + 8 * k for k in range(7)]),
    dict(name="agent_to_user", decoder=0x1E30F40, call=0x1ED176A, save=0x1ED1789, slot=0x0,
         places=[0x0, 0x18] + [0x140 + 8 * k for k in range(7)]),
    dict(name="address_to_nonce_set", decoder=0x1E2E860, call=0x1ED1953, save=0x1ED19F2, slot=0x120,
         places=[0x3B8 + 8 * k for k in range(9)]),
    dict(name="user_to_pending_agent_removals", decoder=0x1E33CD0, call=0x1ED1877, save=0x1ED189E, slot=0x30,
         places=[0x30, 0x178] + [0x208 + 8 * k for k in range(7)]),
]
BY_NAME = {f["name"]: f for f in FIELDS}
DECODERS = {f["decoder"] for f in FIELDS}
# Bytes each arm compares the key with: (key offset, kind, instruction, bytes compared). "imm" is a movabs
# immediate xored with 8 key bytes; "xmm" is the 16-byte rip-relative operand of pcmpeqb, of which the
# first n lanes hold key bytes (movd/movzx zero the rest, so those lanes must be zero for a match).
PIECES = {
    "agent_to_user": [(0, "imm", 0x1ED1370, 8), (5, "imm", 0x1ED1381, 8)],
    "user_to_extra_agents": [(0, "xmm", 0x1ED1401, 16), (16, "xmm", 0x1ED140E, 4)],
    "address_to_nonce_set": [(0, "xmm", 0x1ED142E, 16), (16, "xmm", 0x1ED143B, 4)],
    "user_to_main_agent": [(0, "xmm", 0x1ED14C1, 16), (16, "xmm", 0x1ED14D1, 2)],
    "user_to_pending_agent_removals": [(0, "xmm", 0x1ED1557, 16), (14, "xmm", 0x1ED1564, 16)],
}
# The key loads that feed those comparisons: (instruction, key offset, width).
KEY_LOADS = {
    "agent_to_user": [(0x1ED136D, 0, 8), (0x1ED137D, 5, 8)],
    "user_to_extra_agents": [(0x1ED13FD, 0, 16), (0x1ED1409, 16, 4)],
    "address_to_nonce_set": [(0x1ED142A, 0, 16), (0x1ED1436, 16, 4)],
    "user_to_main_agent": [(0x1ED14BD, 0, 16), (0x1ED14C9, 16, 2)],
    "user_to_pending_agent_removals": [(0x1ED1553, 0, 16), (0x1ED155F, 14, 16)],
}

ENTRY = {0x1ED11A4: "fall", 0x1ED11C9: "taken", 0x1ED1221: "fall", 0x1ED122A: "fall", 0x1ED1255: "fall"}
GUARD = {"enabled": {0x1ED1239: "fall", 0x1ED1241: "fall", 0x1ED124C: "fall"},
         "disabled": {0x1ED1239: "taken"}}
KEY = {0x1ED12E8: "fall", 0x1ED12F6: "fall", 0x1ED130D: "fall", 0x1ED1348: "fall", 0x1ED135E: "fall"}
MAP_END = {0x1ED12E8: "fall", 0x1ED12F6: "taken"}
# One iteration of a field arm: the key matches, is not a repeat, ':' follows at once, the decoder is Ok.
ARMS = {
    "agent_to_user": {0x1ED1391: "fall", 0x1ED13A8: "fall", 0x1ED13BB: "fall", 0x1ED13D3: "fall",
                      0x1ED13DD: "taken", 0x1ED1750: "fall", 0x1ED1759: "fall", 0x1ED1790: "fall"},
    "user_to_extra_agents": {0x1ED1424: "taken", 0x1ED1610: "fall", 0x1ED1623: "fall", 0x1ED163B: "fall",
                             0x1ED1645: "taken", 0x1ED16C9: "fall", 0x1ED16D2: "fall", 0x1ED170A: "fall"},
    "address_to_nonce_set": {0x1ED1424: "fall", 0x1ED1450: "fall", 0x1ED1468: "fall", 0x1ED147B: "fall",
                             0x1ED1493: "fall", 0x1ED149D: "taken", 0x1ED1939: "fall", 0x1ED1942: "fall",
                             0x1ED1975: "fall"},
    "user_to_main_agent": {0x1ED14E6: "fall", 0x1ED14FE: "fall", 0x1ED1511: "fall", 0x1ED1529: "fall",
                           0x1ED1533: "taken", 0x1ED17D6: "fall", 0x1ED17DF: "fall", 0x1ED1817: "fall"},
    "user_to_pending_agent_removals": {0x1ED1579: "taken", 0x1ED1670: "fall", 0x1ED1683: "fall",
                                       0x1ED169B: "fall", 0x1ED16A5: "taken", 0x1ED185D: "fall",
                                       0x1ED1866: "fall", 0x1ED18A6: "fall"},
}
# After the map: presence tests in this order (field, branch, outcome when present). A missing required
# field stops at the call that builds its error.
PRESENCE = [("user_to_main_agent", 0x1ED1D88, "taken"), ("user_to_extra_agents", 0x1ED2241, "taken"),
            ("agent_to_user", 0x1ED24D7, "taken"), ("address_to_nonce_set", 0x1ED2573, "taken"),
            ("user_to_pending_agent_removals", 0x1ED280F, "taken")]
MISSING_CALL = {"user_to_main_agent": 0x1ED1DD4, "agent_to_user": 0x1ED251D}
TAIL = {"enabled": {0x1ED2A32: "taken", 0x1ED206D: "fall"}, "disabled": {0x1ED2A32: "fall"}}
FINISH = {0x1ED20B8: "taken", 0x1ED2109: "taken", 0x1ED2166: "fall"}
# The value each presence test reads, taken before the instruction runs: va -> (field, place).
TESTS = {0x1ED1D85: ("user_to_main_agent", ("reg", 2)), 0x1ED223E: ("user_to_extra_agents", ("reg", 1)),
         0x1ED24CF: ("agent_to_user", ("rsp", 0x0)), 0x1ED2568: ("address_to_nonce_set", ("rsp", 0x120)),
         0x1ED280A: ("user_to_pending_agent_removals", ("rsp", 0x30))}
MAP_DONE = 0x1ED1D2E                # has_next_key said no key: the saved fields are read from here
ASSEMBLED = 0x1ED2A29               # elements 0..3 copied to rsp+0x410, element 4 stored at rsp+0x530
DEFAULT_SITES = {"user_to_extra_agents": 0x1ED2251, "address_to_nonce_set": 0x1ED2580,
                 "user_to_pending_agent_removals": 0x1ED2818}

PATHS = {
    "all five, name-table order": dict(keys=[f["name"] for f in FIELDS]),
    "all five, reverse order": dict(keys=[f["name"] for f in reversed(FIELDS)]),
    "required two only": dict(keys=["agent_to_user", "user_to_main_agent"]),
    "all five, guard disabled": dict(keys=[f["name"] for f in FIELDS], guard="disabled"),
    "user_to_main_agent missing": dict(keys=["user_to_extra_agents", "agent_to_user", "address_to_nonce_set",
                                             "user_to_pending_agent_removals"]),
    "agent_to_user missing": dict(keys=["user_to_main_agent", "user_to_pending_agent_removals"]),
}
PATCHES = [
    (0x1ED180F + 4, 0x10, 0x08, "user_to_main_agent save word 0 rsp+0x10 -> rsp+0x8"),
    (0x1ED1702 + 4, 0x08, 0x10, "user_to_extra_agents save word 0 rsp+0x8 -> rsp+0x10"),
    (0x1ED1789 + 2, 0x14, 0x0C, "agent_to_user save stores rcx (the niche) instead of rdx"),
    (0x1ED189E + 4, 0x30, 0x38, "removals save word 0 rsp+0x30 -> rsp+0x38"),
    (0x1ED1D66 + 4, 0xD8, 0xD0, "map end moves user_to_main_agent word 0 to rsp+0xd0"),
    (0x1ED2942 + 4, 0x30, 0x38, "assembly reads agent_to_user words 0..1 from rsp+0x138"),
    (0x1ED2885 + 4, 0x30, 0x38, "assembly reads removals word 0 from rsp+0x38"),
    (0x1ED2262 + 8, 0x08, 0x09, "user_to_extra_agents default word 1: 8 -> 9"),
    (0x1ED2841 + 1, 0x08, 0x09, "removals default word 1: 8 -> 9"),
    (0x1ED1D88 + 1, 0x85, 0x84, "user_to_main_agent presence test jne -> je"),
    (0x1ED17F0 + 1, 0xCB, 0xCC, "user_to_main_agent decoder 0x1e363c0 -> 0x1e363c1"),
    (0x1ED1356 + 3, 0xF3, 0xF2, "key-length bias -0xd -> -0xe"),
    (0x1ED1370 + 2, 0x61, 0x62, "agent_to_user name byte 0 'a' -> 'b'"),
    (0x1ED14C1 + 4, 0xE7, 0xE8, "user_to_main_agent name constant moved by one byte"),
]


class ObjFlow(link.Flow):
    """The engine's Flow with models for the calls of the '{' arm.

    A field decoder writes its 9-word result at rdi. has_next_key writes its 2-word result at rdi and may
    change the `first` flag word of the MapAccess at rsi (+8). The key scanner (slot 0x64e08f8) writes 3
    words at rdi. A drop may change the 0x48 bytes at rdi. Indexed loads and SSE compares give unknown
    values; bit tests write no register."""

    def __init__(self):
        super().__init__()
        self.seen, self.tests = {}, {}

    def call(self, r, label):
        rdi, rsi = self.reg(7), self.reg(6)
        super().call(r, label)
        if r.op == "call" and r.target in DECODERS:
            require(isinstance(rdi, tuple), "decoder result pointer at %#x" % r.va)
            self.write(rdi, 0x48, ["%#x@%#x:w%d" % (r.target, r.va, k) for k in range(9)], r.va)
        elif r.op == "call" and r.target == HAS_KEY:
            require(isinstance(rdi, tuple) and isinstance(rsi, tuple), "has_next_key pointers at %#x" % r.va)
            self.write(rdi, 0x10, ["has_key@%#x:w%d" % (r.va, k) for k in range(2)], r.va)
            self.write((rsi[0], rsi[1] + 8), 8, None, r.va)
        elif r.op == "call" and r.target in DROPS:
            require(isinstance(rdi, tuple), "drop pointer at %#x" % r.va)
            self.write(rdi, DROPS[r.target], None, r.va)
        elif r.op == "calli" and label == "*%#x" % SCAN_SLOT:
            require(isinstance(rdi, tuple), "scanner result pointer at %#x" % r.va)
            self.write(rdi, 0x18, ["scan@%#x:w%d" % (r.va, k) for k in range(3)], r.va)

    def step(self, r):
        if r.va == MAP_DONE:
            self.seen["map end"] = {f["name"]: self.saved(f) for f in FIELDS}
        if r.va == ASSEMBLED:
            self.seen["assembled"] = [self.load(("rsp", 0x410), k) for k in range(WORDS)]
        if r.va in TESTS:
            field, place = TESTS[r.va]
            self.tests[field] = self.reg(place[1]) if place[0] == "reg" else self.load(place)
        if r.op in ("btr", "bt"):
            return
        if r.op in ("pcmpeqb", "pand", "movd"):
            self.xmm[r.a[1]] = ("x?", "x?")
            return
        if any(o is not None and o[0] == "m" and o[2] is not None for o in (r.a, r.b)):
            require(r.a is not None and r.a[0] == "r", "indexed store at %#x" % r.va)
            self.regs[r.a[1]] = "indexed@%#x" % r.va
            return
        super().step(r)

    def saved(self, f):
        return [self.load(("rsp", place)) for place in f["places"]] + [self.load(("rsp", f["slot"]))]


def table(code):
    """Decode base, bias and bound of the key-length jump from the analysed bytes."""
    lea, add, cmp = (x.decode(code.read, va) for va in (TABLE_LEA, BIAS_ADD, BOUND_CMP))
    require(lea.op == "lea" and lea.a == ("r", 3) and lea.b[1] is None, "table base lea")
    require(add.op == "add" and add.a == ("r", 1) and add.b[0] == "i", "key-length bias")
    require(cmp.op == "cmp" and cmp.a == ("r", 1) and cmp.b[0] == "i", "key-length bound")
    base, bias, bound = lea.b[4], add.b[1], cmp.b[1]
    entries = {}
    for index in range(bound + 1):
        entries[index - bias] = base + struct.unpack("<i", code.read(base + 4 * index, 4))[0]
    return base, bias, bound, entries


def walk(code, start, decisions, stop, flow, lengths):
    """Run `flow` along one path. decisions: va -> list of outcomes, one per visit, in order. `lengths`
    gives the key length for each visit of the key-length jump."""
    _, _, _, entries = table(code)
    pending = {va: list(v) for va, v in decisions.items()}
    jumps = list(lengths)
    va, seen, steps = start, [], 0
    while va != stop:
        r = x.decode(code.read, va)
        steps += 1
        require(steps < 40000, "path from %#x does not reach %#x" % (start, stop))
        require(r.op != "ret" and (r.op != "jmpi" or va == DISPATCH), "path leaves at %#x" % va)
        flow.step(r)
        if r.op == "jcc":
            require(pending.get(va), "unstated branch or extra visit at %#x" % va)
            outcome = pending[va].pop(0)
            seen.append(["%#x" % va, outcome, "%#x" % r.target])
            va = r.target if outcome == "taken" else r.next
        elif r.op == "jmpi":
            require(jumps, "unstated key length at %#x" % va)
            length = jumps.pop(0)
            require(length in entries, "key length %d outside the table" % length)
            seen.append(["%#x" % va, "length %d" % length, "%#x" % entries[length]])
            va = entries[length]
        elif r.op == "jmp":
            require(r.target is not None, "indirect jump at %#x" % va)
            va = r.target
        else:
            va = r.next
    require(not jumps and all(not v for v in pending.values()), "every stated branch is met")
    return seen


def plan(spec):
    """Branch outcomes (one list per branch, in visit order) and key lengths of a path."""
    decisions = {}

    def add(table_):
        for va, outcome in table_.items():
            decisions.setdefault(va, []).append(outcome)

    guard = spec.get("guard", "enabled")
    add(ENTRY)
    add(GUARD[guard])
    for name in spec["keys"]:
        add(KEY)
        add(ARMS[name])
    add(MAP_END)
    present = set(spec["keys"])
    stop = STOP
    for name, va, outcome in PRESENCE:
        if name in present:
            add({va: outcome})
            continue
        add({va: "fall" if outcome == "taken" else "taken"})
        if name in MISSING_CALL:
            stop = MISSING_CALL[name]
            break
    if stop == STOP:
        add(TAIL[guard])
        add(FINISH)
    return decisions, [len(name) for name in spec["keys"]], stop


def element(name):
    f = BY_NAME[name]
    return ["%#x@%#x:w%d" % (f["decoder"], f["call"], k) for k in range(9)]


def default(name):
    return (["imm:0x0", "imm:0x8", "imm:0x0"] + ["const:%#x" % (EMPTY_TABLE + 8 * k) for k in range(4)]
            + ["ret:%#x@%#x:%s" % (KEYS, DEFAULT_SITES[name], g) for g in ("rax", "rdx")])


def expected_output(keys):
    out = []
    for f in FIELDS:
        out += element(f["name"]) if f["name"] in keys else default(f["name"])
    return out


def paths(code):
    out = {}
    for name, spec in PATHS.items():
        decisions, lengths, stop = plan(spec)
        flow = ObjFlow()
        branches = walk(code, FN, decisions, stop, flow, lengths)
        row = dict(branches=len(branches), stop="%#x" % stop, tests=flow.tests,
                   jumps=[b for b in branches if b[1].startswith("length")])
        calls = [["%#x" % va, label] + [str(p[g]) for g in ("rdi", "rsi")] for va, label, p in flow.calls]
        row["decoder_calls"] = [c[:2] for c in calls if c[1] in ["%#x" % d for d in DECODERS]]
        row["map_end"] = flow.seen.get("map end")
        if stop == STOP:
            want = expected_output(spec["keys"])
            row["output"] = link.match([flow.load(("*in:rdi", 0), k) for k in range(WORDS)], want)
            row["assembled"] = link.match(flow.seen["assembled"], want)
            row["rax"], row["r14"] = flow.reg(0), flow.reg(14)
        else:
            row["error_call"] = dict(rdi=str(flow.reg(7)), rsi=str(flow.reg(6)),
                                     name=str(flow.load(("rsp", 0x40))), length=flow.load(("rsp", 0x48)))
        out[name] = row
    return out


def names(code):
    """The field name each arm compares a key with, rebuilt from the compared bytes."""
    out = {}
    for name, pieces in PIECES.items():
        size = max(offset + (n if kind == "xmm" else 8) for offset, kind, _, n in pieces)
        text, problems, sources = [None] * size, [], []
        for offset, kind, va, n in pieces:
            r = x.decode(code.read, va)
            if kind == "imm":
                require(r.op == "mov" and r.b[0] == "i", "movabs at %#x" % va)
                chunk = struct.pack("<Q", r.b[1] & (1 << 64) - 1)
                sources.append(["key+%d" % offset, "imm@%#x" % va, 8])
            else:
                require(r.op == "pcmpeqb" and r.b[0] == "m" and r.b[1] is None, "pcmpeqb constant at %#x" % va)
                chunk = code.read(r.b[4], 16)
                sources.append(["key+%d" % offset, "%#x" % r.b[4], n])
                if any(chunk[n:]):
                    problems.append("lanes %d.. of %#x not zero" % (n, r.b[4]))
                chunk = chunk[:n]
            for k, byte in enumerate(chunk):
                if text[offset + k] not in (None, byte):
                    problems.append("overlap differs at %d" % (offset + k))
                text[offset + k] = byte
        loads = []
        for va, _, _ in KEY_LOADS[name]:
            ins = next(CS.disasm(code.read(va, 16), va))
            memory = [op for op in ins.operands if op.type == cx.X86_OP_MEM]
            require(len(memory) == 1 and memory[0].mem.base == cx.X86_REG_RAX, "key load at %#x" % va)
            loads.append([ins.mnemonic, memory[0].mem.disp, memory[0].size])
        ok = None not in text and not problems
        out[name] = dict(text=bytes(text).decode("latin-1") if ok else None, problems=problems,
                         loads=loads, length=size, sources=sources)
    return out


def census(image):
    """Every store to a presence or word-1 slot in 0x1ed1180, and whether stores outside the object arm's
    saves can reach a presence test (direct jumps followed, calls fall through)."""
    rows = link.sweep(image, FN, FN_END)
    slots = sorted({f["slot"] for f in FIELDS} | {0x18, 0x20, 0x28, 0x178})
    stores = []
    for ins in rows:
        if ins.mnemonic in ("cmp", "test", "lea") or ins.mnemonic.startswith("j"):
            continue
        for op in ins.operands:
            if (op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RSP and not op.mem.index
                    and op.access & link.capstone.CS_AC_WRITE and any(op.mem.disp < s + 8 and op.mem.disp + op.size > s
                                                             for s in slots)):
                stores.append(["%#x" % ins.address, ins.mnemonic, ins.op_str])
    known = {"%#x" % f["save"] for f in FIELDS} | {"0x1ed1742", "0x1ed17c8", "0x1ed184f", "0x1ed188c"}
    init = {"0x1ed127e", "0x1ed1286", "0x1ed128e", "0x1ed1296", "0x1ed129e", "0x1ed12b5", "0x1ed12ba",
            "0x1ed12bf", "0x1ed12c7", "0x1ed12cb"}
    reach = []
    for row in stores:
        if row[0] in known or row[0] in init:
            continue
        hits = [t for t in TESTS if "goal" in link.terminals(rows, int(row[0], 16), t)]
        reach.append([row[0], ["%#x" % t for t in hits]])
    return dict(stores=stores, other_stores_reaching_tests=reach)


def labels(code):
    """The two missing-field arms: name, length, template and constructor."""
    out = {}
    for name, (lea_name, length, lea_template, call) in {
            "user_to_main_agent": (0x1ED1D8E, 0x1ED1D9A, 0x1ED1DC2, 0x1ED1DD4),
            "agent_to_user": (0x1ED24DD, 0x1ED24E9, 0x1ED250E, 0x1ED251D)}.items():
        rows = [x.decode(code.read, va) for va in (lea_name, length, lea_template, call)]
        text = code.read(rows[0].b[4], rows[1].b[1])
        out[name] = dict(name_va="%#x" % rows[0].b[4], length=rows[1].b[1], name=text.decode("latin-1"),
                         template="%#x" % rows[2].b[4], call="%#x" % rows[3].target)
    return out


def tests(code):
    """Each presence test: the compare that reads the slot and the branch that the walks take when the
    field is present (stated as "taken"; jne = the word is not the 0x8000000000000000 niche)."""
    out = {}
    for (va, (field, _)), (name, branch, _) in zip(sorted(TESTS.items()), PRESENCE):
        require(field == name, "presence order")
        compare = next(CS.disasm(code.read(va, 16), va))
        jcc = x.decode(code.read, branch)
        out[field] = ["%s %s" % (compare.mnemonic, compare.op_str), "%#x" % branch,
                      {4: "je", 5: "jne"}.get(jcc.cc, "jcc%s" % jcc.cc) if jcc.op == "jcc" else jcc.op]
    return out


def analyse(image, patches=None):
    code = link.Code(image, patches)
    base, bias, bound, entries = table(code)
    return dict(paths=paths(code), names=names(code), missing_arms=labels(code), presence_tests=tests(code),
                table=dict(base="%#x" % base, bias=bias, bound=bound,
                           entries={str(k): "%#x" % v for k, v in sorted(entries.items())}))


def expectations(facts):
    for name, p in facts["paths"].items():
        spec = PATHS[name]
        keys = set(spec["keys"])
        tests_ok = True
        for field, value in p["tests"].items():
            f = BY_NAME[field]
            tests_ok = tests_ok and value == ("%#x@%#x:w0" % (f["decoder"], f["call"]) if field in keys else NICHE)
        calls_ok = p["decoder_calls"] == [["%#x" % BY_NAME[k]["call"], "%#x" % BY_NAME[k]["decoder"]]
                                          for k in spec["keys"]]
        jumps_ok = [j[1:] for j in p["jumps"]] == [["length %d" % len(k), facts["table"]["entries"][str(len(k))]]
                                                   for k in spec["keys"]]
        saved_ok = all(p["map_end"][k] == element(k) + [element(k)[0]] for k in keys)
        missing = [f["name"] for f in FIELDS if f["name"] not in keys]
        stop = MISSING_CALL.get(next((m for m in missing if m in MISSING_CALL), None), STOP)
        ok = tests_ok and calls_ok and jumps_ok and saved_ok and p["stop"] == "%#x" % stop
        if stop == STOP:
            ok = ok and p["output"]["all"] and p["assembled"]["all"] and p["rax"] == "in:rdi" and p["r14"] == "in:rdi"
            ok = ok and set(p["tests"]) == {t[0] for t in TESTS.values()}
        else:
            arm = facts["missing_arms"][next(m for m in missing if m in MISSING_CALL)]
            ok = ok and p["error_call"]["rdi"] == "('abs', %d)" % MISSING_TEMPLATE and p["error_call"]["name"] == \
                "('abs', %d)" % int(arm["name_va"], 16) and p["error_call"]["length"] == "imm:%#x" % arm["length"]
        yield name, ok
    named = facts["names"]
    yield "names", all(named[k]["text"] == k and named[k]["length"] == len(k) for k in PIECES)
    yield "key loads", all([row[1:] for row in named[k]["loads"]] == [[o, w] for _, o, w in KEY_LOADS[k]]
                           for k in PIECES)
    arms = facts["missing_arms"]
    yield "missing arms", (arms["user_to_main_agent"]["name"] == "user_to_main_agent"
                           and arms["agent_to_user"]["name"] == "agent_to_user"
                           and all(a["template"] == "%#x" % MISSING_TEMPLATE and a["call"] == "%#x" % CUSTOM
                                   for a in arms.values()))
    yield "presence tests", facts["presence_tests"] == {
        "user_to_main_agent": ["cmp rdx, rax", "0x1ed1d88", "jne"],
        "user_to_extra_agents": ["cmp rcx, rax", "0x1ed2241", "jne"],
        "agent_to_user": ["cmp qword ptr [rsp], rax", "0x1ed24d7", "jne"],
        "address_to_nonce_set": ["cmp qword ptr [rsp + 0x120], rax", "0x1ed2573", "jne"],
        "user_to_pending_agent_removals": ["cmp qword ptr [rsp + 0x30], rax", "0x1ed280f", "jne"]}
    entries = facts["table"]["entries"]
    arms_at = {13: "0x1ed136d", 18: "0x1ed14bd", 20: "0x1ed13fd", 30: "0x1ed1553"}
    yield "table", (facts["table"]["base"] == "0x5d0e1c" and sorted(map(int, entries)) == list(range(13, 31))
                    and all(entries[str(n)] == arms_at.get(n, "0x1ed1580") for n in range(13, 31)))


def main():
    image = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    require(image.exact_fde(FN) == (FN, FN_END), "FDE extent %#x" % FN)
    names_ = link.slots(image)
    require(names_["%#x" % link.MEMCPY_SLOT] == "memcpy", "memcpy slot")
    require(image.relative().get(SCAN_SLOT) == SCANNER, "key scanner slot")
    facts = analyse(image)
    failed = [name for name, ok in expectations(facts) if not ok]
    require(not failed, "expectations not met: %s" % failed)
    counted = census(image)
    require(not any(hits for _, hits in counted["other_stores_reaching_tests"]),
            "a store outside the saves reaches a presence test: %s" % counted["other_stores_reaching_tests"])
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
    result = dict(target=TARGET, engine=ENGINE_SHA256, facts=facts, census=counted, patch_controls=controls)
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "facts.json").write_text(text)
    require((HERE / "facts.json").read_text() == text, "facts.json differs from the derived facts")
    print("verified: %d paths, %d names, %d stores in the census, %d patch controls detected"
          % (len(facts["paths"]), len(facts["names"]), len(counted["stores"]), len(controls)))


if __name__ == "__main__":
    main()

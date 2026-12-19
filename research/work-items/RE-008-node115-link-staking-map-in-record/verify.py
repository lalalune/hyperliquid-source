#!/usr/bin/env python3
"""RE-008 #3928: is node #115's link-staking map part of the live engine record, and does the writer chain from the
dispatch edge 0x5489ea6 update it in place?

Static only. The ELF is read and authenticated; every fact is re-derived from its bytes, FDE extents, LSDA call-site
rows, jump tables, relocations and decoded instructions. The binary is never executed. `CFG`, `Flow` (the register
flow that tracks ENG = engine and REC = the record [engine+0x450] points to), `require` and the Image view are imported
from the landed packet RE-008-node115-apply-block-height-order/verify.py (which imports Image from
RE-008-node115-link-staking-second-write-exits/verify.py). This file adds jump-table edges for the chain frames that
dispatch through tables, runs the flow frame by frame along the chain, derives which action word selects the router's
link-staking arm and checks where the chain's word comes from, lists every caller of the two core slots with the
record offset it passes (layout A +0x40a0, layout B +0x4c10), checks that the whole-state encoders serialize the same
record offsets under the key `staking_link_tracker`, and names one check per claim. Each control mutates bytes in
memory and must be rejected by the check it targets.

    python3 research/work-items/RE-008-node115-link-staking-map-in-record/verify.py            # check vs records.json
    python3 research/work-items/RE-008-node115-link-staking-map-in-record/verify.py --write    # rewrite records.json
"""

import argparse
import ast
import copy
import hashlib
import importlib.util
import json
import struct
import sys
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS = HERE / "records.json"
ELF = ROOT / "artifacts/node/115/hl-node"
spec = importlib.util.spec_from_file_location(
    "apply_order", HERE.parent / "RE-008-node115-apply-block-height-order" / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
L, require, CheckFailed, h, norm = V.L, V.require, V.CheckFailed, V.h, V.norm
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP  # noqa: E402

SLOT = V.SLOT            # engine+0x450 holds the record pointer
DISPATCH = V.DISPATCH    # 0x54897e0, called by apply with rsi = &engine.record_slot
EXEC = 0x5605EE0         # callee of the dispatch edges 0x5489ea6 (mode 0) and 0x548a3ad; walks a 0x128-byte action array
STEP = 0x5601BE0         # called by EXEC for one array element (0x56095cd); passes its rcx on unchanged
WRAP = 0x55F4D60         # calls the router at 0x55f50b4 and 0x55f5281 with its incoming rcx
ROUTER = 0x54A3A00       # action router (one jump table indexed by the action word [rcx])
HANDLER = 0x54F56C0      # link-staking handler: tests payload +0x3d, then finalize (slot) or request prerequisite
PREREQ = 0x5611BD0       # request prerequisite: staking-user lookup, then the request core (slot)
FINALIZE = L.FINALIZE    # 0x469fe90, finalize core (two writer calls)
REQUEST = L.REQUEST      # 0x469fa60, request core (one writer call)
WRITER = L.WRITER        # 0x3ce1080, shared map writer
MAP = 0x40A0             # record offset of the map the finalize and request cores receive (layout A)
MAP_B = 0x4C10           # the same map in the layout-B record, 0xb70 higher (RE-009-node115-state-writer-layout-pair)
HEADER = 0x20            # bytes of the map value the writer stores through its map argument
MODE_CMP, MODE_BRANCH = 0x54F5CE1, 0x54F5CE5  # cmp byte [rcx+0x3d], 0 ; je request arm
MODE_BYTE = 0x3D

# (frame, call site, expected target, argument register, expected record offset). A slot target is
# (slot va, function its R_X86_64_RELATIVE relocation names).
EDGES = [
    (DISPATCH, V.CHAIN_EDGE, EXEC, "rsi", 0),
    (DISPATCH, 0x548A3AD, EXEC, "rsi", 0),
    (EXEC, 0x56095CD, STEP, "rsi", 0),
    (STEP, 0x5601C76, WRAP, "rsi", 0),
    (WRAP, 0x55F50B4, ROUTER, "rsi", 0),
    (WRAP, 0x55F5281, ROUTER, "rsi", 0),
    (ROUTER, 0x54A3DBC, HANDLER, "rsi", 0),
    (HANDLER, 0x54F5D28, (L.FINALIZE_SLOT, FINALIZE), "rsi", MAP),
    (HANDLER, 0x54F5EFF, PREREQ, "rsi", 0),
    (PREREQ, 0x5611D3C, (L.REQUEST_SLOT, REQUEST), "rsi", MAP),
    (FINALIZE, 0x46A0288, WRITER, "rsi", MAP),
    (FINALIZE, 0x46A02B6, WRITER, "rsi", MAP),
    (REQUEST, 0x469FE49, WRITER, "rsi", MAP),
]
FRAMES = [DISPATCH, EXEC, STEP, WRAP, ROUTER, HANDLER, PREREQ, FINALIZE, REQUEST, WRITER]
FINALIZE_CALL, REQUEST_CALL = 0x54F5D28, 0x54F5EFF
# Router index: mov r15, rcx (entry); ...; mov rax, [r15]; sub rax, BASE; mov ecx, DEFAULT; cmovae rcx, rax;
# lea rax, [rip+table]; movsxd rcx, [rax+rcx*4]; add rcx, rax; jmp rcx.
ROUTER_SAVE, ROUTER_LOAD, ROUTER_SUB, ROUTER_DEFAULT, ROUTER_CMOV = 0x54A3A11, 0x54A3A6A, 0x54A3A6D, 0x54A3A73, 0x54A3A78
ROUTER_INDEX_LOAD, ROUTER_JMP = 0x54A3A83, 0x54A3A8A
HANDLER_CALL = 0x54A3DBC
HANDLER_WORD = 0x91      # the only action word whose router arm reaches HANDLER_CALL (check action_word)
# Whole-state encoder (called on state = [ctx+0x450], RE-008-node115-panic-window-readers) and its field encoder for
# the same record offset (RE-009-state-encoder-layout-115 row 57). ENCODER_B is the layout-B twin of ENCODER
# (RE-009-node115-state-writer-layout-pair).
ENCODER, ENCODER_CALL, FIELD_ENC = 0x5480950, 0x54813C6, 0x5675030
ENCODER_B, ENCODER_B_CALL = 0x5481900, 0x5482376
SNAP_CALLER, SNAP_CALL = 0x4E4B860, 0x4E4B8DE  # last frame of the snapshot path; its rsi is the state pointer
KEY_CALL, KEY_FN, VALUE_JMP, VALUE_FN = 0x5675053, 0x57CF860, 0x567506C, 0x5363E30
KEY = b"staking_link_tracker"


# ------------------------------------------------------------------------------------------------ CFG with jump tables
def is_add_rr(i, r):
    ops = i.operands
    return (i.mnemonic == "add" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG
            and norm(i.reg_name(ops[0].reg)) == r)


class TCFG(V.CFG):
    """V.CFG plus jump tables `lea B, [rip+T]; movsxd r, [B + i*4]; add r, B; ...; jmp r` (up to three instructions
    that do not write r may sit between the add and the jmp). Entries are read from index 0 while they name an
    instruction of the FDE and do not run into another table of the function. Call -> landing-pad edges are kept apart
    in `lp_edges`."""

    def __init__(self, img, fn):
        f = img.func(fn)
        require(img.decoded_to_end(fn), "cfg", f"linear decode stops early in {fn:#x}")
        ins = img.insns(fn)
        self.fn, self.img = fn, img
        self.ins = {i.address: i for i in ins}
        order = [i.address for i in ins]
        rows = img.lsda_rows(f) or []
        found = {}
        for k, i in enumerate(ins):
            if i.mnemonic != "jmp" or i.operands[0].type != X86_OP_REG:
                continue
            r = norm(i.reg_name(i.operands[0].reg))
            j = k - 1
            while j > k - 4 and not is_add_rr(ins[j], r):
                require(r not in V.writes(ins[j]), "jump_tables", f"{i.address:#x}: {r} rewritten before the jmp")
                j -= 1
            add, load, lea = ins[j], ins[j - 1], ins[j - 2]
            require(is_add_rr(add, r), "jump_tables", f"{i.address:#x}: indirect jmp is not a table dispatch")
            b = norm(add.reg_name(add.operands[1].reg))
            lop = load.operands
            require(load.mnemonic == "movsxd" and norm(load.reg_name(lop[0].reg)) == r and lop[1].type == X86_OP_MEM
                    and lop[1].mem.scale == 4 and lop[1].mem.disp == 0 and norm(load.reg_name(lop[1].mem.base)) == b,
                    "jump_tables", f"{i.address:#x}: no movsxd load from the table base")
            require(lea.mnemonic == "lea" and norm(lea.reg_name(lea.operands[0].reg)) == b
                    and lea.operands[1].mem.base == X86_REG_RIP, "jump_tables", f"{i.address:#x}: base is not a rip lea")
            found[i.address] = lea.address + lea.size + lea.operands[1].mem.disp
        bases = set(found.values())
        self.tables = {}
        for a, base in found.items():
            targets = []
            while len(targets) < 512 and (not targets or base + 4 * len(targets) not in bases):
                rel, = struct.unpack("<i", bytes(img.read(base + 4 * len(targets), 4)))
                t = base + rel
                if not (f["start"] <= t < f["end"] and t in self.ins):
                    break
                targets.append(t)
            require(len(targets) >= 2, "jump_tables", f"{a:#x}: table {base:#x} has {len(targets)} entries")
            self.tables[a] = {"base": base, "targets": targets}
        self.succ = {a: [] for a in order}
        self.exits, self.lp_edges = set(), set()
        for k, i in enumerate(ins):
            a, m = i.address, i.mnemonic
            nxt = order[k + 1] if k + 1 < len(order) else None
            if m in ("ret", "ud2", "hlt", "int3"):
                self.exits.add(a)
                continue
            if m == "jmp":
                if a in self.tables:
                    self.succ[a].extend(sorted(set(self.tables[a]["targets"])))
                    continue
                t = img.control_target(i)
                if t[0] == "direct" and f["start"] <= t[1] < f["end"]:
                    require(t[1] in self.ins, "cfg", f"jmp into an instruction at {a:#x}")
                    self.succ[a].append(t[1])
                else:
                    self.exits.add(a)
                continue
            if m.startswith("j") or m.startswith("loop"):
                t = img.control_target(i)
                require(t[0] == "direct" and t[1] in self.ins, "cfg", f"branch at {a:#x} leaves the FDE")
                self.succ[a].append(t[1])
            noreturn = m == "call" and img.control_target(i)[:2] in {("direct", t) for t in V.NORETURN}
            if nxt is not None and not noreturn:
                self.succ[a].append(nxt)
            if m == "call":
                for st, en, lp, _, _ in rows:
                    if lp and st <= a + i.size - 1 < en:
                        require(lp in self.ins, "cfg", f"landing pad {lp:#x} is not an instruction")
                        self.succ[a].append(lp)
                        self.lp_edges.add((a, lp))
        self.pred = {a: [] for a in order}
        for a, ss in self.succ.items():
            for s in ss:
                self.pred[s].append(a)

    def reach_without_edge(self, start, edge):
        seen, todo = {start}, deque([start])
        while todo:
            a = todo.popleft()
            for s in self.succ[a]:
                if (a, s) != edge and s not in seen:
                    seen.add(s)
                    todo.append(s)
        return seen

    def normal_reach(self):
        """Instructions reachable from the entry without a call -> landing-pad edge."""
        seen, todo = {self.fn}, deque([self.fn])
        while todo:
            a = todo.popleft()
            for s in self.succ[a]:
                if (a, s) not in self.lp_edges and s not in seen:
                    seen.add(s)
                    todo.append(s)
        return seen

    def table_digest(self):
        return hashlib.sha256(b"".join(bytes(self.img.read(t["base"], 4 * (len(t["targets"]) + 1)))
                                       for _, t in sorted(self.tables.items()))).hexdigest()


# ------------------------------------------------------------------------------------------------ chain
def call_target(img, cfg, site):
    i = cfg.ins.get(site)
    require(i is not None and i.mnemonic == "call", "chain_targets", f"{site:#x} is not a call")
    t = img.control_target(i)
    if t[0] == "direct":
        return t[1]
    if t[0] == "slot" and t[2] is not None and t[2][0] == "RELATIVE":
        return (t[1], t[2][1])
    return t[0]


def chain_targets(img, cfgs):
    for fn, site, want, _, _ in EDGES:
        got = call_target(img, cfgs[fn], site)
        require(got == want, "chain_targets", f"{site:#x} calls {got}, expected {want}")
    return [[h(fn), h(site), h(want) if isinstance(want, int) else f"slot {h(want[0])} -> {h(want[1])}"]
            for fn, site, want, _, _ in EDGES]


def callee(want):
    return want if isinstance(want, int) else want[1]


class PFlow(V.Flow):
    """V.Flow plus PREC = a pointer to a word that holds the record pointer (loading [PREC+0] gives REC+0)."""

    @staticmethod
    def load(stack, a):
        return ("REC", 0) if a == ("PREC", 0) else V.Flow.load(stack, a)


def cached_flow(cache, img, cfg, entry, cls=V.Flow):
    """A flow, reused while the function's bytes, jump tables and entry are unchanged (controls mutate one site)."""
    key = (cls.__name__, cfg.fn, tuple(sorted(entry.items())), img.body_sha(cfg.fn), cfg.table_digest())
    if key not in cache:
        cache[key] = cls(cfg, entry)
    return cache[key]


def flows_along_chain(img, cfgs, cache):
    """Run the register flow frame by frame. Every edge must pass a record pointer (kind REC) in its argument register.
    A frame's entry is the value its first incoming edge (EDGES order) passes; map_offset then checks every edge's
    offset, so incoming edges that disagree are rejected there."""
    entries = {DISPATCH: {"rsi": ("ENG", SLOT), "rdi": ("DOUT", 0)}}  # as apply calls it (apply-order packet)
    flows, args = {}, {}
    for fn in FRAMES:
        if fn != DISPATCH:
            site, reg = next((site, reg) for _, site, want, reg, _ in EDGES if callee(want) == fn)
            entries[fn] = {reg: args[site]}
        flows[fn] = cached_flow(cache, img, cfgs[fn], entries[fn])
        for f2, site, want, reg, _ in EDGES:
            if f2 == fn:
                st = flows[fn].state.get(site)
                require(st is not None, "edge_args", f"{site:#x} is unreachable in {fn:#x}")
                v = st[0].get(reg)
                require(v is not None and v[0] == "REC", "edge_args", f"{reg} at {site:#x} is {v}, not a record pointer")
                args[site] = v
    return entries, flows, args


def map_offset(args):
    bad = [(h(site), h(args[site][1]), h(off)) for _, site, _, _, off in EDGES if args[site][1] != off]
    require(not bad, "map_offset", f"record offsets at the edges differ: {bad}")
    return {h(site): f"REC+{args[site][1]:#x}" for _, site, _, _, _ in EDGES}


# ------------------------------------------------------------------------------------------------ action word
def regs_of(i):
    return [norm(i.reg_name(o.reg)) if o.type == X86_OP_REG else None for o in i.operands]


def router_arm(img, cfg):
    """Action words whose router arm reaches the handler call. The router keeps its incoming rcx in r15, loads the
    qword [r15], subtracts BASE and indexes its table with the difference, or with DEFAULT when the word is below
    BASE (cmovae after the sub)."""
    c = "action_word"
    save, load, sub, dflt, cmov = (cfg.ins.get(a) for a in (ROUTER_SAVE, ROUTER_LOAD, ROUTER_SUB, ROUTER_DEFAULT,
                                                            ROUTER_CMOV))
    require(save is not None and save.mnemonic == "mov" and regs_of(save) == ["r15", "rcx"]
            and V.reaching_defs(cfg, "rcx", ROUTER_SAVE) == {"entry"}, c, "the router does not keep its rcx in r15")
    m = load.operands[1] if load is not None and len(load.operands) == 2 else None
    require(m is not None and load.mnemonic == "mov" and regs_of(load)[0] == "rax" and m.type == X86_OP_MEM
            and m.size == 8 and m.mem.index == 0 and m.mem.disp == 0 and norm(load.reg_name(m.mem.base)) == "r15"
            and V.reaching_defs(cfg, "r15", ROUTER_LOAD) == {ROUTER_SAVE}, c, "no qword load of [incoming rcx]")
    require(sub is not None and sub.mnemonic == "sub" and regs_of(sub)[0] == "rax" and sub.operands[1].type == X86_OP_IMM
            and V.reaching_defs(cfg, "rax", ROUTER_SUB) == {ROUTER_LOAD}, c, "the word is not reduced by a constant")
    require(dflt is not None and dflt.mnemonic == "mov" and regs_of(dflt)[0] == "rcx"
            and dflt.operands[1].type == X86_OP_IMM and cfg.succ[ROUTER_SUB] == [ROUTER_DEFAULT]
            and cfg.succ[ROUTER_DEFAULT] == [ROUTER_CMOV], c, "no default index between the sub and the cmov")
    require(cmov is not None and cmov.mnemonic == "cmovae" and regs_of(cmov) == ["rcx", "rax"]
            and V.reaching_defs(cfg, "rax", ROUTER_CMOV) == {ROUTER_SUB}
            and V.reaching_defs(cfg, "rcx", ROUTER_INDEX_LOAD) == {ROUTER_CMOV}, c, "the table index is not the cmov")
    t = cfg.tables.get(ROUTER_JMP)
    require(t is not None, c, f"no table dispatch at {ROUTER_JMP:#x}")
    base, default = sub.operands[1].imm, dflt.operands[1].imm
    arms = [k for k, tg in enumerate(t["targets"]) if HANDLER_CALL in cfg.reach(tg, {ROUTER_JMP})]
    require(arms == [HANDLER_WORD - base] and default not in arms, c,
            f"router arms {arms} reach {HANDLER_CALL:#x} (base {base:#x}, default {default:#x}); expected word "
            f"{HANDLER_WORD:#x} only")
    return {"index": [h(ROUTER_LOAD), f"word = [incoming rcx]; index = word - {base:#x} if word >= {base:#x} "
                                      f"else {default:#x}"],
            "table": [h(ROUTER_JMP), h(t["base"]), len(t["targets"])],
            "handler_arm": [arms[0], h(t["targets"][arms[0]]), h(HANDLER_CALL), f"word {base + arms[0]:#x}"]}


def stack_word_defs(cfg, fl, at, off):
    """Instructions whose write may define the 8-byte stack word at entry-SP offset `off` and reach `at`: stores the
    flow resolves to an overlapping stack address, and calls that receive a stack pointer at or below the word (a
    callee may write upward from its argument). 'entry' if some path from the FDE entry writes neither."""
    found, seen, todo = set(), set(), deque(cfg.pred[at])
    while todo:
        p = todo.popleft()
        if p in seen:
            continue
        seen.add(p)
        i, st = cfg.ins[p], fl.state.get(p)
        if st is not None and V.is_store(i):
            a = V.Flow.addr(st[0], i, i.operands[0])
            if a is not None and a[0] == "SP" and a[1] < off + 8 and off < a[1] + max(i.operands[0].size, 1):
                found.add(p)
                continue
        if st is not None and i.mnemonic == "call" and any(
                v[0] == "SP" and v[1] <= off for r, v in st[0].items() if r in V.ARGS):
            found.add(p)
            continue
        if p == cfg.fn:
            found.add("entry")
        todo.extend(cfg.pred[p])
    return found


def word_value(cfg, d):
    """What a definition of the word stores: ('const', v) for an immediate, or for a register whose every reaching
    definition moves the same immediate (or zeroes it); ('call', d) for a callee write; ('data', site) otherwise."""
    i = cfg.ins[d]
    if i.mnemonic == "call":
        return ("call", h(d))
    src = i.operands[1] if i.mnemonic == "mov" and len(i.operands) == 2 else None
    if src is not None and src.type == X86_OP_IMM:
        return ("const", src.imm & (1 << 64) - 1)
    if src is None or src.type != X86_OP_REG:
        return ("data", h(d))
    vals = set()
    for e in sorted(V.reaching_defs(cfg, norm(i.reg_name(src.reg)), d), key=str):
        j = cfg.ins.get(e)
        if j is not None and j.mnemonic == "mov" and j.operands[1].type == X86_OP_IMM:
            vals.add(j.operands[1].imm & (1 << 64) - 1)
        elif j is not None and j.mnemonic == "xor" and len(set(regs_of(j))) == 1:
            vals.add(0)
        else:
            return ("data", h(e) if isinstance(e, int) else e)
    return ("const", vals.pop()) if len(vals) == 1 else ("data", sorted(h(v) for v in vals))


def word_of_call(img, cfgs, cache, entries, fn, site):
    """Follow the pointer in rcx at `site` back along incoming chain edges while each frame passes its own incoming
    rcx, to the stack word it names; return that word's definitions and their values."""
    c = "action_word"
    out, todo, seen = [], [(fn, site)], set()
    while todo:
        fn, site = todo.pop()
        if (fn, site) in seen:
            continue
        seen.add((fn, site))
        require("rcx" not in entries[fn], c, f"{fn:#x} receives a tracked value in rcx")
        fl = cached_flow(cache, img, cfgs[fn], {**entries[fn], "rcx": ("ACT", 0)})
        st = fl.state.get(site)
        v = None if st is None else st[0].get("rcx")
        if v == ("ACT", 0):
            callers = [(f2, s2) for f2, s2, want, _, _ in EDGES if callee(want) == fn]
            require(callers, c, f"{fn:#x} passes its incoming rcx but no chain edge enters it")
            todo.extend(callers)
            continue
        require(v is not None and v[0] == "SP", c, f"rcx at {site:#x} is {v}, not a stack word or the incoming rcx")
        defs = stack_word_defs(cfgs[fn], fl, site, v[1])
        require(defs and "entry" not in defs, c, f"the word rcx names at {site:#x} is not written on every path")
        vals = {d: word_value(cfgs[fn], d) for d in sorted(defs)}
        out.append({"word": [h(fn), h(site), f"[rsp+{v[1] - fl.sp_at(site):#x}]"],
                    "definitions": [[h(d), f"{cfgs[fn].ins[d].mnemonic} {cfgs[fn].ins[d].op_str}", k,
                                     h(x) if isinstance(x, int) else x] for d, (k, x) in vals.items()]})
    return out


def excluded(rows):
    """True when every definition of every word source stores a constant other than the handler's word."""
    return all(r[2] == "const" and int(r[3], 16) != HANDLER_WORD for w in rows for r in w["definitions"])


def action_word(img, cfgs, cache, entries):
    """The router's handler arm is word HANDLER_WORD. At each chain edge into the router the word rcx points to is not
    a constant other than that; every other router call in a chain frame passes a constant other than that."""
    c = "action_word"
    res = {"router": router_arm(img, cfgs[ROUTER])}
    edge_sites = {site for _, site, want, _, _ in EDGES if want == ROUTER}
    res["chain_router_calls"] = {}
    for fn, site, want, _, _ in EDGES:
        if want == ROUTER:
            rows = word_of_call(img, cfgs, cache, entries, fn, site)
            require(not excluded(rows), c, f"the action word at {site:#x} is a constant other than {HANDLER_WORD:#x}: "
                                           f"{rows}")
            res["chain_router_calls"][h(site)] = rows
    res["other_router_calls"] = {}
    for fn in FRAMES:
        for a in sorted(cfgs[fn].ins):
            if a not in edge_sites and cfgs[fn].call_target(a) == ROUTER:
                rows = word_of_call(img, cfgs, cache, entries, fn, a)
                require(excluded(rows), c, f"router call {a:#x} in {fn:#x} may pass word {HANDLER_WORD:#x} but is "
                                           f"not a chain edge: {rows}")
                res["other_router_calls"][h(a)] = rows
    return res


def mode_split(img, cfg):
    c = "mode_split"
    cmp_i, br = cfg.ins.get(MODE_CMP), cfg.ins.get(MODE_BRANCH)
    ok = (cmp_i is not None and cmp_i.mnemonic == "cmp" and cmp_i.operands[0].type == X86_OP_MEM
          and cmp_i.operands[0].size == 1 and cmp_i.operands[0].mem.disp == MODE_BYTE
          and cmp_i.operands[1].type == X86_OP_IMM and cmp_i.operands[1].imm == 0)
    require(ok, c, f"{MODE_CMP:#x} does not compare byte [reg+{MODE_BYTE:#x}] with 0")
    require(cfg.succ[MODE_CMP] == [MODE_BRANCH], c, "the compare does not fall into the branch")
    require(br is not None and br.mnemonic == "je", c, f"{MODE_BRANCH:#x} is not je")
    taken, fall = img.control_target(br)[1], MODE_BRANCH + br.size
    require(FINALIZE_CALL in cfg.reach(cfg.fn) and REQUEST_CALL in cfg.reach(cfg.fn), c, "a mode call is unreachable")
    require(FINALIZE_CALL not in cfg.reach_without_edge(cfg.fn, (MODE_BRANCH, fall)), c,
            "the finalize call is reachable without the nonzero arm")
    require(REQUEST_CALL not in cfg.reach_without_edge(cfg.fn, (MODE_BRANCH, taken)), c,
            "the request call is reachable without the zero arm")
    return {"compare": [h(MODE_CMP), f"{cmp_i.mnemonic} {cmp_i.op_str}"], "branch": [h(MODE_BRANCH), br.mnemonic, h(taken)],
            "finalize_call_only_if_nonzero": h(FINALIZE_CALL), "request_call_only_if_zero": h(REQUEST_CALL)}


def writer_header_stores(cfgs, entries, flows):
    c = "writer_header_stores"
    cfg, fl = cfgs[WRITER], flows[WRITER]
    m = entries[WRITER]["rsi"][1]
    stores, calls, unknown = fl.census()
    rec = sorted((a, f, sz) for a, k, f, sz in stores if k == "REC")
    require(rec, c, "the writer stores nothing through its map argument")
    out = [(h(a), h(f) if f is not None else None, sz) for a, f, sz in rec
           if f is None or not (m <= f and f + sz <= m + HEADER)]
    require(not out, c, f"stores outside the {HEADER:#x}-byte map value: {out}")
    covered = {o for _, f, sz in rec for o in range(f, f + sz)}
    require(covered == set(range(m, m + HEADER)), c, "the map value is not fully written")
    normal = cfg.normal_reach()
    pads = {a for a, _, _ in rec if a not in normal}
    return {
        "map_argument": f"rsi = REC+{m:#x}",
        "stores_on_normal_paths": [[h(a), h(f), sz] for a, f, sz in rec if a in normal],
        "stores_only_after_landing_pads": [[h(a), h(f), sz] for a, f, sz in rec if a not in normal],
        "landing_pad_edges_reaching_them": sorted([h(a), h(lp)] for a, lp in cfg.lp_edges if cfg.reach(lp) & pads),
        "calls_passing_the_map": [V.fmt_call(a, t, held) for a, t, held in calls],
        "unresolved_base_stores": unknown,
    }


def snapshot_field(img, cache):
    """0x4e4b860 (which receives the state pointer, RE-008-node115-panic-window-readers) passes the encoder a pointer to
    a stack word holding it; the encoder hands [that word] + MAP to the field encoder that writes the key
    `staking_link_tracker` (map form) and then serializes the value at that address (both forms)."""
    c = "snapshot_field"
    pcfg = TCFG(img, SNAP_CALLER)
    pfl = cached_flow(cache, img, pcfg, {"rsi": ("REC", 0)})
    st = pfl.state.get(SNAP_CALL)
    require(st is not None and pcfg.call_target(SNAP_CALL) == ENCODER, c, f"{SNAP_CALL:#x} is not the encoder call")
    arg = st[0].get("rsi")
    require(arg is not None and arg[0] == "SP" and st[1].get(arg[1]) == ("REC", 0), c,
            f"encoder argument {arg} does not point at a word holding the record pointer")
    cfg = TCFG(img, ENCODER)
    fl = cached_flow(cache, img, cfg, {"rsi": ("PREC", 0)}, PFlow)
    st = fl.state.get(ENCODER_CALL)
    require(st is not None and cfg.call_target(ENCODER_CALL) == FIELD_ENC, c, f"{ENCODER_CALL:#x} is not a field call")
    require(st[0].get("rdx") == ("REC", MAP), c, f"rdx at {ENCODER_CALL:#x} is {st[0].get('rdx')}")
    fcfg = TCFG(img, FIELD_ENC)
    ffl = cached_flow(cache, img, fcfg, {"rdx": ("REC", MAP)})
    require(fcfg.call_target(KEY_CALL) == KEY_FN, c, f"{KEY_CALL:#x} does not call {KEY_FN:#x}")
    key_defs = {r: V.reaching_defs(fcfg, r, KEY_CALL) for r in ("rsi", "rdx")}
    require(all(len(d) == 1 and "entry" not in d for d in key_defs.values()), c, f"key registers {key_defs}")
    lea, mov = fcfg.ins[next(iter(key_defs["rsi"]))], fcfg.ins[next(iter(key_defs["rdx"]))]
    require(lea.mnemonic == "lea" and lea.operands[1].mem.base == X86_REG_RIP and mov.mnemonic == "mov"
            and mov.operands[1].type == X86_OP_IMM, c, "key is not a rip string and an immediate length")
    key_va, n = lea.address + lea.size + lea.operands[1].mem.disp, mov.operands[1].imm
    key = bytes(img.read(key_va, n))
    require(key == KEY, c, f"key {key!r}")
    jmp = fcfg.ins.get(VALUE_JMP)
    require(jmp is not None and jmp.mnemonic == "jmp" and img.control_target(jmp)[1] == VALUE_FN, c, "value tail call")
    require(ffl.state[VALUE_JMP][0].get("rsi") == ("REC", MAP), c, f"value pointer at {VALUE_JMP:#x}")
    # The layout-B twin encoder, given the same kind of argument, passes record + MAP_B to the same field encoder.
    bcfg = TCFG(img, ENCODER_B)
    st = cached_flow(cache, img, bcfg, {"rsi": ("PREC", 0)}, PFlow).state.get(ENCODER_B_CALL)
    require(st is not None and bcfg.call_target(ENCODER_B_CALL) == FIELD_ENC, c, f"{ENCODER_B_CALL:#x} is not a field call")
    require(st[0].get("rdx") == ("REC", MAP_B), c, f"rdx at {ENCODER_B_CALL:#x} is {st[0].get('rdx')}")
    return {"state_pointer_passed": [h(SNAP_CALL), h(ENCODER), "rsi -> stack word holding REC+0x0"],
            "encoder_call": [h(ENCODER_CALL), h(FIELD_ENC), f"rdx = REC+{MAP:#x}"],
            "key": [h(KEY_CALL), h(KEY_FN), h(key_va), n, key.decode()],
            "value": [h(VALUE_JMP), h(VALUE_FN), f"rsi = REC+{MAP:#x}"],
            "layout_b_encoder_call": [h(ENCODER_B), h(ENCODER_B_CALL), h(FIELD_ENC), f"rdx = REC+{MAP_B:#x}"]}


def slot_callers(img, cache):
    """Every reference to the finalize and request slots is a call, and each passes rsi = one of its frame's argument
    registers + MAP (layout A) or + MAP_B (layout B). Sites and frames equal the caller lists that
    RE-008-node115-link-staking-second-write-exits records."""
    c = "slot_callers"
    marks = {r: ("ARG_" + r, 0) for r in V.ARGS}
    refs = img.refs_many([L.FINALIZE_SLOT, L.REQUEST_SLOT])
    out = {}
    for slot, core, known in ((L.FINALIZE_SLOT, FINALIZE, L.FINALIZE_CALLERS),
                              (L.REQUEST_SLOT, REQUEST, L.REQUEST_CALLERS)):
        rows, seen = [], {}
        for kind, site, _ in refs[slot]:
            require(kind == "call", c, f"{site:#x} uses slot {slot:#x} as {kind}")
            fn = img.fde_at(site)["start"]
            st = cached_flow(cache, img, TCFG(img, fn), marks).state.get(site)
            v = None if st is None else st[0].get("rsi")
            require(v is not None and v[0].startswith("ARG_") and v[1] in (MAP, MAP_B), c,
                    f"rsi at {site:#x} is {v}, not an argument register plus {MAP:#x} or {MAP_B:#x}")
            seen[site] = fn
            rows.append([h(site), h(fn), f"rsi = {v[0][4:]}+{v[1]:#x}", "A" if v[1] == MAP else "B"])
        require(seen == known, c, f"callers of {slot:#x} differ from the landed list: {seen}")
        out[f"slot {h(slot)} -> {h(core)}"] = rows
    return out


def record_accesses(cfg, fl):
    """Memory operands whose base resolves to the record (loads, stores and lea)."""
    out = []
    for a in sorted(fl.state):
        i = cfg.ins[a]
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base not in (0, X86_REG_RIP) and op.mem.index == 0:
                v = fl.state[a][0].get(norm(i.reg_name(op.mem.base)))
                if v is not None and v[0] == "REC":
                    out.append([h(a), i.mnemonic, h(v[1] + op.mem.disp)])
    return out


def frame_summary(img, cfgs, entries, flows):
    out = {}
    for fn in FRAMES:
        cfg, fl = cfgs[fn], flows[fn]
        stores, calls, unknown = fl.census()
        rec = sorted({(f, sz) for a, k, f, sz in stores if k == "REC"}, key=lambda x: (x[0] is None, x[0] or 0, x[1]))
        row = {"fde": [h(fn), h(img.func(fn)["end"])], "instructions": len(cfg.ins),
               "entry": {r: f"{v[0]}+{v[1]:#x}" for r, v in entries[fn].items()},
               "jump_tables": [[h(a), h(t["base"]), len(t["targets"])] for a, t in sorted(cfg.tables.items())],
               "record_words_stored": [[h(f) if f is not None else None, sz] for f, sz in rec],
               "record_store_sites": sorted(h(a) for a, k, f, sz in stores if k == "REC"),
               "unresolved_base_stores": unknown,
               "calls_with_record_args": len([1 for _, _, held in calls if any(v[0] == "REC" for v in held.values())])}
        if fn in (HANDLER, PREREQ, FINALIZE, REQUEST):
            row["calls"] = [V.fmt_call(a, t, held) for a, t, held in calls]
        if fn == PREREQ:
            row["record_accesses"] = record_accesses(cfg, fl)
        out[h(fn)] = row
    return out


# ------------------------------------------------------------------------------------------------ analysis
def analyse(img, cache):
    cfgs = {fn: TCFG(img, fn) for fn in FRAMES}
    res = {"target_sha256": L.PIN}
    res["chain_targets"] = chain_targets(img, cfgs)
    entries, flows, args = flows_along_chain(img, cfgs, cache)
    res["edge_record_values"] = map_offset(args)
    res["action_word"] = action_word(img, cfgs, cache, entries)
    res["mode_split"] = mode_split(img, cfgs[HANDLER])
    res["writer"] = writer_header_stores(cfgs, entries, flows)
    res["snapshot_field"] = snapshot_field(img, cache)
    res["slot_callers"] = slot_callers(img, cache)
    res["frames"] = frame_summary(img, cfgs, entries, flows)
    return res


def rela_offset(img, slot):
    s = img.sec[".rela.dyn"]
    for i in range(0, s["size"], 24):
        if struct.unpack_from("<Q", img.data, s["offset"] + i)[0] == slot:
            return s["offset"] + i
    raise CheckFailed("controls", f"no relocation at {slot:#x}")


def rel32(site, size, target):
    return struct.pack("<i", target - (site + size))


CONTROLS = {  # name -> (va edits, file-offset edits, check that must reject it)
    "router_call_to_other_function_0x54a3dbc": ([(0x54A3DBD, rel32(0x54A3DBC, 5, 0x54F5F60))], [], "chain_targets"),
    "wrap_router_call_to_layout_b_router_0x55f5281": ([(0x55F5282, rel32(0x55F5281, 5, 0x54A2F90))], [],
                                                      "chain_targets"),
    "finalize_slot_relocation_retargeted": ([], [("rela", L.FINALIZE_SLOT, struct.pack("<q", L.REQUEST))],
                                            "chain_targets"),
    "router_table_first_entry_leaves_fde": ([(0x92688C, struct.pack("<i", 0))], [], "jump_tables"),
    "dispatch_edge_loads_other_spill_0x5489e9f": ([(0x5489E9F, bytes.fromhex("488b742410"))], [], "edge_args"),
    "step_edge_rsi_from_r15_0x5601c67": ([(0x5601C67, bytes.fromhex("4c89fe"))], [], "edge_args"),
    "finalize_map_from_r14_0x54f5d25": ([(0x54F5D25, bytes.fromhex("4c89f6"))], [], "edge_args"),
    "map_offset_0x40a8_0x54f5ceb": ([(0x54F5CEB, bytes.fromhex("4981c7a8400000"))], [], "map_offset"),
    "request_map_offset_0x40a8_0x5611d32": ([(0x5611D32, bytes.fromhex("4881c6a8400000"))], [], "map_offset"),
    # action word: the chain's word loaded as the constant 0xbf; EXEC's own router call given the handler's word;
    # router base 0x87 (handler arm becomes word 0x92); router table entry 12 also sent to the handler arm.
    "chain_word_constant_0xbf_0x5609533": ([(0x5609533, bytes.fromhex("b8bf0000006690"))], [], "action_word"),
    "exec_router_word_0x91_0x560922e": ([(0x5609236, struct.pack("<i", HANDLER_WORD))], [], "action_word"),
    "router_word_base_0x87_0x54a3a6d": ([(0x54A3A6F, bytes.fromhex("87"))], [], "action_word"),
    "router_table_entry_12_to_handler_arm": ([(0x92688C + 4 * 12, struct.pack("<i", 0x54A3DAC - 0x92688C))], [],
                                             "action_word"),
    "mode_byte_0x3e_0x54f5ce1": ([(0x54F5CE1, bytes.fromhex("80793e00"))], [], "mode_split"),
    "mode_branch_jne_0x54f5ce5": ([(0x54F5CE5, bytes.fromhex("0f85"))], [], "mode_split"),
    # reviewer control R4: the zero (request) arm jumps into the nonzero (finalize) arm; both calls stay reachable
    "zero_arm_jumps_to_finalize_arm_0x54f5ec9": ([(0x54F5EC9, b"\x0f\x85" + rel32(0x54F5EC9, 6, 0x54F5CEB) + b"\x90")],
                                                 [], "mode_split"),
    "writer_store_past_value_0x3ce15a0": ([(0x3CE15A0, bytes.fromhex("49895c2420"))], [], "writer_header_stores"),
    "writer_store_below_value_0x3ce10cf": ([(0x3CE10CF, bytes.fromhex("49c74424f800000000"))], [], "writer_header_stores"),
    "encoder_gets_height_word_0x4e4b8d3": ([(0x4E4B8D3, bytes.fromhex("488db424c0000000"))], [], "snapshot_field"),
    "encoder_field_offset_0x40a8_0x54813b9": ([(0x54813B9, bytes.fromhex("498d97a8400000"))], [], "snapshot_field"),
    "encoder_key_length_0x13_0x5675048": ([(0x5675048, bytes.fromhex("ba13000000"))], [], "snapshot_field"),
    "layout_b_encoder_offset_0x4c18_0x5482369": ([(0x5482369, bytes.fromhex("498d97184c0000"))], [], "snapshot_field"),
    "layout_b_request_offset_0x4c18_0x5611b82": ([(0x5611B82, bytes.fromhex("4881c6184c0000"))], [], "slot_callers"),
}
INFRASTRUCTURE = {"cfg", "register_flow", "controls", "records"}


def named_checks():
    """Check names passed to require() or CheckFailed in this file (a name held in `c` counts through its assignment)."""
    tree = ast.parse(Path(__file__).read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) in ("require", "CheckFailed"):
            arg = node.args[1] if node.func.id == "require" else node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                names.add(arg.value)
            else:
                require(isinstance(arg, ast.Name) and arg.id == "c", "controls", "check name not a literal or `c`")
        elif isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["c"] \
                and isinstance(node.value, ast.Constant):
            names.add(node.value.value)
    return names


def controls(img, cache):
    out = {}
    for name, (edits, raw, want) in CONTROLS.items():
        d = bytearray(img.data)
        for va, new in edits:
            o = img.off(va)
            d[o:o + len(new)] = new
        for kind, slot, new in raw:
            o = rela_offset(img, slot) + 16  # r_addend
            d[o:o + len(new)] = new
        m = copy.copy(img)  # same FDE table and sections; only bytes change
        m.data = bytes(d)
        m._relocs = None
        try:
            analyse(m, cache)
            got = "UNDETECTED"
        except CheckFailed as e:
            got = e.check
        out[name] = {"rejected_by": got, "expected": want}
        L.Image.insns.cache_clear()
    bad = {k: v for k, v in out.items() if v["rejected_by"] != v["expected"]}
    require(not bad, "controls", f"controls not rejected by their own check: {bad}")
    missing = named_checks() - INFRASTRUCTURE - {want for _, _, want in CONTROLS.values()}
    require(not missing, "controls", f"checks without a control: {sorted(missing)}")
    flip = bytearray(img.data)
    flip[img.off(0x54F5CEB)] ^= 1
    try:
        L.Image(bytes(flip))
        got = "UNDETECTED"
    except ValueError:
        got = "sha256"
    require(got == "sha256", "controls", "digest flip accepted")
    out["digest_flip"] = {"rejected_by": got, "expected": "sha256"}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    img = L.Image(ELF.read_bytes())
    cache = {}
    res = analyse(img, cache)
    res["controls"] = controls(img, cache)
    if a.write:
        RECORDS.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
        print(f"wrote {RECORDS.relative_to(ROOT)}")
        return 0
    want = json.loads(RECORDS.read_text())
    require(want == res, "records", "records.json differs from the recomputed result")
    print(f"ok: the record pointer reaches {h(HANDLER)} unchanged (router word {h(HANDLER_WORD)} arm; the chain's word "
          f"is loaded, not a constant); finalize and request cores get REC+{MAP:#x} and pass it to the writer "
          f"{h(WRITER)}, which stores record words +{MAP:#x}..+{MAP + HEADER:#x}; the whole-state encoder serializes that "
          f"offset as {KEY.decode()} (layout B: +{MAP_B:#x}); {len(res['controls'])} controls rejected by their own "
          f"checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())

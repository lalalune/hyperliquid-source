#!/usr/bin/env python3
"""RE-010 node #115 action-dispatch behavior: emulated dispatch-arm and wrapper-admission vectors.

Runs pinned node #115 machine code in the shared offline interpreter tools/x86_115.py (the binary is never executed;
its bytes are read as data after the SHA-256 check in x86_115). Closes the #356 `behavior` checklist item for
action-dispatch beyond the central router 0x2bda7c0 alone:

  A. Dispatch arms. All six compiled routers (central/timed/recording outer routers 0x2bda7c0/0x54a3a00/0x54a2f90 and
     inner multi-sig routers 0x2bdbaa0/0x55f99b0/0x55faa80) are entered at their first instruction for every one of the
     92 action tags (0x86 + index; the dataful index 20 also from tags below 0x86). Every call is intercepted. The
     recorded callee of each arm must equal the independent static tables (RE-010-node115-dispatch-switches arms.tsv
     and RE-010-node115-action-entry-inventory entries.tsv). The 0x501d admission-clock mask (actions 0, 2, 3, 4, 12,
     14) is exercised with the runtime flag callee (GOT, argument 0x32) returning 0 and 1: the clock 0x5c842e0 and the
     record call 0x5c84210 must be reached exactly when the code says.
  B. Wrapper admission. For each of the 276 outer-router wrappers (92 per copy) the wrapper is entered with scripted
     callee outcomes: freeze and admission checks Ok (handler or shared tail callee reached), freeze error, admission
     error (handler never reached, out tag 0xf with the injected error payload).
  C. Controls. A jump-table entry, a call displacement, the 0x501d mask and an admission compare constant are changed;
     the observed vectors must change as predicted.

    python3 research/work-items/RE-010-node115-dispatch-arm-emulation/emulate.py          # check
    python3 research/work-items/RE-010-node115-dispatch-arm-emulation/emulate.py --write  # regenerate
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
import capstone  # noqa: E402

ENTRIES = ROOT / "research/work-items/RE-010-node115-action-entry-inventory/entries.tsv"
ARMS = ROOT / "research/work-items/RE-010-node115-dispatch-switches/arms.tsv"
VECTORS = HERE / "vectors.tsv"

HB = X.HEAP_BASE
OUT, CTX1, CTX2, ACT, ST = HB + 0x100, HB + 0x2000, HB + 0x4000, HB + 0x8000, HB + 0x9000
PATTERN = [(0x40 + 5 * j) & 0xFF for j in range(0x80)]
# State-byte offsets read by the inner routers' inline guards (arms 63/64 compare it with 3; arm 75 requires it nonzero).
# The recording copy has another state layout (read from its arm bytes: cmp byte [r15+0x170a], 3 and cmp byte [r15+0x4e1d], 0).
STATE_OFFSETS = {"central-inner": (0xB9A, 0x42AD), "timed-inner": (0xB9A, 0x42AD), "recording-inner": (0x170A, 0x4E1D),
                 "central-outer": (0xB9A, 0x42AD), "timed-outer": (0xB9A, 0x42AD), "recording-outer": (0x170A, 0x4E1D)}
NEST = HB + 0xA000
NEST_TAG = 0x86 + 3
TIME, RECORD, ALLOC = 0x5C842E0, 0x5C84210, 0x6355830
FAKE_FLAG = 0xF0000000
GATE_MASK = 0x501D
GATED = tuple(i for i in range(15) if GATE_MASK >> i & 1)
OK_TAG = 0x1A2
ERR_FREEZE, ERR_ADMISSION = 0x0123, 0x0145

ROUTERS = [
    ("central-outer", 0x2BDA7C0, "outer", "central"),
    ("timed-outer", 0x54A3A00, "outer", "timed"),
    ("recording-outer", 0x54A2F90, "outer", "recording"),
    ("central-inner", 0x2BDBAA0, "inner_c", "central"),
    ("timed-inner", 0x55F99B0, "inner_t", "timed"),
    ("recording-inner", 0x55FAA80, "inner_t", "recording"),
]
TABLES = {"central-outer": 0x609F00, "central-inner": 0x60A360, "timed-inner": 0x927B08}
ROLES = {
    "central": dict(resolver=0x2A8AB70, freeze=0x2C202B0, adm=0x2C206B0, drop=0x2443A40),
    "timed": dict(freeze=0x5551140, adm=0x5551540, drop=0x51E4C80),
    "recording": dict(freeze=0x5551140, adm=0x5551920, drop=0x51E4C80),
}

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def classify(v):
    for name, base in (("out", OUT), ("ctx1", CTX1), ("ctx2", CTX2), ("act", ACT), ("st", ST)):
        if base <= v < base + 0x1000:
            d = v - base
            return name if d == 0 else "%s+%#x" % (name, d)
    if X.STACK_TOP - X.STACK_SIZE <= v <= X.STACK_TOP:
        return "stack"
    if v == X.POISON:
        return "poison"
    return "%#x" % v


def load_entries():
    rows = [l.rstrip("\n").split("\t") for l in ENTRIES.open()][1:]
    out = {}
    for copy, index, variant, wva, wbytes, hva, hbytes, relation in rows:
        if copy == "copy":
            continue
        out[(copy, int(index))] = dict(variant=variant, wrapper=int(wva, 16),
                                       handler=None if hva == "-" else int(hva, 16), relation=relation)
    return out


def load_arms(relative):
    """Expected callee of every inner-router arm: direct call target, or the relocation target of the GOT slot called."""
    rows = [l.rstrip("\n").split("\t") for l in ARMS.open()][1:]
    out = {}
    for r in rows:
        if r[0] == "switch":
            continue
        if r[8] != "-":
            out[(r[0], int(r[1]))] = int(r[8], 16)
        elif r[7] != "-":
            out[(r[0], int(r[1]))] = relative[int(r[7], 16)]
        else:
            out[(r[0], int(r[1]))] = None
    return out


def router_static(img, entry):
    """(GOT slot of the flag callee, jump table VA, gate mask imm) read from the router's own bytes."""
    s, e = img.exact_fde(entry)
    raw = bytes(img.blob[img.offset(s):img.offset(s) + 0x140])
    got = table = mask = None
    for i in md.disasm(raw, s):
        if i.mnemonic == "mov" and i.op_str.startswith("ecx, 0x") and mask is None:
            mask = i.operands[1].imm
        if i.mnemonic == "call" and "[rip" in i.op_str and got is None:
            got = i.address + i.size + i.operands[0].mem.disp
        if i.mnemonic == "lea" and i.op_str.startswith("rax, [rip") and table is None and got is not None:
            table = i.address + i.size + i.operands[1].mem.disp
        if i.mnemonic == "jmp" and i.op_str == "rcx":
            break
    return got, table, mask


class Recorder(dict):
    def __init__(self, log, hooks):
        super().__init__()
        self.log, self.hooks = log, hooks

    def get(self, target, default=None):
        def hook(m):
            self.log.append((target, m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX], m.regs[X.R8]))
            h = self.hooks.get(target)
            if h:
                h(m)
        return hook


class SlotRecorder(Recorder):
    """Indirect calls through relocated GOT/vtable slots are recorded by their relocated target. `jmp reg` to a code
    label (jump-table dispatch) is not a slot target and falls through to normal control flow."""

    def __init__(self, log, hooks, special, known):
        super().__init__(log, hooks)
        self.special, self.known = special, known

    def get(self, target, default=None):
        if target in self.special:
            return self.special[target]
        if target not in self.known:
            return None
        return super().get(target, default)


_TARGETS = {}


def relocation_targets(img):
    if "set" not in _TARGETS:
        _TARGETS["set"] = frozenset(img.relative().values())
    return _TARGETS["set"]


def time_hook(m):
    m.regs[X.RAX] = 0x1111
    m.regs[X.RDX] = 0x222
    m.keep_rdx = True


def make_machine(img, patches=None):
    m = X.Machine(img, patches)
    m.step_limit = 300000
    return m


def run_router(img, name, entry, kind, tag, flag, dl=0, cl=0, patches=None, statics=None, machine=None, gate=None, evm_byte=1, word61=0, b9a=0):
    m = machine or make_machine(img, patches)
    m.memory.reset()
    m.memory.put_bytes(HB, bytes(0x10000))
    m.memory.statics = dict(img.relative())
    m.memory.statics.update(statics or {})
    log = []
    hooks = {TIME: time_hook}
    m.calls = Recorder(log, hooks)
    got = gate if gate is not None else router_static(img, entry)[0]
    m.memory.statics[got] = FAKE_FLAG
    flag_log = []

    def flag_hook(mm):
        flag_log.append(mm.regs[X.RDI])
        mm.regs[X.RAX] = flag
    m.slots = SlotRecorder(log, {}, {FAKE_FLAG: flag_hook}, relocation_targets(img))
    m.memory.put_bytes(ACT, bytes(PATTERN))
    m.memory.write(ACT, 8, tag)
    if kind != "outer":
        # Inner (multi-sig) routers: multi_sig (index 52) reads its nested action pointer at +0x20; cwithdraw (61) compares
        # the word at +0x28; send_to_evm_with_data (75) reads state byte +0x42ad; arms 63/64 read state byte +0xb9a.
        m.memory.write(ACT + 0x20, 8, NEST)
        m.memory.write(NEST, 8, NEST_TAG)
        m.memory.write(ACT + 0x28, 8, word61)
        off_b9a, off_evm = STATE_OFFSETS[name]
        m.memory.write(CTX1 + off_evm, 1, evm_byte)
        m.memory.write(CTX1 + off_b9a, 1, b9a)
    if kind == "outer":
        args = {X.RDI: OUT, X.RSI: CTX1, X.RDX: CTX2, X.RCX: ACT}
    elif kind == "inner_c":
        m.memory.write(ST + 0x18, 8, ACT)
        args = {X.RDI: OUT, X.RSI: ST, X.RDX: CTX2, X.RCX: CTX1}
    else:
        args = {X.RDI: OUT, X.RSI: CTX1, X.RDX: dl, X.RCX: cl, X.R8: ACT, X.R9: CTX2}
    try:
        m.run(entry, args)
        status = "ok"
    except (X.Halt, X.EvidenceError) as exc:
        status = "halt:" + str(exc)[:60]
    infra = (TIME, RECORD)
    arm = [c for c in log if c[0] not in infra]
    return dict(
        status=status,
        flag_calls=len(flag_log), flag_arg=(flag_log[0] if flag_log else None),
        time=sum(1 for c in log if c[0] == TIME), record=sum(1 for c in log if c[0] == RECORD),
        arm_callee=(arm[0][0] if arm else None), arm_count=len(arm),
        args=("%s,%s,%s" % tuple(classify(v) for v in arm[0][1:4]) + "," + classify(arm[0][4])) if arm else "-",
        rcx=arm[0][4] if arm else None, r8=arm[0][5] if arm else None,
        steps=m.steps, out0=m.memory.read(OUT, 1), out_code=m.memory.read(OUT + 0x10, 2),
    )


def expected_gate(kind, idx, dl, cl):
    """Whether the router calls the flag callee."""
    if kind == "inner_t":
        return bool(dl) or (cl <= 0xE and GATE_MASK >> cl & 1)
    return idx <= 0xE and bool(GATE_MASK >> idx & 1)


def vectors_a(img, entries, arms, failures):
    rows = []
    for name, entry, kind, copy in ROUTERS:
        got, table, mask = router_static(img, entry)
        if mask != GATE_MASK:
            failures.append("%s gate mask %#x != %#x" % (name, mask or 0, GATE_MASK))
        if name in TABLES and table != TABLES[name]:
            failures.append("%s table %#x != %#x" % (name, table or 0, TABLES[name]))
        m = make_machine(img)
        for idx in range(92):
            tags = [0x86 + idx]
            if idx == 20:
                tags += [0, 0x85]
            for tag in tags:
                variants = [(0, 0)] if kind != "inner_t" else [(0, idx), (1, idx)]
                for dl, cl in variants:
                    for flag in (0, 1):
                        for evm in ((1, 0) if idx == 75 else (1,)):
                            r = run_router(img, name, entry, kind, tag, flag, dl, cl, machine=m, evm_byte=evm)
                            if kind == "outer":
                                want = entries[(copy, idx)]["wrapper"]
                            elif name == "recording-inner":
                                e = entries[(copy, idx)]
                                want = e["handler"] if e["relation"] == "calls" else "observed-only"
                            else:
                                want = arms[("direct" if copy == "central" else "timed", idx)]
                            if evm == 0 and kind != "outer":
                                want = "gated-off"
                            gate = expected_gate(kind, idx, dl, cl)
                            want_time = 1 if (not gate or flag) else 0
                            tag_s = "%#x" % tag
                            who = "%s idx %d tag %s dl %d flag %d evm %d" % (name, idx, tag_s, dl, flag, evm)
                            if r["status"] != "ok":
                                failures.append("%s: %s" % (who, r["status"]))
                            if want == "gated-off":
                                if r["arm_callee"] == arms.get(("direct" if copy == "central" else "timed", idx)):
                                    failures.append("%s: handler reached with state byte clear" % who)
                            elif want != "observed-only" and r["arm_callee"] != want:
                                failures.append("%s: callee %s != %s" % (who, r["arm_callee"] and hex(r["arm_callee"]), want and hex(want)))
                            if r["flag_calls"] != int(gate) or (gate and r["flag_arg"] != 0x32):
                                failures.append("%s: flag callee calls %d" % (who, r["flag_calls"]))
                            if r["time"] != 2 * want_time or r["record"] != want_time:
                                failures.append("%s: clock %d record %d want %d" % (who, r["time"], r["record"], want_time))
                            if kind == "inner_t" and idx == 52 and not r["args"].endswith(",0x0,0x3"):
                                failures.append("%s: nested multi-sig call args %s (want dl 0, cl 3)" % (who, r["args"]))
                            rows.append(("A", name, idx, entries[(copy, idx)]["variant"], tag_s,
                                         "dl%d.cl%d.flag%d.evm%d" % (dl, cl, flag, evm),
                                         r["status"], "-" if r["arm_callee"] is None else "%#x" % r["arm_callee"],
                                         r["args"], r["flag_calls"], r["time"], r["record"],
                                         "-" if r["rcx"] is None else "%#x" % r["rcx"],
                                         "-" if r["r8"] is None else "%#x" % r["r8"]))
    return rows


class GateRecorder(Recorder):
    """Every callee except the clock, the record call and scripted drops returns Ok (u16 0x1a2) into its result buffer;
    the k-th such call can be made to return the injected error pattern instead."""

    def __init__(self, log, drops, inject=None, tag=0):
        super().__init__(log, {})
        self.drops, self.inject, self.tag, self.k = drops, inject, tag, 0
        self.order = []

    def get(self, target, default=None):
        def hook(m):
            self.log.append((target, m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX], m.regs[X.R8]))
            if target in (TIME, RECORD):
                time_hook(m)
                return
            if target in self.drops:
                m.memory.write(m.regs[X.RDI], 8, 0)
                return
            rdi = m.regs[X.RDI]
            k = self.k
            self.k += 1
            self.order.append(target)
            if rdi == OUT or (X.STACK_TOP - X.STACK_SIZE <= rdi <= X.STACK_TOP):
                if self.inject == k:
                    m.memory.put_bytes(rdi, bytes((i * 7 + 1) & 0xFF for i in range(0x70)))
                    m.memory.write(rdi, 2, self.tag)
                else:
                    m.memory.write(rdi, 2, OK_TAG)
        return hook


def run_generic(img, copy, wva, inject=None, tag=ERR_FREEZE, machine=None, patches=None):
    m = machine or make_machine(img, patches)
    m.memory.reset()
    m.memory.put_bytes(HB, bytes(0x10000))
    m.memory.statics = dict(img.relative())
    m.memory.write(CTX1 + 0xB0, 8, HB + 0xC000)  # state table pointer
    m.memory.write(CTX1 + 0xB8, 8, 4)  # state table length (payload indices 0..3 are in range)
    m.memory.write(ACT + 0x18, 8, NEST)  # multi_sig outer-wrapper nested action pointer
    m.memory.write(ACT + 0x20, 8, NEST)  # multi_sig inner-router nested action pointer
    m.memory.write(NEST, 8, NEST_TAG)
    log = []
    bump = [HB + 0x80000]

    def alloc_hook(mm):
        sz = min(0x10000, max(16, (mm.regs[X.RDI] + 15) & ~15))
        ptr = bump[0]
        bump[0] += sz
        mm.memory.put_bytes(ptr, bytes(sz))
        mm.regs[X.RAX] = ptr

    rec = GateRecorder(log, {ROLES[copy]["drop"]}, inject, tag)
    m.calls = rec
    m.slots = SlotRecorder(log, {ALLOC: alloc_hook}, {}, relocation_targets(img))
    try:
        m.run(wva, {X.RDI: OUT, X.RSI: CTX1, X.RDX: CTX2, X.RCX: ACT, X.R8: 0})
        status = "ok"
    except (X.Halt, X.EvidenceError) as exc:
        status = "halt:" + str(exc)[:50]
    return dict(status=status, order=rec.order, called=[c[0] for c in log],
                out0=m.memory.read(OUT, 1), outtag=m.memory.read(OUT + 0x10, 2))


def static_checked(img, wva):
    """(direct callees whose result tag is compared with Ok 0x1a2 within four instructions, all direct + GOT callees)."""
    s, e = img.exact_fde(wva)
    rel = img.relative()
    insns = list(md.disasm(bytes(img.blob[img.offset(s):img.offset(e)]), s))
    checked, calls = set(), set()
    for n, i in enumerate(insns):
        if i.mnemonic != "call":
            continue
        if i.op_str.startswith("0x"):
            tgt = int(i.op_str, 16)
            calls.add(tgt)
            for j in insns[n + 1:n + 5]:
                if j.mnemonic == "cmp" and j.op_str.endswith(", 0x1a2"):
                    checked.add(tgt)
                    break
        elif "[rip" in i.op_str:
            slot = i.address + i.size + i.operands[0].mem.disp
            if slot in rel:
                calls.add(rel[slot])
    return checked, calls


# Wrappers whose zero-state entry leaves the admission path before every Ok-compared callee is reached
# (hash-map lookups and indirect calls with real semantics that the interpreter does not model, or payload-dependent
# error exits): not credited. Index -> reason.
RESIDUAL = {
    ("central", 23): "validator_l1_status: empty validator set returns 0x2c after freeze/adm pass",
    ("central", 29): "spot_send: GOT token parse 0x46dbba0 returns 0x107 before freeze/adm",
    ("central", 33): "sub_account_spot_transfer: user-state lookup 0x2a8a770 returns null ptr",
    ("central", 65): "evm_user_modify: zero state[0x42ad] returns 0x92 after freeze/adm pass",
    ("central", 71): "system_send_asset: token index check returns 0xfa before freeze/adm",
    ("central", 82): "hip3_liquidator_transfer: GOT perp lookup 0x446af70 returns null ptr",
    ("timed", 23): "validator_l1_status: empty validator set returns 0x2c after freeze/adm pass",
    ("timed", 29): "spot_send: GOT token parse 0x46dbba0 returns 0x107 before freeze/adm",
    ("timed", 65): "evm_user_modify: zero state[0x42ad] returns 0x92 after freeze/adm pass",
    ("timed", 71): "system_send_asset: token index check returns 0xfa before freeze/adm",
    ("timed", 82): "hip3_liquidator_transfer: GOT perp lookup 0x446af70 returns early before freeze/adm",
    ("recording", 23): "validator_l1_status: empty validator set returns 0x2c after freeze/adm pass",
    ("recording", 29): "spot_send: GOT token parse 0x46dbba0 returns 0x107 before freeze/adm",
    ("recording", 65): "evm_user_modify: zero state[0x4e1d] returns 0x92 after freeze/adm pass",
    ("recording", 71): "system_send_asset: token index check returns 0xfa before freeze/adm",
    ("recording", 82): "hip3_liquidator_transfer: GOT perp lookup 0x446af70 returns early before freeze/adm",
}


def vectors_b(img, entries, failures):
    rows, residual = [], {}
    m = make_machine(img)
    for copy in ("central", "timed", "recording"):
        roles = ROLES[copy]
        for idx in range(92):
            e = entries[(copy, idx)]
            h = e["handler"]
            base = run_generic(img, copy, e["wrapper"], machine=m)
            gates = []
            for k, tgt in enumerate(base["order"]):
                r = run_generic(img, copy, e["wrapper"], inject=k, machine=m)
                if r["out0"] == 0xF and r["outtag"] == ERR_FREEZE:
                    gates.append((k, tgt, r["called"]))
            dyn = {g[1] for g in gates}
            static, calls = static_checked(img, e["wrapper"])
            who = "%s idx %d %s" % (copy, idx, e["variant"])
            reached = True
            if e["relation"] == "calls":
                reached = h in base["called"]
            elif e["relation"] == "shares callee":
                reached = bool(set(base["called"]) & static_checked(img, h)[1])
            complete = base["status"] == "ok" and dyn == static and reached
            if complete:
                if roles["freeze"] in base["order"] and roles["adm"] in base["order"]:
                    if base["order"].index(roles["freeze"]) > base["order"].index(roles["adm"]):
                        failures.append("%s: admission check precedes freeze check" % who)
                for k, tgt, called_after in gates:
                    if h and h in base["called"] and tgt != h and h in called_after:
                        failures.append("%s: error from %#x did not suppress handler" % (who, tgt))
            else:
                residual[(copy, idx)] = base["status"][:24] if base["status"] != "ok" else ("gates differ" if dyn != static else "handler path not reached")
            rows.append(("B", copy, idx, e["variant"], hex(e["wrapper"]), e["relation"], base["status"][:40],
                         "" if h is None else hex(h), "-" if h is None else str(h in base["called"]),
                         ";".join("%#x" % c for c in base["called"]),
                         ";".join(sorted("%#x" % g for g in dyn)), ";".join(sorted("%#x" % g for g in static)),
                         "complete" if complete else "residual"))
    return rows, residual


MAX61 = 0x0CCC_CCCC_CCCC_CCCC
INNERS = [r for r in ROUTERS if r[2] != "outer"]


def vectors_g(img, entries, arms, failures):
    """Inline special-arm guards of the inner routers (arms 0, 61, 63, 64, 75), against RE crate admission.rs semantics."""
    rows = []
    for name, entry, kind, copy in INNERS:
        m = make_machine(img)

        def go(idx, **kw):
            return run_router(img, name, entry, kind, 0x86 + idx, 1, dl=0, cl=idx, machine=m, **kw)

        base = {i: go(i) for i in (0, 61, 63, 64, 75)}
        cases = [(0, "default", {}, "ok", None)]
        cases += [(61, "word=%#x" % w, dict(word61=w), "err" if w >= MAX61 else "handler", 0x154)
                  for w in (0, MAX61 - 1, MAX61, MAX61 + 1, 2 ** 64 - 1)]
        for idx in (63, 64):
            cases += [(idx, "b9a=%d" % b, dict(b9a=b), "err" if b == 3 else "handler", 0x91) for b in range(6)]
        cases += [(75, "evm=%d" % v, dict(evm_byte=v), "err" if v == 0 else "handler", 0x92) for v in (0, 1, 2, 255)]
        for idx, label, kw, want, code in cases:
            r = go(idx, **kw)
            who = "%s idx %d %s" % (name, idx, label)
            ref = base[idx]["arm_callee"] if want == "handler" else None
            if r["status"] != "ok":
                failures.append("%s: %s" % (who, r["status"]))
            if want == "ok":
                good = r["out0"] == 0xE and r["arm_callee"] is None
            elif want == "err":
                good = r["out0"] == 0xF and r["out_code"] == code and r["arm_callee"] is None
            else:
                good = r["arm_callee"] is not None and r["arm_callee"] == (arms.get(("direct" if copy == "central" else "timed", idx)) if name != "recording-inner" else r["arm_callee"])
            if not good:
                failures.append("%s: want %s, got callee %s out %#x code %#x" % (who, want, r["arm_callee"] and hex(r["arm_callee"]), r["out0"], r["out_code"]))
            rows.append(("G", name, idx, entries[(copy, idx)]["variant"], label, want, r["status"],
                         "-" if r["arm_callee"] is None else "%#x" % r["arm_callee"], "%#x" % r["out0"], "%#x" % r["out_code"]))
    return rows


def one(img, name, entry, kind, tag, flag, patches=None, statics=None, dl=0, cl=0):
    return run_router(img, name, entry, kind, tag, flag, dl=dl, cl=cl, patches=patches, statics=statics)


def controls(img, entries, failures):
    """Each control changes node bytes (code patch or data override) and must change the observed vector as predicted."""
    out = []

    def expect(name, cond, detail):
        out.append(("C", name, "pass" if cond else "FAIL", detail))
        if not cond:
            failures.append("control %s: %s" % (name, detail))

    ent = {k: v for k, v in entries.items()}
    c_entry, c_kind = 0x2BDA7C0, "outer"
    # A1: jump-table entry of arm 5 (claim_rewards) overridden with arm 6's entry -> arm 5's tag reaches arm 6's wrapper.
    t5 = TABLES["central-outer"] + 4 * 5
    e6 = struct.unpack_from("<i", img.blob, img.offset(TABLES["central-outer"] + 4 * 6))[0]
    base = one(img, "central-outer", c_entry, c_kind, 0x86 + 5, 1)
    mut = one(img, "central-outer", c_entry, c_kind, 0x86 + 5, 1, statics={t5: e6 & 0xFFFFFFFF})
    expect("A1 table entry 5 -> entry 6", base["arm_callee"] == ent[("central", 5)]["wrapper"]
           and mut["arm_callee"] == ent[("central", 6)]["wrapper"],
           "%#x -> %#x" % (base["arm_callee"], mut["arm_callee"] or 0))
    # A2: gate mask immediate 0x501d -> 0x501c (byte at the mov ecx imm): noop no longer skips the clock when the flag is 0.
    got, table, mask = router_static(img, c_entry)
    mask_at = [i.address for i in md.disasm(bytes(img.blob[img.offset(c_entry):img.offset(c_entry) + 0x140]), c_entry)
               if i.mnemonic == "mov" and i.op_str == "ecx, 0x501d"][0]
    base = one(img, "central-outer", c_entry, c_kind, 0x86, 0)
    mut = one(img, "central-outer", c_entry, c_kind, 0x86, 0, patches={mask_at + 1: 0x1C})
    expect("A2 gate mask 0x501d -> 0x501c", base["time"] == 0 and mut["time"] == 2 and mut["flag_calls"] == 0,
           "clock %d -> %d, flag callee calls %d -> %d" % (base["time"], mut["time"], base["flag_calls"], mut["flag_calls"]))
    # A3: call displacement of arm 1 (+0x10) -> callee 0x2c05c70 becomes 0x2c05c80.
    arm1 = [l.split("\t") for l in ARMS.open()][1:]
    call_va = [int(r[6], 16) for r in arm1 if r[0] == "central" and r[1] == "1"][0]
    mut = one(img, "central-outer", c_entry, c_kind, 0x87, 1, patches={call_va + 1: img.blob[img.offset(call_va) + 1] + 0x10})
    expect("A3 arm 1 call displacement +0x10", mut["arm_callee"] == ent[("central", 1)]["wrapper"] + 0x10,
           "callee %#x" % (mut["arm_callee"] or 0))
    # A4: niche threshold `sub rax, 0x86` -> 0x87 (imm32 at +2): tag 0x86 now borrows and falls to the dataful arm 20.
    sub_at = [i.address for i in md.disasm(bytes(img.blob[img.offset(c_entry):img.offset(c_entry) + 0x140]), c_entry)
              if i.mnemonic == "sub" and i.op_str == "rax, 0x86"][0]
    mut = one(img, "central-outer", c_entry, c_kind, 0x86, 1, patches={sub_at + 2: 0x87})
    expect("A4 niche threshold 0x86 -> 0x87", mut["arm_callee"] == ent[("central", 20)]["wrapper"],
           "tag 0x86 reaches %#x (arm 20 wrapper)" % (mut["arm_callee"] or 0))
    # A5: timed inner router, dl test: patch `test dl, dl; jne` (jne -> je) so dl=1 no longer forces the flag callee.
    t_entry = 0x55F99B0
    jne_at = [i.address for i in md.disasm(bytes(img.blob[img.offset(t_entry):img.offset(t_entry) + 0x140]), t_entry)
              if i.mnemonic == "jne"][0]
    base = one(img, "timed-inner", t_entry, "inner_t", 0x86 + 1, 0, dl=1, cl=1)
    mut = one(img, "timed-inner", t_entry, "inner_t", 0x86 + 1, 0, patches={jne_at: 0x74}, dl=1, cl=1)
    expect("A5 timed-inner dl test jne -> je", base["flag_calls"] == 1 and mut["flag_calls"] == 0,
           "flag callee calls %d -> %d" % (base["flag_calls"], mut["flag_calls"]))
    # B1/B2/B3: central approve_agent3 wrapper 0x2c05c70.
    w = 0x2C05C70
    base = run_generic(img, "central", w)
    expect("B0 approve_agent3 reaches handler", entries[("central", 1)]["handler"] in base["order"], "order %s" % base["order"])
    mut = run_generic(img, "central", w, patches={0x2C05F0B + 5: 0xA3})
    expect("B1 freeze Ok tag compare 0x1a2 -> 0x1a3", entries[("central", 1)]["handler"] not in mut["order"]
           and mut["out0"] == 0xF and mut["outtag"] == OK_TAG, "out tag %#x handler absent" % mut["outtag"])
    mut = run_generic(img, "central", w, patches={0x2C05F4A: 0x84})
    expect("B2 admission jne -> je (0f 85 -> 0f 84)", entries[("central", 1)]["handler"] not in mut["order"] and mut["out0"] == 0xF,
           "handler absent, out byte %#x" % mut["out0"])
    mut = run_generic(img, "central", w, patches={0x2C05F77 + 1: img.blob[img.offset(0x2C05F77) + 1] + 0x10})
    expect("B3 handler call displacement +0x10", entries[("central", 1)]["handler"] + 0x10 in mut["order"],
           "callee %#x" % (mut["order"][-1] if mut["order"] else 0))
    # G1: timed-inner arm 63 (`cmp al, 3` at 0x55fa100 -> `cmp al, 4`): b9a=3 now dispatches handler instead of returning 0x91.
    base_g = run_router(img, "timed-inner", 0x55F99B0, "inner_t", 0x86 + 63, 1, dl=0, cl=63, b9a=3)
    mut_g = run_router(img, "timed-inner", 0x55F99B0, "inner_t", 0x86 + 63, 1, dl=0, cl=63, b9a=3, patches={0x55FA101: 4})
    expect("G1 timed-inner arm 63 cmp al,3 -> 4",
           base_g["arm_callee"] is None and base_g["out0"] == 0xF and base_g["out_code"] == 0x91
           and mut_g["arm_callee"] == 0x3C3F420,
           "base=%#x/%#x mut_callee=%s" % (base_g["out0"], base_g["out_code"], mut_g["arm_callee"] and hex(mut_g["arm_callee"])))
    return out


def tsv(rows):
    return "\n".join("\t".join(str(c) for c in r) for r in rows) + "\n"


HEADER_A = ("section", "router", "index", "variant", "tag", "scenario", "status", "arm_callee", "args(rdi,rsi,rdx,rcx)",
            "flag_calls", "clock_calls", "record_calls", "rcx", "r8")
HEADER_G = ("section", "router", "index", "variant", "input", "expected", "status", "arm_callee", "out_byte0", "out_code")
HEADER_B = ("section", "copy", "index", "variant", "wrapper", "relation", "status", "handler", "handler_reached",
            "callee_order", "dynamic_gates", "static_ok_compared_callees", "class")


def build():
    img = X.load_image()
    entries, arms = load_entries(), load_arms(img.relative())
    failures = []
    a = vectors_a(img, entries, arms, failures)
    b, residual = vectors_b(img, entries, failures)
    g = vectors_g(img, entries, arms, failures)
    c = controls(img, entries, failures)
    return img, a, g, b, residual, c, failures


def render(a, g, b, c):
    return (tsv([HEADER_A]) + tsv(a) + tsv([HEADER_G]) + tsv(g) + tsv([HEADER_B]) + tsv(b) + tsv([("section", "control", "result", "detail")]) + tsv(c))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--vectors", type=Path, default=VECTORS)
    args = ap.parse_args()
    img, a, g, b, residual, c, failures = build()
    text = render(a, g, b, c)
    complete = sum(1 for r in b if r[-1] == "complete")
    print("G guard vectors %d" % len(g))
    print("A vectors %d, B wrappers %d (complete %d, residual %d), controls %d" % (len(a), len(b), complete, len(b) - complete, len(c)))
    expected_residual = {k: v for k, v in RESIDUAL.items()}
    if args.write:
        args.vectors.write_text(text)
        print("residual:", sorted(residual))
    else:
        if residual.keys() != {tuple(k) for k in expected_residual}:
            failures.append("residual wrapper set changed: %s" % sorted(residual))
        if not args.vectors.exists() or args.vectors.read_text() != text:
            failures.append("vectors.tsv differs from a fresh run")
    for f in failures[:60]:
        print("FAIL", f)
    if failures:
        raise SystemExit(1)
    print("sha256 vectors.tsv", hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()

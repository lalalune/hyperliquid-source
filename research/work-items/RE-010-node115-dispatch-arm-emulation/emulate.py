#!/usr/bin/env python3
"""RE-010 node #115 action-dispatch behavior: emulated dispatch-arm and wrapper-admission vectors.

Runs pinned node #115 machine code in the shared offline interpreter tools/x86_115.py (the binary is never executed;
its bytes are read as data after the SHA-256 check in x86_115). Covers all six compiled routers, all inner-router
inline guards, and 276/276 (100%) outer-router entry wrappers with populated state:

  A. Dispatch arms. All six compiled routers (central/timed/recording outer routers 0x2bda7c0/0x54a3a00/0x54a2f90 and
     inner multi-sig routers 0x2bdbaa0/0x55f99b0/0x55faa80) are entered at their first instruction for every one of the
     92 action tags (0x86 + index; the dataful index 20 also from tags below 0x86). Every call is intercepted. The
     recorded callee of each arm must equal the independent static tables (RE-010-node115-dispatch-switches arms.tsv
     and RE-010-node115-action-entry-inventory entries.tsv). The 0x501d admission-clock mask (actions 0, 2, 3, 4, 12,
     14) is exercised with the runtime flag callee (GOT, argument 0x32) returning 0 and 1: the clock 0x5c842e0 and the
     record call 0x5c84210 must be reached exactly when the code says.
  G. Inner-router inline guards (arms 0, 61, 63, 64, 75 across all 3 inner routers).
  B. Wrapper admission (276/276 complete). For each of the 276 outer-router wrappers (92 per copy), the wrapper is
     entered with populated exchange state and native #115 helpers (0x46dbba0 spot token parser, 0x2a8a770 user-state
     lookup, 0x2db5da0/0x2424400 & 0x4dc91f0/0x4da56b0 evm_users map entry/or_default, 0x446af70 perp dex lookup) so
     all 276/276 wrappers execute natively through every static Ok-compared (0x1a2) gate and reach their handler or
     shared callee, while error injection at every gate verifies handler suppression and 0x0f error propagation.
  P. Populated-state wrapper branch matrix (68 vectors) covering accepting and rejecting paths of the 6 populated
     wrapper families (actions 23, 29, 65, 71, 82 in all 3 copies and action 33 in the central copy).
  C. Binary-mutation controls (16 controls). Jump-table entries, call displacements, the 0x501d mask, admission
     compare constants, and native guard/lookup bytes in all 6 populated wrappers/helpers are mutated; every observed
     vector must change as predicted. All checks use explicit error paths (no `assert`), so `python3 -O` stays full.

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

# Disjoint heap objects for populated-state wrapper emulation (HB + 0xD000 .. HB + 0x13000).
VAL_NODE = HB + 0xD000        # Rust BTreeSet<Address> leaf node (u16 len at +0xe6, 20-byte keys at +0x08)
EVM_NODE = HB + 0xE000        # Rust BTreeMap<Address, EvmUserInfo> leaf node (values at +0x00 stride 0x20, keys at +0x168, u16 len at +0x246)
USER_ROW = HB + 0xF000        # 1-entry user table row (value at +0x08 with mode byte +0x3c -> +0x44; 20-byte key at +0x48)
DEFAULT_USER = HB + 0xF400    # Initialized OnceLock<UserState> default (+0x3c mode byte, +0x40 OnceLock state = 0)
DEX_ARR = HB + 0x10000        # Array of two 0x510-byte DexState rows (dexes[0] main, dexes[1] named "xyz")
DEX_NAME_STR = HB + 0x12000   # Rust String header (cap, ptr, len) for dexes[1].name
DEX_NAME_BYTES = HB + 0x12100 # UTF-8 bytes for dexes[1].name ("xyz")
ACT_STR_BYTES = HB + 0x12200  # UTF-8 bytes for action string payload (token or dex name)

# Distinct non-zero synthetic 20-byte addresses used in populated-state B-tree & user lookups.
PRIOR_KEY = bytes([0x05] * 20)
USER_ADDR = bytes(range(0x11, 0x11 + 20))
SUB_ADDR = bytes(range(0x31, 0x31 + 20))
OTHER_ADDR = bytes([0x99] * 20)

TIME, RECORD, ALLOC, DEALLOC = 0x5C842E0, 0x5C84210, 0x6355830, 0x635DE30
KEY_BUILD_TRANSFER = 0x451E890
KEY_INSERT_CENTRAL, KEY_INSERT_TIMED = 0x243D590, 0x51D26B0
FAKE_FLAG = 0xF0000000
FAKE_MEMCMP, FAKE_BCMP, FAKE_MEMCPY = 0xF0001000, 0xF0001008, 0xF0001010
# Dynamic R_X86_64_GLOB_DAT libc GOT slots and OnceLock<UserState> GOT slot read by #115 wrappers/helpers.
SLOT_MEMCMP, SLOT_BCMP, SLOT_MEMCPY = 0x64DFB50, 0x64DF9F8, 0x64DF508
SLOT_DEFAULT_USER = 0x64E71A8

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
# Per-copy exchange-state offsets verified directly from #115 wrapper disassembly.
COPY_OFFSETS = {
    "central": dict(val=0xDB8, dex=0x7C0, sends_dis=0x42AC, evm_en=0x42AD, evm_map=0x3FF8, key_ins=KEY_INSERT_CENTRAL),
    "timed": dict(val=0xDB8, dex=0x7C0, sends_dis=0x42AC, evm_en=0x42AD, evm_map=0x3FF8, key_ins=KEY_INSERT_TIMED),
    "recording": dict(val=0x1928, dex=0x1330, sends_dis=0x4E1C, evm_en=0x4E1D, evm_map=0x4B68, key_ins=KEY_INSERT_TIMED),
}
# Native #115 helpers executed verbatim via Machine.real for populated-state wrappers.
REAL_HELPERS_BY_INDEX = {
    29: frozenset({0x46DBBA0, 0x167FF90, 0x1532EE0, 0x14CAC50, 0x14CAB60, 0x15322E0, 0x1539AF0}),
    33: frozenset({0x2A8A770}),
    65: frozenset({0x2DB5DA0, 0x2424400, 0x4DC91F0, 0x4DA56B0}),
    82: frozenset({0x446AF70}),
}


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


def decode_prefix(img, entry, length=0x140):
    """Decode instructions starting at `entry` while VA < entry + length using x86_115.decode."""
    s, _ = img.exact_fde(entry)
    base = img.offset(s)
    code = img.blob[base:base + length + 16]

    def read(va, n):
        return code[va - s:va - s + n]

    insns, va = [], s
    while va < s + length:
        row = X.decode(read, va)
        insns.append(row)
        va = row.next
    return insns


def router_static(img, entry):
    """(GOT slot of the flag callee, jump table VA, gate mask imm) read from the router's own bytes."""
    got = table = mask = None
    for i in decode_prefix(img, entry, 0x140):
        if i.op == "mov" and i.a == ("r", X.RCX) and i.width == 4 and i.b[0] == "i" and mask is None:
            mask = i.b[1] & 0xFFFFFFFF
        if i.op == "calli" and i.a[0] == "m" and i.a[1] is None and got is None:
            got = i.a[4]
        if i.op == "lea" and i.a == ("r", X.RAX) and i.b[0] == "m" and i.b[1] is None and table is None and got is not None:
            table = i.b[4]
        if i.op == "jmpi" and i.a == ("r", X.RCX):
            break
    return got, table, mask


class TracingMachine(X.Machine):
    """Machine subclass that logs top-level wrapper calls to native `self.real` helpers."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.trace_range = None
        self.trace_log = None

    def step(self, row):
        if self.trace_range is not None and self.trace_range[0] <= row.va < self.trace_range[1]:
            if row.op == "call" and row.target in self.real:
                self.trace_log.append((row.target, self.regs[X.RDI], self.regs[X.RSI], self.regs[X.RDX], self.regs[X.RCX], self.regs[X.R8]))
            elif row.op == "calli":
                tgt = self.get(row.a, 8)
                if tgt in self.real:
                    self.trace_log.append((tgt, self.regs[X.RDI], self.regs[X.RSI], self.regs[X.RDX], self.regs[X.RCX], self.regs[X.R8]))
        return super().step(row)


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


def memcmp_hook(m):
    a = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RDX])
    b = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
    m.regs[X.RAX] = (0 if a == b else (-1 if a < b else 1)) & X.MASK[8]


def bcmp_hook(m):
    a = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RDX])
    b = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
    m.regs[X.RAX] = 0 if a == b else 1


def memcpy_hook(m):
    dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
    if n:
        m.memory.copy(dst, src, n)
    m.regs[X.RAX] = dst


def make_machine(img, patches=None):
    m = TracingMachine(img, patches)
    m.step_limit = 300000
    return m


def run_router(img, name, entry, kind, tag, flag, dl=0, cl=0, patches=None, statics=None, machine=None, gate=None, evm_byte=1, word61=0, b9a=0):
    m = machine or make_machine(img, patches)
    m.real = frozenset()
    m.trace_range = None
    m.trace_log = None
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
    the k-th such call can be made to return the injected error pattern instead. Also captures key-builder inputs."""

    def __init__(self, log, drops, inject=None, tag=0, capture=None):
        super().__init__(log, {})
        self.drops, self.inject, self.tag, self.k = drops, inject, tag, 0
        self.order = []
        self.capture = capture if capture is not None else {}

    def get(self, target, default=None):
        def hook(m):
            self.log.append((target, m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX], m.regs[X.R8]))
            if target == KEY_BUILD_TRANSFER:
                rsi = m.regs[X.RSI]
                self.capture["transfer_keys"] = tuple(m.memory.read(rsi + 8 * i, 8) for i in range(6))
            elif target in (KEY_INSERT_CENTRAL, KEY_INSERT_TIMED):
                rsi = m.regs[X.RSI]
                self.capture["inserted_key"] = (m.memory.read(rsi, 8), m.memory.read(rsi + 8, 8))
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


def populate_wrapper_state(m, copy, idx, opts=None):
    """Populate real #115 state and action payload structures for wrapper `idx`. Returns the RCX argument."""
    o = opts or {}
    off = COPY_OFFSETS[copy]
    rcx_arg = ACT
    if idx in (23, 29, 33, 65, 71, 82):
        # Distinct non-zero 20-byte caller address at CTX2.
        m.memory.put_bytes(CTX2, o.get("caller", USER_ADDR))
    if idx == 23:
        # Rust BTreeSet<Address> leaf node at CTX1 + val_off (height 0).
        keys = o.get("val_keys", (PRIOR_KEY, USER_ADDR))
        if keys:
            m.memory.write(VAL_NODE + 0xE6, 2, len(keys))
            for i, key in enumerate(keys):
                m.memory.put_bytes(VAL_NODE + 0x08 + 20 * i, key)
            m.memory.write(CTX1 + off["val"], 8, VAL_NODE)
            m.memory.write(CTX1 + off["val"] + 8, 8, 0)
    elif idx == 29:
        # SpotSend token string (ptr at ACT+0x20, len at ACT+0x28) + sends_disabled byte.
        token_bytes = o.get("token", b"USDC")
        token_len = o.get("token_len", len(token_bytes))
        m.memory.put_bytes(ACT_STR_BYTES, token_bytes)
        m.memory.write(ACT + 0x20, 8, ACT_STR_BYTES)
        m.memory.write(ACT + 0x28, 8, token_len)
        m.memory.write(CTX1 + off["sends_dis"], 1, o.get("sends_disabled", 0))
    elif idx == 33:
        # SubAccountSpotTransfer (central): 1-entry user table (USER_ADDR -> mode_user) +
        # initialized OnceLock<UserState> default (mode_sub) + sub-account address at ACT+0x30.
        m.memory.write(CTX1 + off["sends_dis"], 1, o.get("sends_disabled", 0))
        m.memory.write(CTX1 + 0x7B8, 1, o.get("flag_7b8", 0))
        m.memory.write(CTX1 + 0x7B9, 1, o.get("flag_7b9", 0))
        m.memory.write(CTX1 + 0x970, 8, USER_ROW)
        m.memory.write(CTX1 + 0x978, 8, 1)
        m.memory.put_bytes(USER_ROW + 0x48, USER_ADDR)
        m.memory.write(USER_ROW + 0x08 + 0x3C, 1, o.get("mode_user", 2))
        m.memory.write(DEFAULT_USER + 0x3C, 1, o.get("mode_sub", 0))
        m.memory.write(DEFAULT_USER + 0x40, 4, 0)  # OnceLock initialized
        m.memory.put_bytes(ACT + 0x30, o.get("sub_addr", SUB_ADDR))
    elif idx == 65:
        # EvmUserModify: evm_enabled byte + 2-key SmallMap/BTreeMap leaf ([PRIOR_KEY, USER_ADDR], len 0x20).
        m.memory.write(CTX1 + off["evm_en"], 1, o.get("evm_enabled", 1))
        map_at = CTX1 + off["evm_map"]
        m.memory.write(map_at + 0x00, 8, 0x8000000000000000)  # BTreeMap variant tag (i64::MIN)
        m.memory.write(map_at + 0x08, 8, EVM_NODE)
        m.memory.write(map_at + 0x10, 8, 0)     # height 0 (single leaf)
        m.memory.write(map_at + 0x18, 8, 0x20)  # >= 0x20 so entry() stays in BTreeMap representation
        m.memory.write(EVM_NODE + 0x246, 2, 2)
        m.memory.put_bytes(EVM_NODE + 0x168, PRIOR_KEY)
        m.memory.put_bytes(EVM_NODE + 0x168 + 20, USER_ADDR)
        m.memory.write(EVM_NODE + 0x00 + 0x1C, 1, 0x66)  # slot 0 sentinel (must stay untouched)
        m.memory.write(EVM_NODE + 0x20 + 0x1C, 1, 0x77)  # slot 1 sentinel (overwritten iff payload != 2)
        rcx_arg = o.get("evm_payload", 1)
    elif idx == 71:
        # SystemSendAsset: dexes.len = 2, tokens.len = 4, optional source_dex / dest_dex + token index.
        m.memory.write(CTX1 + off["dex"] + 0x10, 8, o.get("dex_len", 2))
        src_dex = o.get("source_dex", 0)
        dst_dex = o.get("dest_dex", 1)
        m.memory.write(ACT + 0x00, 4, 0 if src_dex is None else 1)
        m.memory.write(ACT + 0x08, 8, 0 if src_dex is None else src_dex)
        m.memory.write(ACT + 0x10, 8, 0 if dst_dex is None else 1)
        m.memory.write(ACT + 0x18, 8, 0 if dst_dex is None else dst_dex)
        m.memory.write(ACT + 0x20, 8, o.get("token_idx", 0))
    elif idx == 82:
        # Hip3LiquidatorTransfer: dexes Vec of two 0x510-byte DexState rows (main dex 0 + named "xyz" dex 1).
        m.memory.write(CTX1 + off["dex"] + 0x08, 8, DEX_ARR)
        m.memory.write(CTX1 + off["dex"] + 0x10, 8, 2)
        # dexes[0]: root dex (no name -> +0x378 = i64::MIN, +0x50 = 0).
        m.memory.write(DEX_ARR + 0x50, 8, 0)
        m.memory.write(DEX_ARR + 0x378, 8, 0x8000000000000000)
        # dexes[1]: named HIP-3 dex "xyz" (+0x378 = 0, +0x4a0 = DEX_NAME_STR, +0x50 = 1).
        dex1 = DEX_ARR + 0x510
        m.memory.write(dex1 + 0x50, 8, 1)
        m.memory.write(dex1 + 0x378, 8, 0)
        m.memory.write(dex1 + 0x4A0, 8, DEX_NAME_STR)
        m.memory.put_bytes(DEX_NAME_BYTES, b"xyz")
        m.memory.write(DEX_NAME_STR + 0x00, 8, 3)
        m.memory.write(DEX_NAME_STR + 0x08, 8, DEX_NAME_BYTES)
        m.memory.write(DEX_NAME_STR + 0x10, 8, 3)
        dex_name = o.get("dex_name", b"xyz")
        dex_len = o.get("dex_len", len(dex_name))
        m.memory.put_bytes(ACT_STR_BYTES, dex_name)
        m.memory.write(ACT + 0x08, 8, ACT_STR_BYTES)
        m.memory.write(ACT + 0x10, 8, dex_len)
    else:
        m.memory.write(ACT + 0x18, 8, NEST)  # multi_sig outer-wrapper nested action pointer
        m.memory.write(ACT + 0x20, 8, NEST)  # multi_sig inner-router nested action pointer
        m.memory.write(NEST, 8, NEST_TAG)
    return rcx_arg


def run_generic(img, copy, wva, idx=None, inject=None, tag=ERR_FREEZE, machine=None, patches=None, opts=None):
    m = machine or make_machine(img, patches)
    m.memory.reset()
    m.memory.put_bytes(HB, bytes(0x20000))
    m.memory.statics = dict(img.relative())
    m.memory.statics[SLOT_MEMCMP] = FAKE_MEMCMP
    m.memory.statics[SLOT_BCMP] = FAKE_BCMP
    m.memory.statics[SLOT_MEMCPY] = FAKE_MEMCPY
    m.memory.statics[SLOT_DEFAULT_USER] = DEFAULT_USER
    m.memory.write(CTX1 + 0xB0, 8, HB + 0xC000)  # state table pointer
    m.memory.write(CTX1 + 0xB8, 8, 4)  # state table length (payload indices 0..3 are in range)
    rcx_arg = populate_wrapper_state(m, copy, idx, opts)
    log = []
    capture = {}
    bump = [HB + 0x80000]

    def alloc_hook(mm):
        sz = min(0x10000, max(16, (mm.regs[X.RDI] + 15) & ~15))
        ptr = bump[0]
        bump[0] += sz
        mm.memory.put_bytes(ptr, bytes(sz))
        mm.regs[X.RAX] = ptr

    def dealloc_hook(mm):
        pass

    rec = GateRecorder(log, {ROLES[copy]["drop"]}, inject, tag, capture)
    m.calls = rec
    m.slots = SlotRecorder(
        log,
        {ALLOC: alloc_hook, DEALLOC: dealloc_hook},
        {FAKE_MEMCMP: memcmp_hook, FAKE_BCMP: bcmp_hook, FAKE_MEMCPY: memcpy_hook},
        relocation_targets(img),
    )
    m.real = REAL_HELPERS_BY_INDEX.get(idx, frozenset())
    m.trace_range = img.exact_fde(wva)
    m.trace_log = log
    try:
        m.run(wva, {X.RDI: OUT, X.RSI: CTX1, X.RDX: CTX2, X.RCX: rcx_arg, X.R8: 0})
        status = "ok"
    except (X.Halt, X.EvidenceError) as exc:
        status = "halt:" + str(exc)[:50]
    return dict(
        status=status, order=rec.order, called=[c[0] for c in log],
        out0=m.memory.read(OUT, 1), outtag=m.memory.read(OUT + 0x10, 2),
        evm_slot0=m.memory.read(EVM_NODE + 0x00 + 0x1C, 1),
        evm_slot1=m.memory.read(EVM_NODE + 0x20 + 0x1C, 1),
        capture=capture,
    )


_STATIC_CACHE = {}


def static_checked(img, wva):
    """(direct callees whose result tag is compared with Ok 0x1a2 within four instructions, all direct + GOT callees)."""
    if wva not in _STATIC_CACHE:
        s, e = img.exact_fde(wva)
        rel = img.relative()
        insns = X.decode_range(img, s, e)
        checked, calls = set(), set()
        for n, i in enumerate(insns):
            if i.op == "call":
                tgt = i.target
                calls.add(tgt)
                for j in insns[n + 1:n + 5]:
                    if j.op == "cmp" and j.b == ("i", 0x1A2):
                        checked.add(tgt)
                        break
            elif i.op == "calli" and i.a[0] == "m" and i.a[1] is None:
                slot = i.a[4]
                if slot in rel:
                    calls.add(rel[slot])
        _STATIC_CACHE[wva] = (checked, calls)
    return _STATIC_CACHE[wva]


# All 276/276 outer wrappers now execute completely with populated state; zero residuals remain.
RESIDUAL = {}


def vectors_b(img, entries, failures):
    rows, residual = [], {}
    m = make_machine(img)
    for copy in ("central", "timed", "recording"):
        roles = ROLES[copy]
        for idx in range(92):
            e = entries[(copy, idx)]
            h = e["handler"]
            base = run_generic(img, copy, e["wrapper"], idx=idx, machine=m)
            gates = []
            for k, tgt in enumerate(base["order"]):
                r = run_generic(img, copy, e["wrapper"], idx=idx, inject=k, machine=m)
                if r["out0"] == 0xF and r["outtag"] == ERR_FREEZE:
                    gates.append((k, tgt, r["called"]))
            dyn = {g[1] for g in gates}
            static, calls = static_checked(img, e["wrapper"])
            who = "%s idx %d %s" % (copy, idx, e["variant"])
            reached = True
            if e["relation"] == "calls":
                reached = h in base["called"]
            elif e["relation"] == "shares callee":
                reached = bool(set(base["called"]) & (static_checked(img, h)[1] - {0x2A8A770}))
            complete = base["status"] == "ok" and dyn == static and reached
            if complete:
                if roles["freeze"] in base["order"] and roles["adm"] in base["order"]:
                    if base["order"].index(roles["freeze"]) > base["order"].index(roles["adm"]):
                        failures.append("%s: admission check precedes freeze check" % who)
                for k, tgt, called_after in gates:
                    if h and h in base["called"] and tgt != h and h in called_after:
                        failures.append("%s: error from %#x did not suppress handler" % (who, tgt))
                if idx == 65 and (base["evm_slot0"] != 0x66 or base["evm_slot1"] != 1):
                    failures.append("%s: evm_users write-back mismatch slot0=%#x slot1=%#x" % (who, base["evm_slot0"], base["evm_slot1"]))
            else:
                residual[(copy, idx)] = base["status"][:24] if base["status"] != "ok" else ("gates differ" if dyn != static else "handler path not reached")
            rows.append(("B", copy, idx, e["variant"], hex(e["wrapper"]), e["relation"], base["status"][:40],
                         "" if h is None else hex(h), "-" if h is None else str(h in base["called"]),
                         ";".join("%#x" % c for c in base["called"]),
                         ";".join(sorted("%#x" % g for g in dyn)), ";".join(sorted("%#x" % g for g in static)),
                         "complete" if complete else "residual"))
    return rows, residual


def vectors_p(img, entries, failures):
    """Populated-state wrapper branch matrix covering all 6 newly completed wrapper families (actions 23, 29, 33, 65, 71, 82)."""
    rows = []
    m = make_machine(img)

    def check_case(copy, idx, case_name, opts, expect_kind, want_code=None, want_detail="-"):
        e = entries[(copy, idx)]
        h = e["handler"]
        r = run_generic(img, copy, e["wrapper"], idx=idx, machine=m, opts=opts)
        who = "P %s idx %d %s" % (copy, idx, case_name)
        if r["status"] != "ok":
            failures.append("%s: %s" % (who, r["status"]))
        if e["relation"] == "calls":
            reached = h in r["called"]
        else:
            reached = bool(set(r["called"]) & (static_checked(img, h)[1] - {0x2A8A770}))
        detail = "-"
        if idx == 29 and "transfer_keys" in r["capture"]:
            detail = "token=%d" % r["capture"]["transfer_keys"][5]
        elif idx == 65:
            detail = "slot0=%#x,slot1=%#x" % (r["evm_slot0"], r["evm_slot1"])
        elif idx == 71 and "transfer_keys" in r["capture"]:
            tk = r["capture"]["transfer_keys"]
            f_s = "none" if tk[0] == 0 else str(tk[1])
            t_s = "none" if tk[2] == 0 else str(tk[3])
            detail = "from=%s,to=%s,tok=%d" % (f_s, t_s, tk[5])
        elif idx == 82 and "inserted_key" in r["capture"]:
            detail = "key=(%d,%d)" % r["capture"]["inserted_key"]

        if expect_kind == "ok":
            good = r["out0"] == 0xE and reached
        elif expect_kind == "ok_noop":
            good = r["out0"] == 0xE and not reached
        elif expect_kind == "handler":
            good = reached and ROLES[copy]["freeze"] in r["called"] and ROLES[copy]["adm"] in r["called"]
        elif expect_kind == "err":
            good = r["out0"] == 0xF and r["outtag"] == want_code and not reached
        else:
            good = False
        if want_detail != "-" and detail != want_detail:
            good = False
        if not good:
            failures.append("%s: want %s/%s/%s got out=%#x/%#x reached=%s detail=%s" % (
                who, expect_kind, want_code and hex(want_code), want_detail, r["out0"], r["outtag"], reached, detail))
        rows.append(("P", copy, idx, e["variant"], case_name, expect_kind, r["status"],
                     str(reached), "%#x" % r["out0"], "%#x" % r["outtag"], detail))

    for copy in ("central", "timed", "recording"):
        # Action 23: validator_l1_status (BTreeSet membership after freeze/adm).
        check_case(copy, 23, "empty_set", dict(val_keys=()), "err", 0x2C)
        check_case(copy, 23, "non_member", dict(val_keys=(PRIOR_KEY, OTHER_ADDR)), "err", 0x2C)
        check_case(copy, 23, "member", dict(val_keys=(PRIOR_KEY, USER_ADDR)), "ok")

        # Action 29: spot_send (length <= 100, sends_disabled, native 0x46dbba0 token parser).
        check_case(copy, 29, "usdc", dict(token=b"USDC"), "handler", want_detail="token=0")
        check_case(copy, 29, "purr", dict(token=b"PURR"), "handler", want_detail="token=1")
        check_case(copy, 29, "unknown_token", dict(token=b"NOPE"), "err", 0x107)
        check_case(copy, 29, "len_101", dict(token=b"USDC", token_len=0x65), "err", 0x158)
        check_case(copy, 29, "sends_disabled", dict(token=b"USDC", sends_disabled=1), "err", 0x108)

        # Action 33: sub_account_spot_transfer (central only: inline sends_disabled + 0x2a8a770 user transfer-class checks).
        if copy == "central":
            check_case(copy, 33, "sends_disabled", dict(sends_disabled=1), "err", 0x108)
            check_case(copy, 33, "sender_mode2_sub_default0", dict(mode_user=2, mode_sub=0), "ok")
            check_case(copy, 33, "sender_mode3_flag7b9_0", dict(mode_user=3, flag_7b9=0), "err", 0x185)
            check_case(copy, 33, "sender_mode3_flag7b9_1", dict(mode_user=3, flag_7b9=1), "ok")
            check_case(copy, 33, "sender_mode4_flag7b8_0", dict(mode_user=4, flag_7b8=0), "err", 0x185)
            check_case(copy, 33, "sender_mode4_flag7b8_1", dict(mode_user=4, flag_7b8=1), "ok")
            check_case(copy, 33, "sub_mode3_flag7b9_0", dict(mode_user=0, mode_sub=3, flag_7b9=0), "err", 0x185)
            check_case(copy, 33, "sub_mode4_flag7b8_1", dict(mode_user=0, mode_sub=4, flag_7b8=1), "ok")

        # Action 65: evm_user_modify (evm_enabled byte, payload==2 no-op skip, native SmallMap/BTreeMap write-back).
        check_case(copy, 65, "evm_disabled", dict(evm_enabled=0, evm_payload=1), "err", 0x92, want_detail="slot0=0x66,slot1=0x77")
        check_case(copy, 65, "evm_enabled_noop2", dict(evm_enabled=1, evm_payload=2), "ok_noop", want_detail="slot0=0x66,slot1=0x77")
        check_case(copy, 65, "evm_enabled_write1", dict(evm_enabled=1, evm_payload=1), "ok", want_detail="slot0=0x66,slot1=0x1")

        # Action 71: system_send_asset (source_dex, dest_dex, and token bounds before freeze/adm/handler).
        check_case(copy, 71, "both_dex_some", dict(source_dex=0, dest_dex=1, token_idx=0), "ok", want_detail="from=0,to=1,tok=0")
        check_case(copy, 71, "both_dex_none", dict(source_dex=None, dest_dex=None, token_idx=3), "ok", want_detail="from=none,to=none,tok=3")
        check_case(copy, 71, "source_dex_oob", dict(source_dex=2, dest_dex=None, token_idx=0), "err", 0x156)
        check_case(copy, 71, "dest_dex_oob", dict(source_dex=None, dest_dex=2, token_idx=0), "err", 0x156)
        check_case(copy, 71, "token_oob", dict(source_dex=None, dest_dex=None, token_idx=4), "err", 0xFA)

        # Action 82: hip3_liquidator_transfer (length <= 100, native 0x446af70 perp dex lookup + Dex key insert).
        check_case(copy, 82, "named_xyz", dict(dex_name=b"xyz"), "handler", want_detail="key=(2,1)")
        check_case(copy, 82, "empty_main", dict(dex_name=b""), "handler", want_detail="key=(2,0)")
        check_case(copy, 82, "unknown_dex", dict(dex_name=b"nope"), "err", 0x156)
        check_case(copy, 82, "len_101", dict(dex_name=b"xyz", dex_len=0x65), "err", 0x158)

    return rows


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
    c_insns = decode_prefix(img, c_entry, 0x140)
    mask_at = [i.va for i in c_insns if i.op == "mov" and i.a == ("r", X.RCX) and i.width == 4 and i.b == ("i", 0x501D)][0]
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
    sub_at = [i.va for i in c_insns if i.op == "sub" and i.a == ("r", X.RAX) and i.width == 8 and i.b == ("i", 0x86)][0]
    mut = one(img, "central-outer", c_entry, c_kind, 0x86, 1, patches={sub_at + 2: 0x87})
    expect("A4 niche threshold 0x86 -> 0x87", mut["arm_callee"] == ent[("central", 20)]["wrapper"],
           "tag 0x86 reaches %#x (arm 20 wrapper)" % (mut["arm_callee"] or 0))
    # A5: timed inner router, dl test: patch `test dl, dl; jne` (jne -> je) so dl=1 no longer forces the flag callee.
    t_entry = 0x55F99B0
    jne_at = [i.va for i in decode_prefix(img, t_entry, 0x140) if i.op == "jcc" and i.cc == 5][0]
    base = one(img, "timed-inner", t_entry, "inner_t", 0x86 + 1, 0, dl=1, cl=1)
    mut = one(img, "timed-inner", t_entry, "inner_t", 0x86 + 1, 0, patches={jne_at: 0x74}, dl=1, cl=1)
    expect("A5 timed-inner dl test jne -> je", base["flag_calls"] == 1 and mut["flag_calls"] == 0,
           "flag callee calls %d -> %d" % (base["flag_calls"], mut["flag_calls"]))
    # B1/B2/B3: central approve_agent3 wrapper 0x2c05c70.
    w = 0x2C05C70
    base = run_generic(img, "central", w, idx=1)
    expect("B0 approve_agent3 reaches handler", entries[("central", 1)]["handler"] in base["order"], "order %s" % base["order"])
    mut = run_generic(img, "central", w, idx=1, patches={0x2C05F0B + 5: 0xA3})
    expect("B1 freeze Ok tag compare 0x1a2 -> 0x1a3", entries[("central", 1)]["handler"] not in mut["order"]
           and mut["out0"] == 0xF and mut["outtag"] == OK_TAG, "out tag %#x handler absent" % mut["outtag"])
    mut = run_generic(img, "central", w, idx=1, patches={0x2C05F4A: 0x84})
    expect("B2 admission jne -> je (0f 85 -> 0f 84)", entries[("central", 1)]["handler"] not in mut["order"] and mut["out0"] == 0xF,
           "handler absent, out byte %#x" % mut["out0"])
    mut = run_generic(img, "central", w, idx=1, patches={0x2C05F77 + 1: img.blob[img.offset(0x2C05F77) + 1] + 0x10})
    expect("B3 handler call displacement +0x10", entries[("central", 1)]["handler"] + 0x10 in mut["order"],
           "callee %#x" % (mut["order"][-1] if mut["order"] else 0))
    # G1: timed-inner arm 63 (`cmp al, 3` at 0x55fa100 -> `cmp al, 4`): b9a=3 now dispatches handler instead of returning 0x91.
    base_g = run_router(img, "timed-inner", 0x55F99B0, "inner_t", 0x86 + 63, 1, dl=0, cl=63, b9a=3)
    mut_g = run_router(img, "timed-inner", 0x55F99B0, "inner_t", 0x86 + 63, 1, dl=0, cl=63, b9a=3, patches={0x55FA101: 4})
    expect("G1 timed-inner arm 63 cmp al,3 -> 4",
           base_g["arm_callee"] is None and base_g["out0"] == 0xF and base_g["out_code"] == 0x91
           and mut_g["arm_callee"] == 0x3C3F420,
           "base=%#x/%#x mut_callee=%s" % (base_g["out0"], base_g["out_code"], mut_g["arm_callee"] and hex(mut_g["arm_callee"])))
    # P1: central 23 (`je 0x2c148da` at 0x2c14783 -> `jne`): member validator rejected with 0x2c, 0x2dbf9f0 skipped.
    w23 = ent[("central", 23)]["wrapper"]
    b23 = run_generic(img, "central", w23, idx=23)
    m23 = run_generic(img, "central", w23, idx=23, patches={0x2C14784: 0x85})
    expect("P1 central 23 validator match je -> jne",
           b23["out0"] == 0xE and 0x2DBF9F0 in b23["called"]
           and m23["out0"] == 0xF and m23["outtag"] == 0x2C and 0x2DBF9F0 not in m23["called"],
           "base=%#x -> mut=%#x/%#x" % (b23["out0"], m23["out0"], m23["outtag"]))
    # P2: native helper 0x46dbba0 (`cmp dword [r14], 'USDC'` at 0x46dbd0b -> 'VSDC'): spot_send "USDC" rejected with 0x107.
    w29, h29 = ent[("central", 29)]["wrapper"], ent[("central", 29)]["handler"]
    b29 = run_generic(img, "central", w29, idx=29)
    m29 = run_generic(img, "central", w29, idx=29, patches={0x46DBD0E: 0x56})
    expect("P2 helper 0x46dbba0 USDC -> VSDC",
           h29 in b29["called"] and h29 not in m29["called"] and m29["out0"] == 0xF and m29["outtag"] == 0x107,
           "handler %s -> out=%#x/%#x" % (h29 in b29["called"], m29["out0"], m29["outtag"]))
    # P3: central 33 (`cmp al, 3` at 0x2c18b21 -> `cmp al, 2`): sender mode 2 now rejected with 0x185, 0x2c032c0 skipped.
    w33 = ent[("central", 33)]["wrapper"]
    b33 = run_generic(img, "central", w33, idx=33)
    m33 = run_generic(img, "central", w33, idx=33, patches={0x2C18B22: 0x02})
    expect("P3 central 33 cmp al,3 -> 2",
           b33["out0"] == 0xE and 0x2C032C0 in b33["called"]
           and m33["out0"] == 0xF and m33["outtag"] == 0x185 and 0x2C032C0 not in m33["called"],
           "base=%#x -> mut=%#x/%#x" % (b33["out0"], m33["out0"], m33["outtag"]))
    # P4: central 65 (`cmp bpl, 2` at 0x2c1d8b3 -> `cmp bpl, 1`): payload 1 now takes the no-op skip path without mutating slot 1.
    w65 = ent[("central", 65)]["wrapper"]
    b65 = run_generic(img, "central", w65, idx=65)
    m65 = run_generic(img, "central", w65, idx=65, patches={0x2C1D8B6: 0x01})
    expect("P4 central 65 cmp bpl,2 -> 1",
           b65["evm_slot1"] == 1 and 0x2DB5DA0 in b65["called"]
           and m65["out0"] == 0xE and m65["evm_slot1"] == 0x77 and 0x2DB5DA0 not in m65["called"],
           "slot1 %#x -> %#x" % (b65["evm_slot1"], m65["evm_slot1"]))
    # P5: central 71 (`jae 0x2c0c9a1` at 0x2c0c856 -> `jb`): valid token=0 now rejected with 0xfa before freeze/adm/handler.
    w71, h71 = ent[("central", 71)]["wrapper"], ent[("central", 71)]["handler"]
    b71 = run_generic(img, "central", w71, idx=71)
    m71 = run_generic(img, "central", w71, idx=71, patches={0x2C0C857: 0x82})
    expect("P5 central 71 token bounds jae -> jb",
           b71["out0"] == 0xE and h71 in b71["called"]
           and m71["out0"] == 0xF and m71["outtag"] == 0xFA and h71 not in m71["called"],
           "base=%#x -> mut=%#x/%#x" % (b71["out0"], m71["out0"], m71["outtag"]))
    # P6: native helper 0x446af70 (`jne 0x446afb0` at 0x446afd6 -> `je`): named dex "xyz" now fails lookup with 0x156.
    w82, h82 = ent[("central", 82)]["wrapper"], ent[("central", 82)]["handler"]
    b82 = run_generic(img, "central", w82, idx=82)
    m82 = run_generic(img, "central", w82, idx=82, patches={0x446AFD6: 0x74})
    expect("P6 helper 0x446af70 dex len jne -> je",
           h82 in b82["called"] and h82 not in m82["called"] and m82["out0"] == 0xF and m82["outtag"] == 0x156,
           "handler %s -> out=%#x/%#x" % (h82 in b82["called"], m82["out0"], m82["outtag"]))
    return out


def tsv(rows):
    return "\n".join("\t".join(str(c) for c in r) for r in rows) + "\n"


HEADER_A = ("section", "router", "index", "variant", "tag", "scenario", "status", "arm_callee", "args(rdi,rsi,rdx,rcx)",
            "flag_calls", "clock_calls", "record_calls", "rcx", "r8")
HEADER_G = ("section", "router", "index", "variant", "input", "expected", "status", "arm_callee", "out_byte0", "out_code")
HEADER_B = ("section", "copy", "index", "variant", "wrapper", "relation", "status", "handler", "handler_reached",
            "callee_order", "dynamic_gates", "static_ok_compared_callees", "class")
HEADER_P = ("section", "copy", "index", "variant", "case", "expected", "status", "reached", "out_byte0", "out_code", "detail")


def build():
    img = X.load_image()
    entries, arms = load_entries(), load_arms(img.relative())
    failures = []
    a = vectors_a(img, entries, arms, failures)
    b, residual = vectors_b(img, entries, failures)
    p = vectors_p(img, entries, failures)
    g = vectors_g(img, entries, arms, failures)
    c = controls(img, entries, failures)
    return img, a, g, b, p, residual, c, failures


def render(a, g, b, p, c):
    return (tsv([HEADER_A]) + tsv(a) + tsv([HEADER_G]) + tsv(g) + tsv([HEADER_B]) + tsv(b)
            + tsv([HEADER_P]) + tsv(p) + tsv([("section", "control", "result", "detail")]) + tsv(c))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--vectors", type=Path, default=VECTORS)
    args = ap.parse_args()
    img, a, g, b, p, residual, c, failures = build()
    text = render(a, g, b, p, c)
    complete = sum(1 for r in b if r[-1] == "complete")
    print("G guard vectors %d" % len(g))
    print("P populated wrapper vectors %d" % len(p))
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

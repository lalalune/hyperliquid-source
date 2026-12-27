#!/usr/bin/env python3
"""RE-001: interpret the #115 thread_rng TLS prologue 0x1501360..0x150139d, its slow path and its Rc cleanup.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the authenticated bytes. The three
fs-prefixed instructions are outside its decoder; this packet decodes them locally from the (possibly
patched) code bytes into absolute operands over a fixed fs base. Everything else is shared decoding.

1. All 127 reseed cases of RE-001-node115-rng-reseed-emulation run from the function entry 0x1501360
   instead of the draw window 0x150139d, through the TLS fast path. Their 22 policy columns must equal
   src/node115-rng-buffer-selection/tests/target_emulation.tsv exactly. The 13 overflow panics unwind
   through the LSDA landing pad of their call site.
2. TLS rows cover the slow path (0x5bb9340 interpreted except its init closure), the destroyed state,
   the Rc strong-count overflow trap, the normal release and both landing pads.
3. Byte controls rerun everything on patched target bytes.

Default mode fails on any difference from rows.tsv or verification.json; --write regenerates both.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs, __version__ as CAPSTONE  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "reseed_emulation", ROOT / "research/work-items/RE-001-node115-rng-reseed-emulation/verify.py")
r = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(r)

ENTRY, END = 0x1501360, 0x15016F0
STOP = r.STOP                       # 0x1501409, first instruction after the cursor store
UD2 = 0x1501478
SLOW, SLOW_END = 0x150167E, 0x15016AB
LAZY_CALL = 0x1501690
RELEASE, RELEASE_END = 0x150165D, 0x150167E
PAD_RC, PAD_STRING, PAD_ABORT = 0x15016B5, 0x15016BA, 0x15016EA
LAZY, LAZY_END = 0x5BB9340, 0x5BB9622
LAZY_INIT, LAZY_STORE = 0x5BB9387, 0x5BB954D   # init closure (not interpreted here) .. new-value store
DTOR = 0x5BB9630
DROP_SLOW = 0x5BB99C0
UNWIND_RESUME_PLT, UNWIND_RESUME_GOT = 0x63F0A50, 0x64EE178
CLEANUP_MESSAGE = (0x46E9BD, b"panic in a destructor during cleanup")
ACCESS_LOCATION = 0x64BD6E0
EXTRA_SLOTS = {  # RIP-relative slot -> R_X86_64_RELATIVE target
    0x64E09A0: 0x5BB99C0,   # Rc drop_slow (interpreted)
    0x64E09A8: 0x5C9D1C0,   # TLS access-error panic (hook)
    0x64E0510: 0x5CA0D20,   # TLS destructor registration (hook)
    0x64DF4C0: 0x1680CAB,   # panic in a destructor during cleanup (hook)
}
LSDA = [  # (start, end, landing pad, action) of 0x1501360's call-site table
    (0x15013DF, 0x1501459, PAD_RC, 0),
    (0x150146F, 0x1501478, PAD_STRING, 0),
    (0x1501478, 0x15016D9, None, 0),
    (0x15016D9, 0x15016E2, PAD_ABORT, 1),
    (0x15016E2, 0x15016F0, None, 0),
]
FS_ROWS = {  # va -> (exact bytes, operation)
    0x150136E: ("64803c2560fbffff01", "cmp byte fs"),
    0x150137D: ("64488b042500000000", "mov rax fs"),
    0x150167E: ("64488b042500000000", "mov rax fs"),
}
FS_BASE = x.HEAP_BASE + 0x10000    # %fs:0 holds the thread pointer itself (x86-64 TLS ABI)
SLOT, STATE = FS_BASE - 0x4A8, FS_BASE - 0x4A0
OUT = x.HEAP_BASE + 0x6000         # caller's String return slot (rdi -> rbx)
EXC = x.HEAP_BASE + 0x7000         # exception object handed to a landing pad
STRING = x.HEAP_BASE + 0x8000      # formatted String buffer freed by the 0x15016ba pad
CELL = x.HEAP_BASE + 0x9000        # Option<Rc> cell passed as `init` to 0x5bb9340
OTHER = x.HEAP_BASE + 0x4000       # another Rc box (re-entrant initialization)
SAVED = {reg: 0x1111111111111100 + reg for reg in x.CALLEE_SAVED}
MASK64 = (1 << 64) - 1


class End(Exception):
    """A non-returning end of a row: trap, resume, abort or a panic leaving the frame."""


class TlsRig(r.Rig):
    """The reseed rig plus an fs base, the hooks of the prologue, and unwinding by the LSDA."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for va in FS_ROWS:
            self.cache[va] = self.fs_row(va)
        for slot, target in EXTRA_SLOTS.items():
            self.memory.statics[slot] = target
        self.real = frozenset((r.HELPER, r.INIT, LAZY, DROP_SLOW))
        self.slots.update({0x5C9D1C0: self.access_panic, 0x5CA0D20: self.register_dtor,
                           0x1680CAB: self.cleanup_panic})
        self.calls[UNWIND_RESUME_PLT] = self.resume
        self.tls, self.site, self.premise = [], None, None

    def fs_row(self, va):
        data = bytes(self.read_code(va, 9))
        disp = struct.unpack_from("<i", data, 4 if data[1] == 0x80 else 5)[0]
        where = ("m", None, None, 1, (FS_BASE + disp) & MASK64, False)
        if data[:4] == bytes.fromhex("64803c25"):
            row = x.Insn(va, 9, "cmp", where, ("i", data[8]), 1)
        elif data[:5] == bytes.fromhex("64488b0425"):
            row = x.Insn(va, 9, "mov", ("r", x.RAX), where, 8)
        else:
            raise x.EvidenceError("fs row %#x: %s" % (va, data.hex()))
        row.data = data
        return row

    def name(self, value):
        names = {r.OBJ: "OBJ", SLOT: "fs-0x4a8", OUT: "OUT", EXC: "EXC", STRING: "STR", CELL: "CELL",
                 OTHER: "OTHER", ACCESS_LOCATION: "loc:64bd6e0", DTOR: "dtor:5bb9630"}
        return names.get(value, "%#x" % value)

    # Hooks. Only self.tls records them, so the policy `providers` column is unchanged.
    def access_panic(self, m):
        m.tls.append("access(%s)" % m.name(m.regs[x.RDI]))
        raise x.Panicked("access")

    def register_dtor(self, m):
        m.tls.append("register(%s,%s)" % (m.name(m.regs[x.RDI]), m.name(m.regs[x.RSI])))

    def cleanup_panic(self, m):
        m.tls.append("panic-in-cleanup")
        raise End("abort:cleanup-panic")

    def resume(self, m):
        m.tls.append("resume(%s)" % m.name(m.regs[x.RDI]))
        raise End("resume")

    def free(self, m):
        if m.regs[x.RDI] == r.BOX:
            return super().free(m)
        m.tls.append("free(%s,%d,%d)" % (m.name(m.regs[x.RDI]), m.regs[x.RSI], m.regs[x.RDX]))
        return None

    def drop_slow_panics(self, m):
        m.tls.append("drop_slow(%s)!" % m.name(m.memory.read(m.regs[x.RDI], 8)))
        raise x.Panicked("drop")

    def step(self, row):
        va = row.va
        if ENTRY <= va < END:
            self.site = None
            if row.op in ("call", "calli"):
                self.site = (va, row.next, self.regs[x.RSP], {reg: self.regs[reg] for reg in x.CALLEE_SAVED})
        if va == LAZY_CALL:
            self.tls.append("lazy(%s,%#x)" % (self.name(self.regs[x.RDI]), self.regs[x.RSI]))
        elif va == r.WINDOW:
            self.tls.append("window(%s,[rsp]=%s)" % (self.name(self.regs[x.R14]),
                                                     self.name(self.memory.read(self.regs[x.RSP], 8))))
        elif va == UD2:
            raise End("ud2")
        elif va == DROP_SLOW:
            self.tls.append("drop_slow(%s)" % self.name(self.memory.read(self.regs[x.RDI], 8)))
        elif va == LAZY_INIT:
            # Premise: the init closure 0x5bb9387..0x5bb954d returned the Rc in RAX. Only that value is
            # supplied; the store, the state update and the registration that follow are interpreted.
            self.tls.append("init-premise(%s)" % self.name(self.premise["rc"]))
            if self.premise.get("reentrant"):
                self.memory.write(self.regs[x.RBX], 8, OTHER)
                self.memory.write(self.regs[x.RBX] + 8, 1, 1)
            self.regs[x.RAX] = self.premise["rc"]
            return LAZY_STORE
        if va == STOP:
            self.word = self.regs[x.RCX] & 0xFFFFFFFF
            top = self.top
            for reg, at in ((x.RBX, 32), (x.R12, 24), (x.R14, 16), (x.R15, 8)):
                self.regs[reg] = self.memory.read(top - at, 8)
            self.regs[x.RSP] = top
            self.tls.append("stop")
            return self.pop()
        return super().step(row)

    def unwind(self, stop):
        if str(stop) == "allocation failure":
            raise End("abort:oom")
        if self.site is None:
            raise x.EvidenceError("panic outside a call of 0x1501360: %s" % stop)
        va, after, rsp, saved = self.site
        pad = landing_pad(after - 1)
        self.tls.append("unwind(%x->%s)" % (va, "none" if pad is None else "%x" % pad))
        if pad is None:
            raise End("unwound")
        self.regs = [x.POISON] * 16
        for reg, value in saved.items():
            self.regs[reg] = value
        self.regs[x.RSP], self.regs[x.RAX], self.regs[x.RDX] = rsp, EXC, 0
        self.site = None
        return pad

    def execute(self, entry, regs, frame, ret=0):
        self.regs = [x.POISON] * 16
        for reg, value in SAVED.items():
            self.regs[reg] = value
        for reg, value in regs.items():
            self.regs[reg] = value
        base = x.STACK_TOP - 0x400
        for index, value in enumerate(frame):
            self.memory.write(base + 8 * index, 8, value)
        self.regs[x.RSP] = self.top = base
        self.site, self.word = None, None
        pc, limit = entry, x.STEP_LIMIT
        while pc != x.RETURN_SENTINEL:
            limit -= 1
            if limit < 0:
                raise x.Halt("step limit")
            row = self.cache.get(pc)
            if row is None:
                row = x.decode(self.read_code, pc)
                self.cache[pc] = row
            self.seen.add(pc)
            try:
                pc = self.step(row)
            except x.Panicked as stop:
                pc = self.unwind(stop)
        if self.regs[x.RSP] != base + 8 * (ret + 1):
            raise x.Halt("unbalanced stack")
        if any(self.regs[reg] != value for reg, value in SAVED.items()):
            raise x.Halt("callee-saved register changed")
        return "return"


_LSDA_TABLE = []


def landing_pad(ip):
    for start, end, pad, _action in _LSDA_TABLE:
        if start <= ip < end:
            return pad
    raise x.EvidenceError("no call-site entry for %#x" % ip)


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
        shift += 7


def need(value, message):
    if not value:
        raise x.EvidenceError(message)


def static_facts(image):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    facts = {}
    for start, end in ((ENTRY, END), (LAZY, LAZY_END), (DROP_SLOW, 0x5BB99DD)):
        need(image.exact_fde(start) == (start, end), "FDE extent %#x" % start)
        body = bytes(image.blob[image.offset(start):image.offset(start) + end - start])
        rows = list(md.disasm(body, start))
        need(sum(len(row.bytes) for row in rows) == len(body), "Capstone partition %#x" % start)
        facts["%#x" % start] = {"end": "%#x" % end, "bytes": len(body), "instructions": len(rows),
                                "sha256": hashlib.sha256(body).hexdigest()}
    fs = {}
    for va, (raw, _) in FS_ROWS.items():
        data = bytes(image.blob[image.offset(va):image.offset(va) + 9])
        row = next(md.disasm(data, va))
        need(data.hex() == raw and row.size == 9 and "fs:" in row.op_str, "fs row %#x" % va)
        fs["%#x" % va] = "%s %s" % (row.mnemonic, row.op_str)
    relative = image.relative()
    for slot, target in {**r.SLOTS, **EXTRA_SLOTS}.items():
        need(relative.get(slot) == target, "slot %#x" % slot)
    path, line, column = image.location(ACCESS_LOCATION, relative)
    need((path, line, column) == ("library/std/src/thread/local.rs", 479, 25), "access Location")
    at, text = CLEANUP_MESSAGE
    need(bytes(image.blob[image.offset(at):image.offset(at) + len(text)]) == text, "cleanup message")
    plt = next(md.disasm(bytes(image.blob[image.offset(UNWIND_RESUME_PLT):image.offset(UNWIND_RESUME_PLT) + 6]),
                         UNWIND_RESUME_PLT))
    need(plt.mnemonic == "jmp" and int(plt.op_str.split("+ ")[1].rstrip("]"), 16) + plt.address + plt.size
         == UNWIND_RESUME_GOT, "PLT jump slot")
    dyn, strings = image.named[".dynsym"], image.named[".dynstr"]
    rela = image.named[".rela.plt"]
    bound = None
    for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
        slot, info, _addend = struct.unpack_from("<QQq", image.blob, at)
        if slot == UNWIND_RESUME_GOT:
            name_at = struct.unpack_from("<I", image.blob, dyn["offset"] + 24 * (info >> 32))[0] + strings["offset"]
            bound = (info & 0xFFFFFFFF, image.blob[name_at:image.blob.index(b"\0", name_at)].decode())
    need(bound == (7, "_Unwind_Resume"), "_Unwind_Resume JUMP_SLOT")
    _, fdes = eh_frame_records(image.blob, image.sections)
    lsda = [row["lsda"] for row in fdes if row["start"] == ENTRY]
    need(len(lsda) == 1 and lsda[0], "0x1501360 LSDA")
    for start in (LAZY, r.HELPER, DROP_SLOW):
        need([row["lsda"] for row in fdes if row["start"] == start] == [None], "no LSDA at %#x" % start)
    data, at = image.blob, image.offset(lsda[0])
    need(data[at] == 0xFF and data[at + 1] != 0xFF, "LPStart omitted, TType present")
    _, at = uleb(data, at + 2)
    need(data[at] == 0x01, "uleb128 call sites")
    length, at = uleb(data, at + 1)
    table, end = [], at + length
    while at < end:
        start, at = uleb(data, at)
        size, at = uleb(data, at)
        pad, at = uleb(data, at)
        action, at = uleb(data, at)
        table.append((ENTRY + start, ENTRY + start + size, ENTRY + pad if pad else None, action))
    need(table == LSDA, "call-site table %s" % table)
    _LSDA_TABLE[:] = table
    return {"fde_bodies": facts, "fs_rows": fs, "lsda": "%#x" % lsda[0],
            "call_sites": [["%#x" % s, "%#x" % e, None if p is None else "%#x" % p, a] for s, e, p, a in table],
            "slots": {"%#x" % k: "%#x" % v for k, v in sorted(EXTRA_SLOTS.items())},
            "unwind_resume": {"plt": "%#x" % UNWIND_RESUME_PLT, "got": "%#x" % UNWIND_RESUME_GOT,
                              "binding": "R_X86_64_JUMP_SLOT _Unwind_Resume"},
            "access_location": "%s:%d:%d" % (path, line, column),
            "cleanup_message": "%#x %s" % (CLEANUP_MESSAGE[0], CLEANUP_MESSAGE[1].decode())}


def prepare(m, case, strong=1, weak=1, state=1, slot=None):
    m.case, m.log, m.at_refill, m.freed_status = case, [], None, None
    m.tls, m.premise = [], {"rc": r.OBJ}
    m.memory.reset(0x20000)
    p = case["pattern"]
    m.memory.statics[r.FORK_COUNTER] = case["global"]
    m.memory.statics[0x6500098] = case["cache"]
    obj = bytearray([0xC3]) * r.SPAN
    obj[0:16] = struct.pack("<QQ", strong & MASK64, weak)
    obj[0x10:0x110] = b"".join(w.to_bytes(4, "little") for w in r.buffer0(p))
    obj[0x110:0x118] = struct.pack("<Q", case["cursor"])
    obj[0x120:0x150] = r.key0(p)
    obj[0x150:0x168] = struct.pack("<qqQ", case["base"], case["remaining"], case["observed"])
    m.memory.put_bytes(r.OBJ, bytes(obj))
    m.memory.write(FS_BASE, 8, FS_BASE)
    m.memory.put_bytes(OTHER, struct.pack("<QQ", 1, 1))
    m.memory.write(SLOT, 8, r.OBJ if slot is None else slot)
    m.memory.write(STATE, 1, state)
    m.memory.trace.clear()
    return bytes(obj)


def finish(m, ended):
    return {"end": ended, "strong": m.memory.read(r.OBJ, 8), "weak": m.memory.read(r.OBJ + 8, 8),
            "state": m.memory.read(STATE, 1), "slot": m.name(m.memory.read(SLOT, 8)), "events": " ".join(m.tls) or "-"}


def run_entry(m, case, premise=None, **tls):
    before = prepare(m, case, **tls)
    m.premise.update(premise or {})
    try:
        ended = m.execute(ENTRY, {x.RDI: OUT}, (x.RETURN_SENTINEL,))
        ended = "stop" if "stop" in m.tls else ended
    except End as stop:
        ended = str(stop)
    except x.Halt as stop:
        ended = "halt:%s" % stop
    return before, finish(m, ended)


def policy_line(m, case, before, out):
    """The 22 policy columns of target_emulation.tsv, derived as RE-001-node115-rng-reseed-emulation does."""
    p = case["pattern"]
    after = m.memory.bytes_at(r.OBJ, r.SPAN)
    changed = {i for i in range(r.SPAN) if before[i] != after[i]}
    allowed = set(range(0, 8))  # the Rc strong count, written by the prologue and the cleanup
    for name, (lo, hi) in r.FIELDS.items():
        if name != "base":
            allowed.update(range(lo, hi))
    ended = out["end"]
    if not changed <= allowed or ended not in ("stop", "resume", "abort:oom"):
        return "%s\t%s" % (case["name"], ended if changed <= allowed else "write-outside")
    if m.freed_status is not None and m.freed_status != case.get("status"):
        return "%s\tbox-status" % case["name"]
    cursor, = struct.unpack_from("<Q", after, 0x110)
    base, remaining, epoch = struct.unpack_from("<qqQ", after, 0x150)
    words = [int.from_bytes(after[0x10 + 4 * i:0x14 + 4 * i], "little") for i in range(64)]
    buffer = "initial" if words == r.buffer0(p) else "refill" if words == r.refill_words(p) else "other"
    if ended == "abort:oom":
        kind = "alloc-abort"
    elif ended == "resume":
        kind = "overflow"
    elif "R+120/6/+10" in m.log:
        kind = "reseed" if any(entry.startswith("E") for entry in m.log) else "refill"
    else:
        kind = "word"
    word = m.word if ended == "stop" else None
    at = m.at_refill
    entropy = case["entropy"] if case["status"] is None else "%s:%d" % (case["entropy"], case["status"])
    values = (case["name"], case["cursor"], case["remaining"], case["base"], case["observed"], case["global"],
              case["pattern"], entropy, "%x" % case["cache"], "%x" % case["detected"], kind,
              "-" if word is None else "%08x" % word, cursor, remaining, base, epoch,
              r.key_label(after[0x120:0x150], p), buffer, "-" if at is None else r.signed(at[0]),
              "-" if at is None else at[1], "-" if at is None else r.key_label(at[2], p), ",".join(m.log) or "-")
    return "\t".join(str(v) for v in values)


def frame_release(handle):
    """0x150165d's frame: [rsp] = the Rc, 0x58 bytes, saved rbx/r12/r14/r15, return address."""
    words = [handle] + [0x5A5A5A5A5A5A5A5A] * 10
    return words + [SAVED[x.RBX], SAVED[x.R12], SAVED[x.R14], SAVED[x.R15], x.RETURN_SENTINEL]


def tls_cases(by_name):
    word, overflow = by_name["word-c0"], by_name["reseed-b-9223372036854775808-ok"]
    rows = []

    def entry(name, case, **tls):
        rows.append(("entry", name, case, tls))

    entry("alive-strong7", word, strong=7)
    entry("initial", word, state=0, slot=0)
    entry("initial-reentrant", word, state=0, slot=0, reentrant=True)
    entry("destroyed", word, state=2)
    entry("state3", word, state=3)
    entry("state255", word, state=0xFF)
    entry("strong-max", word, strong=MASK64)
    entry("strong-max-minus1", word, strong=MASK64 - 1)
    entry("overflow-strong0", overflow, strong=0)
    entry("overflow-strong0-weak2", overflow, strong=0, weak=2)
    for name, strong in (("release-strong2", 2), ("release-strong1", 1)):
        rows.append(("release", name, word, {"strong": strong}))
    for name, cap, strong, panics in (("pad-string-cap0", 0, 2, False), ("pad-string-cap24", 24, 2, False),
                                      ("pad-drop-panics", 0, 1, True)):
        rows.append(("pad", name, word, {"strong": strong, "cap": cap, "panics": panics}))
    for name, state, cell in (("lazy-alive", 1, None), ("lazy-destroyed", 2, None), ("lazy-state3", 3, None),
                              ("lazy-initial-none", 0, None), ("lazy-initial-some-empty", 0, 0),
                              ("lazy-initial-some", 0, OTHER)):
        rows.append(("lazy", name, word, {"state": state, "cell": cell}))
    return rows


def run_tls(m, kind, name, case, tls):
    if kind == "entry":
        opts = dict(tls)
        reentrant = opts.pop("reentrant", False)
        return run_entry(m, case, premise={"reentrant": reentrant}, **opts)[1]
    if kind == "release":
        prepare(m, case, strong=tls["strong"])
        try:
            ended = m.execute(RELEASE, {x.RBX: OUT}, frame_release(r.OBJ), ret=15)
            ended = "return(%s)" % m.name(m.regs[x.RAX])
        except End as stop:
            ended = str(stop)
        return finish(m, ended)
    if kind == "pad":
        prepare(m, case, strong=tls["strong"])
        real = m.real
        if tls["panics"]:
            m.real = real - {DROP_SLOW}
            m.slots[DROP_SLOW] = m.drop_slow_panics
        try:
            m.execute(PAD_STRING, {x.RAX: EXC, x.R14: tls["cap"], x.R15: STRING}, [r.OBJ] + [0] * 10)
            ended = "fell-through"
        except End as stop:
            ended = str(stop)
        finally:
            m.real = real
            m.slots.pop(DROP_SLOW, None)
        return finish(m, ended)
    prepare(m, case, state=tls["state"], slot=0)
    args = {x.RDI: SLOT, x.RSI: 0}
    if tls["cell"] is not None:
        m.memory.write(CELL, 8, tls["cell"])
        args[x.RSI] = CELL
    try:
        result = m.execute(LAZY, args, (x.RETURN_SENTINEL,))
        ended = "return(%s)" % m.name(m.regs[x.RAX]) if result == "return" else result
    except End as stop:
        ended = str(stop)
    out = finish(m, ended)
    out["cell"] = "-" if tls["cell"] is None else m.name(m.memory.read(CELL, 8))
    return out


HEAD = ("case", "entry", "state_before", "strong_before", "end", "strong_after", "weak_after", "state_after",
        "slot_after", "events")


def derive(image, patches=None):
    m = TlsRig(image, patches)
    cases = r.cases()
    policy, tls_lines = [], []
    for case in cases:
        before, out = run_entry(m, case)
        policy.append(policy_line(m, case, before, out))
        tls_lines.append(("reseed/" + case["name"], "%#x" % ENTRY, 1, 1, out))
    by_name = {case["name"]: case for case in cases}
    entries = {"entry": ENTRY, "release": RELEASE, "pad": PAD_STRING, "lazy": LAZY}
    for kind, name, case, tls in tls_cases(by_name):
        out = run_tls(m, kind, name, case, tls)
        if "cell" in out:
            out["events"] = "cell=%s %s" % (out.pop("cell"), out["events"])
        tls_lines.append((name, "%#x" % entries[kind], tls.get("state", 1), tls.get("strong", 1), out))
    text = "#" + "\t".join(HEAD) + "\n" + "".join(
        "\t".join(str(v) for v in (name, entry, state, strong, out["end"], out["strong"], out["weak"],
                                   out["state"], out["slot"], out["events"])) + "\n"
        for name, entry, state, strong, out in tls_lines)
    policy_text = "#" + "\t".join(r.COLUMNS) + "\n" + "\n".join(policy) + "\n"
    return policy_text, text, m.seen


CONTROLS = {  # name -> (patches, rows expected to change)
    "state-compare-2": ({0x1501376: 0x02}, True),
    "slot-offset-0x4b0": ({0x1501389: 0x50}, True),
    "strong-inc-to-dec": ({0x1501392: 0x0E}, True),
    "overflow-je-to-jne": ({0x1501394: 0x85}, True),
    "slow-path-xor-edi": ({0x150168F: 0xFF}, True),
    "access-location-plus1": ({0x15016A1: 0x3C}, True),
    "release-dec-to-inc": ({0x1501663: 0x00}, True),
    "cleanup-dec-to-inc": ({0x15016D6: 0x00}, True),
    "lazy-alive-compare-2": ({0x5BB9359: 0x02}, True),
    "format-loop-int3": ({0x15014E6: 0xCC}, False),
}


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    facts = static_facts(image)
    policy_text, text, seen = derive(image)
    target = r.VECTORS.read_text()
    need(policy_text == target, "policy rows differ from target_emulation.tsv")
    ranges = {"prologue": (ENTRY, r.WINDOW), "window": (r.WINDOW, STOP), "ud2": (UD2, UD2 + 2),
              "release": (RELEASE, RELEASE_END), "slow": (SLOW, SLOW_END), "pads": (PAD_RC, END),
              "lazy": (LAZY, LAZY_END), "drop_slow": (DROP_SLOW, 0x5BB99DD)}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    coverage = {}
    for label, (lo, hi) in ranges.items():
        body = bytes(image.blob[image.offset(lo):image.offset(lo) + hi - lo])
        rows = [row.address for row in md.disasm(body, lo)]
        coverage[label] = "%d/%d" % (len([va for va in rows if va in seen]), len(rows))
    reference = text.splitlines()
    policy_reference = policy_text.splitlines()
    controls = {}
    for name, (patches, must_differ) in CONTROLS.items():
        for va, byte in patches.items():
            need(image.blob[image.offset(va)] != byte, "control %s is not a change" % name)
        mutated_policy, mutated, _ = derive(image, patches)
        diff = [a.split("\t")[0] for a, b in zip(reference, mutated.splitlines()) if a != b]
        pdiff = [a.split("\t")[0] for a, b in zip(policy_reference, mutated_policy.splitlines()) if a != b]
        need(bool(diff or pdiff) == must_differ, "control %s" % name)
        controls[name] = {"patches": {"%#x" % va: "%02x->%02x" % (image.blob[image.offset(va)], byte)
                                      for va, byte in patches.items()},
                          "tls_rows_changed": len(diff), "policy_rows_changed": len(pdiff),
                          "first": (diff or pdiff or [None])[0], "expected_to_differ": must_differ}
    ends = {}
    for line in reference[1:]:
        end = line.split("\t")[4]
        ends[end] = ends.get(end, 0) + 1
    result = {
        "target_sha256": x.SHA256, "capstone": CAPSTONE, "coordinate_system": "ELF virtual addresses",
        **facts,
        "fs_base_model": {"fs:0": "thread pointer (self)", "value": "fs-0x4a8", "state": "fs-0x4a0"},
        "policy_rows": {"path": str(r.VECTORS.relative_to(ROOT)), "rows": len(policy_reference) - 1,
                        "sha256": hashlib.sha256(policy_text.encode()).hexdigest(), "equal_to_target": True},
        "tls_rows": len(reference) - 1, "ends": ends, "executed": coverage, "controls": controls,
        "limits": "Hooks stand in for the TLS access panic, destructor registration, the cleanup abort, "
                  "_Unwind_Resume and the init closure 0x5bb9387..0x5bb954d. Unwinding assumes a catching "
                  "frame above 0x1501360 (std's thread entry provides one). The captured node is not run.",
    }
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        (PACKET / "rows.tsv").write_text(text)
        (PACKET / "verification.json").write_text(rendered)
    else:
        need((PACKET / "rows.tsv").read_text() == text, "rows.tsv drift: rerun with --write after review")
        need((PACKET / "verification.json").read_text() == rendered, "verification.json drift")
    print(json.dumps({"policy_rows": len(policy_reference) - 1, "tls_rows": len(reference) - 1, "ends": ends,
                      "executed": coverage, "controls": {k: [v["tls_rows_changed"], v["policy_rows_changed"]]
                                                         for k, v in controls.items()}}, sort_keys=True))


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


if __name__ == "__main__":
    main()

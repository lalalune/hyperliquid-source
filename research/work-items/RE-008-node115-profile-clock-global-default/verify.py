#!/usr/bin/env python3
"""RE-008 #3928: what node #115 keeps in staking state +0x350..+0x35c, the last global signer/IP change, before the
first change.

Static analysis of the pinned ELF; the binary is never executed. The FDE CFG, reaching definitions, the register-name
normaliser and the Image view (ELF, FDE, LSDA) are imported from the landed packet
RE-008-node115-apply-block-height-order/verify.py (imported, not copied). This file adds jump-table edges, stack-slot
definitions and the checks below.

    python3 research/work-items/RE-008-node115-profile-clock-global-default/verify.py [--write]
"""

import argparse
import calendar
import copy
import datetime
import hashlib
import importlib.util
import json
import re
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

from capstone import CS_AC_WRITE  # noqa: E402
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG  # noqa: E402

EPOCH = 0xF6401A  # chrono 0.4.38 packed NaiveDate: year << 13 | ordinal << 4 | YearFlags
WRITERS = (0x182AC30, 0x1830030, 0x1D793E0, 0x2FB0A00, 0x2FB5E50, 0x3EF45B0, 0x48045B0)
SHAPE = {0x340: 8, 0x348: 8, 0x350: 4, 0x354: 8, 0x35C: 1}  # state field offset -> store size in every writer
LIFECYCLE = 0x3C3D480
# chrono YearFlags by the weekday of 1 January (Monday = 0): common years, leap years.
YEAR_FLAGS = ({0: 0o16, 1: 0o17, 2: 0o11, 3: 0o12, 4: 0o13, 5: 0o14, 6: 0o15},
              {0: 0o06, 1: 0o07, 2: 0o01, 3: 0o02, 4: 0o03, 5: 0o04, 6: 0o05})
# Duplicate-field arms of 0x182ac30: presence test, jump to the error block, name lea, length store, value store.
NAME_ARMS = {
    "lsc": (0x182BC5D, 0x182E2EF, 0x182E2FE, 0x182BC99),
    "gms": (0x182B3F0, 0x182E1AF, 0x182E1BE, 0x182B420),
    "vms": (0x182B3A8, 0x182E7CB, 0x182E7DA, 0x182B3D8),
}
NAME_FIELD = {"lsc": (0x182F41E, 0x350), "gms": (0x182F401, 0x340), "vms": (0x182F414, 0x348)}
LSC_LOCAL = (0x182AD81, 0x182BC5D, 0x182BC99, 0x182F061)  # every access to the lsc date local in 0x182ac30
COOLDOWN_DEFAULTS = {"gms": 0x182C34A, "vms": 0x182C369}  # tests of the presence flags after the key loop
READS = {0x3C3EBB9: (0x358, 4), 0x3C3EBC3: (0x350, 8)}  # 0x3c3d480's only accesses to +0x340..+0x35c besides +0x340/8
DEADLINE_CALL = 0x3C3EBE4
SUCCESS = (0x3C3EC59, 0x3C3EC5F)  # stores of now into state +0x358 and +0x350


# ------------------------------------------------------------------------------------------------ ELF and census
def exec_segments(blob):
    phoff, = struct.unpack_from("<Q", blob, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", blob, 0x36)
    out = []
    for k in range(phnum):
        p_type, p_flags, p_off, p_va, _, p_fsz, _, _ = struct.unpack_from("<IIQQQQQQ", blob, phoff + k * phentsize)
        if p_type == 1 and p_flags & 1:
            out.append((p_va, p_off, p_fsz))
    return out


def fde_bytes(img, f):
    return hashlib.sha256(bytes(img.read(f["start"], f["end"] - f["start"]))).hexdigest()


def stores_by_base(ins):
    """(disp, size, base) of every non-stack store in a function."""
    out = set()
    for i in ins:
        ops = i.operands
        if ops and ops[0].type == X86_OP_MEM and ops[0].access & CS_AC_WRITE and ops[0].mem.index == 0:
            base = i.reg_name(ops[0].mem.base)
            if base not in (None, "rsp", "rip"):
                out.add((ops[0].mem.disp, ops[0].size, base))
    return out


def census(img, cache):
    """Every function in executable code with an instruction whose immediate is EPOCH, and those of them that store
    a dword at +0x350 and a qword at +0x354 through one base register."""
    blob = bytes(img.data)
    fns = {}
    for va0, off0, size in exec_segments(blob):
        for m in re.finditer(re.escape(struct.pack("<I", EPOCH)), blob[off0:off0 + size]):
            f = img.fde_at(va0 + m.start())
            require(f is not None, "census", f"{va0 + m.start():#x} lies outside every FDE")
            fns[f["start"]] = f
    users, writers = [], {}
    for fn, f in sorted(fns.items()):
        key = (fn, fde_bytes(img, f))
        if key not in cache:
            ins = img.insns(fn)
            uses = [i.address for i in ins if any(o.type == X86_OP_IMM and o.imm & 0xFFFFFFFF == EPOCH
                                                  for o in i.operands)]
            cache[key] = (uses, stores_by_base(ins))
            L.Image.insns.cache_clear()  # each function is needed once here; keeps the peak RSS down
        uses, stores = cache[key]
        if not uses:
            continue
        users.append(fn)
        bases = {b for d, s, b in stores if (d, s) == (0x350, 4)} & {b for d, s, b in stores if (d, s) == (0x354, 8)}
        if bases:
            writers[fn] = (uses, bases, stores)
    require(tuple(sorted(writers)) == WRITERS, "census", f"writers {[h(a) for a in sorted(writers)]}")
    rows = {}
    for fn, (uses, bases, stores) in writers.items():
        require(len(bases) == 1, "census", f"{fn:#x}: several bases {bases}")
        b = bases.pop()
        missing = [h(d) for d, s in SHAPE.items() if (d, s, b) not in stores]
        require(not missing, "census", f"{fn:#x}: no store at {missing} through {b}")
        rows[h(fn)] = {"epoch_immediates": [h(a) for a in uses], "base": b}
    return {"functions_with_epoch_immediate": len(users), "writers": rows}


# ------------------------------------------------------------------------------------------------ CFG
class JCFG(V.CFG):
    """V.CFG plus jump tables: `movsxd r, [B + i*4]; add r, B; jmp r`, B from a rip-relative lea. Entries are read
    from index 0 while they name an instruction of the FDE and do not run into another table of the function."""

    def __init__(self, img, fn):
        f = img.func(fn)
        ins = img.insns(fn)
        self.fn, self.img = fn, img
        self.ins = {i.address: i for i in ins}
        order = [i.address for i in ins]
        rows = img.lsda_rows(f) or []
        jumps = {}
        for k, i in enumerate(ins):
            if i.mnemonic == "jmp" and i.operands[0].type == X86_OP_REG:
                r = i.reg_name(i.operands[0].reg)
                add, load = ins[k - 1], ins[k - 2]
                ok = (add.mnemonic == "add" and add.operands[0].type == X86_OP_REG and add.reg_name(add.operands[0].reg) == r
                      and add.operands[1].type == X86_OP_REG and load.mnemonic == "movsxd"
                      and load.operands[1].type == X86_OP_MEM and load.operands[1].mem.scale == 4
                      and load.operands[1].mem.disp == 0)
                require(ok, "jump_tables", f"{i.address:#x}: indirect jmp is not a table dispatch")
                breg = add.reg_name(add.operands[1].reg)
                require(load.reg_name(load.operands[1].mem.base) == breg, "jump_tables", f"{i.address:#x}: base")
                leas = [j for j in ins if j.mnemonic == "lea" and j.operands[0].type == X86_OP_REG
                        and j.reg_name(j.operands[0].reg) == breg and j.operands[1].mem.base != 0
                        and j.reg_name(j.operands[1].mem.base) == "rip"]
                near = [j for j in leas if j.address < load.address and j.address >= ins[k - 3].address]
                lea = near[0] if near else (leas[0] if len(leas) == 1 else None)
                require(lea is not None, "jump_tables", f"{i.address:#x}: no unique lea of {breg}")
                jumps[i.address] = (load.address, breg, lea.address, lea.address + lea.size + lea.operands[1].mem.disp)
        bases = {t for _, _, _, t in jumps.values()}
        self.tables = {}
        for a, (load, breg, lea, base) in jumps.items():
            targets = []
            while len(targets) < 256 and (not targets or base + 4 * len(targets) not in bases):
                rel, = struct.unpack("<i", bytes(img.read(base + 4 * len(targets), 4)))
                t = base + rel
                if not (f["start"] <= t < f["end"] and t in self.ins):
                    break
                targets.append(t)
            require(len(targets) >= 2, "jump_tables", f"{a:#x}: table {base:#x} has {len(targets)} entries")
            self.tables[a] = {"load": load, "base_reg": breg, "lea": lea, "base": base, "targets": targets}
        self.succ = {a: [] for a in order}
        self.exits = set()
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
                    self.succ[a].append(t[1])
                else:
                    self.exits.add(a)
                continue
            if m.startswith("j") or m.startswith("loop"):
                t = img.control_target(i)
                require(t[0] == "direct" and t[1] in self.ins, "jump_tables", f"branch at {a:#x} leaves the FDE")
                self.succ[a].append(t[1])
            noreturn = m == "call" and img.control_target(i)[:2] in {("direct", t) for t in V.NORETURN}
            if nxt is not None and not noreturn:
                self.succ[a].append(nxt)
            if m == "call":
                for st, en, lp, _, _ in rows:
                    if lp and st <= a + i.size - 1 < en:
                        self.succ[a].append(lp)
        self.pred = {a: [] for a in order}
        for a, ss in self.succ.items():
            for s in ss:
                self.pred[s].append(a)
        for a, t in self.tables.items():  # the base register holds the lea's address on every path to the load
            d = reaching(self, t["load"], reg_kill(t["base_reg"]))
            require(d == {t["lea"]}, "jump_tables", f"{a:#x}: base {t['base_reg']} defined at {sorted(map(str, d))}")
        self.sp = sp_offsets(self)

    def table_digest(self):
        return hashlib.sha256(b"".join(bytes(self.img.read(t["base"], 4 * len(t["targets"])))
                                       for t in self.tables.values())).hexdigest()


def reaching(cfg, at, kills):
    found, seen, todo = set(), set(), deque(cfg.pred[at])
    if at == cfg.fn:
        found.add("entry")
    while todo:
        p = todo.popleft()
        if p in seen:
            continue
        seen.add(p)
        if kills(cfg.ins[p]):
            found.add(p)
            continue
        if p == cfg.fn:
            found.add("entry")
        todo.extend(cfg.pred[p])
    return found


def reg_kill(reg):
    return lambda i: reg in V.writes(i)


def flags_kill(i):
    return i.mnemonic == "call" or "rflags" in {i.reg_name(r) for r in i.regs_access()[1]}


def sp_offsets(cfg):
    """Entry-relative rsp at each instruction (None where it is not a constant offset)."""
    sp, todo = {cfg.fn: 0}, deque([cfg.fn])
    while todo:
        a = todo.popleft()
        i, s = cfg.ins[a], sp[a]
        ops, m = i.operands, i.mnemonic
        if s is None:
            n = None
        elif m == "push":
            n = s - 8
        elif m == "pop":
            n = s + 8
        elif m in ("sub", "add") and ops[0].type == X86_OP_REG and i.reg_name(ops[0].reg) == "rsp" \
                and ops[1].type == X86_OP_IMM:
            n = s - ops[1].imm if m == "sub" else s + ops[1].imm
        elif m not in ("call", "ret") and "rsp" in V.writes(i):
            n = None
        else:
            n = s
        for t in cfg.succ[a]:
            if t not in sp:
                sp[t] = n
                todo.append(t)
            elif sp[t] is not None and sp[t] != n:
                sp[t] = None
                todo.append(t)
    return sp


def slot_of(cfg, i, op):
    require(op.type == X86_OP_MEM and i.reg_name(op.mem.base) == "rsp" and op.mem.index == 0, "selectors",
            f"{i.address:#x} is not an rsp-relative access")
    s = cfg.sp.get(i.address)
    require(s is not None, "selectors", f"rsp unknown at {i.address:#x}")
    return s + op.mem.disp, op.size


def slot_kill(cfg, off, size):
    def kills(i):
        for op in i.operands:
            if op.type == X86_OP_MEM and op.access & CS_AC_WRITE and op.mem.base and i.reg_name(op.mem.base) == "rsp":
                s = cfg.sp.get(i.address)
                if s is None:
                    return True
                lo = s + op.mem.disp
                if lo < off + size and off < lo + op.size:
                    return True
        return False
    return kills


def one(d, check, what):
    require(len(d) == 1 and "entry" not in d, check, f"{what}: definitions {sorted(map(str, d))}")
    return next(iter(d))


def ins_text(cfg, a):
    i = cfg.ins[a]
    return f"{h(a)} {i.mnemonic} {i.op_str}"


# ------------------------------------------------------------------------------------------------ selectors
def chase(cfg, at, reg, check):
    """Follow `reg` at `at` back through register copies and stack spills to the cmov that selects it."""
    path = []
    for _ in range(8):
        a = one(reaching(cfg, at, reg_kill(reg)), check, f"{reg} at {at:#x}")
        i = cfg.ins[a]
        path.append(a)
        if i.mnemonic.startswith("cmov"):
            return a, path
        require(i.mnemonic in ("mov", "movsd"), check, f"{a:#x}: unexpected definition {i.mnemonic}")
        src = i.operands[1]
        if src.type == X86_OP_REG:
            at, reg = a, norm(i.reg_name(src.reg))
            continue
        off, size = slot_of(cfg, i, src)
        s = one(reaching(cfg, a, slot_kill(cfg, off, size)), check, f"stack slot {off:#x} at {a:#x}")
        si = cfg.ins[s]
        require(si.mnemonic == "mov" and si.operands[1].type == X86_OP_REG and slot_of(cfg, si, si.operands[0]) ==
                (off, size), check, f"{s:#x} is not a spill of slot {off:#x}")
        path.append(s)
        at, reg = s, norm(si.reg_name(si.operands[1].reg))
    raise CheckFailed(check, f"no selector within 8 steps of {at:#x}")


def zero_idiom(i):
    o = i.operands
    return (i.mnemonic == "xor" and o[0].type == X86_OP_REG and o[1].type == X86_OP_REG and o[0].reg == o[1].reg) or \
        (i.mnemonic == "mov" and o[1].type == X86_OP_IMM and o[1].imm == 0 and o[0].type == X86_OP_REG)


def store_at(cfg, disp, size):
    hits = [a for a, i in sorted(cfg.ins.items()) if i.operands and i.operands[0].type == X86_OP_MEM
            and i.operands[0].access & CS_AC_WRITE and i.operands[0].mem.disp == disp and i.operands[0].size == size
            and i.reg_name(i.operands[0].mem.base) not in ("rsp", "rip")]
    require(len(hits) == 1, "selectors", f"{cfg.fn:#x}: stores at {disp:#x}/{size}: {[h(a) for a in hits]}")
    return hits[0]


def selectors(cfg):
    """state+0x350 := L.date != 0 ? L.date : EPOCH and state+0x354 := L.date != 0 ? L.time : 0, for one writer."""
    sd, ss = store_at(cfg, 0x350, 4), store_at(cfg, 0x354, 8)
    c1, p1 = chase(cfg, sd, norm(cfg.ins[sd].reg_name(cfg.ins[sd].operands[1].reg)), "date_selector")
    i1 = cfg.ins[c1]
    require(i1.mnemonic == "cmovne" and i1.operands[1].type == X86_OP_REG, "date_selector", ins_text(cfg, c1))
    rd, rl = norm(i1.reg_name(i1.operands[0].reg)), norm(i1.reg_name(i1.operands[1].reg))
    e = cfg.ins[one(reaching(cfg, c1, reg_kill(rd)), "date_selector", f"{rd} at {c1:#x}")]
    require(e.mnemonic == "mov" and e.operands[1].type == X86_OP_IMM and e.operands[1].imm == EPOCH, "date_selector",
            f"{rd} at {c1:#x} comes from {e.mnemonic} {e.op_str}, not the epoch")
    ld = cfg.ins[one(reaching(cfg, c1, reg_kill(rl)), "date_selector", f"{rl} at {c1:#x}")]
    require(ld.mnemonic == "mov" and ld.operands[1].type == X86_OP_MEM and ld.operands[1].size == 4, "date_selector",
            f"{rl} at {c1:#x}: {ld.mnemonic} {ld.op_str} is not a dword load")
    local = slot_of(cfg, ld, ld.operands[1])

    c2, p2 = chase(cfg, ss, norm(cfg.ins[ss].reg_name(cfg.ins[ss].operands[1].reg)), "time_selector")
    i2 = cfg.ins[c2]
    rs = norm(i2.reg_name(i2.operands[0].reg))
    keep = one(reaching(cfg, c2, reg_kill(rs)), "time_selector", f"{rs} at {c2:#x}")
    if i2.mnemonic == "cmove":  # rs = local time, replaced by a zero register when the date is 0
        require(i2.operands[1].type == X86_OP_REG, "time_selector", ins_text(cfg, c2))
        rz = norm(i2.reg_name(i2.operands[1].reg))
        zeros = reaching(cfg, c2, reg_kill(rz))
        time_src = cfg.ins[keep]
        require(time_src.mnemonic == "mov" and time_src.operands[1].type == X86_OP_MEM and time_src.operands[1].size == 8,
                "time_selector", f"{rs} at {c2:#x} is not a qword load")
        time_slot = slot_of(cfg, time_src, time_src.operands[1])
    else:  # cmovne: rs = 0, replaced by the local time when the date is nonzero
        require(i2.mnemonic == "cmovne" and i2.operands[1].type == X86_OP_MEM and i2.operands[1].size == 8,
                "time_selector", ins_text(cfg, c2))
        zeros = {keep}
        time_slot = slot_of(cfg, i2, i2.operands[1])
    require(zeros and "entry" not in zeros and all(zero_idiom(cfg.ins[z]) for z in zeros), "time_selector",
            f"{c2:#x}: the default comes from {[ins_text(cfg, z) for z in sorted(zeros, key=str) if z != 'entry']}")

    t1 = one(reaching(cfg, c1, flags_kill), "flags_pairing", f"flags at {c1:#x}")
    t2 = one(reaching(cfg, c2, flags_kill), "flags_pairing", f"flags at {c2:#x}")
    ti = cfg.ins[t1]
    ok = (t1 == t2 and ti.mnemonic == "test" and ti.operands[0].type == X86_OP_REG and ti.operands[1].type == X86_OP_REG
          and ti.operands[0].reg == ti.operands[1].reg)
    require(ok, "flags_pairing", f"{c1:#x} and {c2:#x} read flags from {h(t1)} and {h(t2)}")
    tr = norm(ti.reg_name(ti.operands[0].reg))
    require(reaching(cfg, t1, reg_kill(tr)) == {ld.address}, "flags_pairing",
            f"{ins_text(cfg, t1)} does not test the local date loaded at {ld.address:#x}")
    return {"date_store": ins_text(cfg, sd), "date_path": [ins_text(cfg, a) for a in p1],
            "epoch": ins_text(cfg, e.address), "local_date": ins_text(cfg, ld.address),
            "time_store": ins_text(cfg, ss), "time_path": [ins_text(cfg, a) for a in p2],
            "zero": [ins_text(cfg, z) for z in sorted(zeros)], "test": ins_text(cfg, t1),
            "local_slots_entry_rsp": [h(local[0]), h(time_slot[0])]}


def epoch_date():
    year, ordinal, flags = EPOCH >> 13, (EPOCH >> 4) & 0x1FF, EPOCH & 0xF
    d = datetime.date(year, 1, 1) + datetime.timedelta(days=ordinal - 1)
    want = YEAR_FLAGS[calendar.isleap(year)][datetime.date(year, 1, 1).weekday()]
    require(flags == want, "epoch", f"flags {flags:#o} are not chrono's for {year} ({want:#o})")
    require(d == datetime.date(1970, 1, 1), "epoch", f"{EPOCH:#x} is {d}")
    return {"packed": h(EPOCH), "year": year, "ordinal": ordinal, "flags": oct(flags), "date": d.isoformat(),
            "days_from_ce": d.toordinal()}


# ------------------------------------------------------------------------------------------------ names, reader
def names(img, cfg):
    out = {}
    for name, (test, err, length, value) in NAME_ARMS.items():
        t = cfg.ins[test]
        nxt = cfg.ins[cfg.succ[test][0]]
        require(t.mnemonic == "cmp" and nxt.mnemonic in ("je", "jne") and img.control_target(nxt)[1] == err,
                "names", f"{name}: {test:#x} does not branch to {err:#x}")
        lea, ln = cfg.ins[err], cfg.ins[length]
        require(lea.mnemonic == "lea" and lea.reg_name(lea.operands[1].mem.base) == "rip" and ln.mnemonic == "mov"
                and ln.operands[1].type == X86_OP_IMM, "names", f"{name}: error block")
        ptr = lea.address + lea.size + lea.operands[1].mem.disp
        text = bytes(img.read(ptr, ln.operands[1].imm))
        require(text == name.encode(), "names", f"{name}: {ptr:#x} holds {text!r}")
        presence = slot_of(cfg, t, t.operands[0])
        v = cfg.ins[value]
        vslot = slot_of(cfg, v, v.operands[0])
        store, field = NAME_FIELD[name]
        src = cfg.ins[store]
        require(src.operands[0].mem.disp == field, "names", f"{name}: {store:#x} is not +{field:#x}")
        r = norm(src.reg_name(src.operands[1].reg))
        if name == "lsc":  # the date reaches the store through the selector; its local is the arm's slot
            got = selectors(cfg)["local_slots_entry_rsp"][0]
            require(got == h(vslot[0]) and presence == vslot, "names", f"lsc: slot {got} != {h(vslot[0])}")
        else:
            d = cfg.ins[one(reaching(cfg, store, reg_kill(r)), "names", f"{name}: {r} at {store:#x}")]
            require(slot_of(cfg, d, d.operands[1]) == vslot, "names", f"{name}: {store:#x} does not load the arm's slot")
        out[name] = {"string": h(ptr), "length": len(text), "state_offset": h(field), "arm_store": h(value)}
    return out


def lsc_local(cfg):
    """The lsc date local is touched only by its zero start, the arm's duplicate test and store, and the final load:
    nothing else tests it, so an absent key reaches the selector with date 0."""
    c = "lsc_local"
    arm = cfg.ins[NAME_ARMS["lsc"][3]]
    off, size = slot_of(cfg, arm, arm.operands[0])
    acc = []
    for a, i in sorted(cfg.ins.items()):
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base and i.reg_name(op.mem.base) == "rsp":
                sp = cfg.sp.get(a)
                require(sp is not None, c, f"rsp unknown at {a:#x}")
                lo = sp + op.mem.disp
                if lo < off + size and off < lo + max(op.size, 1):
                    acc.append(a)
    require(tuple(acc) == LSC_LOCAL, c, f"accesses to the lsc local {off:#x}: {[h(a) for a in acc]}")
    init = cfg.ins[LSC_LOCAL[0]]
    require(init.mnemonic == "mov" and init.operands[1].type == X86_OP_IMM and init.operands[1].imm == 0, c,
            f"{ins_text(cfg, init.address)} does not start the local at None")
    return {"slot_entry_rsp": h(off), "accesses": [ins_text(cfg, a) for a in acc]}


def cooldown_defaults(img, cfg):
    """When gms or vms is absent, 0x182ac30 stores a rodata binary64 into the arm's value slot."""
    c = "cooldown_defaults"
    order = sorted(cfg.ins)
    out = {}
    for name, test in COOLDOWN_DEFAULTS.items():
        arm_test, _, _, arm_store = NAME_ARMS[name]
        flag = slot_of(cfg, cfg.ins[arm_test], cfg.ins[arm_test].operands[0])[0]
        value = slot_of(cfg, cfg.ins[arm_store], cfg.ins[arm_store].operands[0])
        t = cfg.ins[test]
        require(t.mnemonic == "test" and slot_of(cfg, t, t.operands[0])[0] == flag, c, f"{name}: {test:#x} does not "
                f"test the presence flag {flag:#x}")
        k = order.index(test) + 1
        while not cfg.ins[order[k]].mnemonic.startswith("j"):
            k += 1
        j = cfg.ins[order[k]]
        load, store = cfg.ins[order[k + 1]], cfg.ins[order[k + 2]]
        ok = (j.mnemonic == "jne" and reaching(cfg, j.address, flags_kill) == {test}
              and img.control_target(j)[1] == order[k + 3] and load.mnemonic == "movsd"
              and load.reg_name(load.operands[1].mem.base) == "rip" and store.mnemonic == "movsd"
              and slot_of(cfg, store, store.operands[0]) == value)
        require(ok, c, f"{name}: {j.address:#x}..{store.address:#x} is not the guarded default store")
        ptr = load.address + load.size + load.operands[1].mem.disp
        out[name] = {"default_seconds": struct.unpack("<d", bytes(img.read(ptr, 8)))[0], "constant": h(ptr),
                     "guard": f"{ins_text(cfg, test)}; {ins_text(cfg, j.address)}"}
    return out


def reader(cfg):
    acc = {}
    for a, i in sorted(cfg.ins.items()):
        for op in i.operands:
            if op.type == X86_OP_MEM and 0x348 < op.mem.disp < 0x360 and i.reg_name(op.mem.base) not in ("rsp", "rip"):
                acc[a] = (op.mem.disp, op.size, bool(op.access & CS_AC_WRITE))
    want = {a: (d, s, False) for a, (d, s) in READS.items()}
    require(acc == want, "reader", f"accesses to +0x349..+0x35f in {LIFECYCLE:#x}: "
            f"{ {h(a): v for a, v in acc.items()} }")
    for a in READS:
        between = cfg.between(a, DEADLINE_CALL)
        require(DEADLINE_CALL in cfg.reach(a) and not any(cfg.ins[b].mnemonic.startswith("j") for b in between | {a}),
                "reader", f"{a:#x} does not reach the deadline call {DEADLINE_CALL:#x} without a branch")
    base = {one(reaching(cfg, a, reg_kill(norm(cfg.ins[a].reg_name(cfg.ins[a].operands[1].mem.base)))), "reader",
                f"base at {a:#x}") for a in READS}
    require(len(base) == 1, "reader", f"two bases {base}")
    b = cfg.ins[base.pop()]
    return {"loads": [ins_text(cfg, a) for a in READS], "base": ins_text(cfg, b.address),
            "state_slot": h(slot_of(cfg, b, b.operands[1])[0]), "deadline_call": h(DEADLINE_CALL)}


def success_writer(cfg):
    c = "success_writer"
    out = []
    for a in SUCCESS:
        i = cfg.ins[a]
        require(i.mnemonic == "mov" and i.operands[0].type == X86_OP_MEM, c, f"{a:#x} is not a store")
        breg = norm(i.reg_name(i.operands[0].mem.base))
        add = cfg.ins[one(reaching(cfg, a, reg_kill(breg)), c, f"{breg} at {a:#x}")]
        require(add.mnemonic == "add" and add.operands[1].type == X86_OP_IMM and add.operands[1].imm == 0x350, c,
                f"{a:#x}: base is {add.mnemonic} {add.op_str}")
        ld = cfg.ins[one(reaching(cfg, add.address, reg_kill(breg)), c, f"{breg} at {add.address:#x}")]
        src = norm(i.reg_name(i.operands[1].reg))
        val = cfg.ins[one(reaching(cfg, a, reg_kill(src)), c, f"{src} at {a:#x}")]
        nreg = norm(val.reg_name(val.operands[1].mem.base))
        now = cfg.ins[one(reaching(cfg, val.address, reg_kill(nreg)), c, f"{nreg} at {val.address:#x}")]
        out.append({"store": ins_text(cfg, a), "field": h(0x350 + i.operands[0].mem.disp),
                    "state_slot": h(slot_of(cfg, ld, ld.operands[1])[0]),
                    "value": f"{ins_text(cfg, val.address)}; {ins_text(cfg, now.address)}",
                    "now_slot": h(slot_of(cfg, now, now.operands[1])[0])})
    require(out[0]["state_slot"] == out[1]["state_slot"], c, "two state slots")
    return out


# ------------------------------------------------------------------------------------------------ analysis
def cfg_of(img, fn, cache):
    """JCFG of fn, reused when the FDE's code bytes, its LSDA rows and its jump-table bytes are unchanged."""
    key = (fn, fde_bytes(img, img.fde_at(fn)), repr(img.lsda_rows(img.func(fn))))
    hit = cache.get(key)
    if hit is not None:
        reuse = copy.copy(hit)
        reuse.img = img
        if reuse.table_digest() == hit.table_digest():
            return reuse
    cfg = JCFG(img, fn)
    cache[key] = cfg
    return cfg


def analyse(img, caches):
    res = {"epoch": epoch_date(), "census": census(img, caches["census"])}
    L.Image.insns.cache_clear()  # the census decoded ~300 functions; keep only what the CFGs need
    cfgs = {fn: cfg_of(img, fn, caches["cfg"]) for fn in WRITERS + (LIFECYCLE,)}
    res["jump_tables"] = {h(fn): {h(a): {"base": h(t["base"]), "entries": len(t["targets"])}
                                  for a, t in sorted(cfgs[fn].tables.items())} for fn in WRITERS + (LIFECYCLE,)}
    res["writers"] = {h(fn): selectors(cfgs[fn]) for fn in WRITERS}
    res["names"] = names(img, cfgs[0x182AC30])
    res["lsc_local"] = lsc_local(cfgs[0x182AC30])
    res["cooldown_defaults"] = cooldown_defaults(img, cfgs[0x182AC30])
    res["reader"] = reader(cfgs[LIFECYCLE])
    res["success_writer"] = success_writer(cfgs[LIFECYCLE])
    require(res["success_writer"][0]["state_slot"] == res["reader"]["state_slot"], "success_writer",
            "the success stores and the reader use different state pointers")
    return res


CONTROLS = {  # name -> (edits, check that must reject it)
    "writer_drops_out_0x182f41e_disp_0x350_to_0x360": ([(0x182F422, b"\x60")], "census"),
    "shape_store_0x340_to_0x330_in_0x48045b0": ([(0x4808D87, b"\x30")], "census"),
    "table_entry_off_instruction_0x4ab8e8": ([(0x4AB8E8, None)], "jump_tables"),
    "date_cmovne_to_cmove_0x182f070": ([(0x182F072, b"\x44")], "date_selector"),
    "epoch_loaded_into_other_register_0x1d7e342": ([(0x1D7E342, b"\xbb")], "date_selector"),
    "zero_default_not_zero_0x182ef84": ([(0x182EF85, b"\xd8")], "time_selector"),
    "visit_seq_default_not_zero_0x183116e": ([(0x183116F, b"\xd9")], "time_selector"),
    "test_other_register_0x182f068": ([(0x182F069, b"\xc0")], "flags_pairing"),
    "name_length_3_to_4_0x182e2fe": ([(0x182E306, b"\x04")], "names"),
    "extra_store_to_lsc_local_0x182efb2": ([(0x182EFB6, b"\xec\x01")], "lsc_local"),
    "gms_default_tests_other_flag_0x182c34a": ([(0x182C34D, b"\x48")], "cooldown_defaults"),
    "reader_reads_0x360_0x3c3ebc3": ([(0x3C3EBC6, b"\x60")], "reader"),
    "presence_test_before_deadline_0x3c3ebca": ([(0x3C3EBCA, bytes.fromhex("85c0740090"))], "reader"),
    "success_store_nopped_0x3c3ec5f": ([(0x3C3EC5F, b"\x90" * 3)], "success_writer"),
}


def apply_edits(img, edits):
    data = bytearray(img.data)
    for va, new in edits:
        if new is None:  # shift a table entry by one byte: it no longer names an instruction start
            rel, = struct.unpack("<i", bytes(img.read(va, 4)))
            new = struct.pack("<i", rel + 1)
        o = img.off(va)
        data[o:o + len(new)] = new
    mut = copy.copy(img)
    mut.data = bytes(data)
    return mut


def controls(img, caches):
    out, bad = {}, {}
    for name, (edits, want) in CONTROLS.items():
        mut = apply_edits(img, edits)
        try:
            analyse(mut, caches)
            got = "UNDETECTED"
        except CheckFailed as e:
            got = e.check
        finally:
            L.Image.insns.cache_clear()
        out[name] = {"rejected_by": got, "expected": want}
        if got != want:
            bad[name] = out[name]
    flipped = bytearray(img.data)
    flipped[0x1000] ^= 1
    try:
        L.Image(bytes(flipped))
        got = "UNDETECTED"
    except Exception:  # noqa: BLE001 - the imported Image rejects a wrong digest
        got = "sha256"
    out["digest_flip"] = {"rejected_by": got, "expected": "sha256"}
    if got != "sha256":
        bad["digest_flip"] = out["digest_flip"]
    require(not bad, "controls", f"controls not rejected by their own check: {bad}")
    checks = {"census", "jump_tables", "date_selector", "time_selector", "flags_pairing", "names", "lsc_local",
              "cooldown_defaults", "reader", "success_writer"}
    missing = checks - {w for _, w in CONTROLS.values()}
    require(not missing, "controls", f"checks without a control: {sorted(missing)}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    img = L.Image(ELF.read_bytes())
    caches = {"census": {}, "cfg": {}}
    res = analyse(img, caches)
    res["controls"] = controls(img, caches)
    if a.write:
        RECORDS.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
        print(f"wrote {RECORDS.relative_to(ROOT)}")
        return 0
    want = json.loads(RECORDS.read_text())
    require(want == res, "records", "records.json differs from the recomputed result")
    print(f"ok: {len(WRITERS)} deserializers of #115 staking state default lsc (+0x350..+0x35c) to "
          f"{res['epoch']['date']}T00:00:00; 0x3c3d480 reads it with no presence test and stores now on success; "
          f"{len(res['controls'])} controls rejected by their own checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""RE-012 #3911: independent validation of the #115 IpSemaphore constructor packet (e122cba201, 88a0a656d2).

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only: the binary is read, never
executed. Subject: research/work-items/RE-012-node115-ip-semaphore-constructor (rebuilt.hex, records.json),
pinned below by SHA-256, and the Pool::new rebuild committed in e122cba201 (e122cba201-rebuilt.hex, a byte
copy of that commit's rebuilt.hex). Nothing is imported from the subject packet or its checkers.

Part A recomputes the byte comparison of the eight records (rebuilt.hex line i against #115 [start, end)) under
the four-byte relocation fields of records.json, solves every field from the #115 instruction that holds it
(rel32 call/jmp, RIP displacement, GOT slot through .rela.dyn RELATIVE or GLOB_DAT), checks the kind against the
instruction form, the recorded binding target, one #115 address per named symbol, and one identity fact per
resolved target read from #115 bytes only. It reports the registered window that covers each record, and tests
the e122cba201 residual: 48 bytes in 24 RSP displacement fields, the 0x260-byte regions at rsp+0x140 and
rsp+0x3a0 exchanged.

Part B interprets the compute closure 0x4771660 (Fn::call) and its call_once shim 0x476fee0 with
tools/x86_115.py. Stubs: the format slot 0x64df6e8 (renders the #115 template the closure passes), the
observer constructor slot 0x64e1020 and the sized free slot 0x64df4a0. Rows are compared with a restatement of
src/net-utils/src/ip_semaphore/profile.rs (Profile::compute).

Part C: byte patches of the closure and shim change vector rows; corruptions of the subject records are refused.

Default mode re-derives comparison.tsv, facts.tsv, vectors.tsv and controls.tsv and fails on any difference;
--write regenerates them.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SUBJECT = ROOT / "research/work-items/RE-012-node115-ip-semaphore-constructor"
SUBJECT_SHA256 = {  # as committed in 88a0a656d2 (still current)
    "rebuilt.hex": "168e4354d55cae92bf319a409c1808453ec52c2538988ee52e6ae3468b5e1d05",
    "records.json": "189ef8299fce64c91a30e43f242688bcf1764ca4df017e8b53cd684770d63acd",
}
HISTORY = HERE / "e122cba201-rebuilt.hex"  # git show e122cba201:<subject>/rebuilt.hex
HISTORY_SHA256 = "783b1b5c20608d3bbdb94d50eab9cdb12d847bf1065a71c90f9a16000f486263"
# The record claims under test (e122cba201 for Pool::new, 88a0a656d2 for the rest):
# (start, end, raw equal, non-relocation bytes, equal non-relocation bytes, credit).
CLAIMS = [
    (0x47710E0, 0x477165A, 1244, 1242, 1242, True),
    (0x4771660, 0x477174F, 199, 199, 199, True),
    (0x476FEE0, 0x476FF43, 85, 83, 83, True),
    (0x4770550, 0x4770565, 17, 17, 17, True),
    (0x4770730, 0x477079D, 89, 89, 89, True),
    (0x47702E0, 0x4770350, 93, 92, 92, True),
    (0x4770F40, 0x47710D9, 363, 361, 361, True),
    (0x4770650, 0x47706E0, 118, 112, 112, False),
]
HISTORY_CLAIM = (1196, 1242, 1194)  # e122cba201: raw equal, non-relocation bytes, equal non-relocation bytes
SLOT_A, SLOT_B, SLOT_SIZE = 0x140, 0x3A0, 0x260
R_PC32, R_PLT32, R_GOTPCREL = 2, 4, 9

BODY, SHIM = 0x4771660, 0x476FEE0
FORMAT_SLOT, CREATE_SLOT, FREE_SLOT = 0x64DF6E8, 0x64E1020, 0x64DF4A0
FORMAT_FN, CREATE_FN, FREE_FN = 0x141E3A0, 0x1548BB0, 0x635DE30
TEMPLATE, STRING_DISPLAY, STR_DISPLAY, PAD = 0x44C834, 0x476F480, 0x47735C0, 0x167FA70
ONE = 0x4592B0
OUT = x.HEAP_BASE + 0x1000
NAME, NAME_BYTES = x.HEAP_BASE + 0x3000, x.HEAP_BASE + 0x3100
ACTION, ACTION_BYTES = x.HEAP_BASE + 0x5000, x.HEAP_BASE + 0x5100
FMT = x.HEAP_BASE + 0x8000
OBSERVER = 0x260
FILL = bytes((7 * i + 3) & 0xFF for i in range(OBSERVER))
LABELS = {FMT: "formatted", NAME_BYTES: "name", ACTION_BYTES: "action"}

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def text(insn):
    return ("%s %s" % (insn.mnemonic, insn.op_str)).strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section_of(img, va):
    for s in img.sections:
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            return s["name"]
    return "-"


def target_bytes(img, lo, hi):
    return bytes(img.blob[img.offset(lo):img.offset(hi)])


def decode(img, lo, hi, patches=None):
    data = bytearray(target_bytes(img, lo, hi))
    for va, byte in (patches or {}).items():
        if lo <= va < hi:
            data[va - lo] = byte
    insns = list(CS.disasm(bytes(data), lo))
    require(sum(i.size for i in insns) == hi - lo, "gap-free decode of %#x" % lo)
    return insns


class Dyn:
    """GLOB_DAT/JUMP_SLOT names and the RELATIVE map of .rela.dyn/.rela.plt."""

    def __init__(self, img):
        blob, named = img.blob, img.named
        sym, strs = named[".dynsym"], named[".dynstr"]

        def name(index):
            at = strs["offset"] + struct.unpack_from("<I", blob, sym["offset"] + 24 * index)[0]
            return bytes(blob[at:blob.index(b"\0", at)]).decode()

        self.named_slots = {}
        for section in (".rela.dyn", ".rela.plt"):
            rela = named[section]
            for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
                slot, info, _ = struct.unpack_from("<QQq", blob, at)
                if info & 0xFFFFFFFF in (6, 7) and info >> 32:
                    self.named_slots[slot] = (info & 0xFFFFFFFF, name(info >> 32))
        self.relative = img.relative()


def template(img, va):
    """Literal runs (length byte 0x01..0x7f), 0xc0 = next argument, 0x00 = end (inferred encoding)."""
    out, at = [], img.offset(va)
    while True:
        b = img.blob[at]
        if b == 0:
            return out
        if b == 0xC0:
            out.append(None)
            at += 1
        else:
            require(b < 0x80, "template byte %#x at %#x" % (b, va))
            out.append(bytes(img.blob[at + 1:at + 1 + b]))
            at += 1 + b


def show_template(pieces):
    return "".join("{}" if p is None else p.decode() for p in pieces)


# ---------------------------------------------------------------------------------------------
# Part A: byte comparison, field resolution, identity, registry, history.

def load_subject(rebuilt=None, records=None):
    rebuilt = rebuilt if rebuilt is not None else (SUBJECT / "rebuilt.hex").read_bytes()
    records = records if records is not None else (SUBJECT / "records.json").read_bytes()
    return [bytes.fromhex(line) for line in rebuilt.decode().split()], json.loads(records)


def compare(source, target, relocations):
    require(len(source) == len(target), "source %d bytes, target %d" % (len(source), len(target)))
    fields = sorted(r["offset"] for r in relocations)
    require(all(b - a >= 4 for a, b in zip(fields, fields[1:])) and (not fields or (fields[0] >= 0
            and fields[-1] + 4 <= len(target))), "fields disjoint and inside the body")
    masked = {off + k for off in fields for k in range(4)}
    differing = [i for i in range(len(target)) if source[i] != target[i]]
    return {
        "bytes": len(target),
        "raw_equal": len(target) - len(differing),
        "fields": len(fields),
        "non_relocation_bytes": len(target) - len(masked),
        "non_relocation_equal": len(target) - len(masked) - len([i for i in differing if i not in masked]),
        "differing_outside_fields": [i for i in differing if i not in masked],
        "raw_difference_offsets": differing,
        "source_fields_zero": sum(source[o:o + 4] == bytes(4) for o in fields),
    }


def resolve(img, dyn, lo, hi, record):
    """Solve each field from the #115 instruction that ends with it; S = P + field - A, or the GOT value."""
    by_end = {i.address + i.size: i for i in decode(img, lo, hi)}
    rows = []
    for b in record["bindings"]:
        va = lo + b["offset"]
        insn = by_end.get(va + 4)
        require(insn is not None, "field %d of %#x is not the last four bytes of an instruction" % (b["offset"], lo))
        disp = struct.unpack_from("<i", bytes(insn.bytes), insn.size - 4)[0]
        effective = (va + 4 + disp) & ((1 << 64) - 1)
        mem = [op for op in insn.operands if op.type == capstone.x86.X86_OP_MEM]
        rip = bool(mem) and mem[0].mem.base == capstone.x86.X86_REG_RIP
        if insn.mnemonic in ("call", "jmp") and not mem:
            form, ok = insn.mnemonic + " rel32", b["kind"] == R_PLT32 and b["addend"] == -4
            resolved = effective
        elif insn.mnemonic in ("call", "jmp", "mov") and rip and b["kind"] == R_GOTPCREL:
            form, ok = insn.mnemonic + " [rip+slot]", b["addend"] == -4 and section_of(img, effective) == ".got"
            if effective in dyn.relative:
                resolved = dyn.relative[effective]
            else:
                kind, name = dyn.named_slots.get(effective, (None, None))
                require(kind == 6, "slot %#x has neither RELATIVE nor GLOB_DAT" % effective)
                resolved = name
        elif insn.mnemonic in ("lea", "movsd", "movups", "movaps") and rip:
            form, ok = insn.mnemonic + " [rip+disp]", b["kind"] == R_PC32
            resolved = effective - (b["addend"] + 4)
        else:
            form, ok = "unexpected " + text(insn), False
        require(ok, "relocation kind %d addend %d does not fit %s at %#x" % (b["kind"], b["addend"], form, insn.address))
        require(resolved == b["target"], "field %d of %#x resolves to %r, records.json binds %r" % (
            b["offset"], lo, resolved, b["target"]))
        require({k: b[k] for k in ("offset", "kind", "addend")} in record["relocations"], "binding has a relocation")
        rows.append((b, insn, form, effective, resolved))
    require(len(rows) == len(record["relocations"]), "one binding per relocation of %#x" % lo)
    return rows


def location(img, rel, va):
    size, line, column = struct.unpack_from("<QII", img.blob, img.offset(va) + 8)
    path = bytes(img.blob[img.offset(rel[va]):img.offset(rel[va]) + size]).decode()
    return path, line, column


def identity(img, dyn, symbol, address):
    """One identity fact per resolved target, from #115 bytes only."""
    rel = dyn.relative
    if isinstance(address, str):
        return "GLOB_DAT slot named %s (.rela.dyn)" % address
    where = section_of(img, address)
    if where == ".plt":
        stub = next(CS.disasm(target_bytes(img, address, address + 6), address))
        slot = stub.address + stub.size + stub.operands[0].mem.disp
        require(stub.mnemonic == "jmp" and dyn.named_slots.get(slot) == (7, symbol), "%s PLT stub" % symbol)
        return ".plt stub jmp [%#x], R_X86_64_JUMP_SLOT %s" % (slot, symbol)
    if where == ".text":
        lo, hi = img.exact_fde(address)
        return "FDE start %#x..%#x (%d B)" % (lo, hi, hi - lo)
    if address in (0x43BE6F, 0x438AF2, 0x44C834, 0x44080E):
        return "fmt template %r" % show_template(template(img, address))
    if address == ONE:
        value = struct.unpack_from("<d", img.blob, img.offset(address))[0]
        require(value == 1.0, "1.0 constant")
        return "f64 %r" % value
    if address == 0x459B18:
        value = struct.unpack_from("<Q", img.blob, img.offset(address))[0]
        require(value == (1 << 61) - 1, "MAX_PERMITS")
        return "u64 %#x (usize::MAX >> 3)" % value
    if address == 0x432E0F:
        return "bytes %r" % bytes(img.blob[img.offset(address):img.offset(address) + 29]).decode()
    if address in (0x6496560, 0x6496548, 0x64C5C68):
        return "Location %s:%d:%d" % location(img, rel, address)
    if address == 0x6496578:
        words = struct.unpack_from("<6Q", img.blob, img.offset(address))
        slots = [rel.get(address + 8 * k) for k in range(6)]
        require(words[1:3] == (0x18, 8) and slots[0] and slots[3] and slots[4] and slots[5], "closure vtable")
        return "vtable drop %#x size %d align %d call_once %#x call_mut %#x call %#x" % (
            slots[0], words[1], words[2], slots[3], slots[4], slots[5])
    if address == 0x64965A8:
        words = struct.unpack_from("<4Q", img.blob, img.offset(address))
        ctrl = rel.get(address)
        require(ctrl and words[1:] == (0, 0, 0), "empty table")
        group = bytes(img.blob[img.offset(ctrl):img.offset(ctrl) + 16])
        require(group == b"\xff" * 16, "empty control group")
        return "empty table: ctrl %#x (16 x 0xff), three zero words" % ctrl
    raise Mismatch("no identity rule for %s at %#x" % (symbol, address))


REGISTRY = []


def windows_for(lo, hi):
    if not REGISTRY:
        REGISTRY.append(byte_progress.load_registry(ROOT))
    out = []
    for w in REGISTRY[0]["windows"]:
        if w.get("target") == "node115" and w["start"] < hi and lo < w["end"]:
            out.append(w)
    return out


def window_source(w):
    src = w["source"]
    path = ROOT / src["path"]
    data = path.read_bytes()
    if src.get("encoding") == "hex":
        data = bytes.fromhex(data.decode().replace("\n", "").replace(" ", ""))
    length = src.get("length", w["end"] - w["start"])
    return data[src.get("offset", 0):src.get("offset", 0) + length]


def history_rows(img, current, record, old):
    """e122cba201's Pool::new against #115 and against the current rebuild."""
    lo, hi = record["start"], record["end"]
    target = target_bytes(img, lo, hi)
    m = compare(old, target, record["relocations"])
    require((m["raw_equal"], m["non_relocation_bytes"], m["non_relocation_equal"]) == HISTORY_CLAIM,
            "e122cba201 claim %r, recomputed %r" % (HISTORY_CLAIM, (m["raw_equal"], m["non_relocation_bytes"],
                                                                    m["non_relocation_equal"])))
    rows = ["history\tmetrics\traw %d\tnon-relocation %d/%d\tdiffering outside fields %d" % (
        m["raw_equal"], m["non_relocation_equal"], m["non_relocation_bytes"], len(m["differing_outside_fields"]))]
    insns = decode(img, lo, hi)
    old_insns = list(CS.disasm(old, lo))
    require([(i.address, i.size) for i in old_insns] == [(i.address, i.size) for i in insns],
            "same instruction boundaries")
    fields, kept, swapped = [], [], bytearray(old)

    def exchanged(d):
        if SLOT_A <= d < SLOT_A + SLOT_SIZE:
            return d + SLOT_SIZE
        if SLOT_B <= d < SLOT_B + SLOT_SIZE:
            return d - SLOT_SIZE
        return None

    for new_i, old_i in zip(insns, old_insns):
        mem = [op for op in new_i.operands if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RSP]
        if not mem:
            continue
        require(new_i.disp_size == 4 or mem[0].mem.disp < 0x80, "disp32 for large RSP displacements")
        if new_i.disp_size != 4:
            continue
        at = new_i.disp_offset
        d_new = struct.unpack_from("<i", bytes(new_i.bytes), at)[0]
        d_old = struct.unpack_from("<i", bytes(old_i.bytes), at)[0]
        if d_new != d_old:
            require(exchanged(d_old) == d_new, "field at %#x moves by the 0x260 exchange" % new_i.address)
            fields.append((new_i, d_old, d_new))
            struct.pack_into("<i", swapped, new_i.address - lo + at, d_new)
        elif exchanged(d_old) is not None:
            kept.append((new_i, d_old))
    differing = set(m["differing_outside_fields"])
    covered = {f[0].address - lo + f[0].disp_offset + k for f in fields for k in range(4)}
    require(differing <= covered, "every difference lies in an exchanged RSP field")
    for insn, d_old, d_new in fields:
        rows.append("history\texchanged\t%d\t%#x\t%s\trsp%+#x -> rsp%+#x" % (
            insn.address - lo + insn.disp_offset, insn.address, insn.mnemonic, d_old, d_new))
    for insn, d in kept:
        rows.append("history\tkept\t%d\t%#x\t%s\trsp%+#x" % (insn.address - lo + insn.disp_offset, insn.address,
                                                            insn.mnemonic, d))
    after = compare(bytes(swapped), target, record["relocations"])
    rows.append("history\tresult\t%d RSP fields exchanged between [%#x,%#x) and [%#x,%#x)\t%d other RSP fields "
                "inside those ranges unchanged\tnon-relocation %d/%d after the exchange\tequal to the current "
                "rebuild: %s" % (len(fields), SLOT_A, SLOT_B, SLOT_B, SLOT_B + SLOT_SIZE, len(kept),
                                 after["non_relocation_equal"], after["non_relocation_bytes"], bytes(swapped) == current))
    return rows, len(fields), len(kept), after, bytes(swapped) == current


def comparison_rows(img, dyn, subject=None):
    sources, records = subject or load_subject()
    require(records["target_sha256"] == SHA256, "records bound to #115")
    require(len(sources) == len(records["records"]) == len(CLAIMS) == 8, "eight records, eight hex lines")
    rows, symbol_at, targets, metrics_all = [], {}, {}, []
    offset = 0
    for source, record, claim in zip(sources, records["records"], CLAIMS):
        lo, hi = record["start"], record["end"]
        require((lo, hi) == claim[:2] and img.exact_fde(lo) == (lo, hi), "record %#x is the FDE %#x..%#x" % (lo, lo, hi))
        require(record["source_offset"] == offset and record["source_size"] == len(source) == hi - lo,
                "rebuilt.hex line for %#x" % lo)
        offset += len(source)
        target = target_bytes(img, lo, hi)
        require(sha(target) == record["target_body_sha256"] and target.hex() == record["target"], "target bytes %#x" % lo)
        require(sha(source) == record["source_body_sha256"], "source body digest %#x" % lo)
        m = compare(source, target, record["relocations"])
        got = (m["raw_equal"], m["non_relocation_bytes"], m["non_relocation_equal"], record["credit"])
        require(got == claim[2:], "record %#x claim %r, recomputed %r" % (lo, claim[2:], got))
        c = record["comparison"]
        require((c["raw_equal_bytes"], c["non_relocation_bytes"], c["equal_non_relocation_bytes"],
                 c["raw_difference_offsets"], c["non_relocation_difference_offsets"], c["relocation_qualified"])
                == (m["raw_equal"], m["non_relocation_bytes"], m["non_relocation_equal"],
                    m["raw_difference_offsets"], m["differing_outside_fields"], not m["differing_outside_fields"]),
                "records.json comparison of %#x" % lo)
        metrics_all.append(m)
        rows.append("record\t%#x\t%#x\t%s\t%d B\traw %d\tfields %d\tnon-relocation %d/%d\tsource fields zero %d\t"
                    "credit %s" % (lo, hi, record["purpose"], m["bytes"], m["raw_equal"], m["fields"],
                                   m["non_relocation_equal"], m["non_relocation_bytes"], m["source_fields_zero"],
                                   record["credit"]))
        for b, insn, form, effective, resolved in resolve(img, dyn, lo, hi, record):
            key = b["symbol"] if b["symbol"] not in ("anon", ".Lanon", ".LCPI") else "%s@%#x" % (b["symbol"], resolved)
            symbol_at.setdefault(key, set()).add(resolved)
            targets[resolved] = b["symbol"]
            rows.append("field\t%#x\t%d\t%#x\t%s\t%d\t%+d\t%s\t%#x\t%s" % (
                lo, b["offset"], insn.address, form, b["kind"], b["addend"], b["symbol"], effective,
                resolved if isinstance(resolved, str) else "%#x" % resolved))
    require(all(len(v) == 1 for v in symbol_at.values()), "one #115 address per symbol")
    named = [next(iter(v)) for v in symbol_at.values()]
    require(len(set(named)) == len(named), "different symbols resolve to different #115 addresses")
    for address, symbol in sorted(targets.items(), key=lambda kv: (isinstance(kv[0], str), str(kv[0]) if
                                                                     isinstance(kv[0], str) else kv[0])):
        rows.append("target\t%s\t%s\t%s" % (address if isinstance(address, str) else "%#x" % address, symbol,
                                             identity(img, dyn, symbol, address)))
    summary = records["summary"]
    credited = [m for m, r in zip(metrics_all, records["records"]) if r["credit"]]
    require((summary["bytes"], summary["raw_equal_bytes"], summary["non_relocation_bytes"],
             summary["equal_non_relocation_bytes"], summary["windows"], summary["relocation_qualified_windows"]) ==
            (sum(m["bytes"] for m in credited), sum(m["raw_equal"] for m in credited),
             sum(m["non_relocation_bytes"] for m in credited), sum(m["non_relocation_equal"] for m in credited),
             len(credited), sum(not m["differing_outside_fields"] for m in credited)), "records.json summary")
    rows.append("summary\tcredited %d\t%d B\traw %d\tnon-relocation %d/%d\tqualified %d" % (
        len(credited), summary["bytes"], summary["raw_equal_bytes"], summary["equal_non_relocation_bytes"],
        summary["non_relocation_bytes"], summary["relocation_qualified_windows"]))
    return rows, sources, records


def registry_rows(img, sources, records):
    rows = []
    for source, record in zip(sources, records["records"]):
        lo, hi = record["start"], record["end"]
        target = target_bytes(img, lo, hi)
        found = windows_for(lo, hi)
        if not found:
            rows.append("window\t%#x\tnone" % lo)
            continue
        for w in found:
            data = window_source(w)
            exact = (w["start"], w["end"]) == (lo, hi)
            masked = {o + k for r in record["relocations"] for o in [r["offset"]] for k in range(4)}
            same_outside = exact and len(data) == len(target) and all(
                data[i] == target[i] for i in range(len(target)) if i not in masked)
            relocs = w.get("relocations") or {}
            rows.append("window\t%#x\t%s\t%s\t%s\t%s\t%s@%s\tsource equals this rebuild: %s\t"
                        "equals #115 outside this record's fields: %s\traw equal to #115: %s\trelocations %s" % (
                            lo, w["id"], "exact extent" if exact else "%#x..%#x" % (w["start"], w["end"]),
                            w.get("component", "-"), w.get("evidence", "-"), w["source"]["path"],
                            w["source"].get("offset", 0), data == source, same_outside, data == target,
                            "%s%s" % (relocs.get("path", "-"), relocs.get("pointer", "")) if relocs else "none"))
    return rows


# ---------------------------------------------------------------------------------------------
# Part B: the compute closure, through Fn::call and through the call_once shim.

class Run:
    def __init__(self, m, img):
        self.m, self.img = m, img
        for k, (slot, hook) in enumerate(((FORMAT_SLOT, self.on_format), (CREATE_SLOT, self.on_create),
                                          (FREE_SLOT, self.on_free))):
            mark = x.MARK_BASE + 0x900 + 0x10 * k
            m.memory.statics[slot] = mark
            m.slots[mark] = hook
        m.real = frozenset({BODY})

    def on_format(self, cpu):
        r, mem = cpu.regs, cpu.memory
        pieces = template(self.img, r[x.RSI])
        out, used = [], 0
        for piece in pieces:
            if piece is not None:
                out.append(piece)
                continue
            value, fn = struct.unpack("<QQ", mem.bytes_at(r[x.RDX] + 16 * used, 16))
            used += 1
            require(fn == STRING_DISPLAY, "argument %d formatter %#x" % (used, fn))
            _, ptr, length = struct.unpack("<QQQ", mem.bytes_at(value, 24))
            out.append(mem.bytes_at(ptr, length) if length else b"")
        rendered = b"".join(out)
        if rendered:
            mem.put_bytes(FMT, rendered)
        mem.put_bytes(r[x.RDI], struct.pack("<QQQ", len(rendered) + 3, FMT, len(rendered)))
        self.events.append("format(%#x,%d args)" % (r[x.RSI], used))
        self.rendered = rendered

    def on_create(self, cpu):
        r, mem = cpu.regs, cpu.memory
        name = mem.bytes_at(r[x.RDX], r[x.RCX]) if r[x.RCX] else b""
        self.create = (r[x.RDI], r[x.RSI] & 0xFFFFFFFF, name, cpu.xmm[0] & ((1 << 64) - 1))
        mem.put_bytes(r[x.RDI], FILL)
        self.events.append("create")

    def on_free(self, cpu):
        r = cpu.regs
        self.events.append("free(%s,%d,%d)" % (LABELS.get(r[x.RDI], "%#x" % r[x.RDI]), r[x.RSI], r[x.RDX] & 0xFFFFFFFF))

    def go(self, case):
        m, mem = self.m, self.m.memory
        mem.reset(0x10000)
        self.events, self.rendered, self.create = [], None, None
        name, action = case["name"], case["action"]
        mem.put_bytes(NAME, struct.pack("<QQQ", case["name_cap"], NAME_BYTES if name else 1, len(name)))
        if name:
            mem.put_bytes(NAME_BYTES, name)
        mem.put_bytes(ACTION, struct.pack("<QQQ", case["action_cap"], ACTION_BYTES if action else 1, len(action)))
        if action:
            mem.put_bytes(ACTION_BYTES, action)
        try:
            rax = m.run(BODY if case["entry"] == "call" else SHIM, {x.RDI: OUT, x.RSI: NAME, x.RDX: ACTION})
        except (x.Halt, x.Panicked, Mismatch) as e:
            return "halt: %s" % e
        out = mem.bytes_at(OUT, OBSERVER)
        rest = [i for i in range(0x10, OBSERVER) if i != 0x25C and out[i] != FILL[i]]
        created = "-" if self.create is None else "out=%s mode=%d name=%s threshold=%r" % (
            "OUT" if self.create[0] == OUT else "%#x" % self.create[0], self.create[1],
            "formatted" if self.create[2] == self.rendered else repr(self.create[2]),
            struct.unpack("<d", struct.pack("<Q", self.create[3]))[0])
        return "\t".join([
            repr(self.rendered.decode("utf-8", "backslashreplace")) if self.rendered is not None else "-",
            created,
            str(struct.unpack_from("<Q", out, 0)[0]),
            repr(struct.unpack_from("<d", out, 8)[0]),
            str(out[0x25C]),
            "fill" if not rest else "changed %d" % len(rest),
            "OUT" if rax == OUT else "%#x" % rax,
            ",".join(self.events),
        ])


NAME_TEXT = b"gossip_rpc_reserved_parent_ip_semaphore"
ACTIONS = (("empty", b""), ("alpha_slash_beta", "\u03b1/\u03b2".encode()), ("a_nul_b", b"a\0b"),
           ("try_acquire_owned", b"try_acquire_owned"))  # the first three are the actions of profile.rs's test


def cases():
    for entry in ("call", "call_once"):
        for label, action in ACTIONS:
            yield "%s_%s" % (entry, label), dict(
                entry=entry, name=NAME_TEXT, name_cap=len(NAME_TEXT) + 1, action=action,
                action_cap=len(action) + 2 if action else 0)
        yield "%s_empty_name" % entry, dict(entry=entry, name=b"", name_cap=0, action=b"x", action_cap=1)


def expected(case):
    """Profile::compute in src/net-utils/src/ip_semaphore/profile.rs, restated: Observer::new(false,
    &format!("profiled_mutex/{name}/compute/{action}"), 1.0).sampled(0.5); the formatted name and the action
    are freed when the closure returns, and call_once also drops the captured name."""
    rendered = b"profiled_mutex/" + case["name"] + b"/compute/" + case["action"]
    frees = ["free(formatted,%d,0)" % (len(rendered) + 3)]
    if case["action_cap"]:
        frees.append("free(action,%d,0)" % case["action_cap"])
    if case["entry"] == "call_once" and case["name_cap"]:
        frees.append("free(name,%d,0)" % case["name_cap"])
    return "\t".join([repr(rendered.decode("utf-8", "backslashreplace")),
                      "out=OUT mode=0 name=formatted threshold=1.0", "1", "0.5", "1", "fill", "OUT",
                      ",".join(["format(%#x,2 args)" % TEMPLATE, "create"] + frees)])


HEADER = "case\tentry\tname\taction\tname_cap\taction_cap\tformatted\tcreate\tout_tag\tout_secondary\tout_flag_25c\t" \
         "out_rest\treturn\tevents"


def render(img, patches=None, strict=True):
    run = Run(x.Machine(img, patches), img)
    rows = [HEADER]
    for name, case in cases():
        got = run.go(case)
        if strict:
            require(got == expected(case), "%s: interpreted %r, profile.rs %r" % (name, got, expected(case)))
        rows.append("\t".join([name, case["entry"], repr(case["name"].decode()), repr(case["action"].decode()),
                               str(case["name_cap"]), str(case["action_cap"]), got]))
    return rows


# ---------------------------------------------------------------------------------------------
# Static facts and controls.

def static_rows(img, dyn):
    rows = ["elf\tsha256\t%s" % SHA256]
    for start, end, *_ in CLAIMS:
        rows.append("fde\t%#x\t%#x\t%d" % (start, end, end - start))
    rel = dyn.relative
    for slot, fn in ((FORMAT_SLOT, FORMAT_FN), (CREATE_SLOT, CREATE_FN), (FREE_SLOT, FREE_FN)):
        require(rel.get(slot) == fn and section_of(img, slot) == ".got", "slot %#x" % slot)
        rows.append("slot\t%#x\tRELATIVE\t%#x\t%s" % (slot, fn, identity(img, dyn, "-", fn)))
    for adapter, ptr, length in ((STRING_DISPLAY, "[rdi + 8]", "[rdi + 0x10]"), (STR_DISPLAY, "[rdi]", "[rdi + 8]")):
        insns = decode(img, *img.exact_fde(adapter))
        texts = [text(i) for i in insns]
        jump = insns[-1]
        slot = jump.address + jump.size + jump.operands[0].mem.disp
        require(texts[:4] == ["mov rax, rsi", "mov rsi, qword ptr " + ptr, "mov rdx, qword ptr " + length,
                              "mov rdi, rax"] and len(insns) == 5 and rel.get(slot) == PAD,
                "Display adapter %#x" % adapter)
        rows.append("adapter\t%#x\t%s\tjmp [%#x] -> %#x" % (adapter, "; ".join(texts[:4]), slot, PAD))
    rows.append("template\t%#x\t%s" % (TEMPLATE, show_template(template(img, TEMPLATE))))
    body = {i.address: text(i) for i in decode(img, *img.exact_fde(BODY))}
    for va in (0x4771671, 0x4771676, 0x477168C, 0x477169B, 0x47716AF, 0x47716BA, 0x47716BF, 0x47716C5, 0x47716CC,
               0x47716D6, 0x47716DA, 0x47716EF, 0x4771703):
        rows.append("insn\t%#x\t%s" % (va, body[va]))
    require(body[0x47716CC] == "movabs rax, 0x3fe0000000000000" and body[0x47716DA] ==
            "mov byte ptr [r14 + 0x25c], 1" and body[0x47716C5] == "mov qword ptr [r14], 1", "Some(0.5) and flag")
    shim = {i.address: text(i) for i in decode(img, *img.exact_fde(SHIM))}
    require(shim[0x476FF00] == "call 0x4771660", "shim calls the body")
    rows.append("insn\t%#x\t%s" % (0x476FF00, shim[0x476FF00]))
    return rows


BYTE_PATCHES = [
    ("secondary_0_5_to_32768", {0x47716D5: 0x40}),
    ("flag_store_0", {0x47716E1: 0x00}),
    ("tag_store_0", {0x47716C8: 0x00}),
    ("mode_from_rsi", {0x47716BA: 0x89}),
    ("template_acquire_all", dict(zip(range(0x477168F, 0x4771693),
                                      struct.pack("<i", 0x438AF2 - 0x4771693)))),
    ("threshold_from_next_word", dict(zip(range(0x47716B3, 0x47716B7), struct.pack("<i", ONE + 8 - 0x47716B7)))),
    ("formatted_free_inverted", {0x47716E5: 0x75}),
    ("action_free_inverted", {0x47716FB: 0x75}),
    ("shim_name_free_inverted", {0x476FF0B: 0x75}),
]


def outcome(rows, baseline):
    changed = sum(a != b for a, b in zip(rows[1:], baseline[1:]))
    return "changed %d/%d rows" % (changed, len(baseline) - 1)


def record_corruptions(subject_bytes):
    rebuilt, records = subject_bytes
    out = []

    def mutate(fn):
        doc = json.loads(records)
        fn(doc)
        return json.dumps(doc, sort_keys=True).encode()

    lines = rebuilt.decode().split()
    flipped = bytearray(bytes.fromhex(lines[0]))
    flipped[100] ^= 1  # inside Pool::new, outside every field
    # The body digest in records.json is updated too, so the comparison itself must catch the byte.
    out.append(("rebuilt_byte_flip_pool_new", ("\n".join([flipped.hex()] + lines[1:]) + "\n").encode(), mutate(
        lambda d: d["records"][0].update(source_body_sha256=sha(bytes(flipped))))))
    out.append(("binding_target_lock_id_new_plus_1", rebuilt, mutate(
        lambda d: [b.update(target=b["target"] + 1) for b in d["records"][0]["bindings"] if b["target"] == 0x154C700])))
    out.append(("field_offset_shifted", rebuilt, mutate(
        lambda d: [r.update(offset=r["offset"] + 1) for k in ("relocations", "bindings")
                   for r in d["records"][1][k] if r["offset"] == 61])))
    out.append(("field_dropped", rebuilt, mutate(
        lambda d: [d["records"][2][k].pop() for k in ("relocations", "bindings")])))
    out.append(("pc32_kind_on_got_call", rebuilt, mutate(
        lambda d: [r.update(kind=R_PC32) for k in ("relocations", "bindings") for r in d["records"][3][k]])))
    out.append(("claimed_raw_equal_plus_1", rebuilt, mutate(
        lambda d: d["records"][4]["comparison"].update(raw_equal_bytes=d["records"][4]["comparison"]["raw_equal_bytes"] + 1))))
    return out


def control_rows(img, dyn, vectors):
    rows = []
    for name, patch in BYTE_PATCHES:
        try:
            got = outcome(render(img, patch, strict=False), vectors)
        except (x.Halt, Mismatch) as e:
            got = "halt: %s" % e
        require(got.startswith("halt") or not got.startswith("changed 0/"), "control %s changes nothing" % name)
        rows.append("closure\t%s\t%s\t%s" % (name, ",".join("%#x=%02x" % kv for kv in sorted(patch.items())), got))
    subject = ((SUBJECT / "rebuilt.hex").read_bytes(), (SUBJECT / "records.json").read_bytes())
    for name, rebuilt, records in record_corruptions(subject):
        try:
            comparison_rows(img, dyn, load_subject(rebuilt, records))
            got = "ACCEPTED"
        except (Mismatch, x.EvidenceError, KeyError) as e:
            got = "refused: %s" % str(e).split("\n")[0][:120]
        require(got != "ACCEPTED", "corruption %s accepted" % name)
        rows.append("records\t%s\t%s" % (name, got))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(blob) == SHA256, "node #115 digest")
    for name, digest in SUBJECT_SHA256.items():
        require(sha((SUBJECT / name).read_bytes()) == digest, "subject %s digest" % name)
    require(sha(HISTORY.read_bytes()) == HISTORY_SHA256, "e122cba201 rebuilt.hex digest")
    img = x.Image(blob)
    dyn = Dyn(img)
    comparison, sources, records = comparison_rows(img, dyn)
    old = bytes.fromhex(HISTORY.read_text().split()[0])
    history, n_fields, n_slots, after, equal_now = history_rows(img, sources[0], records["records"][0], old)
    require(n_fields == 24 and not after["differing_outside_fields"] and equal_now,
            "24 exchanged RSP fields explain the e122cba201 residual")
    old_lines = HISTORY.read_text().split()
    require(old_lines[1:] == [s.hex() for s in sources[1:]], "records 1..7 unchanged since e122cba201")
    comparison += history + registry_rows(img, sources, records)
    vectors = render(img)
    outputs = {
        "comparison.tsv": "\n".join(comparison) + "\n",
        "facts.tsv": "\n".join(static_rows(img, dyn)) + "\n",
        "vectors.tsv": "\n".join(vectors) + "\n",
        "controls.tsv": "\n".join(control_rows(img, dyn, vectors)) + "\n",
    }
    status = 0
    for name, data in outputs.items():
        if args.write:
            (HERE / name).write_text(data)
        elif not (HERE / name).exists() or (HERE / name).read_text() != data:
            print("DIFF", name)
            status = 1
    print("WROTE" if args.write else ("FAIL" if status else "PASS"))
    return status


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Regenerate records.json for RE-007-node115-margin-table-registration.

Static only: reads the pinned node #115 ELF, its unwind table, RELATIVE
relocations, .rodata bytes and Capstone decodes. No target code is executed
or emulated. Run from the repository root:

    python3 research/work-items/RE-007-node115-margin-table-registration/collect.py
"""
import bisect
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = ROOT / "artifacts/node/115/hl-node"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ANCHORS = load("anchors_115_margin_table_registration", HERE / "anchors.py")
sys.path.insert(0, str(ROOT / "tools"))
import elf_index as ELF_TOOL  # noqa: E402  (repository tool, pinned in MANIFEST.sha256)
import fde_extents as FDE_TOOL  # noqa: E402

RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")
XMM_LOAD = re.compile(r"(?:movups|movdqu|movupd|movaps|movdqa|movapd) (xmm\d+), xmmword ptr \[rsp \+ (0x[0-9a-f]+)\]$")
XMM_STORE = re.compile(r"(?:movups|movdqu|movupd|movaps|movdqa|movapd) xmmword ptr \[rsp \+ (0x[0-9a-f]+)\], (xmm\d+)$")
STACK_WRITE = re.compile(r"^(?:mov|movzx|and|or|add|sub|xor|inc|dec) (byte|word|dword|qword) ptr \[rsp \+ (0x[0-9a-f]+)\],")
WIDTH = {"byte": 1, "word": 2, "dword": 4, "qword": 8}
REG64 = {"edi": "rdi", "esi": "rsi", "edx": "rdx", "ecx": "rcx", "r8d": "r8", "r9d": "r9"}

# The seven registration sites: (caller FDE, validator call, custom-table insert call).
# Shape A: metadata 0, store returned by the selector call; shape B: metadata [store + 0x58].
SITES = [
    ("caller_a1", 0x28CF6C4, 0x28CF789, "A"),
    ("caller_b1", 0x2C49D8E, 0x2C49E08, "B"),
    ("caller_c", 0x38B4796, 0x38B47F4, "B"),
    ("caller_a2", 0x538ECE8, 0x538EDAD, "A"),
    ("caller_a3", 0x5399B08, 0x5399BCD, "A"),
    ("caller_b2", 0x55AF14E, 0x55AF1C8, "B"),
    ("caller_b3", 0x55B4E4E, 0x55B4EC8, "B"),
]


class Image:
    """Read-only view of the pinned ELF (or an in-memory corrupted copy)."""

    def __init__(self, data):
        self.data = data
        self.sections = ELF_TOOL.sections(bytes(data))
        self.text = next(s for s in self.sections if s["name"] == ".text")
        self._fdes = None

    def offset(self, va):
        for s in self.sections:
            if s["type"] != 8 and s["address"] and s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + va - s["address"]
        raise ValueError(f"unmapped VA {va:#x}")

    def get(self, va, size):
        start = self.offset(va)
        return bytes(self.data[start:start + size])

    def relative_relocations(self):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        out = {}
        for i in range(rela["size"] // 24):
            off, info, addend = struct.unpack_from("<QQq", self.data, rela["offset"] + 24 * i)
            if info & 0xFFFFFFFF == 8:
                out[off] = addend
        return out

    def fde_map(self):
        if self._fdes is None:
            _, ordered, _ = FDE_TOOL.fde_extents(bytes(self.data))
            self._fdes = {f["start"]: f["end"] for f in ordered}
        return self._fdes


def decoder():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = False
    return md


def decode_range(image, md, start, end):
    rows = list(md.disasm(image.get(start, end - start), start))
    return rows, sum(r.size for r in rows) == end - start


def target_of(row):
    m = RIP.search(row.op_str)
    if m:
        return row.address + row.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
    if row.mnemonic == "call" or row.mnemonic.startswith("j"):
        try:
            return int(row.op_str, 16)
        except ValueError:
            return None
    return None


def display_case(image, md, fde, tag):
    rel = struct.unpack("<i", image.get(ANCHORS.DISPLAY_TABLE + 4 * tag, 4))[0]
    case = ANCHORS.DISPLAY_TABLE + rel
    rows, _ = decode_range(image, md, *fde)
    index = {r.address: i for i, r in enumerate(rows)}
    if case not in index:
        return {"case": case}
    string = length = None
    template = False
    for r in rows[index[case]:index[case] + 16]:
        t = target_of(r)
        if r.mnemonic == "lea" and t is not None and r.op_str.startswith(("rsi", "rdx")):
            string, template = t, r.op_str.startswith("rdx")
        if r.mnemonic == "mov" and r.op_str.startswith("edx, 0x"):
            length = int(r.op_str.split(",")[1], 16)
        if r.mnemonic in ("ret", "jmp") and string is not None:
            break
    return {"case": case, "string": string, "length": None if template else length, "template": template}


def copy_chain(rows, call_va, insert_va):
    """Byte-granular dataflow of the validator's Ok payload to the insert's table argument.

    The validator's out buffer is `lea rdi, [rsp + O]` before the call; its Ok payload
    is the 64 bytes at O+8. Only the fallthrough path between the two calls is
    simulated; it must be straight-line apart from the Ok-tag branch.
    """
    index = {r.address: i for i, r in enumerate(rows)}
    i0, i1 = index[call_va], index[insert_va]
    out = None
    for r in reversed(rows[max(0, i0 - 8):i0]):
        m = re.match(r"lea rdi, \[rsp \+ (0x[0-9a-f]+)\]$", f"{r.mnemonic} {r.op_str}")
        if m:
            out = int(m.group(1), 16)
            break
    mem = {out + 8 + k: k for k in range(64)} if out is not None else {}
    xmm, table_arg, branches, calls, escapes, stack_regs = {}, None, [], [], [], set()
    for r in rows[i0 + 1:i1]:
        text = f"{r.mnemonic} {r.op_str}"
        dest = r.op_str.split(",")[0].strip()
        load, store = XMM_LOAD.match(text), XMM_STORE.match(text)
        if load:
            base = int(load.group(2), 16)
            xmm[load.group(1)] = [mem.get(base + k) for k in range(16)]
        elif store:
            base = int(store.group(1), 16)
            data = xmm.get(store.group(2), [None] * 16)
            for k in range(16):
                mem[base + k] = data[k]
        elif STACK_WRITE.match(text):
            width, base = STACK_WRITE.match(text).groups()
            for k in range(WIDTH[width]):
                mem[int(base, 16) + k] = None
        elif r.mnemonic == "call":
            # A callee could only reach this frame through a stack address in an argument register.
            leaked = sorted(stack_regs & {"rdi", "rsi", "rdx", "rcx", "r8", "r9"})
            if leaked:
                escapes.append(f"{r.address:#x} {text} receives {leaked}")
            calls.append(hex(r.address))
            xmm, stack_regs = {}, set()
        elif r.mnemonic.startswith("j"):
            branches.append(f"{r.address:#x} {text}")
        elif dest.endswith("]") and "[rsp" not in dest and r.mnemonic not in ("cmp", "test"):
            escapes.append(f"{r.address:#x} {text} writes non-stack memory")
        m = re.match(r"lea (\w+), \[rsp \+ (0x[0-9a-f]+)\]$", text)
        if m:
            stack_regs.add(m.group(1))
            if m.group(1) == "rdx":
                table_arg = int(m.group(2), 16)
        elif re.match(r"mov (\w+), rsp$", text):
            stack_regs.add(dest)
        elif r.mnemonic not in ("cmp", "test", "push") and REG64.get(dest, dest) in stack_regs:
            stack_regs.discard(REG64.get(dest, dest))
    verbatim = table_arg is not None and [mem.get(table_arg + k) for k in range(64)] == list(range(64))
    return {"out": hex(out) if out is not None else None, "payload": hex(out + 8) if out is not None else None,
            "table_arg": hex(table_arg) if table_arg is not None else None, "verbatim": verbatim,
            "branches": branches, "intermediate_calls": calls, "escapes": escapes,
            "store": store_source(rows, i0, i1)}


ALIASES = {
    "rax": ("rax", "eax", "ax", "al"), "rbx": ("rbx", "ebx", "bx", "bl"), "rbp": ("rbp", "ebp", "bp", "bpl"),
    "r12": ("r12", "r12d", "r12w", "r12b"), "r13": ("r13", "r13d", "r13w", "r13b"),
    "r14": ("r14", "r14d", "r14w", "r14b"), "r15": ("r15", "r15d", "r15w", "r15b"),
}


def writes(row, reg):
    """Conservative: the instruction's first operand is `reg` (any width), or it pops/exchanges it."""
    names = ALIASES[reg]
    ops = [o.strip() for o in row.op_str.split(",")] if row.op_str else []
    if row.mnemonic in ("cmp", "test", "push", "call", "jmp") or row.mnemonic.startswith("j"):
        return False
    if row.mnemonic.startswith("xchg") or row.mnemonic.startswith("cmpxchg") or row.mnemonic == "xadd":
        return any(o in names for o in ops)
    return bool(ops) and ops[0] in names


def store_source(rows, i0, i1):
    """Metadata argument of the validator call and the store argument of the insert call.

    Metadata is either `xor edx, edx` or `mov rdx, qword ptr [REG + 0x58]`. The store is
    `mov rsi, REG` before the insert: REG must then be unwritten from the metadata load to
    the insert (callee-saved across the validator call), or REG is rax returned by the
    last call before the move with no intervening write.
    """
    meta = None
    for j in range(i0 - 1, max(0, i0 - 12) - 1, -1):
        text = f"{rows[j].mnemonic} {rows[j].op_str}"
        if text == "xor edx, edx":
            meta = {"metadata": "0", "va": hex(rows[j].address)}
            break
        m = re.match(r"mov rdx, qword ptr \[(\w+) \+ 0x58\]$", text)
        if m:
            meta = {"metadata": f"[{m.group(1)} + 0x58]", "va": hex(rows[j].address), "base": m.group(1), "index": j}
            break
    if meta is None:
        return {"error": "metadata argument not found"}
    move = next((j for j in range(i1 - 1, i0, -1) if rows[j].mnemonic == "mov"
                 and rows[j].op_str.startswith("rsi, ") and rows[j].op_str[5:] in ALIASES), None)
    if move is None:
        return dict(meta, error="store argument not found")
    reg = rows[move].op_str[5:]
    if "base" in meta:
        start = meta.pop("index")
        clobbers = [hex(rows[j].address) for j in range(start + 1, i1) if j != move and writes(rows[j], meta["base"])]
        same = reg == meta["base"] and reg != "rax"
        return dict(meta, store=reg, same_register=same, clobbers=clobbers)
    call = next((j for j in range(move - 1, i0, -1) if rows[j].mnemonic == "call"), None)
    clobbers = [hex(rows[j].address) for j in range((call or i0) + 1, move) if writes(rows[j], "rax")]
    return dict(meta, store=reg, returned_by=hex(rows[call].address) if call is not None and reg == "rax" else None,
                clobbers=clobbers)


def straight_call(rows, constructors):
    """No jump; exactly one call, to a constructor; rdi (the output) unwritten before it."""
    jumps = [hex(r.address) for r in rows if r.mnemonic.startswith("j")]
    calls = [r for r in rows if r.mnemonic == "call"]
    target = target_of(calls[0]) if len(calls) == 1 else None
    before = [r for r in rows if calls and r.address < calls[0].address]
    rdi_writes = [hex(r.address) for r in before if r.op_str.split(",")[0].strip() in ("rdi", "edi")
                  and r.mnemonic not in ("cmp", "test", "push")]
    return {"jumps": jumps, "calls": [hex(target_of(r)) for r in calls], "rdi_writes": rdi_writes,
            "ok": not jumps and target in constructors and not rdi_writes and rows[-1].mnemonic == "ret"}


def returns_bypassing(rows, needle):
    """Every `ret` reachable from the entry must follow the instruction at `needle`."""
    index = {r.address: i for i, r in enumerate(rows)}
    stack, seen, bad = [(0, False)], set(), []
    while stack:
        i, passed = stack.pop()
        if i >= len(rows) or (i, passed) in seen:
            continue
        seen.add((i, passed))
        row = rows[i]
        passed = passed or row.address == needle
        if row.mnemonic == "ret":
            if not passed:
                bad.append(hex(row.address))
            continue
        if row.mnemonic.startswith("j"):
            target = target_of(row)
            if target not in index:
                bad.append(f"leaves at {row.address:#x}")
                continue
            stack.append((index[target], passed))
            if row.mnemonic == "jmp":
                continue
        stack.append((i + 1, passed))
    return bad


def reaches_bypassing(rows, goal, test):
    """Every path from the entry to `goal` must take the `je` edge right after `test`."""
    index = {r.address: i for i, r in enumerate(rows)}
    if test not in index or index[test] + 1 >= len(rows) or rows[index[test] + 1].mnemonic != "je":
        return [f"no je after {test:#x}"]
    jcc = rows[index[test] + 1]
    taken = index.get(target_of(jcc))
    stack, seen, bad = [(0, False)], set(), []
    while stack:
        i, passed = stack.pop()
        if i is None or i >= len(rows) or (i, passed) in seen:
            continue
        seen.add((i, passed))
        row = rows[i]
        if row.address == goal and not passed:
            bad.append(hex(goal))
            continue
        if row.mnemonic == "ret":
            continue
        if row.address == jcc.address:
            stack += [(taken, True), (i + 1, passed)]
            continue
        if row.mnemonic.startswith("j"):
            target = target_of(row)
            if target in index:
                stack.append((index[target], passed))
            if row.mnemonic == "jmp":
                continue
        stack.append((i + 1, passed))
    return bad


class Census:
    """Exhaustive code references by rel32 displacement scan, confirmed by FDE-linear decode."""

    def __init__(self, image, md):
        self.image, self.md = image, md
        self.tb = bytes(image.data[image.text["offset"]:image.text["offset"] + image.text["size"]])
        self.base = image.text["address"]
        fdes = image.fde_map()
        self.starts = sorted(fdes)
        self.ends = fdes
        self.cache = {}

    def fde_of(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        if i >= 0 and self.starts[i] <= va < self.ends[self.starts[i]]:
            return self.starts[i]
        return None

    def rows(self, start):
        if start not in self.cache:
            end = self.ends[start]
            self.cache[start] = list(self.md.disasm(self.tb[start - self.base:end - self.base], start))
        return self.cache[start]

    def refs_many(self, targets):
        """Every rel32 field in .text whose end-relative target is in `targets`.

        A disp32 may be followed by 0, 1, 2 or 4 immediate bytes, so a field at p
        refers to target t when p + 4 + disp + k == t for one of those k. A field
        counts only if FDE-linear decode places it inside an instruction whose direct
        or RIP-relative target is t. Direct-form (k = 0) hits outside every FDE are
        reported as unattributed.
        """
        wanted = sorted(set(targets))
        keys = {}
        for t in wanted:
            for k in (0, 1, 2, 4):
                keys.setdefault(t - k, []).append((t, k))
        table = np.array(sorted(keys), dtype=np.int64)
        fields = {t: set() for t in wanted}
        n = len(self.tb)
        chunk = 1 << 22
        for a in range(4):
            count = (n - a) // 4
            for first in range(0, count, chunk):
                size = min(chunk, count - first)
                lane = np.frombuffer(self.tb, dtype="<i4", count=size, offset=a + 4 * first).astype(np.int64)
                lane += self.base + a + 4 + 4 * (first + np.arange(size, dtype=np.int64))
                pos = np.minimum(np.searchsorted(table, lane), len(table) - 1)
                for i in np.nonzero(table[pos] == lane)[0]:
                    for t, k in keys[int(lane[i])]:
                        fields[t].add((self.base + a + 4 * (first + int(i)), k))
        out = {}
        for target in wanted:
            confirmed, unattributed = set(), set()
            for p, k in sorted(fields[target]):
                start = self.fde_of(p)
                row = None if start is None else next(
                    (r for r in self.rows(start) if r.address < p < r.address + r.size), None)
                if row is not None and target_of(row) == target:
                    confirmed.add(row.address)
                elif start is None and k == 0:
                    unattributed.add(hex(p))
            out[target] = (sorted(confirmed), sorted(unattributed))
        return out

    def refs(self, target):
        return self.refs_many([target])[target]

    def direct_calls(self, start):
        end = self.ends[start]
        out = []
        for r in self.rows(start):
            if r.mnemonic in ("call", "jmp"):
                try:
                    t = int(r.op_str, 16)
                except ValueError:
                    continue
                if t in self.ends and not start <= t < end:
                    out.append(t)
        return out

    def reaches(self, root, goals, depth):
        frontier, seen = [(root, [])], {root}
        for _ in range(depth):
            nxt = []
            for fn, path in frontier:
                for t in self.direct_calls(fn):
                    if t in goals:
                        return [hex(x) for x in path + [fn, t]]
                    if t not in seen:
                        seen.add(t)
                        nxt.append((t, path + [fn]))
            frontier = nxt
        return None


def collect(image, census=True):
    md = decoder()
    fdes = image.fde_map()
    relocs = image.relative_relocations()
    out = {"fdes": [], "anchors": [], "slots": [], "strings": [], "constants": [], "display": [], "vtables": [],
           "copy_chains": [], "element_helpers": [], "constructors": [], "byte_bodies": [], "census": {}, "reloc_census": {}, "reach": {}}
    decoded = {}
    for name, (start, end) in ANCHORS.FDES.items():
        rows, complete = decode_range(image, md, start, end)
        decoded[name] = rows
        out["fdes"].append({"name": name, "start": hex(start), "end": hex(end),
                            "unwind_end": hex(fdes[start]) if start in fdes else None,
                            "size": end - start, "linear_decode_complete": complete, "instructions": len(rows)})
    for claim, va, note in ANCHORS.ANCHORS:
        owner = next(n for n, (s, e) in ANCHORS.FDES.items() if s <= va < e)
        row = next((r for r in decoded[owner] if r.address == va), None)
        entry = {"claim": claim, "va": hex(va), "fde": owner, "note": note}
        if row is None:
            entry["boundary"] = False
        else:
            entry.update(boundary=True, hex=row.bytes.hex(), asm=f"{row.mnemonic} {row.op_str}".strip())
            t = target_of(row)
            if t is not None and RIP.search(row.op_str):
                entry["rip_target"] = hex(t)
                if t in relocs:
                    entry["slot_target"] = hex(relocs[t])
        out["anchors"].append(entry)
    for slot, target, note in ANCHORS.SLOTS:
        out["slots"].append({"slot": hex(slot), "expected": hex(target),
                             "observed": hex(relocs[slot]) if slot in relocs else None, "note": note})
    for va, text in ANCHORS.STRINGS:
        raw = image.get(va, len(text.encode()))
        out["strings"].append({"va": hex(va), "text": text, "observed": raw.decode("utf-8", "replace")})
    for tag, (case, string, length) in sorted(ANCHORS.DISPLAY.items()):
        seen = display_case(image, md, ANCHORS.FDES["error_display"], tag)
        out["display"].append({"tag": hex(tag), "expected_case": hex(case), "expected_string": hex(string),
                               "expected_length": length, "observed_case": hex(seen["case"]),
                               "observed_string": hex(seen["string"]) if seen.get("string") is not None else None,
                               "observed_length": seen.get("length")})
    for vt in ANCHORS.NONZERO_VTABLES:
        words = [struct.unpack("<Q", image.get(vt + 8 * k, 8))[0] for k in range(3)]
        out["vtables"].append({"vtable": hex(vt), "drop": hex(relocs.get(vt, words[0])), "size": words[1],
                               "align": words[2], "fmt": hex(relocs[vt + 0x18]) if vt + 0x18 in relocs else None})
    for fde, call_va, insert_va, shape in SITES:
        entry = copy_chain(decoded[fde], call_va, insert_va)
        entry.update(site=fde, shape=shape, validator_call=hex(call_va), insert_call=hex(insert_va))
        out["copy_chains"].append(entry)
    callees = {ANCHORS.FDES[name][0] for name in ANCHORS.CONSTRUCTORS}
    for name in ANCHORS.ELEMENT_HELPERS:
        out["element_helpers"].append(dict(name=name, **straight_call(decoded[name], callees)))
    for name, needle in ANCHORS.CONSTRUCTORS.items():
        out["constructors"].append({"name": name, "tag_store": hex(needle),
                                    "returns_bypassing": returns_bypassing(decoded[name], needle)})
    for name, (test, ok_store) in ANCHORS.BYTE_BODIES.items():
        rows = decoded[name]
        stores = [hex(r.address) for r in rows if f"{r.mnemonic} {r.op_str}" == "mov byte ptr [rbx], 9"]
        out["byte_bodies"].append({"name": name, "test": hex(test), "ok_store": hex(ok_store), "ok_stores": stores,
                                   "bypassing": reaches_bypassing(rows, ok_store, test)})
    for va, words, note in ANCHORS.CONSTANTS:
        observed = struct.unpack(f"<{len(words)}Q", image.get(va, 8 * len(words)))
        out["constants"].append({"va": hex(va), "expected": list(words), "observed": list(observed), "note": note})
    if census:
        scan = Census(image, md)
        targets = [t for t, _ in ANCHORS.CENSUS_CODE.values()] + ANCHORS.NONZERO_VTABLES
        found = scan.refs_many(targets)
        for name, (target, _) in ANCHORS.CENSUS_CODE.items():
            refs, unattributed = found[target]
            out["census"][name] = {"target": hex(target), "refs": [hex(r) for r in refs],
                                   "unattributed": unattributed}
        by_addend = {}
        for slot, addend in relocs.items():
            by_addend.setdefault(addend, []).append(slot)
        for name, (target, _) in ANCHORS.CENSUS_RELOC.items():
            out["reloc_census"][name] = {"target": hex(target),
                                         "slots": [hex(s) for s in sorted(by_addend.get(target, []))]}
        bodies = set()
        for name in ANCHORS.CENSUS_CODE:
            if name.startswith("tier_expect_slot_"):
                bodies |= {scan.fde_of(int(r, 16)) for r in out["census"][name]["refs"]}
        decoders = set()
        for vt in ANCHORS.NONZERO_VTABLES:
            decoders |= {scan.fde_of(r) for r in found[vt][0]}
        out["reach"]["tier_bodies"] = [hex(b) for b in sorted(bodies)]
        out["reach"]["nonzero_u8_decoders"] = [hex(d) for d in sorted(decoders)]
        out["reach"]["paths"] = {hex(b): scan.reaches(b, decoders, 3) for b in ANCHORS.TIER_BODIES_DECODING}
    return out


def problems(records):
    bad = [a for a in records["anchors"] if not a.get("boundary")]
    bad += [s for s in records["slots"] if s["observed"] != s["expected"]]
    bad += [s for s in records["strings"] if s["observed"] != s["text"]]
    bad += [c for c in records["constants"] if c["observed"] != c["expected"]]
    bad += [h for h in records["element_helpers"] if not h["ok"]]
    bad += [k for k in records["constructors"] if k["returns_bypassing"]]
    bad += [b for b in records["byte_bodies"] if b["ok_stores"] != [b["ok_store"]] or b["bypassing"]]
    bad += [d for d in records["display"] if d["observed_case"] != d["expected_case"]
            or d["observed_string"] != d["expected_string"] or d["observed_length"] != d["expected_length"]]
    bad += [f for f in records["fdes"] if f["unwind_end"] != f["end"] or not f["linear_decode_complete"]]
    bad += [c for c in records["copy_chains"] if not c["verbatim"] or c["escapes"] or len(c["branches"]) != 1]
    for c in records["copy_chains"]:
        st = c["store"]
        if c["shape"] == "A":
            ok = (st.get("metadata") == "0" and st.get("store") == "rax" and not st.get("clobbers")
                  and c["intermediate_calls"] and st.get("returned_by") == c["intermediate_calls"][-1])
        else:
            ok = (str(st.get("metadata", "")).endswith(" + 0x58]") and st.get("same_register") is True
                  and not st.get("clobbers") and not c["intermediate_calls"])
        if not ok:
            bad.append({"store_source": c["site"], "got": st})
    bad += [v for v in records["vtables"] if (v["drop"], v["size"], v["align"]) != ("0x0", 0, 1)
            or v["fmt"] not in ("0x26a1490", "0x38db980", "0x5942090")]
    for name, (_, expected) in ANCHORS.CENSUS_CODE.items():
        got = records["census"].get(name)
        if got is not None and (got["refs"] != [hex(x) for x in expected] or got["unattributed"]):
            bad.append({"census": name, "got": got})
    for name, (_, expected) in ANCHORS.CENSUS_RELOC.items():
        got = records["reloc_census"].get(name)
        if got is not None and got["slots"] != [hex(x) for x in expected]:
            bad.append({"reloc_census": name, "got": got})
    if records["reach"]:
        want = sorted(ANCHORS.TIER_BODIES_DECODING + ANCHORS.TIER_BODIES_BYTES)
        if records["reach"]["tier_bodies"] != [hex(x) for x in want]:
            bad.append({"tier_bodies": records["reach"]["tier_bodies"]})
        bad += [{"unreached": b} for b, p in records["reach"]["paths"].items() if p is None]
    return bad


def main():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != PIN:
        sys.exit("target digest mismatch")
    image = Image(bytearray(data))
    records = {
        "packet": "RE-007-node115-margin-table-registration",
        "target": {"path": "artifacts/node/115/hl-node", "sha256": PIN, "size": len(data)},
        "tools": {"python": sys.version.split()[0], "capstone": capstone.__version__, "numpy": np.__version__},
    }
    records.update(collect(image))
    (HERE / "records.json").write_text(json.dumps(records, indent=1, sort_keys=True) + "\n")
    bad = problems(records)
    print(json.dumps({"anchors": len(records["anchors"]), "problems": bad}, indent=1, sort_keys=True))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

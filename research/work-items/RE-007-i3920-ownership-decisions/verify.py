#!/usr/bin/env python3
"""#3920 static ownership decisions and unresolved transfer review. No execution of captured code."""
import argparse
import bisect
from collections import Counter, defaultdict
import csv
from functools import lru_cache
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs
sys.path.insert(0, str(Path("tools").resolve()))
from x86_115 import load_image  # noqa: E402

HERE = Path(__file__).resolve().parent
AUDIT = HERE.with_name("RE-007-i3920-dex-ownership-review")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINS = {
    "inventory.tsv": "20963bc97db2cfd116a3ec90d8f397cff4a8c2f7734a7b1de8d3c193aeba4558",
    "screen.tsv": "7a869cfaea7d5622c1de0348a618cfdfe26f8b0879813b3e5e94a2ca5c8ba9f0",
}
DEX = "dex-registry"
MEDIAN = {0x18cee20, 0x19ada30, 0x30f0ee0, 0x334d170, 0x4b68980, 0x4c17d60, 0x40d4800}
FREEZE = {0x2bee670, 0x54c9a90}
VAULT = {0x2bef4a0, 0x54cb650, 0x54cb960}
EXTRA = {0x448cd50, 0x44d9510}
CHECKS = MEDIAN | FREEZE | VAULT | EXTRA
GPR = {"rbx", "r12", "r13", "r14", "r15", "rbp"}


def need(test, message):
    if not test:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def table(header, rows):
    output = io.StringIO()
    writer = csv.writer(output, delimiter="\t", lineterminator="\n")
    writer.writerow(header.split())
    writer.writerows(rows)
    return output.getvalue()


def read_tsv(base, name):
    raw = (base / name).read_bytes()
    need(sha(raw) == PINS[name], f"wrong previous audit {name}")
    return {int(row["start"], 16): row for row in csv.DictReader(io.StringIO(raw.decode()), delimiter="\t")}


def addresses(items):
    return ",".join(map(hex, sorted(set(items)))) or "-"


class ELF:
    def __init__(self):
        self.image = load_image(expected=SHA)
        self.end = self.image.fde_ends
        self.slots = self.image.relative()
        self.lite = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.detail = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.detail.detail = True
        names = self.section(".dynstr")
        syms = self.section(".dynsym")
        self.extern = {}
        for section in (".rela.plt", ".rela.dyn"):
            for slot, info, _ in struct.iter_unpack("<QQq", self.section(section)):
                if info & 0xffffffff in (6, 7):
                    off, = struct.unpack_from("<I", syms, (info >> 32) * 24)
                    self.extern[slot] = names[off:names.index(0, off)].decode()

    def section(self, name):
        s = self.image.named[name]
        return self.image.blob[s["offset"]:s["offset"]+s["size"]]

    def bytes(self, va, length):
        off = self.image.offset(va)
        return self.image.blob[off:off+length]

    def rel(self, end):
        disp, = struct.unpack_from("<i", self.image.blob, self.image.offset(end-4))
        return end + disp

    def body(self, s):
        return self.bytes(s, self.end[s]-s)

    @lru_cache(32)
    def code(self, s):
        decoded = list(self.lite.disasm_lite(self.body(s), s))
        need(decoded and decoded[-1][0] + decoded[-1][1] == self.end[s], f"undecoded suffix {s:#x}")
        return decoded

    def dynamic(self, slot):
        if slot in self.extern:
            return self.extern[slot]
        to = self.slots.get(slot)
        need(to in self.end, f"bad slot {slot:#x}")
        return hex(to)

    def edges(self, s):
        for v, n, op, arg in self.code(s):
            if op not in ("call", "jmp"):
                continue
            slot = to = None
            if arg.startswith("0x"):
                to = int(arg, 16)
                if s <= to < self.end[s] or n == 2:
                    continue
            elif n == 6 and "[rip" in arg:
                slot = self.rel(v+n)
                to = self.slots.get(slot)
            yield v, op, arg, slot, to


def table_entries(elf, base, valid):
    values = []
    for delta, in struct.iter_unpack("<i", elf.bytes(base, 1028)):
        if base + delta not in valid:
            break
        values.append(base+delta)
    return values


def jump(elf, s, code, i, valid):
    v, _, _, reg = code[i]
    # The 69 formatter adapters load the method through a caller-supplied trait object.
    if len(code) == 6:
        need([(m, a) for _, _, m, a in code[:3]] == [
            ("mov", "rdi, qword ptr [rsi]"), ("mov", "rax, qword ptr [rsi + 8]"),
            ("mov", "rax, qword ptr [rax + 0x18]")], f"dynamic dispatch {s:#x}")
        need([x[2] for x in code[3:]] == ["lea", "mov", "jmp"] and reg == "rax" and
             code[3][3].startswith("rsi, [rip") and code[4][3].startswith("edx, "), "adapter operands")
        string = elf.rel(code[3][0]+code[3][1])
        size = int(code[4][3].split(", ")[1], 0)
        value = elf.bytes(string, size)
        need(0 < size <= 512 and all(32 <= c < 127 for c in value), "adapter literal")
        return "vtable+24", code[2][0], string, value.decode(), []
    k = next((j for j in range(i-1, i-4, -1) if code[j][2] == "add" and code[j][3].startswith(reg+", ")), None)
    need(k is not None, f"jump without base adjustment {v:#x}")
    b = code[k][3].split(", ")[1]
    need(code[k-1][2] == "movsxd" and code[k-1][3].startswith(f"{reg}, dword ptr [{b} + ") and
         code[k-1][3].endswith("*4]"), f"jump indexing {v:#x}")
    definition = next((x for x in reversed(code[:k-1]) if x[2] == "lea" and
                       x[3].startswith(b+", [rip")), None)
    need(definition is not None, f"no table base {v:#x}")
    base = elf.rel(definition[0]+definition[1])
    targets = table_entries(elf, base, valid)
    need(2 <= len(targets) <= 256, f"invalid relative table {s:#x}@{v:#x} base={base:#x} len={len(targets)}")
    return "relative-table", definition[0], base, b, targets


def reg_alias(reg):
    if reg in ("rax", "rbx", "rcx", "rdx"):
        return {reg, "e"+reg[1:], reg[1:], reg[1]+"l", reg[1]+"h"}
    if reg in ("rbp", "rsi", "rdi", "rsp"):
        return {reg, "e"+reg[1:], reg[1:], reg[1:]+"l"}
    return {reg, reg+"d", reg+"w", reg+"b"}


def loads(elf, s, code, pending, arms):
    """Reverse reaching definitions over decoded branches and locally consistent table arms."""
    preds = defaultdict(set)
    for v, n, op, arg in code:
        if op not in ("ret", "jmp", "ud2", "int3"):
            preds[v+n].add(v)
        if op.startswith("j") and arg.startswith("0x"):
            to = int(arg, 16)
            if s <= to < elf.end[s]:
                preds[to].add(v)
        for target in arms.get(v, ()):
            preds[target].add(v)
    insns = {}
    for ins in elf.detail.disasm(elf.body(s), s):
        _, writes = ins.regs_access()
        insns[ins.address] = (ins.mnemonic, ins.op_str, ins.size, {ins.reg_name(r) for r in writes})
    for site, reg in pending.items():
        need(site in arms or reg in GPR, "unmodelled volatile register")
        aliases = reg_alias(reg)
        todo, visited = [site], set()
        found = {}
        while todo:
            point = todo.pop()
            if point in visited:
                continue
            visited.add(point)
            for va in preds[point]:
                op, arg, n, written = insns[va]
                if not aliases & written and (op != "call" or reg in GPR):
                    todo.append(va)
                    continue
                if site in arms:
                    ok = op == "lea" and arg.startswith(reg+", [rip")
                else:
                    ok = op == "mov" and arg.startswith(reg+", qword ptr [rip")
                need(ok, f"register overwrite {site:#x} via {va:#x}")
                found[va] = elf.rel(va+n)
        need(s not in visited and len(set(found.values())) == 1, f"ambiguous register {site:#x}")
        yield site, reg, addresses(found), next(iter(found.values()))


def transfer_scan(elf, dex, expected):
    direct = defaultdict(list)
    rows, tables, categories = [], [], Counter()
    for s in sorted(dex):
        code = elf.code(s)
        offsets = {v: i for i, (v, *_) in enumerate(code)}
        arms, pending, bases = {}, {}, {}
        for v, op, arg, slot, target in elf.edges(s):
            if target in elf.end:
                direct[target].append((s, v, op, slot))
                continue
            if target is not None:
                need(elf.bytes(target, 2) == b"\xff\x25", f"unknown PLT {target:#x}")
                entry = elf.rel(target+6)
                rows.append((s, v, "plt", hex(target), hex(entry), elf.dynamic(entry)))
            elif slot is not None:
                rows.append((s, v, "rip-call", "-", hex(slot), elf.dynamic(slot)))
            elif op == "call":
                pending[v] = arg
            else:
                kind, origin, base, info, values = jump(elf, s, code, offsets[v], offsets.keys())
                if values:
                    arms[v] = values
                    pending[v] = info
                    bases[v] = (origin, base)
                else:
                    rows.append((s, v, kind, hex(origin), hex(base), info))
        if pending:
            for site, reg, defs, addr in loads(elf, s, code, pending, arms):
                if site not in arms:
                    rows.append((s, site, "register-call", defs, hex(addr), elf.dynamic(addr)))
                    continue
                origin, base = bases[site]
                need(hex(origin) in defs.split(",") and base == addr, f"base conflict {site:#x}")
                values = arms[site]
                tables.append((hex(s), hex(site), defs, reg, hex(base), len(values),
                               len(set(values)), sha(elf.bytes(base, 4*len(values))), addresses(values)))
                rows.append((s, site, "relative-table", defs, hex(base), str(len(values))))
    for s, v, kind, origin, addr, info in rows:
        categories[(kind, "-" if kind in ("relative-table", "vtable+24") else info)] += 1
    print("deferred", len(rows), sorted(categories.items()), "local tables", len(tables))
    need(categories == {
        ("relative-table", "-"): 348, ("vtable+24", "-"): 69,
        ("plt", "_Unwind_Resume"): 315, ("rip-call", "memcpy"): 104,
        ("rip-call", "bcmp"): 9, ("rip-call", "memcmp"): 2,
        ("register-call", "memcpy"): 47, ("register-call", "bcmp"): 2,
        ("register-call", "memcmp"): 4, ("register-call", "0x33f9800"): 3,
    }, "transfer classification")
    need(len({x[4] for x in tables}) == 330 and sum(x[5] for x in tables) == 21054, "table totals")
    need(sum("," in x[2] for x in tables) == 4, "loop base reloads")
    need(len(rows) == len({r[1] for r in rows}) == 903, "deferred total")
    need(set(expected) <= direct.keys(), "open direct edges")
    for to, wanted in expected.items():
        actual = {f"{s:#x}@{v:#x}" for s, v, *_ in direct[to]}
        need(actual == wanted, f"open direct sites {to:#x}")
    return {"transfers.tsv": table("caller site class definition pointer result",
                                    ((hex(s), hex(v), *rest) for s, v, *rest in sorted(rows))),
            "jump-tables.tsv": table("caller site definition base_register table entries unique_target_count sha256 destinations",
                                      tables)}, direct


def inputs(base):
    inv = read_tsv(base, "inventory.tsv")
    screen = read_tsv(base, "screen.tsv")
    dex = {s for s, x in inv.items() if x["registered"] == DEX}
    extra = {s for s, x in screen.items() if x["registered"] == "-" and x["prior_union"] == "outside"}
    targets = {s: set(x["dex_caller_at_site"].split(",")) for s, x in screen.items() if x["dex_caller_at_site"] != "-"}
    need((len(dex), len(extra), len(targets), len(extra & targets.keys())) == (579, 27, 42, 9), "screen grouping")
    return inv, screen, dex, extra, targets


# Direct-call census covers inter-FDE E8/E9 and FF15/FF25 with a local RELATIVE slot.
# The byte filter never promotes a hit before an instruction-boundary check.
def incoming(elf, targets):
    possible = defaultdict(dict)
    base, text = elf.image.text_bytes()
    starts = elf.image.starts
    for probe in re.finditer(rb"(?=\xe8|\xe9|\xff[\x15\x25])", text):
        i = probe.start()
        n = 6 if text[i] == 0xff else 5
        if i+n > len(text):
            continue
        dest = base+i+n+struct.unpack_from("<i", text, i+n-4)[0]
        target = elf.slots.get(dest) if n == 6 else dest
        if target not in targets:
            continue
        k = bisect.bisect_right(starts, base+i)
        if k and base+i+n <= elf.end[starts[k-1]] and starts[k-1] != target:
            possible[starts[k-1]][base+i] = (n, target)
    out = defaultdict(list)
    for parent, candidates in sorted(possible.items()):
        for site, op, arg, slot, target in elf.edges(parent):
            if site in candidates and candidates[site] == (6 if slot else 5, target):
                out[target].append((parent, site, op, slot))
    return out


F64 = {0x19ada30: 0x19e9950, 0x334d170: 0x3387290, 0x4b68980: 0x4b02750, 0x40d4800: 0x4029300}
PRICE = {
    # Main visitor, reference-oracle reader, map dispatch, alternate path, two leaf readers.
    0x18cee20: (0x1b258c0, 0x1bf2220, 0x2817d20, 0x1b8e500, 0x27c6b40),
    0x30f0ee0: (0x323a950, 0x31e31c0, 0x37727e0, 0x3257a80, 0x372d620),
    0x4c17d60: (0x4c0e870, 0x49899b0, 0x59c0d50, 0x49e5ac0, 0x5989cd0),
}
PRICE_SEQ = {0x186ce80: 0x18cee20, 0x48414c0: 0x4c17d60}
ADMISSION = {0x2753840, 0x5aed270, 0x5aed4a0}
MARKER = 0x33f9800
CONTEXT = set(PRICE_SEQ) | ADMISSION | {0x543c4f0, 0x54c9b80, MARKER}
SUPPORT = {s for chain in PRICE.values() for s in chain[1:]} | {0x448d1f0, 0x448d3b0}
VAULT_ARMS = {
    # Dispatch FDE, table, selector 52 arm, site, vault map, clearinghouse count
    0x2bef4a0: (0x28cd7a0, 0x5fc024, 0x28cfb5d, 0x28cfbcf, 0xa18, 0x7d0),
    0x54cb650: (0x538cd30, 0x92246c, 0x538f0ff, 0x538f171, 0xa18, 0x7d0),
    0x54cb960: (0x5397b50, 0x9226b4, 0x5399f1f, 0x5399f91, 0x1588, 0x1340),
}


def location(elf, ptr):
    if ptr not in elf.slots or ptr+8 in elf.slots or ptr+16 in elf.slots:
        return None
    length, line, col = struct.unpack("<QII", elf.bytes(ptr+8, 16))
    if 4 <= length <= 256 and 0 < line <= 50000 and 0 < col <= 5000:
        raw = elf.bytes(elf.slots[ptr], length)
        if raw.endswith(b".rs") and all(32 <= b < 127 for b in raw):
            path = raw.decode()
            for part in ("library/", "z_vendor/"):
                if part in path:
                    path = path[path.index(part):]
            return f"{path}:{line}:{col}"
    return None


def ref_sites(elf, start):
    for v, n, op, arg in elf.code(start):
        if op in ("lea", "movups", "movaps", "movdqa", "movdqu") and "[rip" in arg:
            yield v, elf.rel(v+n)


def sources(elf, start):
    return {site: name for site, ptr in ref_sites(elf, start) if (name := location(elf, ptr))}


class Witness:
    def __init__(self, elf, inbound):
        self.elf, self.inbound = elf, inbound
        self.rows = []

    def record(self, start, site, test, detail):
        self.rows.append((hex(start), hex(site), test, detail))

    def insn(self, s, site, expected):
        actual = next((f"{m} {a}" for v, n, m, a in self.elf.code(s) if v == site), None)
        need(actual == expected, f"{site:#x}: got {actual!r}, want {expected!r}")
        self.record(s, site, "instruction", actual)

    def rip(self, s, site, ptr):
        actual = next((self.elf.rel(v+n) for v, n, m, a in self.elf.code(s)
                       if v == site and "[rip" in a), None)
        need(actual == ptr, f"wrong RIP reference {s:#x}@{site:#x}")
        self.record(s, site, "rip", hex(ptr))

    def call(self, s, site, to, ptr=None):
        matches = [(slot, t) for v, op, arg, slot, t in self.elf.edges(s) if v == site and op == "call"]
        need(matches == [(ptr, to)], f"{s:#x}@{site:#x} wrong call target {to:#x}")
        self.record(s, site, "call", (hex(ptr)+"->" if ptr else "")+hex(to))

    def imported(self, s, site, ptr, symbol):
        self.rip(s, site, ptr)
        need(self.elf.extern.get(ptr) == symbol, f"wrong import {ptr:#x}")
        self.record(s, site, "import", symbol)

    def parents(self, child, expected):
        actual = {s for s, *_ in self.inbound[child]}
        need(actual == expected, f"{child:#x} parents {addresses(actual)} != {addresses(expected)}")

    def label(self, s, value, *, descriptor=False, site=None):
        raw = value.encode()
        for v, ptr in ref_sites(self.elf, s):
            if site is not None and v != site:
                continue
            if descriptor:
                if ptr not in self.elf.slots or self.elf.bytes(ptr+8, 8) != struct.pack("<Q", len(raw)):
                    continue
                text = self.elf.slots[ptr]
            else:
                text = ptr
            if self.elf.bytes(text, len(raw)) == raw:
                kind = "string-slice" if descriptor else "literal-prefix"
                self.record(s, v, kind, f"{ptr:#x}->{text:#x} {len(raw)} {value}")
                return
        raise ValueError(f"missing {value} in {s:#x}")

    def path(self, s, expected):
        for site, value in sources(self.elf, s).items():
            if expected in value:
                self.record(s, site, "Location", value)
                return
        raise ValueError(f"missing Location {expected!r} in {s:#x}")


def median(w):
    for s in sorted(MEDIAN | PRICE_SEQ.keys()):
        w.label(s, "struct MedianStreamTracker with 3 elements", descriptor=True)
    for child, reader in PRICE_SEQ.items():
        w.parents(child, {reader})
    for child, reader in F64.items():
        w.parents(child, {reader})
        w.label(reader, "risk_free_rate")
        w.label(reader, "struct ValidatorL1StreamTracker with 1 element", descriptor=True)
    for child, (oracle, dispatch, via, pair, keyed) in PRICE.items():
        w.parents(child, {pair, keyed})
        w.parents(pair, {via})
        w.parents(via, {dispatch})
        w.parents(keyed, {dispatch})
        w.parents(dispatch, {oracle})
        w.label(keyed, "ReferenceOracleKey")
        w.label(oracle, "ktm")
        w.label(oracle, "struct ReferenceOracle with 4 elements", descriptor=True)


def approval(w):
    s = 0x448cd50
    w.parents(s, {0x2c4d2f0, 0x55b8420, 0x55b93f0})
    for parent, v in ((0x2c4d2f0, 0x2c4d884), (0x55b8420, 0x55b89b4), (0x55b93f0, 0x55b9984)):
        w.call(parent, v-0x62, 0x448d1f0, 0x64e7c88)
        w.call(parent, v-0x31, 0x448d3b0, 0x64e7c90)
        w.call(parent, v, s, 0x64e7c98)
    for peer in (0x448d1f0, 0x448d3b0):
        w.insn(peer, peer+0x1b, "cmp rax, qword ptr [rsi + 0x378]")
        w.insn(peer, peer+0x34, "mov r12, qword ptr [rsi + 0x408]")
    w.insn(0x2bc1e40, 0x2bc21d8, "lea r8, [r14 + 0x90]")
    w.label(0x2bc1e40, "ss", site=0x2bc21df)
    w.insn(0x2bc1e40, 0x2bc21f0, "mov ecx, 2")
    w.insn(s, 0x448cd66, "cmp rax, qword ptr [rsi + 0x378]")
    w.insn(s, 0x448cd7c, "mov r15, qword ptr [rsi + 0x408]")
    w.insn(s, 0x448cd8c, "mov word ptr [rbx], 0x19e")
    w.insn(s, 0x448cd9d, "test cl, cl")
    w.insn(s, 0x448ce19, "mov edx, 0x14")
    w.imported(s, 0x448cdd4, 0x64dfb50, "memcmp")
    w.insn(s, 0x448ce21, "call r13")
    w.imported(s, 0x448cef1, 0x64dfb50, "memcmp")
    w.call(s, 0x448cf54, 0x455ada0)
    w.call(s, 0x448cf71, 0x455ada0)
    w.insn(s, 0x448cfbc, "mov byte ptr [rbp], 2")
    w.insn(s, 0x448cfcb, "cmp qword ptr [rsi + 0x420], 0x2710")
    w.insn(s, 0x448cfec, "movabs rcx, 0x737265737520796e")
    w.insn(s, 0x448cff6, "mov qword ptr [rax + 6], rcx")
    w.insn(s, 0x448cffa, "movabs rcx, 0x796e616d206f6f74")
    w.insn(s, 0x448d004, "mov qword ptr [rax], rcx")
    need(w.elf.bytes(0x448cffc, 8) + w.elf.bytes(0x448cff0, 6) == b"too many users", "message")
    w.insn(s, 0x448d007, "mov word ptr [rbx], 0xf0")
    w.call(s, 0x448d045, 0x3cd1190)
    w.call(s, 0x448d04d, 0x3f16e60)
    w.insn(s, 0x448d052, "cmp byte ptr [rax], 2")
    w.insn(s, 0x448d057, "mov word ptr [rax], 0")
    w.insn(s, 0x448d05c, "mov word ptr [rbx], 0x1a2")


def trackers(w):
    s = 0x4469de0
    w.parents(0x44d9510, {s})
    w.insn(s, 0x446a6dc, "lea rdi, [rsp + 0x140]")
    w.call(s, 0x446a6e4, 0x44d9510, 0x64eaaa8)
    w.insn(s, 0x446a70e, "lea rdi, [rsp + 0x7e0]")
    w.insn(s, 0x446a716, "lea rsi, [rsp + 0x140]")
    w.insn(s, 0x446a71e, "mov edx, 0x170")
    w.imported(s, 0x446a723, 0x64df508, "memcpy")
    w.insn(s, 0x446a7ac, "lea rdx, [rsp + 0x7c8]")
    w.call(s, 0x446a7b7, 0x38b4bf0)
    w.insn(0x38b4bf0, 0x38b4c01, "mov rax, rdx")
    w.imported(0x38b4bf0, 0x38b4c0f, 0x64df508, "memcpy")
    w.insn(0x38b4bf0, 0x38b4c16, "mov edx, 0x200")
    w.insn(0x38b4bf0, 0x38b4c1b, "mov rsi, rax")
    w.insn(0x38b4bf0, 0x38b4c1e, "call r12")
    w.insn(0x44d9510, 0x44d96d6, "movabs rdx, 0x165a0bc00")
    w.insn(0x44d9510, 0x44d96e0, "mov qword ptr [rbx + 0x148], rdx")
    w.insn(0x44d9510, 0x44d96ff, "mov byte ptr [rbx + 0x168], 0")
    for s, funding, twap in ((0x2895bb0, 0x276ac10, 0x2d296a0), (0x4201050, 0x44d98d0, 0x38c8100),
                             (0x535f0d0, 0x5b00190, 0x5a0c6a0)):
        w.insn(s, s+0xe9, "lea rsi, [r15 + 0x18]")
        w.insn(s, s+0x120, "movabs rdx, 0x72656b636172745f")
        w.insn(s, s+0x12a, "mov qword ptr [rcx + rax + 7], rdx")
        w.insn(s, s+0x12f, "movabs rdx, 0x5f676e69646e7566")
        w.insn(s, s+0x139, "mov qword ptr [rcx + rax], rdx")
        need(w.elf.bytes(s+0x131, 7) + w.elf.bytes(s+0x122, 8) == b"funding_tracker", "funding key")
        w.call(s, s+0x14b, funding)
        w.label(funding, "perp_to_funding_multiplier")
        w.label(funding, "perp_to_funding_interest_rate")
        w.label(funding, "perp_to_funding_clamp")
        w.insn(s, s+0x15a, "lea rsi, [r15 + 0x188]")
        w.insn(s, s+0x194, "movabs rcx, 0x6172745f70617774")
        w.insn(s, s+0x19e, "mov qword ptr [rdx + rax], rcx")
        w.insn(s, s+0x1a2, "mov dword ptr [rdx + rax + 8], 0x72656b63")
        need(w.elf.bytes(s+0x196, 8) + w.elf.bytes(s+0x1a6, 4) == b"twap_tracker", "twap key")
        w.call(s, s+0x1b8, twap)
        w.label(twap, "user_to_id_to_wa")
    w.parents(0x5a1e320, {0x5aed910, 0x5aedc50})
    for s in (0x5aed910, 0x5aedc50):
        w.insn(s, s+0xc1, "shl rbp, 9")
        w.insn(s, s+0x109, "add rbp, 0x188")
        w.insn(s, s+0x1a8, "mov rsi, rbp")
        w.call(s, s+0x1ab, 0x5a1e320)
    s = 0x5a1e320
    w.insn(s, 0x5a1e331, "mov r13, rsi")
    w.insn(s, 0x5a1e4c7, "lea rdi, [r13 + 0x18]")
    w.call(s, 0x5a1e4d3, 0x57f4ac0)
    w.insn(s, 0x5a1e52c, "lea rdi, [r13 + 0x38]")
    w.call(s, 0x5a1e614, 0x57f4ac0)
    w.insn(s, 0x5a1eda9, "mov rdi, r13")
    w.call(s, 0x5a1edac, 0x5a10870)
    w.call(0x5a10870, 0x5a10a96, 0x4ecb990)
    w.call(0x5a10870, 0x5a10ad0, 0x4dd1790)


def bool_consumer(w):
    elf = w.elf
    f = 0x543c4f0
    w.parents(f, set())
    for s, literal, text in ((f, 0x928c00, "ParseBoolError"), (0x53d57f0, 0x7c83b1, "struct PerpDex")):
        code = elf.code(s)
        kind, _, addr, info, _ = jump(elf, s, code, len(code)-1, set())
        need((kind, addr, info) == ("vtable+24", literal, text), "formatter target")
        w.label(s, text, site=s+11)
        w.insn(s, s+18, "mov edx, 0xe")
    table_va = 0x64aae20
    need({k for k, v in elf.slots.items() if v == f} == {table_va+24}, "formatter slot")
    need(elf.bytes(table_va, 24) == struct.pack("<QQQ", 0, 0, 1), "debug table header")
    # Include only full RIP-relative LEA instructions beginning at a decoded boundary.
    base, blob = elf.image.text_bytes()
    uses = []
    for hit in re.finditer(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])", blob):
        i = hit.start()
        to = base+i+7+struct.unpack_from("<i", blob, i+3)[0]
        if to not in (table_va, f):
            continue
        start, _ = elf.image.fde(base+i)
        if (base+i, to) in ref_sites(elf, start):
            uses.append((start, base+i, to))
    s = 0x5654bf0
    need(uses == [(s, 0x56557ee, table_va)], "CLI formatting references")
    w.label(s, "disable-delegations", site=0x56557cb)
    w.insn(s, 0x56557d2, "mov edx, 0x13")
    w.call(s, 0x56557da, 0x4e4ca30)
    w.rip(s, 0x56557e7, 0x64ab4d8)
    need(location(elf, 0x64ab4d8) == "node/src/hl_node.rs:139:9", "CLI location")
    w.record(s, 0x56557e7, "Location", location(elf, 0x64ab4d8))
    w.rip(s, 0x56557ee, table_va)
    w.insn(s, 0x56557fa, "cmp rsi, 5")
    w.insn(s, 0x5655800, "cmp rsi, 4")
    w.insn(s, 0x5655804, "jne 0x5655aa4")
    w.insn(s, 0x5655811, "cmp dword ptr [rax], 0x65757274")
    w.insn(s, 0x5655826, "mov esi, 0x736c6166")
    w.insn(s, 0x5655831, "xor eax, 0x65")
    w.insn(s, 0x5655836, "jne 0x5655aa4")
    w.label(s, "called `Result::unwrap()` on an `Err` value", site=0x5655aa4)
    w.insn(s, 0x5655aab, "mov esi, 0x2b")
    w.call(s, 0x5655ab0, 0x1680c30, 0x64df6a0)


def vaults(w):
    # Name the map independently using both Locus serializers, then its element.
    for owner, site, offset in ((0x5480950, 0x5480cc3, 0xa18), (0x5481900, 0x5481c73, 0x1588)):
        w.insn(owner, site, f"lea rdx, [r15 + {offset:#x}]")
        w.call(owner, site+13, 0x5673e00)
    w.label(0x5673e00, "vlt", site=0x5673e1e)
    w.insn(0x5673e00, 0x5673e25, "mov edx, 3")
    w.call(0x5673e00, 0x5673f16, 0x52d78b0)
    w.call(0x52d78b0, 0x52d7c6a, 0x4d7ee30)
    w.label(0x4d7ee30, "vault_user", site=0x4d7ef8a)
    w.insn(0x4d7ee30, 0x4d7ef91, "mov edx, 0xa")
    w.insn(0x4d7ee30, 0x4d7efa8, "lea rsi, [r15 + 0x8c]")
    w.insn(0x4d7ee30, 0x4d7f0c9, "movzx r8d, byte ptr [r15 + 0xb6]")
    w.label(0x4d7ee30, "always_close_on_withdraw", site=0x4d7f0d1)
    w.insn(0x4d7ee30, 0x4d7f0db, "mov ecx, 0x18")
    for s, (dispatcher, base, arm, site, field, count) in VAULT_ARMS.items():
        w.parents(s, {dispatcher})
        w.insn(dispatcher, dispatcher+0x1d, "sub rax, 0x14")
        w.rip(dispatcher, dispatcher+0x2f, base)
        w.insn(dispatcher, dispatcher+0x36, "movsxd rcx, dword ptr [rax + rcx*4]")
        w.insn(dispatcher, dispatcher+0x3a, "add rcx, rax")
        w.insn(dispatcher, dispatcher+0x3d, "jmp rcx")
        disp, = struct.unpack("<i", w.elf.bytes(base+4*(52-20), 4))
        code = w.elf.code(dispatcher)
        need(base+disp == arm and any(v == arm for v, *_ in code) and
             all(not op.startswith(("j", "ret", "call")) for v, n, op, a in code if arm <= v < site),
             "vault selector arm")
        w.record(dispatcher, arm, "selector-52", f"{base:#x}[32] -> {arm:#x}")
        w.call(dispatcher, site, s)
        w.insn(dispatcher, site+5, "cmp word ptr [rsp + 0x20], 0x1a2")
        w.insn(s, s+0x17, "lea rbp, [rdx + 0x50]")
        w.insn(s, s+0x1b, f"mov rbx, qword ptr [rsi + {field:#x}]")
        w.imported(s, s+0x5a, 0x64dfb50, "memcmp")
        w.insn(s, s+0xa9, "mov edx, 0x14")
        w.insn(s, s+0xb1, "call rbx")
        w.insn(s, s+0xc0, "add r13, 0xb8")
        w.insn(s, s+0x167, "imul rcx, rdx, 0xd0")
        w.insn(s, s+0x16e, "lea r13, [rax + rcx]")
        w.insn(s, s+0x172, "add r13, 0x18")
        w.insn(s, s+0x1cf, f"cmp qword ptr [r12 + {count:#x}], 0")
        w.insn(s, s+0x1de, f"mov rbx, qword ptr [r12 + {count-8:#x}]")
        w.insn(s, s+0x20b, "mov qword ptr [rsp + 0x30], rbx")
        w.insn(s, s+0x222, "lea rcx, [rsp + 0x30]")
        w.insn(s, s+0x22a, "mov rsi, r13")
        w.call(s, s+0x22d, 0x44ad030, 0x64e7998)
        w.insn(s, s+0x254, "mov word ptr [r14], 7")
        w.path(s, "l1/src/dex_registry/clearinghouses.rs:11:29")
    w.insn(0x44ad030, 0x44ad041, "mov rbp, rsi")
    w.insn(0x44ad030, 0x44ad0b9, "movdqu xmm1, xmmword ptr [rbp + 0x8c]")
    w.insn(0x44ad030, 0x44ad555, "mov byte ptr [rbp + 0xb6], r8b")
    w.insn(0x44ad030, 0x44ad8e1, "mov byte ptr [rbp + 0xb7], bl")


def freeze(w):
    for s, offset, parent, site in ((0x2bee670, 0x10e8, 0x28cd7a0, 0x28cf299),
                                    (0x54c9a90, 0x10e8, 0x538cd30, 0x538e830),
                                    (0x54c9b80, 0x1c58, 0x5397b50, 0x5399650)):
        w.parents(s, {parent})
        w.call(parent, site, s)
        w.insn(s, s+0xd, f"cmp dword ptr [rsi + {offset:#x}], 1")
        w.insn(s, s+0x16, f"mov rcx, qword ptr [rsi + {offset+8:#x}]")
        w.insn(s, s+0x22, "mov rcx, qword ptr [rsi + 0x28]")
        w.insn(s, s+0x37, "add rcx, 0xc350")
        w.insn(s, s+0x62, f"mov qword ptr [rsi + {offset:#x}], 1")
        w.insn(s, s+0x6d, f"mov qword ptr [rsi + {offset+8:#x}], rdx")
    for s, site, offset in ((0x55fc350, 0x55fc683, 0x1c58), (0x55fcdf0, 0x55fd123, 0x10e8)):
        w.insn(s, site, f"lea rcx, [rbx + {offset:#x}]")
        w.label(s, "scheduled_freeze_height", site=site+7)
        w.insn(s, site+17, "mov edx, 0x17")
        w.call(s, site+22, 0x509b5b0)
    s = 0x5a6db30
    w.insn(s, 0x5a6dbc9, "cmp dword ptr [rax + 0x10e8], 1")
    w.insn(s, 0x5a6dbd2, "cmp qword ptr [rax + 0x10f0], rdx")
    w.insn(s, 0x5a6dbd9, "jb 0x5a6dd01")
    w.label(s, "assertion failed: freeze_height >= self.locus.context.height()", site=0x5a6dd01)
    w.insn(s, 0x5a6dd0f, "mov esi, 0x3e")
    w.rip(s, 0x5a6dd08, 0x64aa278)
    w.path(s, "l1/src/exchange/exchange.rs:607:17")


def oracle(w):
    s = 0x42096d0
    w.parents(s, {0x38b3f90, 0x28cd7a0, 0x538cd30, 0x5397b50})
    w.insn(0x38b3f90, 0x38b40ac, "imul rbp, rcx, 0x510")
    w.insn(0x38b3f90, 0x38b41b2, "lea rbp, [rbx + 0x200]")
    w.insn(0x38b3f90, 0x38b428a, "add rbp, 0x1a0")
    w.insn(0x38b3f90, 0x38b429e, "mov rdi, rbp")
    w.call(0x38b3f90, 0x38b42a1, s, 0x64e6bc8)
    for dispatcher, site in ((0x28cd7a0, 0x28d6c42), (0x538cd30, 0x5395cdc), (0x5397b50, 0x53a0afc)):
        w.insn(dispatcher, site-0x32, "add rdi, 0x1a0")
        w.call(dispatcher, site, s, 0x64e6bc8)
    # Exact field names and lengths in the three nested serializers.
    for owner, key_site, name, len_site, field_site, offset, call_site, writer in (
        (0x4482170, 0x448228c, "oracle", 0x4482296, 0x44822aa, 0x148, 0x44822e2, 0x38b8ba0),
        (0x38b8ba0, 0x38b8c84, "ror", 0x38b8c8e, 0x38b8ca2, 0x18, 0x38b8cd7, 0x3670400),
        (0x3670400, 0x36704b6, "roc", 0x36704c2, 0x36704d7, 0x40, 0x367050c, 0x4207c20),
        (0x4207c20, 0x4207c75, "d", 0x4207c81, 0x4207c96, 0x20, 0x4207ccb, 0x4207750),
    ):
        w.label(owner, name, site=key_site)
        w.insn(owner, len_site, f"mov edx, {len(name)}")
        w.insn(owner, field_site, f"lea rdi, [rbx + {offset:#x}]")
        w.call(owner, call_site, writer)
    w.label(0x4207c20, "kto", site=0x4207cde)
    w.insn(0x4207c20, 0x4207cea, "mov edx, 3")
    w.insn(0x4207c20, 0x4207cef, "mov rcx, rbx")
    w.insn(s, 0x42096e1, "mov rbx, rdi")
    w.insn(s, 0x4209737, "mov qword ptr [rbx + 0x20], rcx")
    w.insn(s, 0x420973b, "movsd qword ptr [rbx + 0x28], xmm0")
    w.insn(s, 0x4209740, "mov byte ptr [rbx + 0x30], al")
    w.insn(s, 0x4209743, "mov byte ptr [rbx + 0x31], r9b")
    w.insn(s, 0x4209747, "mov byte ptr [rbx + 0x32], r8b")
    # Price update passes Oracle + 0x18, then the price computation reads this same config.
    s = 0x2d193f0
    w.insn(s, 0x2d19401, "mov r14, rdi")
    w.insn(s, 0x2d19583, "lea rax, [r14 + 0x18]")
    w.insn(s, 0x2d19587, "mov qword ptr [rsp + 0x1e8], rax")
    w.insn(s, 0x2d19850, "mov rax, qword ptr [rsp + 0x1e8]")
    w.insn(s, 0x2d19858, "mov qword ptr [rsp + 0xc0], rax")
    w.insn(s, 0x2d198a4, "lea rdi, [rsp + 0xb0]")
    w.call(s, 0x2d198ac, 0x38b97a0, 0x64e8088)
    s = 0x38b97a0
    w.insn(s, 0x38b97c0, "mov rbp, qword ptr [rdi + 0x10]")
    w.insn(s, 0x38b97fb, "lea rdi, [rbp + 0x40]")
    w.call(s, 0x38b9808, 0x3cc68e0)
    w.insn(s, 0x38b97ff, "lea r14, [rbp + 0x60]")
    w.insn(s, 0x38b9831, "lea rdx, [rbp + 0x68]")
    w.insn(s, 0x38b9820, "mov edi, dword ptr [rbp + 0x70]")
    w.insn(s, 0x38b984e, "movzx esi, byte ptr [rbp + 0x71]")
    w.insn(s, 0x38b985b, "movzx edx, byte ptr [rbp + 0x72]")


def admission(w):
    for s, mode, parents in (
        (0x2753840, 0xb99, {0x22e56a0, 0x28946b0, 0x2d3a160}),
        (0x5aed270, 0xb99, {0x517a670, 0x57c9f60, 0x5a21510}),
        (0x5aed4a0, 0x1709, {0x517b760, 0x57caf30, 0x5a21ed0}),
    ):
        w.parents(s, parents)
        w.insn(s, s+0x11, "test r8, r8")
        w.insn(s, s+0x17, "or al, r9b")
        w.insn(s, s+0x1f, "mov rax, qword ptr [rsi + 0x4c8]")
        w.insn(s, s+0x90, "mov word ptr [rbx], 0x62")
        w.insn(s, s+0x9a, "mov word ptr [rbx], 0x75")
        w.insn(s, s+0xa6, "cmp rax, qword ptr [rsi + 0x378]")
        w.insn(s, s+0xcb, f"movzx eax, byte ptr [rax + {mode:#x}]")
        w.call(s, s+0xfa, 0x4488820, 0x64e5a90)
        w.insn(s, s+0x10f, "mov rax, qword ptr [r15 + 0x120]")
        w.insn(s, s+0x116, "cmp rax, qword ptr [r15 + 0x498]")
        w.insn(s, s+0x11f, "mov rax, qword ptr [r15 + 0x110]")
        w.imported(s, s+0x13b, 0x64dfb50, "memcmp")
        w.insn(s, s+0x179, "mov edx, 0x14")
        w.insn(s, s+0x181, "call r13")
        w.insn(s, s+0x1d6, "cmp r12, 0x270f")
        w.insn(s, s+0x21c, "mov word ptr [rbx], 0x177")
    s = 0x4482170
    w.label(s, "user_states", site=0x4482226)
    w.insn(s, 0x4482244, "lea rdi, [rbx + 0x60]")
    w.call(s, 0x4482279, 0x446b620)
    w.label(0x446b620, "users_with_positions", site=0x446b69b)
    w.insn(0x446b620, 0x446b6a5, "mov edx, 0x14")
    w.insn(0x446b620, 0x446b6b9, "lea rsi, [rbx + 0xb0]")
    w.insn(s, 0x4482425, "lea rcx, [rbx + 0x4c8]")
    w.label(s, "halted_assets", site=0x448242c)
    w.insn(s, 0x4482436, "mov edx, 0xd")
    w.insn(s, 0x4482557, "lea rsi, [rbx + 0x378]")
    w.call(s, 0x4482561, 0x44f3d00)
    w.label(0x44f3d00, "moh", site=0x44f3d14)
    w.insn(0x44f3d00, 0x44f3d1b, "mov edx, 3")
    w.label(0x2bc1e40, "limits", site=0x2bc20ca)
    w.insn(0x2bc1e40, 0x2bc20e8, "lea rsi, [r14 + 0xf8]")
    w.call(0x2bc1e40, 0x2bc20f7, 0x2bc0db0)
    w.insn(0x2bc0db0, 0x2bc0f7d, "mov r8, qword ptr [r15 + 0x28]")
    w.label(0x2bc0db0, "max_n_users_with_positions", site=0x2bc0f81)
    w.insn(0x2bc0db0, 0x2bc0f8d, "mov ecx, 0x1a")


def specializations(w):
    for name in ("limits", "schema", "hip3_backstop_liquidator_state"):
        w.label(0x1e14ba0, name)
    for name in ("token full name must be between 1 and 50", "deployer trading fee share",
                 "cannot use name of existing perp asset", "szDecimals too large", "weiDecimals must be at least"):
        w.label(0x3c48b40, name)
    w.parents(0x3c48b40, {0x2c54de0, 0x55c7640, 0x55c78a0})
    w.label(0x2c4efa0, "p must be at least half of the current", site=0x2c4f576)
    w.label(0x469be20, "empty tiers")
    w.label(0x469be20, "lower bound should increase")
    w.parents(0x3ce9710, {0x469e2e0})
    w.call(0x469e2e0, 0x469e7a4, 0x3ce9710)
    w.call(0x3ce9710, 0x3ce976c, 0x454e780)
    w.insn(0x2c46270, 0x2c46dc4, "xor r8d, r8d")
    w.call(0x2c46270, 0x2c46dc7, 0x38b3f90, 0x64e7c38)
    w.insn(0x38b3f90, 0x38b3fa4, "mov dword ptr [rsp + 0x1c], r8d")
    w.insn(0x38b3f90, 0x38b4235, "cmp byte ptr [rsp + 0x1c], 0")
    w.insn(0x38b3f90, 0x38b423a, "je 0x38b42a7")
    w.insn(MARKER, 0x33f9801, "movzx r8d, dl")
    w.insn(MARKER, 0x33f9805, "lea eax, [r8 - 0xc0]")
    w.insn(MARKER, 0x33f980c, "cmp eax, 0x20")
    w.insn(MARKER, 0x33f9818, "movsxd rax, dword ptr [r8 + rax*4]")
    w.insn(MARKER, 0x33f981f, "jmp rax")
    for s in (0x1bbe3f0, 0x30b6530, 0x489a2f0):
        w.path(s, "rmp-serde/src/decode.rs")


# Only these groups with matching call/Location anchors may receive a role.
# Role names are review inferences. 'unknown' preserves unresolved operation boundaries.
def review_groups():
    yield F64, "foundation", "exchange", "shared", "MedianStreamTracker read for validator risk_free_rate", ()
    yield PRICE, "foundation", "risk", "shared", "MedianStreamTracker read for ReferenceOracle.ktm", ()
    yield PRICE_SEQ, "foundation", "risk", "shared", "Nested sequence visitor under the price reader", ()
    yield FREEZE | {0x54c9b80}, "exchange", "global action", "field", "Schedule Exchange.scheduled_freeze_height", ()
    yield VAULT, "vaults", "exchange", "field", "Keyed Locus.vlt lookup then Vault::modify", (0x44ad030,)
    yield ADMISSION, "orderbook", "order admission", "field", "Size, halt, cross check and user cap", (0x4488820,)
    yield [0x448cd50], DEX, "HIP-3 dispatch", "field", "Approval toggle at moh.ss, 20-byte keys", (0x455ada0, 0x3cd1190, 0x3f16e60)
    yield [0x44d9510], "risk", DEX, "field", "FundingTracker constructor at PerpDex+0x18", (0x3f11000,)
    yield [0x543c4f0], "rust-core", "node-runtime", "compiler", "ParseBoolError Debug for disable-delegations", ()
    yield [MARKER], "vendored-crates", "foundation", "dependency", "MessagePack numeric marker dispatch", (0x43f3f90, 0x43fed40)
    yield [0x42096d0], "risk", "exchange and optional registration", "field", "Update oracle.ror.roc defaults and configuration", (0x3cdf1a0, 0x3ce49a0)
    yield [0x5a1e320], "orderbook", DEX, "field", "TWAP admission and start for PerpDex+0x188", (0x57f4ac0, 0x5a10870)
    yield [0x1e14ba0], DEX, "JSON reader", "field", "MainOrHip3 schema, limits and backstop", (0x1f69af0,)
    yield [0x3c48b40], DEX, "spot deployment", "shared", "Token deployment checks including fee share and names", (0x421a8b0, 0x421b150)
    yield [0x2315540], "rust-core", "orderbook", "dependency", "Shared collection drop with hashbrown raw storage", ("hashbrown-", 0x2480ed0)
    yield [0x231eb90], "unknown", "parallel collection", "open", "Reduction with core accumulation and workers", ("traits/accum.rs", 0x2304910)
    yield [0x2346690], "unknown", "TWAP user collection", "open", "Chain collector leading to the user iterator", (0x229cf20, 0x229e160)
    yield [0x2375e90], "unknown", "info-api", "open", "Category collection under 0x2cf9fd0", (0x22b45c0, 0x231e050)
    yield [0x237eb90], "unknown", "info-api", "open", "Category collection under 0x2cfa1e0", (0x22b5990, 0x231e050)
    yield [0x23fd480], "orderbook", "PDI sweep", "shared", "Enumerate order sweep tree rows", ("adapters/enumerate.rs", 0x59630a0)
    yield [0x591a800, 0x591ad20], "orderbook", "PDI sweep", "shared", "Enumerate sweep users in upper layouts", ("adapters/enumerate.rs", 0x5b6d440)
    yield [0x2419810, 0x593a7a0, 0x593b2f0], "exchange", "perpetual fills", "shared", "Shared perpetual fill application with house lookups", (0x44896f0, 0x448a370, 0x4487910, "clearinghouses.rs")
    yield [0x241a3c0, 0x593be40, 0x593cad0], "exchange", "spot fills", "shared", "Companion fill application calling spot account operations", (0x3c0f670, 0x3c0e500, 0x3c10000)
    yield [0x29467e0], "action-dispatch", "signed action", "caller", "HIP-3 action adapter feeding the deploy dispatcher", (0x2c47660, 0x2a8a770)
    yield [0x2a88650], "assets", "exchange", "shared", "Notional and wei calculations with house lookup", ("qtys/impl_ntl.rs", "qtys/impl_wei.rs", "clearinghouses.rs")
    yield [0x2bee760], "exchange", "global action", "shared", "House and perp book mutation feeding the fill path", ("books.rs", "perp_dex.rs", 0x2419810)
    yield [0x2beecd0, 0x54ca6b0, 0x54cae80], "unknown", "global action", "open", "Common aggregate dispatch from three global handlers", (0x36879a0, 0x3d5e200)
    yield [0x2bef7b0], "action-dispatch", "validator L1 vote", "caller", "Handler calls validator vote tracker", (0x3691520, 0x2913750)
    yield [0x2befe20], "unknown", "two dispatch callers", "open", "Shared path below 0x285e110 and 0x2c1df30", (0x35bd700, 0x43099f0)
    yield [0x2bf00f0], "exchange", "global action", "caller", "Global exchange handler with explicit impl_global Location", ("exchange/impl_global.rs", 0x2c9de10)
    yield [0x2c343b0, 0x55788e0, 0x557ac40], "action-dispatch", "exchange", "shared", "Submission under three exchange abstraction paths", ("clearinghouses.rs", 0x446b2f0)
    yield [0x2c440c0, 0x55a5f10, 0x55a6750], "risk", "HIP-3 dispatch", "shared", "Pair check with risk margin table search", (0x4556c50, 0x446af70, 0x421a8b0)
    yield [0x2c46270, 0x55aa140, 0x55ab210], "exchange", "HIP-3 dispatch", "caller", "Register asset across reserve, creation and slot steps", (0x45294a0, 0x4469de0, 0x38b3f90, 0x38b4550)
    yield [0x2c47660], "exchange", "action-dispatch", "caller", "HIP-3 dispatcher including asset and margin handlers", ("asset/pdi.rs", 0x2c46270, 0x2c440c0)
    yield [0x2c4efa0], "action-dispatch", "exchange", "caller", "Set open interest caps conversion", (0x446af70, 0x4485840)
    yield [0x2c59480], "unknown", "register and stake callers", "open", "Shared notional threshold helper", ("qtys/impl_ntl.rs", 0x4524e40)
    yield [0x2d193f0], "risk", "price update", "field", "Oracle update hands reference record to price computation", (0x38b97a0, "perp_meta.rs")
    yield [0x2d1c6e0, 0x3f81d30], "vendored-crates", DEX, "dependency", "JSON sequence and map readers", ("serde_json/src/de.rs", "serde_json/src/read.rs")
    yield [0x2d32de0], "orderbook", "exchange", "shared", "TWAP take and terminal event", (0x2d2c6e0, 0x2a81a70, 0x2a81140)
    yield [0x2d35520, 0x2d357d0], "assets", "order valuation", "shared", "Order-value lookup for two containers", (0x24c55a0,)
    yield [0x2d35a80], "orderbook", DEX, "shared", "TWAP tracker application in lower layout", (0x2d357d0, 0x2a81140, "l1_map/entry.rs")
    yield [0x2f14cd0], "rust-alloc", "dispatch", "dependency", "B-tree map specialization", ("btree/map.rs", 0x2eeda60)
    yield [0x3be5790], "unknown", "gas price callers", "open", "Shared gas price decision under several actions", (0x14c2c50, 0x162a290)
    yield [0x3c41b70], "risk", "clearinghouse creation", "shared", "Margin table seed using clone helper", (0x38b4cb0, 0x39077c0)
    yield [0x3c42880], "risk", "global and HIP-3 handlers", "shared", "Custom margin insert after table search", (0x4556c50, 0x387e910, "l1_map/entry.rs")
    yield [0x3ce9710], "foundation", DEX, "shared", "Retain nonempty sub-deployer sets, ring and tree", (0x454e780, 0x35c0f20)
    yield [0x3d517e0], "vendored-crates", "foundation", "dependency", "Shared encoder with multiple reserve branches", (0x43bd910, 0x43bd550)
    yield [0x4152580, 0x417c0b0, 0x5297a60], "vendored-crates", DEX, "dependency", "MessagePack encoder specializations", ("rmp-serde/src/encode.rs",)
    yield [0x446c200], "risk", "exchange", "caller", "Clearinghouse auto-deleveraging and prices", ("clearinghouse/clearinghouse.rs", "oracle/oracle.rs", "perp_meta.rs")
    yield [0x4477d00], "assets", "margin handler", "shared", "Perp metadata operation on a table user", ("perp_meta.rs", 0x38b5600)
    yield [0x46557e0], "vendored-crates", DEX, "dependency", "JSON map entry writer for backstop deposits", ("serde_json/src/ser.rs", 0x4713ba0)
    yield [0x469be20], "risk", "global and HIP-3 handlers", "shared", "Validate raw margin tiers before insert", (0x3cdd240, "qtys/impl_ntl.rs")


def review(elf, inv, extra, targets, inbound, witness):
    selected = extra | targets.keys() | CHECKS | CONTEXT
    decisions = {}
    for members, owner, consumer, support, role, evidence in review_groups():
        for s in members:
            need(s in selected and s not in decisions, f"invalid decision {s:#x}")
            need(support in {"field", "shared", "caller", "dependency", "compiler", "open"}, "decision class")
            need((owner == "unknown") == (support == "open"), "unresolved attribution")
            decisions[s] = owner, consumer, support, role, evidence
    need(set(decisions) == selected, f"missing decisions {addresses(selected - decisions.keys())}")
    rows, edges, locations = [], [], []
    for s in sorted(selected):
        owner, consumer, support, role, evidence = decisions[s]
        data = elf.body(s)
        sites = defaultdict(list)
        for site, op, arg, slot, dest in elf.edges(s):
            if dest in elf.end:
                sites[dest].append(site)
                edges.append((hex(s), hex(site), op, hex(slot) if slot else "-", hex(dest)))
        for site, name in sorted(sources(elf, s).items()):
            locations.append((hex(s), hex(site), name))
        for anchor in evidence:
            if isinstance(anchor, int):
                need(anchor in sites, f"missing role callee {s:#x}->{anchor:#x}")
                witness.record(s, sites[anchor][0], "role-callee", hex(anchor))
            else:
                witness.path(s, anchor)
        need(any(row[0] == hex(s) for row in witness.rows), f"no local witness {s:#x}")
        sets = [label for label, group in (("disputed", CHECKS), ("lead", extra), ("direct", targets),
                                         ("context", CONTEXT-CHECKS-extra-targets.keys())) if s in group]
        formal = inv.get(s, {}).get("registered", "-")
        rows.append((hex(s), hex(elf.end[s]), len(data), sha(data), ",".join(sets), formal,
                     owner, consumer, support, role, len(inbound[s]), len(sites)))
    graph = [(hex(child), hex(s), hex(v), op, hex(slot) if slot else "-")
             for child in sorted(selected | SUPPORT) for s, v, op, slot in inbound[child]]
    counts = Counter(r[8] for r in rows)
    print("review", len(rows), "FDEs", sum(r[2] for r in rows), "bytes", sorted(counts.items()))
    print("inbound", len(graph), "outbound to other FDEs", len(edges), "Locations", len(locations),
          "witness rows", len(witness.rows))
    return {
        "decisions.tsv": table("start end size sha256 group registered_at_baseline owner consumer basis role inbound_sites outbound_fdes", rows),
        "parents.tsv": table("child caller site instruction slot", graph),
        "callees.tsv": table("caller site instruction slot callee", edges),
        "locations.tsv": table("caller site path_line_col", locations),
        "witnesses.tsv": table("function instruction check value", sorted(witness.rows)),
    }


def controls(elf, rows, direct, w):
    rejected = []
    def reject(name, f):
        try:
            f()
        except ValueError:
            rejected.append(name)
        else:
            raise ValueError("accepted negative control "+name)
    reject("cli-donor", lambda: w.label(0x543c4f0, "struct PerpDex", site=0x543c4fb))
    reject("swapped-setters", lambda: w.call(0x2c4d2f0, 0x2c4d884, 0x448d1f0, 0x64e7c88))
    reject("wrong-limit", lambda: w.insn(0x448cd50, 0x448cfcb, "cmp qword ptr [rsi + 0x420], 0x270f"))
    reject("tracker-swap", lambda: w.call(0x4201050, 0x420119b, 0x38c8100))
    reject("wrong-tracker-field", lambda: w.insn(0x5aed910, 0x5aeda19, "add rbp, 0x18"))
    reject("wrong-oracle-offset", lambda: w.insn(0x38b3f90, 0x38b428a, "add rbp, 0x188"))
    reject("wrong-freeze-layout", lambda: w.insn(0x54c9a90, 0x54c9a9d, "cmp dword ptr [rsi + 0x1c58], 1"))
    reject("wrong-panic-origin", lambda: w.path(0x5a6db30, "bridge/bridge.rs"))
    reject("vault-key", lambda: w.label(0x5673e00, "cls", site=0x5673e1e))
    reject("swapped-vault", lambda: w.call(0x538cd30, 0x538f171, 0x54cb960))
    reject("vault-receiver", lambda: w.insn(0x2bef4a0, 0x2bef6ca, "mov rsi, rbx"))
    reject("mislabelled-user-cap", lambda: w.label(0x2bc0db0, "daily_px_range", site=0x2bc0f81))
    reject("foreign-oracle-key", lambda: w.label(0x3670400, "ktm", site=0x36704b6))
    reject("missing-price-caller", lambda: w.parents(0x18cee20, {0x1b8e500}))
    reject("median-parent-swap", lambda: w.parents(0x40d4800, {0x19e9950}))
    reject("wrong-rust-type", lambda: w.label(0x19ada30, "struct MedianStreamTracker with 2 elements", descriptor=True))
    reject("misrouted-mode", lambda: w.insn(0x5aed4a0, 0x5aed56b, "movzx eax, byte ptr [rax + 0xb99]"))
    reject("marker-alias", lambda: w.insn(MARKER, 0x33f9805, "lea eax, [r8 - 0xd0]"))
    # Test the binding logic independently of the file hash. Restore all overrides.
    def changed(mapping, key, value, expected, name):
        original = mapping[key]
        try:
            mapping[key] = value
            reject(name, lambda: need(elf.dynamic(key) == expected, "binding changed"))
        finally:
            mapping[key] = original
    changed(elf.extern, 0x64dfb50, "bcmp", "memcmp", "library-alias")
    changed(elf.slots, 0x64e4728, 0x42096d0, hex(MARKER), "register-callee")
    reject("non-FDE-pointer", lambda: elf.dynamic(0))
    sample = next(csv.DictReader(io.StringIO(rows["jump-tables.tsv"]), delimiter="\t"))
    s, v = int(sample["caller"], 16), int(sample["site"], 16)
    code = elf.code(s)
    i = next(k for k, row in enumerate(code) if row[0] == v)
    reject("bad-table-range", lambda: jump(elf, s, code, i, set()))
    code = list(code)
    bad = next(j for j in range(i-1, i-5, -1) if code[j][2] == "movsxd")
    code[bad] = (*code[bad][:3], code[bad][3].replace("*4]", "*8]"))
    reject("bad-index-scale", lambda: jump(elf, s, code, i, {x[0] for x in code}))
    adapter = list(elf.code(0x543c4f0))
    adapter[2] = (*adapter[2][:3], "rax, qword ptr [rax + 0x10]")
    reject("bad-vtable-offset", lambda: jump(elf, 0x543c4f0, adapter, 5, set()))
    bad = {s: slot for s, v, op, slot in direct[0x5a1e320]}
    reject("incomplete-edges", lambda: need(set(bad) == {0x5aed910}, "incomplete direct list"))
    print("negative controls", len(rejected), ",".join(rejected))


def run(audit, test):
    elf = ELF()
    inv, screen, dex, extra, targets = inputs(audit)
    print("#115", SHA, "bytes", len(elf.image.blob), "capstone", cs.__version__)
    print("baseline", len(dex), "leads", len(extra), "open direct", len(targets),
          "overlap", len(extra & targets.keys()), "unique", len(extra | targets.keys()))
    for s in dex | extra | targets.keys() | (CHECKS & inv.keys()):
        end = int((inv[s] if s in inv else screen[s])["end"], 16)
        need(elf.end[s] == end, f"baseline extent {s:#x}")
    outputs, direct = transfer_scan(elf, dex, targets)
    need((len(direct), sum(map(len, direct.values()))) == (1499, 7393), "direct totals")
    print("direct", len(direct), "callees", sum(map(len, direct.values())), "sites",
          sum(len(x) for x in targets.values()), "previously open sites")
    selected = CHECKS | CONTEXT | extra | targets.keys()
    inbound = incoming(elf, selected | SUPPORT)
    w = Witness(elf, inbound)
    for fn in (median, approval, trackers, oracle, freeze, vaults, bool_consumer, admission, specializations):
        start = len(w.rows)
        fn(w)
        print(fn.__name__, len(w.rows)-start, "checks recorded")
    outputs.update(review(elf, inv, extra, targets, inbound, w))
    if test:
        controls(elf, outputs, direct, w)
    for name, text in sorted(outputs.items()):
        print(sha(text.encode()), name, len(text.splitlines())-1)
    return outputs, selected, dex, elf


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--audit", type=Path, default=AUDIT)
    ap.add_argument("--emit", type=Path, help="generate evidence tables in a scratch folder")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    outputs, selected, dex, elf = run(args.audit, args.self_test)
    for name, text in sorted(outputs.items()):
        if args.emit:
            need(args.emit.resolve() != HERE, "use a scratch directory")
            args.emit.mkdir(parents=True, exist_ok=True)
            (args.emit/name).write_text(text)
        else:
            need((HERE/name).read_bytes() == text.encode(), f"review table drift: {name}")
    print("static review passed")


if __name__ == "__main__":
    main()

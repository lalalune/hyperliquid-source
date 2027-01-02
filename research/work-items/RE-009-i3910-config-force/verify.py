#!/usr/bin/env python3
"""Static evidence for Storage's shared #115 directory and name reads."""
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
TOOLS = ROOT / "tools"
INTEGRATION = ROOT / "research/work-items/RE-009-i3910-storage-integration"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOOLS_SHA = {
    "unwind_compare_115.py": "3a15a9ddb3065cd96e8b01392ad2c00b6390b2575d788ecac8a098e21c4d06ba",
    "elf_index.py": "41b74445445eb2ad4fda5f7699042ac06dae9cfa1a6262ef96b15fda7d8c4777",
    "fde_extents.py": "26cf8a1f90cab39a6d309a53acdd31a275736ce0e860af8064175e2f647e5b73",
}
# Pin the Storage population and only the eleven related rows. Other profiles can improve.
EXTENTS_SHA = "cb47c2b4d1bbf3180432b38159f0e341c3bfe0f8f3a0aed6c2ef7697885737f0"
REFERENCES_SHA = "1abfa484cc52b19042657763c2f8ff7ef7a0beb46c3a1688b85c28b053c51505"
CELL, GOT, INIT = 0x64f06c0, 0x64e0918, 0x17785f0
ONCE, FORCE, DISPLAY = 0x5c87d50, 0x64df9f0, 0x1692890
FOLD, OWNER, HUB, GUARD = 0x543e5b0, 0x57c4420, 0x4e33ef0, 0x5a007c0
RPC, GROUP = 0x51cf360, 0x5b57a00
FAST, SLOW = 0x16928b0, 0x16929b0
STRING, NAME = 24, 72
STATE = 80
MIN = 1 << 63


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(rows):
    return sha((json.dumps(rows, sort_keys=True, separators=(",", ":")) + "\n").encode())


def table(path):
    return list(csv.DictReader(path.read_text().splitlines(), delimiter="\t"))


def rip(i):
    refs = [i.address + i.size + o.mem.disp for o in i.operands
            if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return refs[0] if refs else None


def imm(i):
    op = i.operands[-1]
    check(op.type == cs.CS_OP_IMM, f"immediate at {i.address:#x}")
    return op.imm


def form(i):
    """Compact disassembly with absolute RIP targets. Preserve sizes and signed branches."""
    args = i.op_str
    if (x := rip(i)) is not None:
        args = re.sub(r"\[rip[^]]*\]", f"[{x:#x}]", args)
    for name, letter in (("xmmword", "x"), ("qword", "q"), ("dword", "d"),
                         ("word", "w"), ("byte", "b")):
        args = args.replace(name + " ptr ", letter)
    return (i.mnemonic + " " + args.replace(" ", "")).strip()


def stack(n):
    extra = "" if n == 0 else f"+{n}" if n < 10 else f"+{n:#x}"
    return f"[rsp{extra}]"


class Proof:
    """Decode entire FDEs. Expose ordered instruction slices and the unmodified entry CFG."""

    def __init__(self):
        for filename, digest in TOOLS_SHA.items():
            check(sha((TOOLS / filename).read_bytes()) == digest, filename)
        sys.path.insert(0, str(TOOLS))
        import unwind_compare_115 as uc
        self.img = uc.load_target()
        check(sha(self.img.data) == TARGET, "wrong build")
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.decoded, self.seen = {}, {}
        self.proofs, self.relocs, self.accessed = set(), {}, set()
        self.syms = [s for s, _, _ in self.img._symtab(".dynsym", ".dynstr")]
        rel = self.img.secs[".rela.dyn"]
        buf = self.img.data[rel["offset"]:rel["offset"] + rel["size"]]
        for va, info, value in struct.iter_unpack("<QQq", buf):
            check(va not in self.relocs, "duplicate dynamic slot")
            self.relocs[va] = info & 0xffffffff, info >> 32, value
        self.fdes = self.img.fdes
        self.alter = {}
        self.lsda = {}

    def read(self, a, n, section=".rodata"):
        s = self.img.secs[section]
        off = self.img._offset(section, a)
        check(n >= 0 and off + n <= s["offset"] + s["size"], "read crosses section")
        return self.img.data[off:off + n]

    def relative(self, va):
        self.accessed.add(va)
        kind, symbol, dest = self.relocs[va]
        check((kind, symbol) == (8, 0), f"not RELATIVE at {va:#x}")
        return dest

    def bind(self, va, expected):
        if isinstance(expected, int):
            check(self.relative(va) == expected, f"wrong RELATIVE at {va:#x}")
        else:
            self.accessed.add(va)
            kind, symbol, addend = self.relocs[va]
            check((kind, addend, self.syms[symbol]) == (6, 0, expected), expected)
        return hex(expected) if isinstance(expected, int) else expected

    def fun(self, a):
        if a not in self.decoded:
            check(a in self.fdes, f"missing FDE {a:#x}")
            end = self.fdes[a]["end"]
            data = self.img.body(a, end - a)
            body = {i.address: i for i in self.md.disasm(data, a)}
            check(body and sum(i.size for i in body.values()) == end - a, f"decode {a:#x}")
            self.decoded[a] = body
            self.seen[hex(a)] = dict(size=len(data), sha256=sha(data),
                                     fde=hex(self.fdes[a]["fde"]), end=hex(end))
        return self.decoded[a]

    def op(self, a, offset):
        pc = a + offset
        ins = self.fun(a)[pc]
        self.proofs.add((a, pc))
        return self.alter.get(pc, ins)

    def seq(self, a, off, pattern):
        """Check all operands and adjacency. A branch to +N denotes a function offset in hex."""
        result = []
        for wanted in pattern.split("|"):
            wanted = wanted.strip()
            if wanted.startswith("j") and " +" in wanted:
                jump, dest = wanted.split(" +")
                wanted = jump + " " + hex(a + int(dest, 16))
            ins = self.op(a, off)
            check(form(ins) == wanted, f"{ins.address:#x}: expected {wanted}, observed {form(ins)}")
            result.append(ins)
            off += ins.size
        return result

    def pad(self, a, pc, expected):
        ins = self.fun(a)[pc]
        sites = self.img.frame(a)["sites"] or []
        rows = [(s, n, dst, action) for s, n, dst, action in sites
                if s <= pc - a and pc - a + ins.size <= s + n]
        check(len(rows) == 1, f"LSDA span at {pc:#x}")
        s, n, dst, action = rows[0]
        check((dst, action) == (expected, 0), f"LSDA landing at {pc:#x}")
        out = dict(start=hex(a + s), end=hex(a + s + n), action=action,
                   landing=hex(a + dst) if dst else None)
        self.lsda[hex(pc)] = out
        return out

    def suffix(self, va, wanted):
        data = self.read(va, len(wanted) + (3 if wanted else 2))
        check(data == bytes([0xc0, len(wanted)]) + wanted.encode() +
              (b"\0" if wanted else b""), f"format at {va:#x}")
        return wanted

    def text_scan(self):
        """Locate reads without using the field or PC columns as anchors."""
        cfg = self.read(CELL, 88, ".data")
        check(cfg == bytes(80) + struct.pack("<II", 3, 0), "initial image")
        self.bind(CELL, INIT)
        overlaps = [x for x in self.relocs if CELL - 7 <= x < CELL + 88]
        check(overlaps == [CELL], "unexpected overlapping relocation")
        incoming = [x for x, (kind, _, value) in self.relocs.items()
                    if kind == 8 and CELL <= value < CELL + 88]
        check(incoming == [GOT], "other pointer into cell")
        self.read(GOT, 8, ".got")
        self.bind(GOT, CELL)
        extents = sorted((int(r["start"], 0), int(r["bytes"])) for r in table(INTEGRATION / "profiles.tsv"))
        check(len(extents) == 143 and fingerprint(extents) == EXTENTS_SHA, "Storage extents")
        hits, count = [], 0
        for a, size in extents:
            check(self.fdes[a]["end"] == a + size, f"extent {a:#x}")
            for pc, ins in self.fun(a).items():
                count += 1
                ptr = rip(ins)
                if ptr == GOT or ptr is not None and (CELL <= ptr < CELL + 88):
                    check(ptr == GOT and ins.mnemonic == "mov" and ins.disp_size == 4,
                          f"unmodeled direct reference {pc:#x}")
                    hits.append((a, pc, pc + ins.disp_offset - a))
        rows = sorted((r for r in table(INTEGRATION / "cells.tsv") if int(r["object"], 0) == CELL),
                      key=lambda d: int(d["pc"], 0))
        check(fingerprint(rows) == REFERENCES_SHA, "selected integration rows changed")
        check([(int(r["start"], 0), int(r["pc"], 0), int(r["field"], 0))
               for r in rows] == hits and len(hits) == 11, "reference population")
        check(all(r["instruction"] == "mov" and int(r["offset"], 0) == 0 for r in rows),
              "wrong access form")
        return hits, rows, dict(extents=len(extents), instructions=count,
                                bytes=sum(n for _, n in extents), sites=len(hits),
                                data_image=cfg.hex(), profile_extent_sha256=EXTENTS_SHA,
                                cells_subset_sha256=REFERENCES_SHA)


def force_table(p, a):
    # Derive the dispatch from the +0x20 operand in Once, even though both bodies look alike.
    shim, callback = {0x6408970: (0x1692c30, 0x1692b80),
                      0x6411220: (0x1774c80, 0x1774bf0),
                      0x63fc070: (0x150be10, 0x15005d0)}[a]
    check(p.read(a, 24, ".data.rel.ro") == struct.pack("<QQQ", 0, 8, 8), "force header")
    p.bind(a + 24, shim)
    p.bind(a + 32, callback)
    locations = []
    # The staging caller reuses an earlier Location shared with neighboring tables.
    caller, unwrap = (-104, 40) if a == 0x63fc070 else (40, 64)
    for delta, column in ((caller, 20), (unwrap, 49)):
        path = p.relative(a + delta)
        n, line, col = struct.unpack("<QII", p.read(a + delta + 8, 16, ".data.rel.ro"))
        check(n == 76 and (line, col) == (219, column), "Once location")
        check(p.read(path, n).endswith(b"/library/std/src/sync/once.rs"), "Once location path")
        locations.append([hex(a + delta), hex(path), line, col])
    p.seq(callback, 0,
          "push rbx|sub rsp,0x50|mov rax,q[rdi]|mov rbx,q[rax]|mov q[rax],0|"
          "test rbx,rbx|je +53|cmp b[rsi+4],1|je +60|mov rdi,rsp|call q[rbx]")
    check(p.img.frame(callback)["sites"] is None, "closure catches unwind")
    # Use the actual vector copies to map each payload byte back to initializer RSP.
    regs, origin, writes = {}, {}, []
    for pc, i in p.fun(callback).items():
        if not 0x22 <= pc - callback < 0x4d:
            continue
        i = p.op(callback, pc - callback)
        check(i.mnemonic == "movups" and all(o.size == 16 for o in i.operands), "copy width")
        dst, src = i.operands
        if dst.type == cs.CS_OP_REG:
            check(src.type == cs.CS_OP_MEM and src.mem.base == cs.x86.X86_REG_RSP and
                  src.mem.index == 0, "copy source")
            regs[dst.reg] = src.mem.disp
        else:
            check(dst.type == cs.CS_OP_MEM and dst.mem.base == cs.x86.X86_REG_RBX and
                  dst.mem.index == 0, "copy destination")
            begin = regs[src.reg]
            writes.append([hex(pc), begin, dst.mem.disp, 16])
            for b in range(16):
                check(dst.mem.disp + b not in origin, "overlapping payload")
                origin[dst.mem.disp + b] = begin + b
    check(origin == {i: i for i in range(STATE)}, "incomplete or misplaced callback result")
    p.seq(callback, 0x4d, f"add rsp,0x50|pop rbx|ret|lea rdi,[{a + unwrap:#x}]|"
          "call q[0x64df830]|call q[0x64dffd0]")
    p.bind(0x64df830, 0x1680c10)
    p.bind(0x64dffd0, 0x5c9d1a0)
    p.seq(0x5c9d1a0, 4, "lea rdi,[0x949c9e]|lea rdx,[0x64c3a58]|mov esi,0x5d|call q[0x64df6b8]")
    poison = b"LazyLock instance has previously been poisoned"
    check(p.read(0x949c9e, len(poison)) == poison, "poison diagnostic")
    return dict(vtable=hex(a), unused_shim=hex(shim), called=hex(callback),
                caller_locations=locations, initializer_call=hex(callback + 32),
                poison_call=hex(callback + 96), copies=writes, guard_untouched=True)


def once(p):
    # The unrelocated 88-byte representation does not uniquely identify this static.
    other = 0x64fd958
    check(p.read(CELL, 88, ".data") == p.read(other, 88, ".data"), "decoy file bytes")
    decoy = dict(same_file_image=hex(other), initializer=p.bind(other, 0x3d25c00),
                 vtable="0x6476b20", callback=p.bind(0x6476b40, 0x3c4c590))
    a = ONCE
    p.bind(FORCE, a)
    p.bind(0x64e06b8, "syscall")
    p.bind(0x64dffc8, "__errno_location")
    p.seq(a, 0x11, "mov q[rbp-0x50],rcx|mov q[rbp-0x48],rdx|mov rbx,rdi|mov eax,d[rdi]|"
          "lea r13,[rbp-0x38]|test esi,esi|je +129|mov r14,q[0x64e06b8]|"
          "mov r15,q[0x64dffc8]|jmp +4d")
    p.seq(a, 0x40, "or edx,1|lock cmpxchg d[rbx],edx|je +d8|mov ecx,eax|and ecx,3|"
          "mov edx,eax|and edx,4|lea esi,[rcx-2]|cmp esi,2|jb +40|cmp ecx,1|jne +11a|"
          "mov r12d,eax|test edx,edx|jne +7f|or r12d,4|mov eax,1|"
          "lock cmpxchg d[rbx],r12d|jne +4d")
    p.seq(a, 0x90, "mov eax,d[rbx]|cmp eax,r12d|jne +d1")
    p.seq(a, 0xac, "mov edi,0xca|mov rsi,rbx|mov edx,0x89|mov ecx,r12d|xor r9d,r9d|"
          "xor eax,eax|call r14|test rax,rax|jns +d1|call r15|cmp d[rax],4|je +90|"
          "mov eax,d[rbx]|jmp +4d")
    p.seq(a, 0xd8, "cmp ecx,2|sete dl|mov d[rbp-0x40],0|mov b[rbp-0x3c],dl|"
          "lea rsi,[rbp-0x40]|mov rdi,q[rbp-0x48]|mov rax,q[rbp-0x50]|"
          "call q[rax+0x20]|mov eax,d[rbp-0x40]|xchg d[rbx],eax|test al,4|je +11a")
    p.seq(a, 0x1ec, "mov r14,rax|mov eax,2|xchg d[rbx],eax|test al,4|je +214")
    wake = "mov edi,0xca|mov rsi,rbx|mov edx,0x81|mov ecx,0x7fffffff|xor eax,eax|call q[0x64e06b8]"
    p.seq(a, 0x100, wake)
    p.seq(a, 0x1fa, wake + "|mov rdi,r14|call 0x63f0a50")
    p.seq(a, 0x11a, "add rsp,0x38|pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret")
    pad = p.pad(a, a + 0xf4, 0x1ec)
    # Only states produced by this path or the initial cell. CAS failure reloads the guard.
    states = {}
    for value in (0, 1, 2, 3, 5):
        low = value & 3
        if ((low - 2) & 0xffffffff) < 2:
            states[value] = dict(acquire=(value & 4) | 1, poison=low == 2,
                                 callback="diagnostic" if low == 2 else "initialize")
        else:
            states[value] = dict(action="wait and reread" if low == 1 else "ready")
    return dict(decoy=decoy, guard=hex(CELL + STATE), once=hex(a), dispatch=hex(a + 0xf4), states=states,
                on_return=hex(a + 0xfa), on_unwind=hex(a + 0x1f4), unwind=pad,
                tables=[force_table(p, x) for x in (0x6408970, 0x6411220)])


def source_home(p):
    unix, env, wrapper = 0x5c9abb0, 0x5c81950, 0x17782e0
    for slot, goal in [(0x64e2410, unix), (0x64ec6c8, "getenv"), (0x64df698, "strlen"),
                       (0x64ebff0, "sysconf"), (0x64ec918, "getuid"), (0x64ec920, "getpwuid_r"),
                       (0x64dfca8, 0x16815e0), (0x64df508, "memcpy")]:
        p.bind(slot, goal)
    p.seq(unix, 0x17, "movabs r14,0x8000000000000000|mov d[rbp-0x1c8],0x454d4f48|"
          "mov b[rbp-0x1c4],0|lea rdi,[rbp-0x48]|lea rdx,[rbp-0x1c8]|call 0x5c81950|"
          "mov r12,q[rbp-0x48]|lea rax,[r14+1]|cmp r12,rax|jne +5a")
    p.seq(env, 0xb, "mov r14,rdx|mov rbx,rdi")
    p.seq(env, 0x3a, "mov rdi,r14|call q[0x64ec6c8]|test rax,rax|je +7e|mov r15,rax|"
          "mov rdi,rax|call q[0x64df698]|mov r14,rax|test rax,rax|je +8d")
    p.seq(env, 0x7e, "movabs rax,0x8000000000000000|mov q[rbx],rax|jmp +9e|"
          "mov r12d,1|mov q[rbx],r14|mov q[rbx+8],r12|mov q[rbx+0x10],r14")
    p.seq(unix, 0x5a, "cmp r12,r14|jne +158|mov edi,0x46|call q[0x64ebff0]")
    p.seq(unix, 0x158, "mov rdi,q[rbp-0x40]|mov r13,q[rbp-0x38]|test r13,r13|je +1a3")
    p.seq(unix, 0x1a3, "test r12,r12|je +63|mov rsi,r12|xor edx,edx|call q[0x64df4a0]|jmp +63")
    p.seq(unix, 0xad, "call q[0x64ec918]|lea rsi,[rbp-0x1c8]|lea r8,[rbp-0x48]|"
          "mov edi,eax|mov rdx,r15|mov rcx,r14|call q[0x64ec920]|test eax,eax|"
          "setne cl|mov rax,q[rbp-0x48]|test rax,rax|sete dl|or dl,cl|je +f0|"
          "movabs r12,0x8000000000000000")
    p.seq(unix, 0xf0, "mov r12,q[rax+0x20]|mov rdi,r12|call q[0x64df698]")
    p.seq(unix, 0x144, "movabs rax,0x8000000000000000|cmp r12,rax|jne +169|mov q[rbx],rax|jmp +178")
    p.seq(wrapper, 0xe, "mov rbx,rdi|mov rdi,rsp|call q[0x64e2410]|mov r14,q[rsp]|"
          "mov rax,r14|neg rax|jno +31|mov r13d,1|xor r12d,r12d|jmp +ae|"
          "mov r15,q[rsp+8]|mov rdx,q[rsp+0x10]|mov rdi,rsp|mov rsi,r15|"
          "call q[0x64dfca8]|cmp d[rsp],1|jne +5d|mov r13d,1|xor r12d,r12d|"
          "test r14,r14|jne +a0|jmp +ae")
    p.seq(wrapper, 0x5d, "mov r12,q[rsp+0x10]|test r12,r12|jns +74")
    p.seq(wrapper, 0x74, "je +cb|mov rbp,q[rsp+8]|mov rdi,r12|call q[0x64df480]|"
          "test rax,rax|je +d8|mov r13,rax|mov rdi,rax|mov rsi,rbp|mov rdx,r12|"
          "call q[0x64df508]|test r14,r14|je +ae|mov rdi,r15|mov rsi,r14|xor edx,edx|"
          "call q[0x64df4a0]|mov q[rbx],r12|mov q[rbx+8],r13|mov q[rbx+0x10],r12")
    p.seq(wrapper, 0xcb, "mov r13d,1|test r14,r14|jne +a0|jmp +ae")
    return dict(env_load=hex(env + 0x3d), fallback=hex(unix + 0x63),
                account_call=hex(unix + 0xc6), validation=hex(wrapper + 0x41),
                missing_or_invalid_triple=[0, 1, 0], copy=hex(wrapper + 0x95))


def select_directory(p):
    a = 0x17780c0
    p.seq(a, 0x11, "mov r15,rdi|mov q[rsp+0x18],rsi|mov q[rsp+0x20],rdx|lea r13,[rsp+0x18]|"
          "mov q[rsp],r13|lea rbp,[0x1778590]|mov q[rsp+8],rbp|lea rsi,[0x44ab69]|"
          "lea rdi,[rsp+0x28]|mov rdx,rsp|call q[0x64df6e8]|mov rbx,q[rsp+0x28]|"
          "mov r14,q[rsp+0x30]|mov r12,q[rsp+0x38]|lea rdi,[rsp+0x28]|mov rsi,r14|"
          "mov rdx,r12|call q[0x64e0930]|cmp d[rsp+0x28],2|jne +7b|"
          "mov rdi,q[rsp+0x30]|call 0x1778770|jmp +9b|mov eax,0xf000|"
          "and eax,d[rsp+0x60]|cmp eax,0x4000|jne +9b|mov q[r15],rbx|"
          "mov q[r15+8],r14|mov q[r15+0x10],r12|jmp +14c")
    p.seq(a, 0x9b, "mov q[rsp],r13|mov q[rsp+8],rbp|lea rsi,[0x43de29]|lea rdi,[rsp+0x28]|"
          "mov rdx,rsp|call q[0x64df6e8]|movups xmm0,x[rsp+0x28]|movaps x[rsp],xmm0|"
          "mov r13,q[rsp+0x38]|mov q[rsp+0x10],r13|mov r12,q[rsp+8]|"
          "lea rdi,[rsp+0x28]|mov rsi,r12|mov rdx,r13|call q[0x64e0930]|"
          "cmp d[rsp+0x28],2|jne +f5|mov rdi,q[rsp+0x30]|call 0x1778770|jmp +105|"
          "mov eax,0xf000|and eax,d[rsp+0x60]|cmp eax,0x4000|je +128|"
          "mov d[rsp+0x28],0x1ff|mov b[rsp+0x2c],1|lea rdi,[rsp+0x28]|"
          "mov rsi,r12|mov rdx,r13|call q[0x64e0940]|test rax,rax|jne +161|"
          "mov rax,q[rsp+0x10]|mov q[r15+0x10],rax|movaps xmm0,x[rsp]|"
          "movups x[r15],xmm0|test rbx,rbx|je +14c|mov rdi,r14|mov rsi,rbx|"
          "xor edx,edx|call q[0x64df4a0]|mov rax,r15")
    p.seq(a, 0x161, "mov rdi,rsp|mov rsi,rax|call 0x1778270|ud2")
    p.pad(a, a + 0x167, 0x16e)
    p.seq(0x1778270, 0x31, "lea rdi,[0x44f4ad]|lea rdx,[0x6411420]|lea rsi,[rsp+0x10]|"
          "call q[0x64df6b8]|ud2")
    check(p.read(0x44f4ad, 24) == b"\x11could not create \xc0\x02: \xc0\0", "creation diagnostic")
    p.pad(0x1778270, 0x17782b4, 0x4c)
    return dict(cham=p.suffix(0x44ab69, "/cham"), hl=p.suffix(0x43de29, "/hl"),
                metadata=[hex(a + 0x62), hex(a + 0xdc), hex(INIT + 0x46)],
                create=hex(a + 0x11d), create_error=hex(a + 0x167),
                release_other_candidate=hex(a + 0x146))


def file_name(p):
    a = 0x17783e0
    p.seq(a, 0xe, "mov q[rsp+0x48],rdi|mov q[rsp+0x50],rsi|lea rax,[rsp+0x48]|"
          "mov q[rsp+8],rax|lea rax,[0x1778590]|mov q[rsp+0x10],rax|lea rsi,[0x4401ef]|"
          "lea rdi,[rsp+0x18]|lea rdx,[rsp+8]|call q[0x64df6e8]|mov rbx,q[rsp+0x18]|"
          "mov r14,q[rsp+0x20]|mov rdx,q[rsp+0x28]|lea rdi,[rsp+0x18]|mov rsi,r14|"
          "call q[0x64e09c0]|mov r12,q[rsp+0x18]|mov r15,q[rsp+0x20]|"
          "mov rax,r12|neg rax|jno +a3|mov rdi,r15|call 0x1778770|mov bpl,0x21")
    p.seq(a, 0xc4, "lea rdi,[rsp+8]|lea rsi,[rsp+0x18]|call 0x1775dd0|movzx r13d,b[rsp+8]|"
          "movzx ebp,b[rsp+9]|cmp r13b,1|jne +132|mov b[rsp+7],bpl")
    p.seq(a, 0x12d, "movzx ebp,b[rsp+7]|test r12,r12|je +145|mov rdi,r15|mov rsi,r12|"
          "xor edx,edx|call q[0x64df4a0]|movzx eax,bpl|test r13b,r13b|mov ebp,0x21|"
          "cmove ebp,eax|test rbx,rbx|jne +84|jmp +92")
    p.seq(a, 0x7f, "test rbx,rbx|je +92|mov rdi,r14|mov rsi,rbx|xor edx,edx|"
          "call q[0x64df4a0]|mov eax,ebp")
    p.pad(a, a + 0xce, 0x177)
    return dict(suffix=p.suffix(0x4401ef, "/static_config"), read=hex(a + 0x5c),
                parsed=hex(a + 0xce), error_byte=imm(p.op(a, 0x7c)),
                nonzero_tag_byte=imm(p.op(a, 0x14c)), ordinary_success_byte="rsp+9")


def initialize(p):
    bindings = {0x64e23e8: 0x17782e0, 0x64e23f0: 0x17780c0, 0x64e0930: 0x5c9c810,
                0x64e0940: 0x5c8f4c0, 0x64df6e8: 0x141e3a0, 0x64df6f0: 0x1680500,
                0x64e2418: 0x17783e0, 0x64e09c0: 0x5ca4940, 0x64df4a0: 0x635de30,
                0x64df720: 0x167fa70, 0x64df480: 0x6355830, 0x64df6b8: 0x1680e80}
    for slot, target in bindings.items():
        p.bind(slot, target)
    p.seq(0x1778590, 0, "mov rax,rsi|mov rsi,q[rdi]|mov rdx,q[rdi+8]|mov rdi,rax|jmp q[0x64df720]")
    for a in (0x1777fb0, DISPLAY):
        p.seq(a, 0, "mov rax,rsi|mov rsi,q[rdi+8]|mov rdx,q[rdi+0x10]|mov rdi,rax|jmp q[0x64df720]")
    p.seq(0x1696d50, 0, "mov rax,rsi|mov rcx,q[rdi]|mov rsi,q[rcx+8]|mov rdx,q[rcx+0x10]|"
          "mov rdi,rax|jmp q[0x64df720]")
    a = INIT
    p.seq(a, 0x10, "mov r14,rdi|lea rdi,[rsp+0x18]|call q[0x64e23e8]|mov rbx,q[rsp+0x20]|"
          "mov rdx,q[rsp+0x28]|mov r15,rsp|mov rdi,r15|mov rsi,rbx|call q[0x64e23f0]|"
          "mov rsi,q[rsp+8]|mov rdx,q[rsp+0x10]|lea rdi,[rsp+0x40]|call q[0x64e0930]|"
          "cmp d[rsp+0x40],2|je +f6|mov eax,0xf000|and eax,d[rsp+0x78]|cmp eax,0x4000|"
          "jne +100|mov q[rsp+0x30],r15|lea rax,[0x1777fb0]|mov q[rsp+0x38],rax|"
          "lea rsi,[0x43de2f]|lea rdi,[rsp+0x40]|lea rdx,[rsp+0x30]|call q[0x64df6e8]|"
          "mov r15,q[rsp+0x40]|mov r12,q[rsp+0x48]|mov r13,q[rsp+0x50]|"
          "mov rdi,r12|mov rsi,r13|call q[0x64e2418]")
    stores = p.seq(a, 0xae, "mov rcx,q[rsp+0x28]|mov q[r14+0x10],rcx|movups xmm0,x[rsp+0x18]|"
                   "movups x[r14],xmm0|movups xmm0,x[rsp]|movups x[r14+0x18],xmm0|"
                   "mov rcx,q[rsp+0x10]|mov q[r14+0x28],rcx|mov q[r14+0x30],r15|"
                   "mov q[r14+0x38],r12|mov q[r14+0x40],r13|mov b[r14+0x48],al|mov rax,r14")
    p.seq(a, 0xf6, "mov rdi,q[rsp+0x48]|call 0x1778770|mov q[rsp+0x40],r15|"
          "lea rax,[0x1777fb0]|mov q[rsp+0x48],rax|lea rdi,[0x445b89]|lea rdx,[0x6411438]|"
          "lea rsi,[rsp+0x40]|call q[0x64df6b8]|ud2")
    check(p.read(0x445b89, 28) == b"\x19cham_dir does not exist: \xc0\x00", "directory diagnostic")
    for site, pad in [(0x18, 0), (0x31, 0x144), (0x46, 0x149),
                      (0x8d, 0x149), (0xa8, 0x12c), (0x124, 0x149)]:
        p.pad(a, a + site, pad)
    p.seq(a, 0x12c, "mov r14,rax|test r15,r15|je +14c|mov rdi,r12|mov rsi,r15|xor edx,edx|"
          "call q[0x64df4a0]|jmp +14c|mov r14,rax|jmp +162|mov r14,rax|"
          "mov rsi,q[rsp]|test rsi,rsi|je +162|mov rdi,q[rsp+8]|xor edx,edx|"
          "call q[0x64df4a0]|mov rsi,q[rsp+0x18]|test rsi,rsi|je +177|"
          "mov rdi,rbx|xor edx,edx|call q[0x64df4a0]|mov rdi,r14|call 0x63f0a50")
    writes = [[hex(i.address), i.operands[0].mem.disp, i.operands[0].size]
              for i in stores if i.operands[0].type == cs.CS_OP_MEM]
    check(sorted(b for _, offset, n in writes for b in range(offset, offset + n)) ==
          list(range(73)), "initializer fields 0..72")
    return dict(start=hex(a), home=source_home(p), selector=select_directory(p),
                code=p.suffix(0x43de2f, "/code"), reader=file_name(p), writes=writes,
                home_slot=hex(CELL), selected_slot=hex(CELL + 24), code_slot=hex(CELL + 48),
                name_slot=hex(CELL + 72), uncharacterized_padding=[73, 80])


def evm_path(p, a, join):
    addr, suffix = (0x4401ce, "/evm_db_hub_fast") if a == FAST else (0x43dde9, "/evm_db_hub_slow")
    p.seq(a, 0xb, "mov rbx,rdi")
    p.seq(a, join, "add r14,0x18|mov q[rsp+8],r14|lea r15,[0x1692890]|mov q[rsp+0x10],r15|"
          "lea rsi,[0x44d722]|mov r12,q[0x64df6e8]|lea r14,[rsp+0x18]|"
          "lea rdx,[rsp+8]|mov rdi,r14|call r12|mov q[rsp+8],r14|mov q[rsp+0x10],r15|"
          f"lea rsi,[{addr:#x}]|lea rdi,[rsp+0x30]|lea rdx,[rsp+8]|call r12|"
          "mov rsi,q[rsp+0x18]|test rsi,rsi|je +89|mov rdi,q[rsp+0x20]|xor edx,edx|"
          "call q[0x64df4a0]|mov rax,q[rsp+0x40]|mov q[rbx+0x10],rax|"
          "movups xmm0,x[rsp+0x30]|movups x[rbx],xmm0")
    p.seq(a, 0xdc, "mov rbx,rax|mov rsi,q[rsp+0x18]|test rsi,rsi|je +f6|mov rdi,q[rsp+0x20]|"
          "xor edx,edx|call q[0x64df4a0]|mov rdi,rbx|call 0x63f0a50")
    p.pad(a, a + 0x51, 0)
    p.pad(a, a + 0x6f, 0xdc)
    return dict(role="directory", argument=hex(CELL + STRING), display=hex(DISPLAY),
                reads=[hex(CELL + STRING + o) for o in (8, 16)],
                suffixes=[p.suffix(0x44d722, "/hyperliquid_data"), p.suffix(addr, suffix)],
                intermediate_drop=[hex(a + i) for i in (0x83, 0xf0)])


def core_path(p, a, offset, reg, join):
    # rbx carries the owner for the first two. The borrowed guard retains it in rdi.
    base, arg, alt, out, methods, landing, diag = {
        OWNER: ("rsi", 16, 48, 56, 0x64b0bb8, 0x1b7, 0x146),
        HUB: ("rbx", 16, 104, 40, 0x649daa0, 0x365, 0x299),
        GUARD: ("rdi", 8, 64, 40, 0x64b80b8, 0x2ee, 0x236),
    }[a]
    if a == OWNER:
        p.seq(a, 9, "mov rbx,rsi|mov r14,rdi")
    if a == HUB:
        p.seq(a, 0x11, "mov rbx,rdi")
    saved = "rdi" if a == GUARD else "rbx"
    init = {OWNER: 0xf, HUB: 0x2f, GUARD: 0xe}[a]
    x = p.seq(a, init, f"mov q{stack(out)},0|mov q{stack(out+8)},1|mov q{stack(out+16)},0|"
              f"xor eax,eax|cmp rax,q[{base}]")
    jno = p.op(a, offset - 2)
    check(jno.mnemonic == "jno" and x[-1].address + x[-1].size == jno.address and
          jno.address + jno.size == a + offset, "default sentinel gate")
    custom = imm(jno) - a
    def write(literal):
        return (f"lea rsi,[{methods:#x}]|lea rdx,[{literal:#x}]|lea rdi,{stack(out)}|"
                f"lea rcx,{stack(arg)}|call q[0x64df6f0]")
    default = p.seq(a, join, f"add {reg},0x18|mov q{stack(arg)},{reg}|lea rax,[0x1692890]|"
                    f"mov q{stack(arg+8)},rax|" + write(0x443e39))
    end = default[-1].address + default[-1].size
    skip = p.op(a, end - a)
    check(skip.mnemonic == "jmp" and skip.address + skip.size == a + custom, "custom bypass")
    other = p.seq(a, custom, f"mov q{stack(alt)},{saved}|lea rax,{stack(alt)}|"
                  f"mov q{stack(arg)},rax|lea rax,[0x1696d50]|mov q{stack(arg+8)},rax|" + write(0x43b857))
    check(imm(skip) == other[-1].address + other[-1].size, "format paths join")
    p.seq(a, imm(skip)-a, f"test al,al|jne +{diag:x}")
    for i in (default[-1], other[-1]):
        p.pad(a, i.address, landing)
    if a == HUB:
        p.seq(a, 0xda, "mov rbp,q[rsp+0x28]|mov r15,q[rsp+0x30]|mov rsi,q[rsp+0x38]|"
              "mov rdi,r15|call q[0x64e0028]|test rax,rax|jne +2c0")
        p.bind(0x64e0028, 0x15020f0)
        p.seq(a, 0x2c0, "mov q[rsp+0x28],rax|lea rdi,[0x918865]|lea rcx,[0x649dbd8]|"
              "lea r8,[0x649d948]|lea rdx,[rsp+0x28]|mov esi,0x2b|call q[0x64df6a0]|jmp +330")
        p.bind(0x64df6a0, 0x1680c30)
        p.pad(a, a + 0x2e4, 0x350)
        check(p.read(0x918865, 43) == b"called `Result::unwrap()` on an `Err` value",
              "directory setup unwrap")
        p.seq(a, 0x365, "mov r12,rax|mov rsi,q[rsp+0x28]|test rsi,rsi|je +399")
        p.seq(a, 0x399, "mov rdi,rbx|call 0x4e521d0|mov rdi,r12|call 0x63f0a50")
        cleanup = "empty format buffer, then drop owner"
    elif a == OWNER:
        p.seq(a, 0x1b7, "mov r14,rax|mov rsi,q[rsp+0x38]|test rsi,rsi|je +1d1")
        p.seq(a, 0x1d1, "movabs rax,0x8000000000000000|mov rsi,q[rbx]|cmp rsi,rax|je +1f4")
        p.seq(a, 0x1f4, "mov rdi,r14|call 0x63f0a50")
        cleanup = "empty format buffer, skip default sentinel"
    else:
        p.seq(a, 0x2ee, "mov r15,rax|mov rsi,q[rsp+0x28]|test rsi,rsi|je +331")
        p.seq(a, 0x331, "mov rdi,r15|call 0x63f0a50")
        cleanup = "empty format buffer, caller retains owner"
        p.seq(a, 0xb8, "mov rax,q[rsp+0x28]|mov q[rsp+0x20],rax|mov r14,q[rsp+0x30]|"
              "mov r15,q[rsp+0x38]|mov b[rsp+0x40],0")
        p.seq(a, 0x14f, "test r12,r12|je +162|mov rdi,r13|mov rsi,r12|xor edx,edx|"
              "call q[0x64df4a0]|mov b[rsp+0x40],1")
        p.seq(a, 0x1d5, "test r12,r12|je +1e8|mov rdi,r13|mov rsi,r12|xor edx,edx|"
              "call q[0x64df4a0]|mov rsi,q[rsp+0x20]|test rsi,rsi|je +1fd|mov rdi,r14|"
              "xor edx,edx|call q[0x64df4a0]")
        p.seq(a, 0x293, "test r12,r12|je +2a6|mov rdi,r13|mov rsi,r12|xor edx,edx|call q[0x64df4a0]|"
              "lea rax,[rsp+0x40]|mov q[rsp+0x28],rax|lea rax,[0x5aa7780]|mov q[rsp+0x30],rax")
        for pos, string, address, branch, target in [(0x10b, "Exchange", 0x4595c0, 0x12a, 0x142),
                                                     (0x195, "Rpc", 0x47b428, 0x1b0, 0x1c8)]:
            check(p.read(address, len(string)) == string.encode(), "shard literal")
            p.seq(a, pos, f"lea rsi,[{address:#x}]|lea rdi,[rsp+0x28]|mov edx,{len(string)}|"
                  "call q[0x64df720]|test al,al|jne +20c")
            compares = p.seq(a, branch, "mov r12,q[rsp+8]|mov r13,q[rsp+0x10]|mov rsi,q[rsp+0x18]|"
                              "mov rdi,r13|mov rdx,r14|mov rcx,r15|call 0x59dbff0|test al,al|jne +293")
            check(compares[-3].address == a + target, "shard check site")
        p.seq(a, 0x2bc, "lea rdi,[0x44dbf5]|lea rdx,[0x64b7e90]|lea rsi,[rsp+0x28]|call q[0x64df6b8]")
        check(p.read(0x44dbf5, 37) == b"$db_home contains db_bundle in path: ", "bundle message")
    return dict(role="default directory", sentinel=hex(MIN), bypass=hex(a + custom),
                sentinel_branch=hex(jno.address), format_join=hex(imm(skip)),
                argument=hex(CELL + STRING), display=hex(DISPLAY),
                reads=[hex(CELL + STRING + o) for o in (8, 16)],
                suffix=p.suffix(0x443e39, "/hyperliquid_data/db_hub"),
                custom_display="0x1696d50", custom_suffix=p.suffix(0x43b857, ""),
                format_error=hex(a + diag), force_cleanup=cleanup)


def router(p, a, join):
    p.seq(a, 0x11, "mov ebp,esi|mov b[rsp+0xb],bpl|movzx r15d,bpl")
    # The low argument byte survives the map lookup, calls, and the slow path.
    for pc, ins in p.fun(a).items():
        if 0x13 <= pc - a < join:
            check(not ({"rbp", "ebp", "bp", "bpl"} & {ins.reg_name(r) for r in ins.regs_access()[1]}),
                  "kind overwritten")
    p.seq(a, 0x184, "mov rax,q[rax+rsi*8+8]|lock inc q[rax]|jle +3c0|mov q[rsp+0x10],2|"
          "mov q[rsp+0x18],r15|mov q[rsp+0x20],2|mov q[rsp+0x28],rax|mov b[rsp+0x30],bpl")
    gate = p.seq(a, join, "movzx ecx,b[r14+0x48]|add cl,0xf6|cmp cl,0x17|jae +1fc|"
                 "mov eax,0x41fe01|shr eax,cl|add bpl,0xe8|cmp bpl,0xfd|setb cl|or cl,al|"
                 "test cl,1|je +206|movabs r12,0x8000000000000000|jmp +29f|"
                 "add bpl,0xe8|cmp bpl,0xfd|jb +1ed")
    p.seq(a, 0x206, "lea rax,[rsp+0xb]|mov q[rsp+0x108],rax")
    p.seq(a, 0x222, "lea rsi,[0x431b95]|lea rdi,[rsp+0x58]|lea rdx,[rsp+0x108]|"
          "call q[0x64df6e8]|mov r14,q[rsp+0x58]|mov r15,q[rsp+0x60]|mov rdx,q[rsp+0x68]|"
          "lea rdi,[rsp+0x58]|mov rsi,r15|call q[0x64e0f98]|lea rdi,[rsp+0x108]|"
          "lea rsi,[rsp+0x58]|call q[0x64e0fa0]|mov r12,q[rsp+0x108]")
    check(p.read(0x431b95, 7) == b"\x04dhs/\xc0\0", "writer prefix")
    p.bind(0x64e0f98, 0x1546700)
    p.bind(0x64e0fa0, 0x1546000)
    p.seq(a, 0x2cb, "mov q[rbx+0x48],r12")
    p.seq(a, 0x3c2, "mov rbx,rax|jmp +3dd")
    drop = 0x3d545e0 if a in (0x3d4c7c0, 0x3d4cbe0, 0x3d4d000) else 0x57d79d0
    drops = p.seq(a, 0x3dd, f"lea rdi,[rsp+0x10]|call {drop:#x}|jmp +401")
    p.seq(drop, 0, "push rbx|mov rbx,rdi|mov rsi,q[rdi]|test rsi,rsi|je +18|"
          "mov rdi,q[rbx+8]|xor edx,edx|call q[0x64df4a0]|mov rax,q[rbx+0x18]|"
          "lock dec q[rax]|jne +30|add rbx,0x18|mov rdi,rbx|pop rbx|jmp q[0x64e20f0]|pop rbx|ret")
    p.bind(0x64e20f0, 0x1697b60)
    extra_drop = {0x3d4cbe0: 0x392e6b0, 0x3d4c7c0: 0x3934540, 0x3d4d000: 0x392dd50,
                  0x57c58d0: 0x524a160, 0x57c5cf0: 0x5246b60, 0x57c6110: 0x524a160}[a]
    p.seq(a, 0x401, f"cmp b[rsp+0xc],0|jne +412|lea rdi,[rsp+0x40]|call {extra_drop:#x}")
    p.seq(a, 0x412, "mov rdi,rbx|call 0x63f0a50")
    return dict(role="writer predicate", name_slot=hex(CELL + NAME),
                constants=[imm(gate[i]) for i in (1, 2, 4, 6, 7)],
                kind_from="sil", absent=hex(a+0x1ed), create=hex(a+0x206),
                output_tag_store=hex(a+0x2cb), unwind_drop=hex(imm(drops[1])),
                conditional_drop=hex(extra_drop))


def consumer(p, hit, row):
    a, pc, field = hit
    off = pc - a
    path = a in (FAST, SLOW, OWNER, HUB, GUARD)
    reg = {OWNER: "r15", GUARD: "rbx"}.get(a, "r14")
    p.seq(a, off, f"mov {reg},q[0x64e0918]|mov eax,d[{reg}+0x50]|test eax,eax")
    block = list(p.fun(a).values())
    jump = p.op(a, block[list(p.fun(a)).index(pc) + 3].address - a)
    check(jump.mnemonic == "jne", "ready state must fall through")
    slow = imm(jump) - a
    join = jump.address + jump.size - a
    table = 0x6408970 if path else 0x6411220
    anchor = p.op(a, slow)
    holder = anchor.operands[0].mem.disp
    pointer = p.op(a, slow + anchor.size)
    outer = p.op(a, slow + anchor.size + pointer.size).operands[0].mem.disp
    check(holder != outer and holder % 8 == outer % 8 == 0, "capture stack slots")
    steps = p.seq(a, slow, f"mov q{stack(holder)},{reg}|lea rax,{stack(holder)}|"
                  f"mov q{stack(outer)},rax|lea rdi,[{reg}+0x50]|lea rcx,[{table:#x}]|"
                  f"lea r8,[{table+40:#x}]|lea rdx,{stack(outer)}|mov esi,1|"
                  f"call q[0x64df9f0]|jmp +{join:x}")
    check(reg in ("r14", "r15", "rbx"), "caller-saved register cannot span Once")
    dispatch = steps[-2].address
    landing = {FAST: 0, SLOW: 0, OWNER: 0x1b7, HUB: 0x365, GUARD: 0x2ee}.get(a, 0x3c2)
    exception = p.pad(a, dispatch, landing)
    if a in (FAST, SLOW):
        route = evm_path(p, a, join)
    elif path:
        route = core_path(p, a, off, reg, join)
    else:
        route = router(p, a, join)
    return dict(start=hex(a), field=hex(field), load=hex(pc), guard_test=hex(jump.address),
                slow=hex(a + slow), join=hex(a + join), guard=hex(CELL + STATE),
                compiler_alias=row["compiler_symbol"], cell_register=reg,
                rdx_stack_chain=[outer, holder, hex(CELL)], vtable=hex(table),
                closure=hex(p.relative(table + 32)), once_call=hex(dispatch),
                slow_exception=exception, consumption=route)


def references(p, targets):
    """Scan only near call/jump encodings. Require an actual instruction in an enclosing FDE."""
    sec = p.img.secs[".text"]
    base, size = sec["address"], sec["size"]
    body = p.read(base, size, ".text")
    starts = sorted(p.fdes)
    results = []
    for m in re.finditer(b"[\xe8\xe9]", body):
        if m.start() + 5 > size:
            continue
        pc = base + m.start()
        target = pc + 5 + struct.unpack_from("<i", body, m.start()+1)[0]
        if target not in targets:
            continue
        owner = starts[bisect.bisect_right(starts, pc)-1]
        if not owner <= pc < p.fdes[owner]["end"]:
            continue
        ins = p.fun(owner).get(pc)
        if ins and ins.mnemonic in ("call", "jmp") and imm(ins) == target:
            p.op(owner, pc-owner)
            results.append([hex(owner), hex(pc), hex(target), ins.mnemonic])
    return results


def reaching(p, a, goal, names, preserved):
    # Backward ordinary-flow search stops at every reaching write. A call clobbers
    # caller-saved registers. RBP is callee-saved. No asynchronous/exception entry.
    pred = collections.defaultdict(set)
    for addr, i in p.fun(a).items():
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM, f"computed branch at {addr:#x}")
            pred[imm(i)].add(addr)
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            pred[addr + i.size].add(addr)
    live, pending = set(), [a]
    succ = collections.defaultdict(set)
    for node, incoming in pred.items():
        for origin in incoming:
            succ[origin].add(node)
    while pending:
        addr = pending.pop()
        if addr not in live:
            live.add(addr)
            pending.extend(succ[addr])
    check(goal in live, "unreachable search point")
    work = list(pred[goal] & live)
    seen, results = set(), set()
    while work:
        addr = work.pop()
        if addr in seen:
            continue
        seen.add(addr)
        i = p.op(a, addr - a)
        if names & {i.reg_name(r) for r in i.regs_access()[1]}:
            results.add(addr)
        elif addr == a:
            results.add(a)
        else:
            check(preserved or i.mnemonic != "call", "argument clobber")
            check(pred[addr] & live, "orphan control flow")
            work.extend(pred[addr] & live)
    return sorted(results), len(seen)


def alias_chain(p):
    # Normal return of the RPC-constructing branch. The input's actual flag remains unknown.
    defs, visited = reaching(p, RPC, 0x51d0499, {"rbp", "ebp", "bp", "bpl"}, True)
    check(defs == [0x51cf728, 0x51cfde6], "owner tag definitions")
    for pc in defs:
        p.seq(RPC, pc-RPC, "movabs rbp,0x8000000000000000")
    p.seq(RPC, 0x1130, "test r14b,r14b|je +1384|mov q[rsp+0x288],rbp|"
          "lea rdi,[rsp+0x620]|lea rsi,[rsp+0x288]|call 0x57c4420|"
          "lea rdi,[rsp+0x620]|xor esi,esi|call 0x4e33ef0|mov r12,rax|"
          "mov q[rsp+0x40],rax|add r12,0x10|lea rdi,[rsp+0x288]|mov esi,0x17|"
          "mov rdx,r12|call 0x57c5cf0|lea rdi,[rsp+0x620]|lea rdx,[rsp+0x288]|"
          "mov rsi,r12|call 0x5b57a00")
    p.seq(OWNER, 0xba, "mov rax,q[rsp+0x48]|mov q[rsp+0x20],rax|movups xmm0,x[rsp+0x38]|"
          "movaps x[rsp+0x10],xmm0|mov q[rsp+0x40],0|mov q[rsp+0x48],2|mov w[rsp+0x50],0x100|"
          "lea rax,[rsp+0x10]|mov q[rsp+0x38],rax|lea rdi,[rsp+0x58]|lea rsi,[rsp+0x38]|call 0x5168300|"
          "mov rax,q[rbx+0x10]|mov q[r14+0x10],rax|movups xmm0,x[rbx]|"
          "movups x[r14],xmm0|mov rax,q[rsp+0x68]|mov q[r14+0x28],rax|"
          "movups xmm0,x[rsp+0x58]|movups x[r14+0x18],xmm0")
    p.seq(HUB, 0xfb, "mov q[rsp+0x38],0|mov q[rsp+0x40],2|mov w[rsp+0x48],0x100|"
          "mov q[rsp+0x28],rbx|lea rax,[rsp+0x78]|mov q[rsp+0x30],rax|"
          "lea rdi,[rsp+0x10]|lea rsi,[rsp+0x28]|call 0x5165970")
    p.seq(HUB, 0x132, "movabs r14,0x8000000000000000|cmp q[rbx],r14|jne +146|mov r12,r14|jmp +18c")
    p.seq(0x5165970, 0xb, "mov rbx,rdi|lea rdi,[rsp+8]|call 0x5b77f30")
    # RSI points at [owner, cache, start=0, end=2, little-endian shard bytes 0,1].
    p.seq(0x5b77f30, 0xb, "mov r15,q[rsi+0x18]|sub r15,q[rsi+0x10]|mov r14,r15|shl r14,4|"
          "mov rax,r15|shr rax,0x3c|setne al|movabs rcx,0x7ffffffffffffff8|cmp r14,rcx|"
          "seta cl|or cl,al|je +43")
    p.seq(0x5b77f30, 0x43, "mov rbx,rdi|test r14,r14|je +61|mov r12,rsi|mov rdi,r14|"
          "call q[0x64df480]|test rax,rax|je +c4|mov rsi,r12|jmp +69")
    p.seq(0x5b77f30, 0x69, "mov q[rsp+8],r15|mov q[rsp+0x10],rax|lea rcx,[rsp+0x18]|"
          "mov q[rsp+0x18],0|mov q[rsp+0x30],rax|mov q[rsp+0x20],rcx|mov q[rsp+0x28],0|"
          "lea rax,[rsp+0x20]|mov rdi,rsi|mov rsi,rax|call 0x543e5b0")
    p.seq(FOLD, 0x11, "mov rax,q[rdi+0x20]|mov q[rsp+0x30],rax|movups xmm0,x[rdi+0x10]|"
          "movaps x[rsp+0x20],xmm0|mov rax,q[rsi]|mov q[rsp+8],rax|mov r12,q[rsi+8]|"
          "mov r13,q[rsp+0x20]|mov rax,q[rsp+0x28]|mov q[rsp+0x18],rax|cmp r13,rax|"
          "je +161|mov rax,q[rdi]|mov q[rsp+0x10],rax|mov r15,q[rdi+8]|"
          "mov rax,q[rsi+0x10]|lea r14,[rsp+0x48]|mov rcx,r12|shl rcx,4|lea rbx,[rcx+rax]|add rbx,8")
    p.seq(FOLD, 0x70, "movzx ebp,b[rsp+r13+0x30]|mov rcx,q[r15]|mov r8,q[r15+8]|"
          "movzx edx,bpl|lea rdi,[rsp+0xa0]|mov rsi,q[rsp+0x10]|call 0x57c6530")
    p.seq(FOLD, 0xf1, "mov edi,0x68|call q[0x64df480]|test rax,rax|je +17b|inc r13")
    p.seq(FOLD, 0x148, "mov b[rbx-8],bpl|mov q[rbx],rax|inc r12|add rbx,0x10|cmp q[rsp+0x18],r13|jne +70")
    p.pad(FOLD, FOLD + 0x8e, 0x18d)
    p.seq(FOLD, 0x18d, "mov rbx,rax|mov rax,q[rsp+8]|mov q[rax],r12|mov rdi,rbx|call 0x63f0a50")
    for pc, i in p.fun(FOLD).items():
        if not 0x70 <= pc-FOLD <= 0x15b:
            continue
        i = p.op(FOLD, pc - FOLD)
        if i.group(cs.CS_GRP_JUMP):
            check(pc - FOLD in (0xff, 0x15b), "unexpected early exit")
        if pc != FOLD + 0x101:
            check(not {"r13", "r13d", "r13w", "r13b"} & {i.reg_name(k) for k in i.regs_access()[1]},
                  "loop counter")
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE and op.mem.base == cs.x86.X86_REG_RSP:
                check(op.mem.index == 0 and not (op.mem.disp < 56 and op.mem.disp + op.size > 16),
                      "iterator owner or end overwritten")
    src, _ = reaching(p, 0x57c6530, 0x57c65dc, {"rsi", "esi", "si", "sil"}, False)
    check(src == [0x57c6530], "guard owner argument")
    p.seq(0x57c6530, 0x94, "mov r12,q[rax+rdi*8+8]|lock inc q[r12]|jle +919|"
          "mov q[rsp+0x140],r12|mov rdi,rsi|call 0x5a007c0")
    p.seq(GROUP, 0xd, "mov rbx,rdx|mov r15,rsi|mov r14,rdi|lea rdi,[rsp+0xb0]|"
          "mov esi,0x15|mov rdx,r15|call 0x57c58d0|lea rdi,[rsp+0x1a8]|"
          "mov esi,0x16|mov rdx,r15|call 0x57c6110")
    return dict(root=hex(RPC), branch="0x51d0493", tag_definitions=list(map(hex, defs)),
                visited=visited, call_pcs=["0x51d04b1", "0x51d04c0", "0x4e3401d", "0x5165983",
                                          "0x5b77fcf", "0x543e63e", "0x57c65df"],
                iterations=[0, 1], ordered_sites=[hex(k) for k in
                                                  [OWNER, HUB, GUARD, GUARD, 0x57c5cf0,
                                                   0x57c58d0, 0x57c6110]])


def router_kinds(p, direct, selected):
    observed = {}
    for owner, at, addr, mode in direct:
        dst = int(addr, 0)
        if dst not in selected:
            continue
        a, pc = int(owner, 0), int(at, 0)
        check(mode == "call" and addr not in observed, "ambiguous router caller")
        defs, _ = reaching(p, a, pc, {"rsi", "esi", "si", "sil"}, False)
        check(len(defs) == 1, "ambiguous router kind")
        i = p.op(a, defs[0] - a)
        check(i.mnemonic == "mov" and i.reg_name(i.operands[0].reg) == "esi", "kind ABI")
        observed[addr] = dict(call=at, owner=owner, kind_definition=hex(defs[0]), kind=imm(i))
    check(sorted(d["kind"] for d in observed.values()) == [21, 22, 23, 26, 27, 28],
          "observed direct caller kinds")
    return observed


def publication(p):
    """Outside the first-party census. Follow restoration and shell output to the shared cell."""
    a, writer, shell = 0x1502f90, 0x15024a0, 0x1535fd0
    for slot, fn in [(0x64e09e0, 0x1505a50), (0x64e09e8, writer), (0x64e09f0, a),
                     (0x64e0978, 0x1501360), (0x64e09f8, 0x5ca5110),
                     (0x64e0928, 0x1500a60), (0x64e0938, 0x5cab560), (0x64e09b0, 0x5c8e8c0)]:
        p.bind(slot, fn)
    check(a not in {int(row["start"], 0) for row in table(INTEGRATION / "profiles.tsv")},
          "staging now inside first-party scope")
    p.seq(0x44681e0, 0x33e, "call q[0x64e09e0]|test rax,rax|je +351|mov rcx,q[rax]|"
          "mov rdi,rax|call q[rcx]")
    p.seq(0x1505a50, 0x19, "call q[0x64e0950]|test al,al|je +2a|xor eax,eax|jmp +ed")
    p.bind(0x64e0950, 0x1500d20)
    p.seq(0x1505a50, 0xaa, "call q[0x64e0928]|test al,al|jne +d7|mov d[rsp+0x48],0x1ff|"
          "mov b[rsp+0x4c],1|lea rdi,[rsp+0x48]|mov rsi,r13|mov rdx,r12|call q[0x64e0940]|"
          "test rax,rax|jne +10a|mov edi,1|xor esi,esi|mov rdx,r15|mov rcx,r14|mov r8,rbx|"
          "call q[0x64e09e8]")
    p.seq(0x44681e0, 0x5af, "call 0x422f320|test rax,rax|je +5c1")
    p.seq(0x422f320, 0x1f0, "call q[0x64e0028]|mov rbx,rax|test rax,rax|jne +21b|mov rdi,r12|"
          "mov rsi,r13|mov rdx,r15|mov rcx,r14|mov r8,q[rsp+0x80]|call q[0x64e09e8]")
    # Writer and shell pass newly formatted relative fragments, both via 0x64e09f0.
    p.seq(writer, 0x27, "lea r15,[rsp+0x20]|mov rdi,r15|call q[0x64e0978]|mov q[rsp+8],r15|"
          "lea rax,[0x14fcb40]|mov q[rsp+0x10],rax|lea rsi,[0x44b7f0]|lea rdi,[rsp+0x70]|"
          "lea rdx,[rsp+8]|call q[0x64df6e8]")
    p.seq(writer, 0x74, "mov r15,q[rsp+0x70]|mov r12,q[rsp+0x78]|mov rdx,q[rsp+0x80]|"
          "lea rdi,[rsp+8]|mov rsi,r12|call q[0x64e09f0]|test r15,r15|je +a7|mov rdi,r12|"
          "mov rsi,r15|xor edx,edx|call q[0x64df4a0]|mov r15,q[rsp+0x10]|mov r12,q[rsp+0x18]|"
          "mov rdi,r15|mov rsi,r12|mov rdx,rbp|mov rcx,r13|call q[0x64e09f8]")
    p.pad(writer, 0x150252e, 0x1ed)
    p.seq(writer, 0x1ed, "mov rbx,rax|test r15,r15|je +229|mov rdi,r12|mov rsi,r15|jmp +221")
    p.seq(writer, 0x221, "xor edx,edx|call q[0x64df4a0]|mov rdi,rbx|call 0x63f0a50")
    p.seq(shell, 0x25, "mov rdi,rbx|call q[0x64e0978]|mov q[rsp+0x20],rbx|lea rbx,[0x1531e10]|"
          "mov q[rsp+0x28],rbx|lea rsi,[0x446bb2]|lea rdi,[rsp+0xa0]|lea rdx,[rsp+0x20]|"
          "call q[0x64df6e8]|mov r14,q[rsp+0xa0]|mov r13,q[rsp+0xa8]|mov rdx,q[rsp+0xb0]|"
          "lea r15,[rsp+0x70]|mov rdi,r15|mov rsi,r13|call q[0x64e09f0]")
    p.pad(shell, 0x153604c, 0x593)
    check(p.read(0x44b7f0, 31) == b"\x1cfu_write_string_to_file_tmp/\xc0\0", "writer fragment")
    check(p.read(0x446bb2, 16) == b"\rshell_rs_out/\xc0\0", "shell fragment")
    p.seq(a, 0x11, "mov rbx,rdi|mov q[rsp+0xa8],rsi|mov q[rsp+0xb0],rdx|lea rax,[0x465a0e]|"
          "mov q[rsp+0xb8],rax|mov q[rsp+0xc0],3|mov r14,q[0x64e0918]|mov eax,d[r14+0x50]|"
          "test eax,eax|jne +30e|add r14,0x18|mov q[rsp+8],r14|lea r12,[0x14fcb40]|"
          "mov q[rsp+0x10],r12|lea rax,[rsp+0xb8]|mov q[rsp+0x18],rax|lea rax,[0x15ebba0]|"
          "mov q[rsp+0x20],rax|lea rcx,[rsp+0xa8]|mov q[rsp+0x28],rcx|mov q[rsp+0x30],rax|"
          "lea rsi,[0x440e47]|lea rdi,[rsp+0x70]|lea rdx,[rsp+8]|call q[0x64df6e8]|"
          "mov r14,q[rsp+0x80]|mov q[rsp+0x60],r14|movups xmm0,x[rsp+0x70]|movaps x[rsp+0x50],xmm0")
    p.seq(a, 0x30e, "mov q[rsp+0x70],r14|lea rax,[rsp+0x70]|mov q[rsp+8],rax|lea rdi,[r14+0x50]|"
          "lea rcx,[0x63fc070]|lea r8,[0x63fc008]|lea rdx,[rsp+8]|mov esi,1|call q[0x64df9f0]|jmp +52")
    p.pad(a, 0x15032c9, 0)
    for display in (0x14fcb40, 0x1531e10):
        p.seq(display, 0, "mov rax,rsi|mov rsi,q[rdi+8]|mov rdx,q[rdi+0x10]|mov rdi,rax|jmp q[0x64df720]")
    p.seq(0x15ebba0, 0, "mov rax,rsi|mov rsi,q[rdi]|mov rdx,q[rdi+8]|mov rdi,rax|jmp q[0x64df720]")
    check(p.read(0x465a0e, 3) == b"tmp" and p.read(0x440e47, 8) == b"\xc0\x01/\xc0\x01/\xc0\0",
          "staging template")
    check(p.read(0x438859, 8) == b"\x05/tmp/\xc0\0", "fallback template")
    # Error conversion may unwind. On normal return, a second error discards the fallback.
    p.seq(a, 0x149, "call q[0x64e0928]|test al,al|jne +2ab|mov d[rsp+0x70],0x1ff|"
          "mov b[rsp+0x74],1|lea rdi,[rsp+0x70]|mov rsi,r15|mov rdx,r14|call q[0x64e0940]|"
          "test rax,rax|je +2ab|lea rdi,[rsp+8]|mov rsi,rax|call 0x1500b90|mov r13,rax|"
          "lea rax,[rsp+0x50]|mov q[rsp+0x70],rax|mov q[rsp+0x78],r12|lea rsi,[0x438859]|"
          "lea rdi,[rsp+8]|lea rdx,[rsp+0x70]|mov q[rsp+0x48],r13|call q[0x64df6e8]|"
          "mov r15,q[rsp+0x10]|mov r14,q[rsp+0x18]")
    p.seq(a, 0x1d3, "mov r12,q[rsp+8]")
    p.seq(a, 0x24c, "call q[0x64e0928]|test al,al|jne +2d1|mov d[rsp+0x70],0x1ff|"
          "mov b[rsp+0x74],1|lea rdi,[rsp+0x70]|mov rsi,rbp|mov rdx,r13|call q[0x64e0940]|"
          "test rax,rax|je +2d1|lea rdi,[rsp+8]|mov rsi,rax|call 0x1500b90|mov rcx,q[rax]|"
          "mov rdi,rax|call q[rcx]|test r12,r12|je +2a1|mov rdi,r15|mov rsi,r12|xor edx,edx|"
          "call q[0x64df4a0]|mov rdi,q[rsp+0x48]|mov rax,q[rdi]|call q[rax]|"
          "mov rax,q[rsp+0x60]|mov q[rbx+0x10],rax|movaps xmm0,x[rsp+0x50]|movups x[rbx],xmm0|"
          "mov rax,rbx")
    p.seq(a, 0x2d1, "mov q[rbx],r12|mov q[rbx+8],r15|mov q[rbx+0x10],r14|mov rdi,q[rsp+0x48]|"
          "mov rax,q[rdi]|call q[rax]|mov rsi,q[rsp+0x50]|test rsi,rsi|je +2bc|"
          "mov rdi,q[rsp+0x58]|xor edx,edx|call q[0x64df4a0]|jmp +2bc")
    for off, pad in [(0x16f, 0x371), (0x1b3, 0x344), (0x26e, 0x349)]:
        p.pad(a, a + off, pad)
    return dict(start=hex(a), load="0x1502fcf", force="0x15032c9", join="0x1502fe2",
                marker="0x446851e", height="0x446878f", writer="0x150252e", shell="0x153604c",
                table=force_table(p, 0x63fc070), args=[hex(CELL + 24), "tmp", "fragment"],
                fallback_prefix="/tmp/", primary_return="0x150323b", fallback_return="0x1503261",
                double_error_if_drops_return="primary")


def missing_name(p):
    # A missing field can perform a second directory selection while CELL still holds INIT.
    parser, outer, fallback, path = 0x17771b0, 0x1775dd0, 0x1773fd0, 0x1772fa0
    p.seq(outer, 0x49, "call 0x17771b0")
    p.pad(outer, outer + 0x49, 0xec)
    p.seq(parser, 0x7c, "cmp edi,0x5b|je +7d5|cmp edi,0x7b|jne +b8a")
    p.seq(parser, 0xc7, "mov b[rsp+7],0x4f")
    p.seq(parser, 0x100, "cmp edi,0x7d|je +880")
    field = int.from_bytes(b"aws_name", "little")
    p.seq(parser, 0x1a7, "cmp q[rsp+0x18],8|jne +1c3|"
          f"movabs rax,{field:#x}|cmp q[r12],rax|je +708")
    p.seq(parser, 0x708, "cmp b[rsp+7],0x4f|jne +cba")
    p.seq(parser, 0x777, "call 0x1773070|cmp b[rsp+0x28],1|je +a93|"
          "movzx eax,b[rsp+0x29]|mov b[rsp+7],al")
    p.seq(parser, 0x86a, "cmp ecx,0x5d|jne +8a1|xor ebp,ebp|call q[0x64e23f8]")
    p.seq(parser, 0x880, "movzx eax,b[rsp+7]|xor ebp,ebp|cmp al,0x4f|jne +891|call q[0x64e23f8]")
    for off in (0x871, 0x88b):
        p.pad(parser, parser+off, 0)
    p.bind(0x64e23f8, fallback)
    p.bind(0x64e23e0, path)
    p.bind(0x64e2400, 0x1775500)
    p.bind(0x64df6a0, 0x1680c30)
    p.seq(path, 9, "mov r14,rdi|mov rdi,rsp|call q[0x64e23e8]|mov rbx,q[rsp+8]|"
          "mov rdx,q[rsp+0x10]|lea r15,[rsp+0x18]|mov rdi,r15|mov rsi,rbx|"
          "call q[0x64e23f0]|mov q[rsp+0x30],r15|lea rax,[0x1772f80]|"
          "mov q[rsp+0x38],rax|lea rsi,[0x44205d]|lea rdx,[rsp+0x30]|mov rdi,r14|"
          "call q[0x64df6e8]")
    p.seq(0x1772f80, 0, "mov rax,rsi|mov rsi,q[rdi+8]|mov rdx,q[rdi+0x10]|mov rdi,rax|jmp q[0x64df720]")
    p.seq(fallback, 9, "lea rdi,[rsp+0x10]|call q[0x64e23e0]|mov rbx,q[rsp+0x18]|"
          "mov rdx,q[rsp+0x20]|lea rdi,[rsp+0x28]|mov rsi,rbx|call q[0x64e09c0]")
    p.seq(fallback, 0x41, "mov rbx,q[rsp+0x28]|mov rax,rbx|neg rax|jo +91|mov r14,q[rsp+0x30]|"
          "mov rsi,q[rsp+0x38]|mov rdi,r14|call 0x1778840|mov rdi,rax|mov rsi,rdx|"
          "call q[0x64e2400]|cmp al,0x4f|je +c2")
    p.seq(fallback, 0x91, "mov rax,q[rsp+0x30]|mov q[rsp+0x10],rax|lea rdi,[0x481f8a]|"
          "lea rcx,[0x6411298]|lea r8,[0x64111d8]|lea rdx,[rsp+0x10]|mov esi,0x2b|"
          "call q[0x64df6a0]|jmp +e7|lea rdi,[0x481f8a]|lea rcx,[0x6411278]|"
          "lea r8,[0x64111f0]|lea rdx,[rsp+0xf]|mov esi,0x2b|call q[0x64df6a0]|ud2")
    check(p.read(0x481f8a, 43) == b"called `Result::unwrap()` on an `Err` value",
          "unwrap diagnostic")
    p.pad(fallback, fallback + 0xba, 0xfb)
    p.pad(fallback, fallback + 0xe1, 0x110)
    p.seq(fallback, 0xfb, "mov r15,rax|lea rdi,[rsp+0x10]|call 0x1774cf0|jmp +126")
    p.seq(fallback, 0x110, "mov r15,rax|test rbx,rbx|je +126|mov rdi,r14|mov rsi,rbx|"
          "xor edx,edx|call q[0x64df4a0]|mov rdi,r15|call 0x63f0a50")
    p.seq(outer, 0xec, "mov rbx,rax|mov rsi,q[rsp+8]|test rsi,rsi|je +106|mov rdi,q[rsp+0x10]|"
          "xor edx,edx|call q[0x64df4a0]|mov rdi,rbx|call 0x63f0a50")
    p.seq(0x17783e0, 0x177, "mov r13,rax|test r12,r12|je +192|mov rdi,r15|mov rsi,r12|"
          "xor edx,edx|call q[0x64df4a0]|jmp +192")
    p.seq(0x17783e0, 0x192, "test rbx,rbx|je +1a5|mov rdi,r14|mov rsi,rbx|"
          "xor edx,edx|call q[0x64df4a0]|mov rdi,r13|call 0x63f0a50")
    return dict(lookup=hex(fallback), missing=hex(parser+0x88b), array=hex(parser+0x871),
                home_again=hex(path+15), directory_again=hex(path+0x2a),
                file_suffix=p.suffix(0x44205d, "/aws_name"),
                unwrap_read=hex(fallback+0xba), unwrap_name=hex(fallback+0xe1),
                unwind_resume=["0x17740f9", "0x1775ed9", "0x1778588", "0x177876a", "0x5c87f67"])


def names(p):
    # Recover the names directly from the target formatter, not from a submitted name list.
    a = 0x1774e60
    first = p.seq(a, 0, "mov rax,rsi|movzx ecx,b[rdi]|lea rdx,[0x481bd0]|"
                  "movsxd rcx,d[rdx+rcx*4]|add rcx,rdx|jmp rcx")
    base, arms = rip(first[2]), set()
    tags = []
    for number in range(79):
        dest = base + int.from_bytes(p.read(base + 4*number, 4), "little", signed=True)
        pieces = list(p.fun(a))
        i = pieces.index(dest)
        start = p.op(a, dest-a)
        va, length = rip(start), imm(p.op(a, pieces[i+1]-a))
        check(va and 1 <= length < 64, "name literal bounds")
        count = str(length) if length < 10 else hex(length)
        code = p.seq(a, dest-a, f"lea rsi,[{va:#x}]|mov edx,{count}|mov rdi,rax|jmp q[0x64df720]")
        arms.update(k.address for k in code)
        tags.append(p.read(va, length).decode("ascii"))
    check(len(set(tags)) == 79 and arms == set(p.fun(a)) - {i.address for i in first},
          "display arms are not a permutation")
    check(tags[33] == "NvTestnet", "unexpected ordinary fallback")
    return tags


def gate(routers, kinds, tags):
    # Model the two branch forms, preserving the wrapping byte addition and low shifted bit.
    constants = {tuple(site["consumption"]["constants"]) for site in routers}
    check(len(constants) == 1, "heterogeneous predicates")
    shift, limit, mask, bump, bound = constants.pop()
    def chosen(n, k):
        x, y = (n + shift) & 255, (k + bump) & 255
        if x >= limit:
            return y >= bound
        return ((int(y < bound) | (mask >> x)) & 1) == 0
    skip = {n for n in range(256) if not chosen(n, 21)}
    check(skip == {10, *range(19, 27), 32}, "suppressed bytes")
    pairs = 0
    for n in range(256):
        for k in range(256):
            expected = k in (21, 22, 23) and n not in skip
            check(chosen(n, k) == expected, "gate matrix")
            pairs += int(expected)
    matrix = []
    for n, label in enumerate(tags):
        matrix.append([n, label] + [int(chosen(n, k)) for k in (21, 22, 23, 26, 27, 28)])
    for item in kinds.values():
        k = item["kind"]
        item.update(writer_on_returned_error=chosen(33, k),
                    enabled_among_display_tags=sum(chosen(tag, k) for tag in range(len(tags))))
    return dict(all_byte_pairs=65536, writer_pairs=pairs,
                suppressed_names={str(i): tags[i] for i in sorted(skip)},
                direct_tag_pairs=len(tags) * len(kinds), direct_writer_pairs=sum(sum(r[2:]) for r in matrix),
                ordinary_error_name=tags[33]), matrix


def outcomes(init, sites, kinds):
    # Distinguish the call inputs. These tables describe branch consequences only.
    fmt = {int(s["start"], 0): s["consumption"] for s in sites}
    rows, states = [], collections.Counter()
    for first in ("directory", "other", "error"):
        for second in (["unused"] if first == "directory" else ["directory", "other", "error"]):
            needs = second in ("other", "error")
            chosen = init["selector"]["cham" if first == "directory" else "hl"]
            for create in (["success", "error"] if needs else ["unused"]):
                for last in (["unused"] if create == "error" else ["directory", "other", "error"]):
                    if create == "error":
                        effect = "creation diagnostic"
                    elif last != "directory":
                        effect = "recheck diagnostic"
                    else:
                        effect = "reach name reader"
                    states[effect] += 1
                    rows.append([first, second, create, last, chosen, effect])
    check(states == {"creation diagnostic": 4, "recheck diagnostic": 14, "reach name reader": 7},
          "directory cases")
    roots = []
    for home in ("", "example", "example/"):
        for choice in ("cham", "hl"):
            root = home + init["selector"][choice]
            roots.append(dict(home=home, selected=root,
                              core=root + fmt[HUB]["suffix"],
                              fast=root + "".join(fmt[FAST]["suffixes"]),
                              slow=root + "".join(fmt[SLOW]["suffixes"]),
                              config=root + init["code"] + init["reader"]["suffix"]))
    check(len({fmt[a]["suffix"] for a in (HUB, OWNER, GUARD)}) == 1, "different default paths")
    check(all(fmt[a]["custom_suffix"] == "" for a in (HUB, OWNER, GUARD)), "custom append")
    for tag in (0, 1, MIN-1, MIN, MIN+1, 2*MIN-1):
        signed = tag if tag < MIN else tag - 2*MIN
        check((not -MIN <= -signed < MIN) == (tag == MIN), "signed subtract overflow")
    owner = [v["kind"] for v in kinds.values() if v["writer_on_returned_error"]]
    check(sorted(owner) == [21, 22, 23], "ordinary error writer result")
    return dict(directory_outcomes=dict(states), illustrative_strings=roots), rows


def reject_tests(p, hits, rows, kinds, direct):
    """Mutate only decoded evidence or the private relocation view, after the target hash check."""
    failed = []
    def damage(a, addr, pos, bit, label, validate):
        original = p.fun(a)[addr]
        data = bytearray(original.bytes)
        data[pos] ^= bit
        alt, = list(p.md.disasm(bytes(data), addr))
        check(alt.size == original.size and form(alt) != form(original), "ineffective control")
        p.alter[addr] = alt
        try:
            validate()
        except ValueError:
            failed.append([label, hex(addr), form(original), form(alt)])
        else:
            raise AssertionError(f"accepted {label} at {addr:#x}")
        finally:
            p.alter.clear()

    def displacement(a, pc, mask, label, validate):
        op = p.fun(a)[pc]
        check(op.disp_size > 0, "no displacement")
        damage(a, pc, op.disp_offset, mask, label, validate)

    def slot(at, other, label, validate):
        before = p.relocs[at]
        check(other != before[2], "unchanged slot")
        p.relocs[at] = (8, 0, other)
        try:
            validate()
        except ValueError:
            failed.append([label, hex(at), hex(before[2]), hex(other)])
        else:
            raise AssertionError(f"accepted relocation {at:#x}")
        finally:
            p.relocs[at] = before

    for hit, row in zip(hits, rows):
        a, pc, _ = hit
        test = lambda: consumer(p, hit, row)
        details = test()
        displacement(a, pc, 8, "wrong GOT field", test)
        displacement(a, pc + p.fun(a)[pc].size, 8, "wrong guard", test)
        displacement(a, int(details["slow"], 0), 8, "broken stack chain", test)
        join = int(details["join"], 0)
        if details["consumption"]["role"] == "writer predicate":
            displacement(a, join, 8, "routing byte offset", test)
            damage(a, a + 0x1d4, 1, 1, "name mask", test)
        else:
            damage(a, join, -1, 8, "select other String", test)
        if a in (OWNER, HUB, GUARD):
            damage(a, pc-2, 0, 1, "invert custom guard", test)
    slot(CELL, INIT + 16, "initializer relocation", p.text_scan)
    slot(CELL, p.relative(0x64fd958), "same-image alternate initializer", p.text_scan)
    slot(0x6408970 + 32, p.relative(0x6476b40), "other LazyLock callback",
         lambda: force_table(p, 0x6408970))
    slot(GOT, CELL + 8, "interior pointer", p.text_scan)
    for table in (0x6408970, 0x6411220, 0x63fc070):
        slot(table + 32, p.relative(table + 24), "substitute shim", lambda: force_table(p, table))
        callback = p.relative(table + 32)
        displacement(callback, callback + 0x27, 16, "overlap payload stores",
                     lambda: force_table(p, table))
        damage(callback, callback + 0x1b, 0, 1, "invert poison test", lambda: force_table(p, table))
    displacement(ONCE, ONCE + 0xf4, 8, "dispatch shim", lambda: once(p))
    damage(ONCE, ONCE + 0x1ef, 1, 1, "different poison state", lambda: once(p))
    damage(0x17783e0, 0x177845c, -1, 1, "read fallback byte", lambda: file_name(p))
    damage(0x17783e0, 0x177852c, 1, 1, "parse fallback byte", lambda: file_name(p))
    damage(0x17780c0, 0x1778149, 0, 1, "directory branch", lambda: select_directory(p))
    damage(0x17780c0, 0x17781e6, 0, 1, "creation branch", lambda: select_directory(p))
    damage(INIT, 0x1778655, 1, 1, "directory recheck", lambda: initialize(p))
    displacement(INIT, 0x17786b4, 8, "selected directory store", lambda: initialize(p))
    displacement(INIT, 0x17786ce, 8, "name store", lambda: initialize(p))
    displacement(DISPLAY, DISPLAY + 3, 8, "display data pointer", lambda: initialize(p))
    for pc in (0x51cf728, 0x51cfde6):
        damage(RPC, pc, 2, 1, "lose default tag", lambda: alias_chain(p))
    displacement(OWNER, OWNER + 0x104, 8, "owner output layout", lambda: alias_chain(p))
    damage(HUB, HUB + 0x10d, -1, 1, "shard order", lambda: alias_chain(p))
    displacement(FOLD, FOLD + 0x70, 1, "shard indexing", lambda: alias_chain(p))
    damage(HUB, HUB + 0x104, -4, 1, "loop bound", lambda: alias_chain(p))
    displacement(FOLD, FOLD + 0x89, 8, "change owner in loop", lambda: alias_chain(p))
    for route in kinds.values():
        a, pc = int(route["owner"], 0), int(route["kind_definition"], 0)
        original = p.fun(a)[pc]
        damage(a, pc, original.imm_offset, 1, "direct router kind",
               lambda: router_kinds(p, direct, {int(k, 0) for k in kinds}))
    damage(0x17771b0, 0x1777a39, 0, 1, "missing-name dispatch", lambda: missing_name(p))
    displacement(0x1772fa0, 0x1772fca, 8, "fallback directory selector", lambda: missing_name(p))
    damage(0x1773fd0, 0x177401c, 0, 1, "fallback read error", lambda: missing_name(p))
    damage(0x1773fd0, 0x177403c, -1, 1, "fallback name sentinel", lambda: missing_name(p))
    for offset, label in ((0x3f, "staging GOT"), (0x321, "staging force table"),
                          (0x328, "staging caller location"), (0x18e, "staging fallback input"),
                          (0x2ab, "double error return"), (0x2d8, "fallback return")):
        displacement(0x1502f90, 0x1502f90 + offset, 8, label, lambda: publication(p))
    damage(0x1502f90, 0x1502fe2, -1, 8, "staging changes String", lambda: publication(p))
    return failed


def tab(header, rows):
    stream = io.StringIO()
    out = csv.writer(stream, delimiter="\t", lineterminator="\n")
    out.writerow(header)
    out.writerows(rows)
    return stream.getvalue().encode()


def analyze():
    p = Proof()
    hits, rows, scan = p.text_scan()
    sites = [consumer(p, hit, row) for hit, row in zip(hits, rows)]
    init = initialize(p)
    init["missing_name"] = missing_name(p)
    dispatch = once(p)
    staging = publication(p)
    routers = [r for r in sites if r["consumption"]["role"] == "writer predicate"]
    direct = references(p, {a for a, _, _ in hits})
    check(len(direct) == 19, "direct references")
    kinds = router_kinds(p, direct, {int(r["start"], 0) for r in routers})
    trace = alias_chain(p)
    gate_summary, matrix = gate(routers, kinds, names(p))
    directory_summary, directory_cases = outcomes(init, sites, kinds)
    counts = dict(collections.Counter(r["consumption"]["role"] for r in sites))
    check(counts == {"directory": 2, "default directory": 3, "writer predicate": 6},
          "unexpected consumer roles")
    instructions = []
    for a, pc in sorted(p.proofs):
        i = p.fun(a)[pc]
        instructions.append([hex(a), hex(pc), hex(pc - a), i.bytes.hex(), i.mnemonic, i.op_str,
                             hex(rip(i)) if rip(i) else ""])
    controls = reject_tests(p, hits, rows, kinds, direct)
    results = dict(sha256=TARGET, inputs=TOOLS_SHA, discovery=scan, roles=counts,
                   consumers=sites, publication_dependency=staging, once=dispatch, initialization=init, alias_chain=trace,
                   direct_targets=direct, caller_kinds=kinds, name_gate=gate_summary,
                   paths=directory_summary, call_unwind=p.lsda,
                   bytes_by_fde={k: v for k, v in p.seen.items() if int(k, 0) in {a for a, _ in p.proofs}},
                   relocation_evidence={hex(k): list(p.relocs[k]) for k in sorted(p.accessed)},
                   rejected=len(controls))
    print("Linux x86-64 #115", TARGET)
    print("Checked", scan["extents"], "Storage FDEs,", scan["bytes"], "bytes,", scan["instructions"],
          "instructions and", len(hits), "configuration sites")
    for r in sites:
        print(r["start"], r["consumption"]["role"], "load", r["load"], "Once", r["once_call"],
              "closure", r["closure"], "join", r["join"], "pad", r["slow_exception"]["landing"])
    print("RPC default tag definitions", trace["tag_definitions"])
    print("Normal RPC branch", trace["ordered_sites"])
    print("Initializer stores", init["writes"])
    print("Directory branch cases", directory_summary["directory_outcomes"])
    print("Staging dependency", staging["start"], "separate force", staging["force"],
          "callback", staging["table"]["called"], "double failure", staging["double_error_if_drops_return"])
    print("Name fallback", init["missing_name"])
    print("Name gate", gate_summary)
    print("Direct callers", len(direct), "Observed kind by router",
          {k: v["kind"] for k, v in kinds.items()})
    print("Rejected", len(controls), "mutations", dict(collections.Counter(row[0] for row in controls)))
    return {
        "records.json": (json.dumps(results, indent=2, sort_keys=True) + "\n").encode(),
        "instructions.tsv": tab(["fde", "pc", "offset", "bytes", "op", "operands", "rip_target"], instructions),
        "controls.tsv": tab(["case", "address", "before", "rejected"], controls),
        "directory.tsv": tab(["cham", "hl", "create", "recheck", "candidate", "outcome"], directory_cases),
        "names.tsv": tab(["byte", "display", "kind21", "kind22", "kind23", "kind26", "kind27", "kind28"], matrix),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in analyze().items():
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, f"mismatch in {name}")
        print(sha(data), name)

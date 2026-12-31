#!/usr/bin/env python3
"""RE-009: re-derive the #115 hash-signature tracker root subtree (slots 56/57).

Reads artifacts/node/115/hl-node as data (never executes it), binds every
selected function to its indexed .eh_frame FDE, decodes it with Capstone and
checks descriptor words, relocation slots, thunks, constants, runner group
lists, ordered reference sequences and exact instructions. Then rebuilds
records.json and the independent reference oracle and compares both with the
committed files. `--write` regenerates the two files instead of comparing.
"""

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]

import capstone  # noqa: E402
import reference  # noqa: E402
from elf_index import unwind_index  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# descriptor: (drop target or 0, size, align, visit, create)
DESCRIPTORS = {
    0x64A87F0: (0x56216F0, 0xB8, 8, 0x5AD0690, 0x5AD0630),
    0x64A8818: (0x5624F10, 0xB8, 8, 0x5AD07C0, 0x5AD0630),
    0x64BC438: (0x5B17910, 0x48, 8, 0x57C0EC0, 0x57C0DD0),
    0x64BC500: (0x5B18C60, 0x48, 8, 0x57C0E30, 0x57C0DD0),
    0x64BC460: (0x5B10E60, 0x18, 8, 0x5AB9E60, 0x5AB9E10),
    0x64BC528: (0x5B10E60, 0x18, 8, 0x5ABA900, 0x5AB9E10),
    0x64BB3A0: (0, 8, 8, 0x14199B0, 0x14196D0),
    0x64BC488: (0x5B0C050, 0x20, 8, 0x4DA2320, 0x4D9DB00),
    0x64BC4B0: (0, 8, 8, 0x1603EC0, 0x1603EB0),
    0x64BC4D8: (0, 0x22, 1, 0x5AD09F0, 0x5AD08F0),
    0x64BC550: (0, 0x22, 1, 0x5AD0940, 0x5AD08F0),
    0x64A61D8: (0x53DB5E0, 0x18, 8, 0x141B610, 0x141B600),
    0x64A6200: (0, 0x10, 8, 0x5868D30, 0x5868CD0),
    0x64A6228: (0x53DA7C0, 0x20, 8, 0x4DA0520, 0x4D9DB00),
    0x64A62A0: (0x53DAE80, 0x20, 8, 0x4D9EEA0, 0x4D9DB00),
    0x64B1158: (0, 8, 8, 0x1419900, 0x14196D0),
    0x64B1180: (0, 0, 1, 0x586A160, 0x57BA3E0),
    0x649A740: (0, 8, 8, 0x14199B0, 0x14196D0),
    0x649A6F0: (0, 8, 8, 0x14199B0, 0x14196D0),
    0x649C970: (0x4DF08B0, 0x48, 8, 0x534B8A0, 0x534B850),
    0x649C8A8: (0x4DF1AA0, 0x48, 8, 0x534BA80, 0x534B850),
    0x649A6C8: (0, 0x20, 1, 0x150D9A0, 0x150D990),
    0x649A718: (0, 0x20, 1, 0x41D4600, 0x41D45F0),
    0x649C920: (0x4DEEC20, 0x40, 8, 0x534B6F0, 0x534B5F0),
    0x649C768: (0, 0x20, 1, 0x44EADE0, 0x44E7EC0),
    0x649C790: (0, 0x48, 8, 0x153E250, 0x153E1F0),
    0x649CBC8: (0, 0x14, 1, 0x41F8050, 0x41F8040),
    0x649A790: (0, 0x14, 1, 0x41F8050, 0x43025F0),
    0x63FD930: (0, 0x20, 8, 0x141BC20, 0x141B7B0),
    0x63FD958: (0, 1, 1, 0x1419620, 0x14193F0),
    0x64BB2B0: (0x5B0C560, 0x68, 8, 0x5ABAB20, 0x5AB9E10),
    0x64BB378: (0x5B0C560, 0x68, 8, 0x5ABAC80, 0x5AB9E10),
    0x64BC3F8: (0, 0x20, 1, 0x150D9A0, 0x150D990),
    0x64BC380: (0, 0x20, 1, 0x41D4600, 0x41D45F0),
    0x64BC3A8: (0x5B29190, 0x20, 8, 0x4DA0160, 0x4D9DB00),
    0x64BC3D0: (0x5B0E600, 0x20, 8, 0x4DA35E0, 0x4D9DB00),
    0x649CB28: (0, 0xC, 4, 0x41D5BB0, 0x41D5B60),
}

# relocated function-pointer slots and the jmp [rip] thunks that use them
SLOTS = {
    0x64DF4A8: 0x141ADB0, 0x64DF4C8: 0x14196D0, 0x64DF4D0: 0x1419900, 0x64DF4F0: 0x1419D40,
    0x64DF4F8: 0x141A020, 0x64DF500: 0x141A250, 0x64DF510: 0x160B3A0, 0x64DF518: 0x160BCD0,
    0x64DF530: 0x14199B0, 0x64DF538: 0x14199B0, 0x64DF558: 0x14193F0, 0x64DF560: 0x14196D0,
    0x64DF5A0: 0x141B1E0, 0x64DF5E0: 0x141BB50, 0x64DF600: 0x141B9B0, 0x64E0B98: 0x150D990,
    0x64E0BA0: 0x150D9A0, 0x64E4DC8: 0x41D45F0, 0x64E4DD0: 0x41D4600, 0x64E7F90: 0x3D5E950,
    0x64E7F98: 0x3D5E820,
}
THUNKS = {
    0x141B600: 0x64DF4F8, 0x150D990: 0x64DF4F8, 0x150D9A0: 0x64DF5E0, 0x41D45F0: 0x64DF4F8,
    0x41D4600: 0x64DF5E0, 0x44EADE0: 0x64DF5E0, 0x41F8050: 0x64DF600, 0x1603EB0: 0x64DF4C8,
    0x1603EC0: 0x64DF4D0, 0x3D5E950: 0x64DF5A0, 0x57BA3E0: 0x64DF4F8,
}
CONSTANTS = {0x459280: 1, 0x459348: 0}

# constructor -> child count (allocation is 24 bytes per child)
CONSTRUCTORS = {0x5AD0630: 6, 0x57C0DD0: 3, 0x5868CD0: 3, 0x4D9DB00: 3, 0x534B850: 2,
                0x534B5F0: 2, 0x153E1F0: 3, 0x5AB9E10: 2, 0x41D5B60: 1, 0x5AD08F0: 2,
                0x4D3E4F0: 2}

# visitor -> (runner, one (item offset, descriptor) pair per group, in group order)
SLOT56 = [(0, 0x64BC438), (0x48, 0x64BC460), (0x80, 0x64BB3A0), (0x60, 0x64BC488), (0x88, 0x64BC4B0), (0x90, 0x64BC4D8)]
SLOT57 = [(0, 0x64BC500), (0x48, 0x64BC528), (0x80, 0x64BB3A0), (0x60, 0x64BC488), (0x88, 0x64BC4B0), (0x90, 0x64BC550)]
GROUPED = {
    0x5AD0690: (0x4E1AB10, SLOT56),
    0x5AD07C0: (0x4E1AB10, SLOT57),
    0x57C0EC0: (0x4E1BEA0, [(0, 0x64A61D8), (0x38, 0x64A6200), (0x18, 0x64A6228)]),
    0x57C0E30: (0x4E1BEA0, [(0, 0x64A61D8), (0x38, 0x64A6200), (0x18, 0x64A62A0)]),
    0x5868D30: (0x4E1BEA0, [(0, 0x64B1158), (8, 0x64B1158), (0x10, 0x64B1180)]),
    0x153E250: (0x14BBF10, [(0, 0x63FD930), (0x20, 0x63FD930), (0x40, 0x63FD958)]),
    0x5ABAB20: (0x4E1BEA0, [(0x48, 0x64BC3F8), (8, 0x64BC3A8), (0x28, 0x64BC3D0)]),
    0x5ABAC80: (0x4E1BEA0, [(0x48, 0x64BC380), (8, 0x64BC3A8), (0x28, 0x64BC3D0)]),
    # control: the slot-32 vtg tracker visitor shares the name descriptor 0x64a61d8
    0x57C0C70: (0x4E1BEA0, [(0, 0x64A61D8), (0x38, 0x64A6250), (0x18, 0x64A6278)]),
}

# map visitor -> (key descriptor, value descriptor, entry stride, value offset, tree iterator)
MAPS = {
    0x4DA0520: (0x649A740, 0x649C970, 0x50, 8, 0x51362C0),
    0x4D9EEA0: (0x649A740, 0x649C8A8, 0x50, 8, 0x51362C0),
    0x4D9F620: (0x649A6C8, 0x649C920, 0x60, 0x20, 0x513CEF0),
    0x4D9F9E0: (0x649A718, 0x649C920, 0x60, 0x20, 0x513CEF0),
    0x4D9DBC0: (0x649C768, 0x649C790, 0x68, 0x20, 0x51373B0),
    0x4DA35E0: (0x649CBC8, 0x649C790, 0x60, 0x18, 0x513B200),
    0x4DA0160: (0x649A790, 0x649C790, 0x60, 0x18, 0x513B200),
    0x4DA2320: (0x649A740, 0x649CB28, 0x18, 8, 0x5136B10),
}

# ordered reference subsequences (see features())
SEQUENCES = {
    0x534B8A0: ["alloc0x30", "+0x20", "call:0x532e3b0", "+0x18", "call:0x4d9db00", "call:0x4d9f620"],
    0x534BA80: ["alloc0x30", "+0x20", "call:0x532e4f0", "+0x18", "call:0x4d9db00", "call:0x4d9f9e0"],
    0x534B6F0: ["call:0x4d9db00", "call:0x4d9dbc0", "+0x20", "+0x18", "call:0x4d9db00", "call:0x4da35e0"],
    0x5AD09F0: ["call*0x14193f0", "call*0x1419d40", "+0x18", "call:0x4d3e4f0", "call:0x4d3e770"],
    0x5AD0940: ["call*0x14193f0", "call*0x1419d40", "+0x18", "call:0x4d3e4f0", "call:0x4d3eac0"],
    0x41D5BB0: ["call*0x3d5e820", "call*0x3d5e950"],
    0x5AB9E60: ["imul0x68", "ref0x64bb2b0", "+0x68", "c", "v", "call*0x14196d0", "call*0x14199b0"],
    0x5ABA900: ["imul0x68", "ref0x64bb378", "+0x68", "c", "v", "call*0x14196d0", "call*0x14199b0"],
    0x5ABAB20: ["call*0x14196d0", "call*0x14199b0", "+0x18", "alloc0x48"],
    0x5ABAC80: ["call*0x14196d0", "call*0x14199b0", "+0x18", "alloc0x48"],
    0x532E3B0: ["call*0x14196d0", "call*0x150d990", "call*0x150d9a0", "+0x18", "call*0x14196d0", "call*0x14199b0"],
    0x532E4F0: ["call*0x14196d0", "call*0x41d45f0", "call*0x41d4600", "+0x18", "call*0x14196d0", "call*0x14199b0"],
    0x4D3E770: ["call*0x150d990", "call*0x150d9a0", "+0x18", "ref0x459280", "ref0x459280",
                "ref0x459348", "ref0x459348", "call*0x14199b0"],
    0x4D3EAC0: ["call*0x41d45f0", "call*0x41d4600", "+0x18", "ref0x459280", "ref0x459280",
                "ref0x459348", "ref0x459348", "call*0x14199b0"],
    0x141A250: ["call*0x160b3a0", "call*0x160bcd0", "call*0x141a250"],
}

# (FDE start, VA, Capstone text) for instructions whose exact form carries a claim
INSTRUCTIONS = [
    (0x54423C0, 0x54429C4, "mov rax, qword ptr [rdi + 0x238]"),
    (0x54423C0, 0x54429D3, "lea rax, [rip + 0x1065e16]"),
    (0x54423C0, 0x54429E2, "mov rax, qword ptr [rdi + 0x240]"),
    (0x54423C0, 0x54429F1, "lea rax, [rip + 0x1065e20]"),
    (0x4E34CE0, 0x4E35128, "lea rax, [r15 + 0x3d98]"),
    (0x4E34CE0, 0x4E3512F, "mov qword ptr [rsp + 0x360], rax"),
    (0x4E34CE0, 0x4E35137, "lea rax, [r15 + 0x3e50]"),
    (0x4E34CE0, 0x4E3513E, "mov qword ptr [rsp + 0x368], rax"),
    (0x4E34CE0, 0x4E35317, "lea rdi, [rsp + 0x128]"),
    (0x4E34CE0, 0x4E35324, "call 0x54423c0"),
    (0x4E1AB10, 0x4E1AB2B, "cmp qword ptr [rdi + 0x10], 6"),
    (0x141B610, 0x141B61C, "mov rsi, qword ptr [rdi + 8]"),
    (0x141B610, 0x141B620, "mov rdx, qword ptr [rdi + 0x10]"),
    (0x141B610, 0x141B627, "call 0x141a8c0"),
    (0x141A8C0, 0x141A8C9, "mov rbx, rdx"),
    (0x141A8C0, 0x141A8EC, "add rax, 8"),
    (0x5AD09F0, 0x5AD0A10, "cmp qword ptr [rsi + 0x10], 2"),
    (0x5AD09F0, 0x5AD0A53, "inc rbx"),
    (0x4D3E770, 0x4D3E783, "cmp byte ptr [rdi], 1"),
    (0x4D3E770, 0x4D3E79D, "cmp qword ptr [rsi + 0x10], 2"),
    (0x4D3E770, 0x4D3E7A8, "inc rdi"),
    (0x532E3B0, 0x532E3C5, "cmp byte ptr [rdi], 1"),
    (0x532E3B0, 0x532E3CA, "mov qword ptr [rsp + 8], 1"),
    (0x532E3B0, 0x532E42B, "mov qword ptr [rsp + 8], 0"),
    (0x532E3B0, 0x532E452, "inc rdi"),
    (0x41D5BB0, 0x41D5BC2, "cmp qword ptr [rsi + 0x10], 1"),
    (0x5AB9E60, 0x5AB9E6E, "mov rbx, qword ptr [rdi + 0x10]"),
    (0x5AB9E60, 0x5AB9EB7, "imul rbp, rbx, 0x68"),
    (0x5AB9E60, 0x5AB9EF6, "add r15, 0x68"),
    (0x5AB9E60, 0x5AB9F65, "cmp qword ptr [rsi + 0x10], 2"),
    (0x141A8C0, 0x141A8E8, "mov qword ptr [rcx + rax], rbx"),
    (0x141B9B0, 0x141B9E6, "mov dword ptr [rdx + rcx + 0x10], esi"),
    (0x141B9B0, 0x141B9ED, "movups xmmword ptr [rdx + rcx], xmm0"),
    (0x141B9B0, 0x141B9F1, "add rcx, 0x14"),
    (0x1419D40, 0x1419D6B, "mov byte ptr [rdx + rax], cl"),
    (0x14199B0, 0x14199DC, "mov qword ptr [rdx + rax], rcx"),
    (0x14199B0, 0x14199E0, "add rax, 8"),
    (0x1419900, 0x1419905, "movsd xmm0, qword ptr [rdi]"),
    (0x1419900, 0x141992E, "movsd qword ptr [rcx + rax], xmm0"),
    (0x1419900, 0x1419933, "add rax, 8"),
    (0x1419620, 0x141964B, "mov byte ptr [rdx + rax], cl"),
    (0x1419620, 0x141964E, "inc rax"),
    (0x141BB50, 0x141BB8C, "movups xmmword ptr [rdx + rcx + 0x10], xmm1"),
    (0x141BB50, 0x141BB91, "movups xmmword ptr [rdx + rcx], xmm0"),
    (0x141BB50, 0x141BB95, "add rcx, 0x20"),
    (0x141BC20, 0x141BC5C, "movups xmmword ptr [rdx + rcx + 0x10], xmm1"),
    (0x141BC20, 0x141BC61, "movups xmmword ptr [rdx + rcx], xmm0"),
    (0x141BC20, 0x141BC65, "add rcx, 0x20"),
    (0x141B1E0, 0x141B202, "sar r8d, 0xd"),
    (0x141B1E0, 0x141B22E, "imul eax, eax, 0xfffdc54f"),
    (0x141B1E0, 0x141B234, "mov ebp, dword ptr [rdi + 8]"),
    (0x141B1E0, 0x141B23A, "and edx, 0x1ff"),
    (0x141B1E0, 0x141B242, "imul eax, esi, 0x5b5"),
    (0x141B1E0, 0x141B26C, "add eax, 0xfff506c5"),
    (0x141B1E0, 0x141B273, "imul rax, rax, 0x15180"),
    (0x141B1E0, 0x141B296, "mov qword ptr [rdx + rcx], rax"),
    (0x141B1E0, 0x141B2BA, "mov dword ptr [rcx + rax], ebp"),
]

# whole decoded body of the zero-width visitor
ZERO_WIDTH = (0x586A160, ["xor eax, eax", "cmp rax, qword ptr [rsi]", "seto al", "shl al, 2", "ret"])

WINDOWS = {0x54423C0, 0x4E34CE0}  # large FDEs: only the INSTRUCTIONS rows are claimed
SELECTED = sorted(({d[3] for d in DESCRIPTORS.values()} - set(THUNKS))
                  | set(CONSTRUCTORS) | set(GROUPED) | {g[0] for g in GROUPED.values()}
                  | set(MAPS) | set(SEQUENCES) | {ZERO_WIDTH[0]} | {i[0] for i in INSTRUCTIONS})


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Image:
    def __init__(self):
        self.data = TARGET.read_bytes()
        if hashlib.sha256(self.data).hexdigest() != SHA256:
            raise SystemExit("target digest mismatch")
        self.sections, header = unwind_index(self.data)
        _, fdes = eh_frame_records(self.data, self.sections)
        indexed = {(row["start"], row["fde"]) for row in header}
        self.fde = {}
        for row in fdes:
            if (row["start"], row["fde"]) in indexed:
                self.fde.setdefault(row["start"], []).append(row["end"])
        self.rel = {}
        for s in self.sections:
            if s["type"] == 4:  # SHT_RELA
                for va, info, addend in struct.iter_unpack("<QQq", self.data[s["offset"]:s["offset"] + s["size"]]):
                    self.rel[va] = (info & 0xFFFFFFFF, addend)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def read(self, va, size):
        hits = [s for s in self.sections if s["type"] != 8 and s["address"] <= va and va + size <= s["address"] + s["size"]]
        assert len(hits) == 1, hex(va)
        off = hits[0]["offset"] + va - hits[0]["address"]
        return self.data[off:off + size]

    def relative(self, va):
        kind, addend = self.rel[va]
        assert kind == 8, hex(va)  # R_X86_64_RELATIVE
        return addend

    def extent(self, start):
        ends = self.fde.get(start, [])
        assert len(ends) == 1, f"no unique indexed FDE at {start:#x}"
        return start, ends[0]

    def decode(self, start):
        lo, hi = self.extent(start)
        return list(self.md.disasm(self.read(lo, hi - lo), lo))


def text(ins):
    return f"{ins.mnemonic} {ins.op_str}".strip()


def rip_target(ins):
    m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]", ins.op_str)
    if not m:
        return None
    return ins.address + ins.size + int(m.group(2), 0) * (1 if m.group(1) == "+" else -1)


def features(img, start, insns):
    lo, hi = img.extent(start)
    out = []
    for ins in insns:
        t, tgt = text(ins), rip_target(ins)
        if tgt is not None:
            if ins.mnemonic in ("call", "jmp"):
                kind, addend = img.rel.get(tgt, (0, 0))
                out.append(f"{ins.mnemonic}*{addend:#x}" if kind == 8 else f"{ins.mnemonic}*@{tgt:#x}")
            elif ins.mnemonic == "lea":
                out.append(f"ref{tgt:#x}")
            continue
        if ins.mnemonic in ("call", "jmp") and re.fullmatch(r"0x[0-9a-f]+", ins.op_str) and not lo <= int(ins.op_str, 16) < hi:
            out.append(f"{ins.mnemonic}:{ins.op_str}")
        elif re.fullmatch(r"(call|jmp) qword ptr \[r\w+ \+ 0x(18|20)\]", t):
            out.append("v" if t.endswith("0x18]") else "c")
        elif m := (re.fullmatch(r"lea \w+, \[r(?:di|bx|1[2-5]|si) \+ (0x[0-9a-f]+|\d+)\]", t)
                   or re.fullmatch(r"add r(?:di|bx|1[2-5]|si), (0x[0-9a-f]+|\d+)", t)):
            out.append(f"+{int(m.group(1), 0):#x}")
        elif m := re.fullmatch(r"cmp qword ptr \[r\w+ \+ 0x10\], (0x[0-9a-f]+|\d+)", t):
            out.append(f"n={int(m.group(1), 0)}")
        elif m := re.fullmatch(r"mov edi, (0x[0-9a-f]+|\d+)", t):
            out.append(f"alloc{int(m.group(1), 0):#x}")
        elif m := re.fullmatch(r"imul \w+, \w+, (0x[0-9a-f]+|\d+)", t):
            out.append(f"imul{int(m.group(1), 0):#x}")
    return out


def groups(img, insns, runner):
    """Track lea/mov/add on the item pointer and stack slots up to the direct runner call."""
    regs, stack = {"rdi": ("item", 0), "rsp": ("stack", 0)}, {}
    num = r"(0x[0-9a-f]+|\d+)"
    for ins in insns:
        t = text(ins)
        if ins.mnemonic == "call" and ins.op_str == f"{runner:#x}":
            base = regs.get("rsi")
            assert base and base[0] == "stack", (hex(insns[0].address), base)
            out = []
            for k in range(6 if runner == 0x4E1AB10 else 3):
                ptr, count = stack[base[1] + 16 * k], stack[base[1] + 16 * k + 8]
                assert ptr[0] == "stack" and count == ("imm", 1), (ptr, count)
                item, desc = stack[ptr[1]], stack[ptr[1] + 8]
                assert item[0] == "item" and desc[0] == "desc", (item, desc)
                out.append((item[1], desc[1]))
            return out
        tgt = rip_target(ins)
        if ins.mnemonic == "lea" and tgt is not None:
            regs[ins.op_str.split(",")[0]] = ("desc", tgt)
        elif m := re.fullmatch(rf"lea (\w+), \[(\w+)(?: \+ {num})?\]", t):
            src = regs.get(m.group(2))
            off = int(m.group(3), 0) if m.group(3) else 0
            regs[m.group(1)] = (src[0], src[1] + off) if src and src[0] in ("stack", "item") else None
        elif m := re.fullmatch(rf"mov qword ptr \[rsp(?: \+ {num})?\], (\w+)", t):
            slot = int(m.group(1), 0) if m.group(1) else 0
            stack[slot] = ("imm", int(m.group(2), 0)) if re.fullmatch(num, m.group(2)) else regs.get(m.group(2))
        elif (m := re.fullmatch(r"mov (\w+), (\w+)", t)) and m.group(1) != "rsp":
            regs[m.group(1)] = regs.get(m.group(2))
        elif m := re.fullmatch(rf"add (\w+), {num}", t):
            cur = regs.get(m.group(1))
            regs[m.group(1)] = (cur[0], cur[1] + int(m.group(2), 0)) if cur and cur[0] == "item" else None
        elif ins.mnemonic == "call":
            regs = {"rsp": ("stack", 0), "rbx": regs.get("rbx"), "r12": regs.get("r12"), "r13": regs.get("r13"),
                    "r14": regs.get("r14"), "r15": regs.get("r15"), "rbp": regs.get("rbp")}
    raise AssertionError(f"no call to {runner:#x}")


def subsequence(needle, haystack):
    it = iter(haystack)
    return all(any(x == y for y in it) for x in needle)


def build_records(img):
    funcs = {}
    for start in SELECTED:
        insns = img.decode(start)
        lo, hi = img.extent(start)
        funcs[f"{start:#x}"] = {
            "fde_end": f"{hi:#x}",
            "sha256": hashlib.sha256(img.read(lo, hi - lo)).hexdigest(),
            "instructions": len(insns),
        }
        if start not in WINDOWS:
            funcs[f"{start:#x}"]["features"] = features(img, start, insns)
    descriptors = {}
    for va in DESCRIPTORS:
        words = []
        for i in range(5):
            a = va + 8 * i
            words.append(f"R{img.relative(a):#x}" if a in img.rel else f"{struct.unpack('<Q', img.read(a, 8))[0]:#x}")
        descriptors[f"{va:#x}"] = words
    return {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256},
        "capstone": capstone.__version__,
        "functions": funcs,
        "descriptors": descriptors,
        "slots": {f"{va:#x}": f"{img.relative(va):#x}" for va in SLOTS},
        "thunks": {f"{va:#x}": img.read(va, 6).hex() for va in THUNKS},
        "constants": {f"{va:#x}": img.read(va, 8).hex() for va in CONSTANTS},
        "groups": {f"{va:#x}": [[f"{o:#x}", f"{d:#x}"] for o, d in groups(img, img.decode(va), GROUPED[va][0])]
                   for va in GROUPED},
    }


def check(img, records):
    n = 0
    for va, (drop, size, align, visit, create) in DESCRIPTORS.items():
        assert (img.relative(va) if va in img.rel else struct.unpack("<Q", img.read(va, 8))[0]) == drop, hex(va)
        assert struct.unpack("<QQ", img.read(va + 8, 16)) == (size, align), hex(va)
        assert va + 8 not in img.rel and va + 16 not in img.rel
        assert (img.relative(va + 24), img.relative(va + 32)) == (visit, create), hex(va)
        n += 1
    for slot, target in SLOTS.items():
        assert img.relative(slot) == target, hex(slot)
    for va, slot in THUNKS.items():
        raw = img.read(va, 6)
        assert raw[:2] == b"\xff\x25" and va + 6 + struct.unpack_from("<i", raw, 2)[0] == slot, hex(va)
        assert img.extent(va)[1] == va + 6
    for va, value in CONSTANTS.items():
        assert struct.unpack("<Q", img.read(va, 8))[0] == value
    for va, children in CONSTRUCTORS.items():
        assert f"alloc{24 * children:#x}" in records["functions"][f"{va:#x}"]["features"], hex(va)
    for va, children in ((0x4E1AB10, 6), (0x4E1BEA0, 3), (0x14BBF10, 3)):
        assert f"n={children}" in records["functions"][f"{va:#x}"]["features"], hex(va)
    for va, (runner, expected) in GROUPED.items():
        assert records["groups"][f"{va:#x}"] == [[f"{o:#x}", f"{d:#x}"] for o, d in expected], hex(va)
        assert records["functions"][f"{va:#x}"]["features"].count(f"call:{runner:#x}") == 1
    for va, (key, value, stride, offset, iterator) in MAPS.items():
        want = [f"ref{key:#x}", f"ref{value:#x}", f"+{stride:#x}", f"+{offset:#x}", f"call:{iterator:#x}",
                f"+{offset:#x}", "ref0x649a6f0", "call:0x4e1bea0"]
        assert subsequence(want, records["functions"][f"{va:#x}"]["features"]), hex(va)
    for va, want in SEQUENCES.items():
        assert subsequence(want, records["functions"][f"{va:#x}"]["features"]), hex(va)
    decoded = {}
    for fde, va, expected in INSTRUCTIONS:
        if fde not in decoded:
            decoded[fde] = {i.address: i for i in img.decode(fde)}
        ins = decoded[fde].get(va)
        assert ins is not None and text(ins) == expected, (hex(va), ins and text(ins))
        target = rip_target(ins)
        if target is not None:
            assert target in (0x64A87F0, 0x64A8818), hex(target)
    assert [text(i) for i in img.decode(ZERO_WIDTH[0])] == ZERO_WIDTH[1]
    return n


def main():
    write = "--write" in sys.argv[1:]
    img = Image()
    records = build_records(img)
    vectors = reference.self_test()
    oracle = "\n".join(reference.oracle_lines()) + "\n"
    if write:
        (HERE / "records.json").write_text(json.dumps(records, indent=1, sort_keys=True) + "\n")
        (HERE / "oracle.tsv").write_text(oracle)
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204) == records, "records.json differs"
    assert (HERE / "oracle.tsv").read_text() == oracle, "oracle.tsv differs"
    n = check(img, records)
    # Control: the earlier vtg packet's unprefixed name leaf gives a different subtree.
    case = dict(reference.cases())["populated"]
    tree = reference.tracker_tree(case)
    good = reference.encode(reference.reduce(tree))
    tree[0][0] = bytearray(case["name"])
    assert reference.encode(reference.reduce(tree)) != good
    print(f"{len(records['functions'])} indexed functions, {n} descriptors, {len(SLOTS)} slots, "
          f"{len(THUNKS)} thunks, {len(GROUPED)} runner group lists, {len(MAPS)} map visitors, "
          f"{len(INSTRUCTIONS)} exact instructions matched")
    print(f"BLAKE3 reference passed {vectors} published vectors; "
          f"{oracle.count(chr(10))} oracle lines reproduced; unprefixed-name control differs")


if __name__ == "__main__":
    main()

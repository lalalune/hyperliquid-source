#!/usr/bin/env python3
"""RE-001 #3911. Offline Linux x86-64 #115 type and receiver witnesses."""
import argparse
import bisect
import csv
import hashlib
import io
import json
import platform
import re
import struct
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import capstone
import elftools
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = "artifacts/node/115/hl-node"
BASE = (0x14c2a40, 0x15ed954)
PARSER, DISPLAY = 0x15b1290, 0x15b0bf0


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


class Image:
    def __init__(self, root):
        self.raw = (root / NODE).read_bytes()
        files = json.loads((root / "provenance/artifacts.json").read_bytes())["files"]
        require([r["sha256"] for r in files if r["path"] == NODE] == [sha(self.raw)] == [SHA], "target")
        elf = ELFFile(io.BytesIO(self.raw))
        require(elf.elfclass == 64 and elf.little_endian and elf["e_machine"] == "EM_X86_64", "ELF")
        self.loads = [(p["p_vaddr"], p["p_filesz"], p["p_offset"])
                      for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
        self.rodata = elf.get_section_by_name(".rodata").data()
        self.rel = {p: a for p, t, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                    if t == 8}  # R_X86_64_RELATIVE
        h = elf.get_section_by_name(".eh_frame_hdr")
        b, buf = h["sh_addr"], h.data()
        require(buf[:4] == bytes((1, 0x1b, 3, 0x3b)), "FDE index encoding")
        self.fdes = {b + x: b + y for x, y in struct.iter_unpack("<ii", buf[12:])}
        self.starts = list(self.fdes)
        require(self.starts == sorted(self.starts) and len(self.starts) == self.num(b+8, "I"), "index")
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.code, self.next, self.windows = {}, {}, {}

    def data(self, p, n):
        for va, size, off in self.loads:
            if va <= p and p+n <= va+size:
                return self.raw[off+p-va:off+p-va+n]
        raise ValueError(f"unmapped {p:#x}")

    def num(self, p, fmt="Q"):
        return struct.unpack("<"+fmt, self.data(p, struct.calcsize("<"+fmt)))[0]

    def string(self, p, text):
        require(self.data(p, len(text)) == text, f"text {p:#x}")

    def body(self, a):
        if a not in self.windows:
            f = self.fdes[a]
            length, back, delta, n = struct.unpack("<IIiI", self.data(f, 16))
            cie = f+4-back
            # The two CIEs use signed four-byte, PC-relative initial locations.
            aug = self.data(cie+8, 6)
            rpos = {b"\x01zR\0\x01x": 16, b"\x01zPLR\0": 24}
            require(self.num(cie+4, "I") == 0 and aug in rpos and self.num(cie+rpos[aug], "B") == 0x1b, "CIE")
            require(length >= 12 and f+8+delta == a and n > 0, f"FDE {a:#x}")
            pcs = []
            for pc, size, op, args in self.md.disasm_lite(self.data(a, n), a):
                end = pc+size
                # Keep exact destinations, including distinct same-text copies.
                def rip(m):
                    return f"@{end + int(m[1]+m[2], 0):x}"
                args = re.sub(r"\[rip ([+-]) (0x[0-9a-f]+|[0-9]+)\]", rip, args)
                self.code[pc] = (op+" "+args).strip()
                self.next[pc] = end
                pcs.append(pc)
            require(pcs and self.next[pcs[-1]] == a+n, f"incomplete decode {a:#x}")
            self.windows[a] = pcs
        return self.windows[a]

    def at(self, pc, expected):
        start = self.starts[bisect.bisect_right(self.starts, pc)-1]
        self.body(start)
        for item in expected.split("|"):
            require(self.code.get(pc) == item, f"{pc:#x}: {self.code.get(pc)} expected {item}")
            pc = self.next[pc]

    def slot(self, p, target):
        require(self.rel.get(p) == target, f"RELA {p:#x} expected {target:#x}")


def command(x):
    # Length-delimited argument, FromStr candidate, and its actual error type.
    at = x.at
    x.string(0x92ad9e, b"node-ip")
    at(0x5654c01, "mov rbx, rdi")
    at(0x56555d3, "lea rsi, @92ad9e|mov edx, 7|mov rdi, r13|call 0x4e4ca30|test rax, rax|je 0x5655611")
    at(0x56555ec, "mov rdi, rax|mov rsi, rdx|call qword ptr @64e14f8|test al, 1|jne 0x5655b80")
    x.slot(0x64e14f8, PARSER)
    at(PARSER, "cmp rsi, 0xf|jbe 0x15b129c|mov al, 1|mov cl, 1|jmp 0x15b12e4")
    at(0x15b12a0, "mov qword ptr [rsp + 8], rdi|mov qword ptr [rsp + 0x10], rsi|lea rdi, [rsp + 8]")
    at(0x15b12af, "call 0x167ccb0|cmp qword ptr [rsp + 0x10], 0|sete cl|mov edx, eax|and dl, cl")
    at(0x15b12c1, "mov ecx, edx|xor cl, 1|test dl, dl|mov edx, 0x100|cmovne rdx, rax")
    at(0x15b12d1, "mov eax, edx|shr eax, 8|shr rdx, 0x10|and edx, 0xffffff|add rsp, 0x18")
    at(0x15b12e4, "shl rdx, 0x10|movzx esi, al|shl esi, 8|or rsi, rdx")
    at(0x15b12f1, "movzx eax, cl|or rax, rsi|ret")
    at(0x5655b80, "lea rdi, @92a732|lea rcx, @64aade0|lea r8, @64ab520|lea rdx, [rsp + 3]")
    at(0x5655b9a, "mov esi, 0x2b|call qword ptr @64df6a0")
    x.string(0x92a732, b"called `Result::unwrap()` on an `Err` value")
    x.slot(0x64ab520, 0x436a23)
    x.string(0x436a23, b"node/src/hl_node.rs")
    require(struct.unpack("<QII", x.data(0x64ab528, 16)) == (19, 131, 9), "consumer Location")
    require(x.data(0x64aade0, 24) == struct.pack("<QQQ", 0, 0, 1), "zero-sized error")
    x.slot(0x64df6a0, 0x1680c30)
    x.slot(0x64aadf8, 0x564d6e0)
    at(0x564d6eb, "lea rsi, @453ab0|mov edx, 0x10|jmp rax")
    x.string(0x453ab0, b"NodeIpParseError")
    # Success, None, and the two copies into the parent command.
    at(0x5655600, "shr rax, 8|mov qword ptr [rsp + 0x58], rax|mov al, 1|mov dword ptr [rsp + 0x14], eax")
    at(0x5655611, "mov dword ptr [rsp + 0x14], 0")
    at(0x5655871, "xor r15d, r15d|jmp 0x5655948")
    at(0x565593e, "mov r15d, 1|jmp 0x5655948")
    at(0x56559dc, "mov qword ptr [rbx], r15|mov qword ptr [rbx + 8], rbp")
    at(0x56559e3, "mov ecx, dword ptr [rsp + 0x14]|mov byte ptr [rbx + 0x58], cl")
    at(0x56559ea, "mov rcx, qword ptr [rsp + 0x58]|mov dword ptr [rbx + 0x59], ecx")
    at(0x564ccf4, "mov rbx, rdi")
    at(0x564ce4d, "lea rdi, [rsp + 0x20]|lea rsi, [rsp + 8]|call qword ptr @64ebcb0")
    x.slot(0x64ebcb0, 0x5654bf0)
    at(0x564ce5d, "cmp dword ptr [rsp + 0x20], 0x10|je 0x564cef0")
    at(0x564ce92, "movups xmm0, xmmword ptr [rsp + 0x20]")
    at(0x564ceb2, "movups xmmword ptr [rbx], xmm0")
    at(0x564ce80, "movups xmm0, xmmword ptr [rsp + 0x70]|movups xmmword ptr [rbx + 0x50], xmm0")
    at(0x2ae41f1, "mov rbx, rdi")
    at(0x2ae4367, "lea rdi, [rsp + 0xd0]|lea r13, [rsp + 0x380]|mov rsi, r13|call qword ptr @64e73c8")
    x.slot(0x64e73c8, 0x564cce0)
    at(0x2ae438a, "mov rcx, qword ptr [rsp + 0xd0]")
    at(0x2ae4432, "cmp rcx, 0x10|je 0x2ae6052")
    at(0x2ae4443, "mov qword ptr [rbx + 0x10], rcx")
    at(0x2ae4548, "movups xmm0, xmmword ptr [rbx + 0x10]")
    at(0x2ae456d, "movups xmmword ptr [rbx + 0xc0], xmm0")
    at(0x2ae43e2, "movups xmm0, xmmword ptr [rsp + 0x120]|movaps xmmword ptr [rsp + 0x5e0], xmm0")
    at(0x2ae449d, "movaps xmm1, xmmword ptr [rsp + 0x5e0]")
    at(0x2ae44c0, "movups xmmword ptr [rbx + 0x60], xmm1")
    at(0x2ae4532, "movups xmm0, xmmword ptr [rbx + 0x60]|movups xmmword ptr [rbx + 0x110], xmm0")
    at(0x2ae4586, "lea rax, [rbx + 0xc0]|mov rax, qword ptr [rax]|mov rcx, rax|sub rcx, 2|mov edx, 0xc|cmovae rdx, rcx")
    at(0x2ae45a7, "lea rcx, @60411c|movsxd rdx, dword ptr [rcx + rdx*4]|add rdx, rcx|jmp rdx")
    require(0x60411c+x.num(0x60411c+12*4, "i") == 0x2ae481b, "dispatch")
    at(0x2ae483e, "mov ecx, dword ptr [rbx + 0x118]|mov dword ptr [rbx + 0x1e9], ecx")
    at(0x2ae484a, "movzx ecx, byte ptr [rbx + 0x11c]|mov byte ptr [rbx + 0x1ed], cl")
    at(0x2ae4919, "lea rax, [rbx + 0x1e9]|cmp byte ptr [rax], 0|je 0x2ae4be2")
    at(0x2ae4929, "mov eax, dword ptr [rbx + 0x1ea]|mov dword ptr [rbx + 0x220], eax")
    at(0x2ae4943, "call qword ptr @64e73d0|mov qword ptr [rbx + 0x258], rax")
    x.slot(0x64e73d0, 0x564a680)
    at(0x2ae496c, "add rax, 0xe58|lea rsi, [rsp + 0xd0]|mov rdi, rax|call 0x2db0380")
    at(0x2ae4982, "mov r12, rax|test rax, rax|je 0x2ae5fa6|lea r15, [rbx + 0x220]")
    at(0x2ae4995, "mov eax, dword ptr [r15]|cmp eax, dword ptr [r12 + 0x38]|je 0x2ae4bd6")
    at(0x2ae4aab, "add r12, 0x38")
    at(0x2ae4ab9, "mov qword ptr [rsp + 0x50], r15|mov rax, qword ptr @64e14e8|mov qword ptr [rsp + 0x58], rax")
    at(0x2ae4aca, "mov qword ptr [rsp + 0x60], r12|mov qword ptr [rsp + 0x68], rax|lea rax, @445e36")
    x.string(0x445e36, b">checking reachability first before changing validator ip from \xc0\x04 to \xc0\x00")
    at(0x2ae4adb, "mov qword ptr [rsp + 0x10], rax|lea rax, [rsp + 0x50]|mov qword ptr [rsp + 0x18], rax")
    x.slot(0x64e14e8, DISPLAY)
    at(DISPLAY, "sub rsp, 0x18|mov qword ptr [rsp], rdi|mov rax, rsp|mov qword ptr [rsp + 8], rax")
    at(0x15b0c00, "lea rax, @15b8aa0|mov qword ptr [rsp + 0x10], rax")
    at(0x15b0c13, "lea rdx, @43b857|lea rcx, [rsp + 8]|call qword ptr @64df6f0")
    x.string(0x43b857, b"\xc0\x00")
    x.slot(0x64df6f0, 0x1680500)
    at(0x15b8aa0, "mov rdi, qword ptr [rdi]|jmp qword ptr @64e1068")
    x.slot(0x64e1068, 0x16885f0)
    at(0x16885fc, "mov eax, dword ptr [rdi]")


def state(x):
    at = x.at
    # Independent writer -> map row -> profile. Check the ring-backed path.
    at(0x2c6c819, "mov rbx, rdi")
    at(0x2c6cae1, "lea rsi, [rbx + 0xd88]|mov rdi, rsp|call 0x2ce52e0")
    at(0x2ce52ee, "mov rbx, rsi|mov r14, rdi|lea rsi, @60cd82|mov edx, 9|call 0x26077c0")
    x.string(0x60cd82, b"c_staking")
    at(0x2ce5334, "mov rdi, rbx|mov rsi, r14|call 0x2c79fa0")
    at(0x2c79fb7, "mov rbx, rdi")
    at(0x2c7a0de, "lea rsi, [rbx + 0xd0]|mov rdi, rsp|call 0x2ce5b70")
    at(0x2ce5b75, "mov rcx, rsi|lea rsi, @60cb83|mov edx, 0x14|jmp 0x259a950")
    x.string(0x60cb83, b"validator_to_profile")
    at(0x259a959, "mov r14, rcx")
    at(0x259aa00, "mov rdx, qword ptr [r14 + 8]|imul rdi, rcx, 0x70|add rdi, rdx")
    at(0x259aa24, "mov qword ptr [rsp + 0x10], rdi")
    at(0x259aa50, "lea rsi, [rsp + 8]|mov rdi, rbx|call 0x252d630")
    at(0x252d644, "movups xmm0, xmmword ptr [rsi]")
    at(0x252d653, "movaps xmmword ptr [rsp + 0x10], xmm0")
    at(0x252d755, "mov rax, qword ptr [rsp + 0x18]|cmp rax, qword ptr [rsp + 0x20]|je 0x252d81a")
    at(0x252d765, "lea rcx, [rax + 0x70]|mov qword ptr [rsp + 0x18], rcx|lea rdx, [rax + 0x18]")
    at(0x252d772, "test rax, rax|jne 0x252d793")
    at(0x252d7a0, "mov qword ptr [rsp + 0x60], rdx")
    at(0x252da10, "mov rdi, qword ptr [rsp + 0x60]|mov r12, qword ptr [rsp + 8]|mov rsi, r12|call 0x2770f80")
    at(0x2db0391, "mov r15, rdi")
    at(0x2db047d, "mov rax, qword ptr [r15 + 8]|imul rcx, rdx, 0x70|lea r14, [rax + rcx]|add r14, 0x18|jmp 0x2db0492")
    at(0x2db0492, "mov rax, r14")
    # Other use in staking, plus a holder outside that state. Plain IPv4 control.
    at(0x2c7a310, "lea rsi, [rbx + 0x328]|mov rdi, rsp|call 0x2ce51d0")
    at(0x2ce51d5, "mov rcx, rsi|lea rsi, @60ccc1|mov edx, 0x11|jmp 0x25b51c0")
    x.string(0x60ccc1, b"disabled_node_ips")
    at(0x25b5421, "call 0x26a7330")
    at(0x5656acc, "lea rsi, @92a793|mov edx, 0x11|call qword ptr [rax + 0x18]")
    x.string(0x92a793, b"GossipConfigInner")
    at(0x5656ae8, "lea rsi, @92a7a4")
    at(0x5656b43, "lea rsi, @92a7c3")
    x.string(0x92a7a4, b"root_node_ips")
    x.string(0x92a7c3, b"reserved_peer_ips")
    at(0x5646241, "lea rcx, [rbx + 0x10]|lea rsi, @92a7a4|mov rdi, rsp|mov edx, 0xd|call 0x5096950")
    at(0x50969ed, "lea rax, [r14 + rbx*4]")
    at(0x5096aef, "call 0x5a2fb10")
    at(0x56462fd, "lea rcx, [rbx + 0x28]|lea rsi, @92a7c3|mov rdi, rsp|mov edx, 0x11|call 0x50823d0")
    at(0x508252d, "call 0x50a2560")
    require("call 0x5a2fb10" not in [x.code[p] for p in x.body(0x50823d0)], "reserved wrapper")


def octets(x, a, reg):
    code = [x.code[p] for p in x.body(a)]
    reads = [s.split(", ")[1] for s in code if s.startswith("movzx ") and f"byte ptr [{reg}" in s]
    require(reads[:4] == [f"byte ptr [{reg}{offset}]" for offset in ("", " + 1", " + 2", " + 3")]
            and "movabs rax, 0x2e2e2e2e2e2e2e2e" in code, f"four octets {a:#x}")


# name, variant, array, Content sink, reader, typed profile, pretty profile,
# profile name, pretty NodeIp, IPv4 sink, buffered NodeIp, buffered IPv4
UNITS = (
    (0x5f430e, 0x5f3ede, 0x6437308, 0x250dd10, 0x17b27e0, 0x27703f0, 0x2770f80,
     0x5f71af, 0x26a7330, 0x25bd500, 0x26a7700, 0x25bdb00),
    (0x7c95c3, 0x7c821b, 0x6483b68, 0x45a43b0, 0x2f3b900, 0x4226db0, 0x4227590,
     0x7c9530, 0x422fb10, 0x466f7a0, 0x422fee0, 0x466f920),
    (0x93a9f1, 0x93a200, 0x64b7cb8, 0x4fe9ba0, 0x478deb0, 0x51a8cd0, 0x51a9ae0,
     0x91f8fa, 0x5a2fb10, 0x50a2560, 0x5a2fe40, 0x50a2c50),
)


def variant(x, site, unit):
    name, ip, _, sink = unit[:4]
    x.at(site, f"lea rsi, @{name:x}|lea r8, @{ip:x}")
    require(x.code[site+14].startswith("lea rdi, [rsp + "), "result address")
    x.at(x.next[site+14], f"mov edx, 6|mov r9d, 2|xor ecx, ecx|call {sink:#x}")


def profiles(x):
    x.string(0x468854, b"enum NodeIp")
    for a in (0x26a18b0, 0x4229080, 0x5a2f1f0):
        x.at(a+11, "lea rsi, @468854|mov edx, 0xb|jmp rax")
    for k, unit in enumerate(UNITS):
        name, ip, array, sink, _, p, pretty, title, row, ipv4, buf, payload = unit
        x.string(name, b"NodeIp")
        x.string(ip, b"Ip")
        x.slot(array, ip)
        require(x.num(array+8) == 2, "variant length")
        x.string(title, b"CValidatorProfilenode_ip")
        low = p == 0x27703f0
        x.at(p+(0xe if low else 0x11), "mov r14, rsi")
        if low:
            x.at(p+0x31, f"lea rcx, @{title:x}|mov qword ptr [rsp + 0x28], rcx|mov qword ptr [rsp + 0x30], 0x11")
        else:
            x.at(p+0x39, f"lea rax, @{title:x}|mov qword ptr [rsp + 0x20], rax|mov qword ptr [rsp + 8], 6|mov qword ptr [rsp + 0x28], 0x11")
        site = p+(0x5c if low else 0x5f)
        x.at(site-8, "lea rax, [r14 + 0x38]|mov qword ptr [rsp], rax")
        variant(x, site, unit)
        x.at(p+(0xcf if low else 0x105), f"lea rax, @{title+17:x}")
        x.at(p+(0xdb if low else 0x111), "mov qword ptr [rsp + 0x40], 7" if low else "mov qword ptr [rsp + 0x38], 7")
        signer = (0x5f71e9, 0x7c9575, 0x91f934)[k]
        x.string(signer, b"signer")
        reg = "rsi" if low else "rdx"
        x.at(p+(0x22f if low else 0x2f1), f"add r14, 0x3c|lea {reg}, @{signer:x}")
        x.at(p+(0x23f if low else 0x306), "mov edx, 6|mov rcx, r14" if low else "mov ecx, 6|mov r8, r14")
        x.at(sink+0x27, "mov rdx, qword ptr [rsp + 0x70]")
        octets(x, sink, "rdx")
        # The pretty writer carries no type name. Join the key, offset and sink.
        x.at(pretty+0x19, "mov rbx, rdi")
        x.at(pretty+0x51, f"lea rsi, @{title+17:x}|mov rdi, rsp|mov edx, 7")
        x.at(pretty+0x6f, "lea rdi, [rbx + 0x38]")
        x.at(pretty+0xa4, f"call {row:#x}")
        x.at(row+0x1f, "mov qword ptr [rsp + 0x10], rdi")
        x.at(row+0xf9, f"lea rsi, @{ip:x}|mov edx, 2")
        x.at(row+0x14b, f"mov rdi, qword ptr [rsp + 0x10]|mov rsi, r14|call {ipv4:#x}")
        octets(x, ipv4, "rdi")
        for off, imm in ((0x18, "byte ptr [rcx + rax], 0x81"), (0x28, "byte ptr [rcx + rax], 0xa2"),
                         (0x40, "word ptr [rcx + rax], 0x7049")):
            x.at(buf+off, "mov "+imm)
        x.at(buf+0x51, f"call {payload:#x}")
        octets(x, payload, "rsi")


def cohort(x):
    # Fixed scope. Check the members against the audit separately below.
    groups = {
        "R1-name-write": [0x25c2150, 0x25c9e80, 0x25c25e0, 0x25ca390, 0x25c3680,
                          0x4673060, 0x4678390, 0x4673d10, 0x46779a0, 0x4674e90, 0x4675ba0,
                          0x50a68d0, 0x50af3c0, 0x50a6e80, 0x50adcf0, 0x50a9010],
        "R1-name-read": [0x22ac770, 0x4517ff0, 0x4d45730, 0x58c7c90],
        "R1-array": [0x263d300, 0x41dd740, 0x263d470, 0x41dd630, 0x59f0c60],
        "R1-profile": [u[8] for u in UNITS],
        "R2b-sequence": [0x2223fa0, 0x4186170, 0x5278fd0],
    }
    for a, k in zip(groups["R1-name-write"], [0]*5+[1]*6+[2]*5):
        n = x.next[x.body(a)[-1]]-a
        off, reg = {463: (0x27, "r8"), 435: (0x21, "rcx"), 235: (0x11, "rsi"), 259: (0x16, "rdx")}[n]
        x.at(a+off-4, f"mov qword ptr [rsp], {reg}")
        variant(x, a+off, UNITS[k])
    for a, k in zip(groups["R1-name-read"], (0, 1, 2, 2)):
        name, _, arr, _, reader = UNITS[k][:5]
        pair = f"lea rdx, @{name:x}|lea r8, @{arr:x}"
        if a == 0x58c7c90:
            x.at(a+0x9e, f"mov ecx, 6|mov r9d, 1|lea rdi, [rsp + 0x28]|mov rsi, r12|{pair}|call {reader:#x}")
            x.at(0x58c7d59, "mov r14d, dword ptr [rsp + 0x29]")
            x.at(0x58c7d10, "mov dword ptr [r15 + rbx*4], r14d")
        else:
            x.at(a+0x9e, f"{pair}|mov rdi, rsp|mov ecx, 6|mov r9d, 1|call {reader:#x}")
    for j, (a, k) in enumerate(zip(groups["R1-array"], (0, 1, 0, 1, 2))):
        arr = UNITS[k][2]
        bad = a+(0x49 if j < 2 else 0x4d)
        x.at(a+(0x16 if j < 2 else 0x19), f"cmp rdx, 2|jne {bad:#x}|cmp byte ptr [rdi], 0x49|jne {bad:#x}|cmp byte ptr [rdi + 1], 0x70|jne {bad:#x}")
        if j < 2:
            x.at(a+0x65, f"lea rdx, @{arr:x}|mov ecx, 1")
        else:
            x.at(a+0x69, f"lea rcx, @{arr:x}|lea rdi, [rsp + 0x18]|mov r8d, 1")
    for k, a in enumerate(groups["R2b-sequence"]):
        ip, buf = UNITS[k][1], UNITS[k][10]
        payload = (0x25bd680, 0x466f3b0, 0x50a26e0)[k]
        if k == 2:
            x.at(a+0x158, f"lea r9, @{ip:x}|push rax|push 2|call 0x52ff6e0")
            x.at(0x52ff738, f"call {payload:#x}")
            x.at(a+0x196, f"call {buf:#x}")
        else:
            x.at(a+0x1b1, f"mov edx, 2|mov rdi, r13|lea rsi, @{ip:x}")
            x.at(a+0x1da, f"call {payload:#x}")
            x.at(a+0x1fb, f"call {buf:#x}")
        octets(x, payload, "rsi")
    return groups


def controls(x):
    # Perturb resolved evidence, never the input file. All positives ran first.
    cases = [
        (command, x.rel, 0x64e14f8, x.rel[0x64e1f70], "other parser"),
        (command, x.rel, 0x64aadf8, x.rel[0x64aad78], "other error formatter"),
        (command, x.code, 0x2ae4998, "cmp eax, dword ptr [r12 + 0x3c]", "signer instead of IP"),
        (command, x.rel, 0x64e14e8, 0x16885f0, "bare IPv4 formatter"),
        (state, x.code, 0x2c7a0de, "lea rsi, [rbx + 0xf0]", "next state map"),
        (state, x.code, 0x5096aef, "call 0x50a2560", "plain reserved peer path"),
        (profiles, x.rel, 0x6437308, 0x7c821b, "different Ip copy"),
        (profiles, x.code, 0x2770444, "lea rax, [r14 + 0x3c]", "wrong typed field"),
        (cohort, x.code, 0x25c218a, "mov edx, 0x10", "longer type name"),
        (cohort, x.code, 0x22ac824, "mov r9d, 2", "extra variant"),
        (cohort, x.code, 0x263d321, "cmp byte ptr [rdi + 1], 0x50", "IP instead of Ip"),
        (cohort, x.code, 0x5279166, "call 0x50a2c50", "missing enum header"),
    ]
    for check, facts, key, wrong, what in cases:
        require(facts[key] != wrong, "unchanged control")
        with patch.dict(facts, {key: wrong}):
            try:
                check(x)
            except ValueError as err:
                require(f"{key:#x}" in str(err), str(err))
                print(f"REJECT {key:#x} {what}")
            else:
                raise ValueError(f"control passed: {what}")


def source(root, w, n):
    s = w["source"]
    require(s["encoding"] == "binary" and s.get("length", n) == n, "source extent")
    with (root / s["path"]).open("rb") as stream:
        stream.seek(s["offset"])
        buf = stream.read(n)
    require(len(buf) == n and sha(buf) == s["body_sha256"], "source digest")
    return buf


def audit(root, x, groups):
    # Historical attribution and raw comparisons only. No label drives the joins.
    items = root / "research/work-items"
    rules = items / "RE-001-node115-ownership-rules"
    require("0x14c2a40..0x15ed954" in (rules / "rules.md").read_text(), "base range changed")
    for path in (rules / "types.tsv", items / "RE-001-node115-function-owners/type-owners.tsv"):
        row, = [l.rstrip() for l in path.read_text().splitlines() if l.startswith("NodeIp\t")]
        print(path.name, row.replace("\t", " "))
    with (items / "RE-001-node115-identity-gate-scopes/missing.tsv").open() as stream:
        rows = [r for r in csv.DictReader(stream, delimiter="\t") if r["component"] == "transport"
                and "NodeIp" in r["why"] and r["published"] != "none"]
    scope = {a: k.split("-")[0] for k, addresses in groups.items() for a in addresses}
    require(len(scope) == len(rows) == 31 and scope == {int(r["address"], 16):r["rule"] for r in rows}, "scope")
    registry = json.loads((root / "research/byte-windows.json").read_bytes())
    require(registry["targets"]["node115"] == {"path": NODE, "sha256": SHA}, "registry target")
    shards = {"research/byte-windows/"+r["file"] for r in rows}
    shards.add("research/byte-windows/dep-rust-core-01.json")
    windows = {}
    for path in sorted(shards):
        require(registry["shards"].count(path) == 1, path)
        for w in json.loads((root / path).read_bytes())["windows"]:
            a = w["start"]
            if a not in scope and a not in (0x167ccb0, 0x16885f0):
                continue
            require(a not in windows and w["target"] == "node115", f"window {a:#x}")
            n = x.next[x.body(a)[-1]]-a
            target = x.data(a, n)
            require(w["end"] == a+n and sha(target) == w["target_body_sha256"]
                    and target == source(root, w, n), f"raw {a:#x}")
            windows[a] = w
    for a, symbol in [(0x167ccb0, "read_ipv4_addr"), (0x16885f0, "Ipv4AddrNtNtB9_3fmt7Display")]:
        w = windows[a]
        records = json.loads((root / w["evidence"]).read_bytes())["records"]
        ref, = [r for r in records if r.get("start") == a or r.get("id") == w["id"]]
        require(symbol in ref.get("symbol", ref.get("source_symbol", ""))
                and ref.get("sha256", ref.get("source_body_sha256")) == w["target_body_sha256"], "core reference")
    print("core references raw-equal: 0x167ccb0 Parser::read_ipv4_addr, 0x16885f0 Ipv4Addr Display")
    counts = Counter()
    old_diff = total = 0
    for r in rows:
        a, n = int(r["address"], 16), int(r["bytes"])
        w = windows[a]
        require(w["end"] == a+n and w["id"] == r["window_id"], "audit join")
        counts[w["component"], w.get("dependency", "-")] += 1
        total += n
        if int(r["differing"]):
            earlier = source(root, w["prior_candidate"], n)
            diff = sum(b != c for b, c in zip(earlier, x.data(a, n)))
            require(diff == int(r["differing"]), "historical comparison")
            old_diff += diff
    print("current allocations", sorted(counts.items()))
    print(f"audit {total-old_diff}/{total}, {old_diff} differing. Current 31/31 raw-equal ({total}/{total})")
    probe = items / "RE-012-node115-cli-structopt-derive"
    r, = [r for r in json.loads((probe / "records.json").read_bytes())["records"] if r["start"] == PARSER]
    off = r["source_offset"]
    raw = (probe / "compiled.bin").read_bytes()[off:off+104]
    require(sha(raw) == r["source_body_sha256"] and
            [i for i, (u, v) in enumerate(zip(raw, x.data(PARSER, 104))) if u != v] == [32, 33, 34], "probe")
    print("0x15b1290 StructOpt model 101/104, differing offsets [32, 33, 34]")
    # A real same-length library lookalike for the formatter. Keep the mismatch.
    other = items / "RE-002-i3929-revm-serde-h2-vendor-wave4"
    r, = [r for r in json.loads((other / "census.json").read_bytes())["records"] if r["start"] == DISPLAY]
    start, size = r["source_offset"], r["source_body_len"]
    original = (other / "bodies.bin").read_bytes()[start:start+size]
    require(sha(original) == r["source_body_sha256"] and "ObjectIdentifier" in r["source_symbol"], "lookalike")
    mismatches = [j for j, (a, b) in enumerate(zip(original, x.data(DISPLAY, size))) if a != b]
    require(size == 58 and len(mismatches) == 10, "original negative")
    print("0x15b0bf0 const-oid 0.9.6 ObjectIdentifier Debug 48/58, differing offsets", mismatches)


EXPECTED_README_MD_EXACT = ['# RE-001 #3911 · Who owns NodeIp?', '', '**Foundation, probable under T1.** The command parser and a formatter for the', 'same four-byte value both lie in the base interval. The decisive link is a', 'stored validator profile field whose writer supplies the exact enum name,', 'variant, index and payload. The two methods give one type criterion. They', 'do not establish the original Rust module or two independent criteria.', '', 'Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference tree `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static research', 'for transport. All addresses are ELF VAs, ends exclusive.', '', '## Evidence', '', '[The rules](../RE-001-node115-ownership-rules/rules.md) give T1 priority', 'over T2, File, T3 and T4. The [earlier decision](../RE-001-node115-ownership-rules/types.tsv)', 'used T4. The [reviewed row](../RE-001-node115-function-owners/type-owners.tsv)', 'has an empty source column and three transport registrations. Earlier work', 'identified the [parser](../RE-012-node115-cli-structopt-derive/README.md),', '[command transfer](../RE-012-node115-cli-command-dispatch-origin/README.md),', '[profile comparison](../RE-012-i3929-change-validator-profile/README.md)', 'and [pretty writer](../RE-008-staking-node-ip/README.md) separately.', 'The new check joins the parser and both formatter arguments to a typed', 'field through independent read and write paths.', '', '1. **Name the field from the writer.** In `0x27703f0`, `0x2770421` supplies', '   `CValidatorProfile` (17). `0x2770444` takes the address of receiver', '   `+0x38`. At `0x277046f` that pointer goes on the stack to `0x250dd10`', '   with `NodeIp` (6), index 0, `Ip` (2). The callee reads four successive', '   octets and uses a dot-filled buffer. The key at `0x27704bf` is `node_ip`', '   (7). The next offset `+0x3c` goes with `signer` (6). Two other units', '   repeat this layout. In each unit the pretty writer passes the address', '   at the same offset to a writer of `Ip` and four octets after emitting', '   the same key. The outer writers', '   remain evidence about the profile, outside the 31.', '2. **Locate that profile in state.** `0x2c6cae1` takes state `+0xd88`.', '   `0x2ce52e0` writes `c_staking` and forwards it to `0x2c79fa0`.', '   `0x2c7a0de` takes another `+0xd0`. `0x2ce5b70` writes', '   `validator_to_profile` and jumps to `0x259a950`. On the ring path', '   `0x252d765` advances by 112, `0x252d76e` takes row +24, and', '   `0x252da1d` passes that value to the pretty profile writer', '   `0x2770f80`. Its call at `0x2771024` writes `node_ip` from +56.', '   The lookup at `0x2ae497d` uses state `+0xe58 = +0xd88 + 0xd0`.', '   Its ring hit at `0x2db047d` independently computes the same stride', '   and value offset.', '3. **Trace the input.** After lookup of the seven-byte argument `node-ip`,', '   `0x56555f2` calls through `0x64e14f8` to `[0x15b1290,0x15b12f8)`.', '   Length above 15 fails. Otherwise the parser requires a successful', '   `0x167ccb0` read and no remaining input. The error branch at', '   `0x5655b80` supplies a zero-sized error vtable whose +24 method', '   `0x564d6e0` prints exactly `NodeIpParseError`. On success the caller', '   shifts off the result tag and stores presence and four bytes at', '   command +0x58 and +0x59. The config copy preserves these offsets.', '   The executor moves the containing 16 bytes from stack +0x120 via', '   +0x5e0 to parent +0x60 then +0x110. For tags 0 and 1 table', '   `0x60411c[12]` selects `0x2ae481b`. The five bytes at +0x118 go to', '   +0x1e9. Only the present path loads the four-byte payload into +0x220.', '4. **Join the two values.** `0x2ae4998` compares that word with the', '   lookup result at +0x38. On the diagnostic path `0x2ae4aab..0x2ae4aea`', '   pairs **both** addresses with the same formatter through `0x64e14e8`.', '   `[0x15b0bf0,0x15b0c2a)` takes the receiver by reference, builds a', '   single formatting argument, and selects `0x15b8aa0`, which dereferences', '   and jumps via `0x64e1068` to IPv4 Display `0x16885f0`. The two core', '   endpoints are checked against the Rust compiler records and complete', '   stored bodies. The parser and outer formatter both fall inside', '   `[0x14c2a40,0x15ed954)`, the base range specified by the rules.', '', '## Decision and limits', '', 'The inference treats the named error plus successful field transfer as a', 'NodeIp parser and the paired receiver use as its formatter. A bare IPv4', 'implementation alone would not identify the wrapper. The stripped ELF', 'cannot exclude an erased adapter or merged implementation. The check', 'assumes ordinary returns, preserved registers and no intervening alias', 'writes on the shown paths. It checks selected instruction sequences,', 'not all CFG paths, map variants or indirect calls.', '', "Neither base body has a direct source Location. The parser's unwrap", 'Location is the **consumer** `node/src/hl_node.rs:131:9`. Four plausible', 'file spellings are absent from `.rodata`, which cannot rule out a different', 'file name. No new T2 writer bracket is claimed. The [earlier bounded', 'screen](../RE-001-i11362-alert-holder/README.md) used a restricted anchor set.', 'T3 supplies no independent unanimous owner here. In addition to the', "profile and staking's `disabled_node_ips` at +0x328, the", '`GossipConfigInner.root_node_ips` path at `0x5646241` reaches the very', 'same upper-unit pretty writer `0x5a2fb10`. Adjacent `reserved_peer_ips`', 'bypasses it and calls the IPv4 payload writer `0x50a2560` directly.', "Shared writer shape does not settle every holder's nominal type.", 'The next check would seek an independent two-unit writer bracket or', 'a source Location on a receiver method.', '', '[The scope audit](../RE-001-node115-identity-gate-scopes/missing.tsv)', 'supplies the 31 published NodeIp addresses. [offline.log](offline.log)', 'lists every start and the three sets of exact string and array addresses.', '', '| Body evidence | Count | Rule |', '| --- | ---: | --- |', '| Name, index zero, variant and four-octet sink | 16 | R1 |', '| Name with exactly one relocated variant | 4 | R1 |', '| Two byte comparisons and that same singleton array | 5 | R1 |', '| Pretty writers linked to the typed profile field | 3 | R1 |', '| Sequence writers with inline variant and buffered one-entry map paths | 3 | R2b |', '', 'All 31 inherit a **probable** foundation attribution. They would leave', 'the transport omissions. Neither a dependency tag nor the', 'calling component determines this result. The 15 provisional rows and', 'any full inventory revision are outside this decision. Registry allocations', 'remain 19 foundation, 8 action-wire and 4 staking. The first 27 carry', '`vendored-crates`. The [prior placement](../RE-006-i3911-transport-scope-placement/README.md)', "already accounts for the audit's 630 differing bytes. Full raw comparison", 'now gives 31/31, 13,467/13,467 bytes. **Zero new matches, placements,', 'owner edits or gate changes.** No rebuild or equivalence claim.', '', '## Reproduce', '', 'From the tree containing this packet, set `ROOT` to the absolute reference', 'checkout path. When installed there, omit `--root` to use `parents[3]`.', '', '```sh', 'P=research/work-items/RE-001-node115-transport-nodeip-dec27', 'python3 -B "$P/verify.py" --root "$ROOT"', '(cd "$P" && shasum -a 256 -c MANIFEST.sha256)', '```', '', 'Recorded offline with Python 3.12.14, Capstone 5.0.7 (x86-64 Intel syntax)', 'and pyelftools 0.33. The verifier checks provenance, PT_LOAD mappings,', 'FDE starts and extents, complete instruction decoding and exact RIP and', 'RELA destinations. It reads the listed registry shards and source slices', 'without masking. The original StructOpt stand-in differs at 3 of 104 bytes.', 'Its crate name carries no weight. The [const-oid candidate](../RE-002-i3929-revm-serde-h2-vendor-wave4/README.md)', 'differs at 10/58 bytes and its generic shape cannot identify the receiver.', 'Twelve controls substitute one decoded fact each after the digest check,', 'including the adjacent signer, a different array pointing to equal text', 'and the unwrapped IPv4 path. Each must fail at the changed site.', 'No captured code runs.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    root = parser.parse_args().root.resolve()
    x = Image(root)
    print("RE-001-node115-transport-nodeip-dec27 #3911 Linux x86-64 #115", SHA)
    print("python3 -B research/work-items/RE-001-node115-transport-nodeip-dec27/verify.py --root \"$ROOT\"")
    print(platform.system(), platform.machine(), "Python", platform.python_version(),
          "Capstone", capstone.__version__, "pyelftools", elftools.__version__)
    command(x)
    state(x)
    profiles(x)
    groups = cohort(x)
    print("node-ip -> 0x15b1290 -> option +0x58 -> +0x118 -> +0x1e9 -> value +0x220")
    print("error 0x64aade0+24 -> 0x564d6e0 NodeIpParseError, consumer node/src/hl_node.rs:131:9")
    print("c_staking +0xd88 validator_to_profile +0xd0 = +0xe58. Ring stride 112, value +24, node_ip +56")
    print("0x2ae4998 compares both IPv4 words. 0x2ae4abe selects 0x15b0bf0 for both -> 0x15b8aa0 -> 0x16885f0")
    print("root_node_ips -> 0x5a2fb10 -> 0x50a2560, reserved_peer_ips -> 0x50a2560")
    for name, ip, table, _, _, profile, pretty, _, row, *_ in UNITS:
        print(f"profile {profile:#x} NodeIp@{name:#x} Ip@{ip:#x} array@{table:#x} pretty {pretty:#x}->{row:#x}")
    for kind, addresses in groups.items():
        print(kind, len(addresses), " ".join(map(hex, addresses)))
    for a in (PARSER, DISPLAY):
        end = x.next[x.body(a)[-1]]
        require(BASE[0] <= a < end <= BASE[1], "outside base")
        print(f"base FDE {x.fdes[a]:#x} [{a:#x},{end:#x})", sha(x.data(a, end-a)))
    for a, refs in ((PARSER, []), (DISPLAY, ["lea rax, @15b8aa0", "lea rdx, @43b857",
                                           "call qword ptr @64df6f0"])):
        require([x.code[p] for p in x.body(a) if "@" in x.code[p]] == refs, "base RIP operands")
    names = (b"node_ip.rs", b"nodeip.rs", b"node_ip/mod.rs", b"nodeip/mod.rs")
    require(all(name not in x.rodata for name in names), "new path lead")
    print("File: no direct Location in either base body. No .rodata hits for", *[n.decode() for n in names])
    audit(root, x, groups)
    controls(x)
    print("PASS static witnesses. Inference T1 foundation (probable), R1=28 R2b=3. No placement or gate change.")


if __name__ == "__main__":
    main()

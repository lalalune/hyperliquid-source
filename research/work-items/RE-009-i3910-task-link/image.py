"""Static #115 view. The linker receives a copy missing all seven subject ranges."""
from bisect import bisect_right
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TASK, JOIN = 0x2b2be60, 0x2e4b3d0
# Exclusions only. The prediction must independently locate and size all five data ranges.
HIDE = {TASK: 1681, JOIN: 354, 0x604944: 16,
        0x1180248: 108, 0x11b35e0: 84, 0x263fbc: 196, 0x289d78: 52}
CS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
CS.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(b):
    return sha256(b).hexdigest()


def one(xs):
    value, = xs
    return value


def i32(data, off=0):
    return struct.unpack_from("<i", data, off)[0]


def offset(address):
    # Pinned image's file-backed ranges used below. Verified against section headers.
    return address - (0x3000 if address >= 0x64efa20 else 0x2000 if address >= 0x63f2ba0 else 0x1000 if address >= 0x1419300 else 0)


def filtered(data, fill):
    tmp = bytearray(data)
    for a, n in HIDE.items():
        pos = offset(a)
        tmp[pos:pos+n] = bytes([fill])*n
    return Image(tmp)


class Image:
    def __init__(self, data):
        self.data = data
        elf = ELFFile(BytesIO(data))
        require(elf["e_machine"] == "EM_X86_64" and elf.elfclass == 64 and elf.little_endian,
                "wrong ISA")
        self.sections = {}
        for name in (".eh_frame", ".eh_frame_hdr", ".gcc_except_table", ".text", ".rodata",
                     ".data.rel.ro", ".rela.dyn", ".got", ".plt", ".data"):
            section = elf.get_section_by_name(name)
            start = section["sh_addr"]
            require(offset(start) == section["sh_offset"], "segment mapping " + name)
            self.sections[name] = (start, start+section["sh_size"])
        for a, n in HIDE.items():
            require(any(x <= a < a+n <= y for x, y in self.sections.values()), "bad exclusion")
        h, end = self.sections[".eh_frame_hdr"]
        hdr = self.read(h, end-h)
        require(hdr[:4] == bytes.fromhex("011b033b") and len(hdr) == 12+8*i32(hdr, 8),
                "unexpected header encoding")
        self.fdes = {h+a: h+p for a, p in struct.iter_unpack("<ii", hdr[12:])}
        require(len(self.fdes) == i32(hdr, 8), "duplicate indexed start")
        self.starts = sorted(self.fdes)
        self.length = {}
        for a, p in self.fdes.items():
            if a in (TASK, JOIN):
                continue
            require(p+8+i32(data, p+8) == a, "index differs from PC")
            self.length[a] = i32(data, p+12)
        self.sizes = {}
        for a, n in self.length.items():
            self.sizes.setdefault(n, []).append(a)
        self.relative = {}
        dynamic = elf.get_section_by_name(".dynsym")
        named = {}
        for name in (".rela.dyn", ".rela.plt"):
            for i, (p, info, add) in enumerate(struct.iter_unpack("<QQq", elf.get_section_by_name(name).data())):
                if info == 8:
                    self.relative[p] = add
                elif info & 0xffffffff in (6, 7):
                    sym = dynamic.get_symbol(info >> 32).name
                    if sym == "memcpy" and name == ".rela.dyn":
                        named.setdefault("memcpy", []).append(p)
                    if sym == "_Unwind_Resume" and name == ".rela.plt":
                        stub = self.sections[".plt"][0] + 16*(i+1)
                        require(self.read(stub, 2) == b"\xff\x25" and stub+6+self.word(stub+2) == p,
                                "unexpected unwind PLT")
                        named.setdefault("resume", []).append(stub)
        self.memcpy = one(named["memcpy"])
        self.resume = one(named["resume"])
        self.insns = {}

    def read(self, a, n):
        require(not any(max(a, x) < min(a+n, x+m) for x, m in HIDE.items()), f"subject read {a:#x}")
        off = offset(a)
        require(a >= 0 and n > 0 and off+n <= len(self.data), "outside image")
        return bytes(self.data[off:off+n])

    def word(self, a):
        return i32(self.read(a, 4))

    def insn(self, a, off):
        if a not in self.insns:
            body = self.read(a, self.length[a])
            insns = {i.address-a: i for i in CS.disasm(body, a)}
            require(sum(i.size for i in insns.values()) == len(body), f"incomplete FDE {a:#x}")
            self.insns[a] = insns
        return self.insns[a][off]

    def edge(self, a, off):
        i = self.insn(a, off)
        if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM:
            dst = i.operands[0].imm
            require(dst in self.fdes or dst == self.resume, "call not at entry")
            return dst
        ref = one(o for o in i.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP)
        return i.address+i.size+ref.mem.disp

    def got(self, address):
        lo, hi = self.sections[".got"]
        slot = one(p for p, dest in self.relative.items() if lo <= p < hi and dest == self.relative[address])
        require(address == slot, "unconfirmed GOT entry")
        return slot

    def matches(self, text, ignore):
        keep = [i for i in range(len(text)) if i not in ignore]
        for a in self.sizes[len(text)]:
            b = self.read(a, len(text))
            if all(text[i] == b[i] for i in keep):
                yield a

    def containing(self, pattern):
        """All indexed bodies containing a sequence in the masked text section."""
        lo, hi = self.sections[".text"]
        p = offset(lo)
        while (p := self.data.find(pattern, p, offset(hi))) >= 0:
            v = p + lo-offset(lo)
            a = self.starts[bisect_right(self.starts, v)-1]
            if v+len(pattern) <= a + self.length.get(a, 0):
                yield a
            p += 1

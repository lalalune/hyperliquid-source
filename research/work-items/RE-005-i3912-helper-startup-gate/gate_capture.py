"""Read only authenticated #115 sections. All addresses are linked ELF VAs."""
from collections import Counter
from functools import lru_cache
import struct
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from gate_objects import HERE, REPO, need, sha

sys.path.insert(0, str(REPO / "tools"))
import x86_115 as X
from byte_progress import compare

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = REPO / "artifacts/node/115/hl-node"
SOURCE = REPO / "src/l1-shared/src/chain_ext.rs"
A, B = POLLS = (0x2AEAEF0, 0x2CB6500)
EXECS = (0x2AE41E0, 0x2CDE430)
LAUNCH = (0x2AF0660, 0x2CBBBE0)
STATIC, INIT, ITER = 0x64FDBB0, 0x46E8B90, 0x2387B20
VAULTS = (0x2A9D3C0, 0x2C8A8E0)
DRIVERS = (0x2AA9DE0, 0x2C92630)
OUTCOME, CTOR, VTABLE = 0x2A6A660, 0x2978090, 0x6442BA0


def fmt(i):
    return (i.mnemonic + " " + i.op_str).strip()


def rip(i):
    for arg in i.operands:
        if arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RIP and not arg.mem.index:
            return i.address + i.size + arg.mem.disp
    return None


def direct(i):
    if (i.mnemonic.startswith("j") or i.mnemonic == "call") and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm
    return None


def expect(ops, pc, *texts):
    for expected in texts:
        i = ops[pc]
        need(fmt(i) == expected, f"{pc:#x} found {fmt(i)} expected {expected}")
        pc += i.size
    return pc


def decode(code, va):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(code, va)}
    need(sum(i.size for i in ins.values()) == len(code), f"decode at {va:#x}")
    return ins


class Capture:
    def __init__(self):
        self.image = X.load_image(NODE, DIGEST)
        self.rel = self.image.relative()
        self.symbols = {}
        sym = self.image.named[".dynsym"]
        strings = self.image.named[".dynstr"]["offset"]
        for slot, kind, _, idx in self.image.relocations():
            if kind in (6, 7) and idx:
                p = strings + struct.unpack_from("<I", self.image.blob, sym["offset"]+24*idx)[0]
                self.symbols[slot] = self.image.blob[p:self.image.blob.index(b"\0", p)].decode()

    def plt(self, va):
        section = self.image.named[".plt"]
        need(section["address"] <= va < section["address"]+section["size"], "PLT stub")
        first = decode(self.data(va,16), va)[va]
        need(first.mnemonic == "jmp" and rip(first), "PLT jump")
        slot = rip(first)
        rel = self.image.named[".rela.plt"]
        for dst, info, addend in struct.iter_unpack("<QQq", self.data(rel["address"], rel["size"])):
            if dst == slot:
                need(info & 0xffffffff == 7 and addend == 0, "JUMP_SLOT")
                sym = self.image.named[".dynsym"]["address"] + 24*(info >> 32)
                name, = struct.unpack("<I", self.data(sym,4))
                string = self.image.named[".dynstr"]["address"] + name
                return slot, self.data(string,64).split(b"\0",1)[0].decode()
        raise ValueError("missing PLT entry")

    def data(self, at, n):
        offset = self.image.offset(at)
        need(offset+n-1 == self.image.offset(at+n-1), "non-contiguous data")
        return self.image.blob[offset:offset+n]

    def body(self, at):
        lo, hi = self.image.exact_fde(at)
        return self.data(lo, hi-lo)

    @lru_cache(maxsize=10)
    def ops(self, at):
        return decode(self.body(at), at)

    def location(self, addr):
        if addr not in self.rel:
            return None
        size, line, col = struct.unpack("<QII", self.data(addr+8, 16))
        if 0 < size <= 256 and 0 < line < 1_000_000 and 0 < col < 100_000:
            path, _, _ = self.image.location(addr, self.rel)
            if path.endswith(".rs"):
                return f"{path.split('/z_vendor/')[-1]}:{line}:{col}"
        return None

    def slots(self, table, count):
        return [table+n for n, in struct.iter_unpack("<i", self.data(table, count*4))]

    def summary(self, start):
        ops = self.ops(start)
        body = self.body(start)
        locs = Counter(filter(None, (self.location(rip(i)) for i in ops.values())))
        return dict(start=start, end=start+len(body), bytes=len(body), sha256=sha(body),
                    instructions=len(ops), locations=locs)

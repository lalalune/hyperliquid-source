#!/usr/bin/env python3
__doc__ = """Control for RE-002-node115-alloy-chains-named: which alloy-chains release has the chain ID table of node #115.

control.py CRATE_DIR...   CRATE_DIR is an unpacked alloy-chains-X.Y.Z crate. The node function 0x141eda0 is read as
bytes and stepped by a small interpreter of its own instructions (compare, conditional jump, switch table, bit test),
never run. For every chain ID that any given release lists, it records whether the node returns that ID (known) or 0.
Each release is then compared with the set of IDs the node knows.
"""
import glob
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
NODE = ROOT / "artifacts/node/115/hl-node"
START = 0x141eda0
M = 2 ** 64
CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        with open(NODE, "rb") as handle:
            self.segments = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in ELFFile(handle).iter_segments()
                             if s["p_type"] == "PT_LOAD"]

    def read(self, address, size):
        for vaddr, offset, length in self.segments:
            if vaddr <= address < vaddr + length:
                return self.data[offset + address - vaddr:offset + address - vaddr + size]
        raise ValueError(hex(address))


def signed(x):
    x %= M
    return x - M if x >= 2 ** 63 else x


def lookup(node, chain_id):
    """Step the node function for one argument and return RAX at its ret."""
    regs = dict(rdi=chain_id)
    flags = None
    pc = START
    for _ in range(4000):
        ins = next(CS.disasm(node.read(pc, 16), pc))
        nxt = pc + ins.size
        ops = ins.operands

        def name(op):
            n = ins.reg_name(op.reg)
            return "r" + n[1:] if n.startswith("e") and len(n) == 3 else n

        def value(op):
            if op.type == X86_OP_IMM:
                return op.imm % M
            if op.type == X86_OP_REG:
                return regs.get(name(op), 0)
            mem = op.mem
            base = nxt if mem.base and ins.reg_name(mem.base) == "rip" else regs.get(ins.reg_name(mem.base), 0) if mem.base else 0
            index = regs.get(ins.reg_name(mem.index), 0) * mem.scale if mem.index else 0
            return (base + index + mem.disp) % M

        m = ins.mnemonic
        if m == "ret":
            return regs.get("rax", 0)
        if m == "cmp":
            flags = ("cmp", value(ops[0]), value(ops[1]))
        elif m == "xor" and ops[0].reg == ops[1].reg:
            regs[name(ops[0])] = 0
        elif m in ("mov", "movabs", "lea"):
            regs[name(ops[0])] = value(ops[1])
        elif m == "movsxd":
            regs[name(ops[0])] = struct.unpack("<i", node.read(value(ops[1]), 4))[0] % M
        elif m == "add":
            regs[name(ops[0])] = (value(ops[0]) + value(ops[1])) % M
        elif m == "bt":
            flags = ("bt", (value(ops[0]) >> (value(ops[1]) & 63)) & 1, 0)
        elif m == "jmp":
            nxt = value(ops[0])
        elif m.startswith("j"):
            kind, a, b = flags
            if kind == "bt":
                take = a == 1 if m == "jb" else a == 0
            else:
                take = dict(je=a == b, jne=a != b, jg=signed(a) > signed(b), jge=signed(a) >= signed(b),
                            jl=signed(a) < signed(b), jle=signed(a) <= signed(b), ja=a > b, jae=a >= b, jb=a < b,
                            jbe=a <= b)[m]
            if take:
                nxt = value(ops[0])
        else:
            raise ValueError("unhandled instruction %x %s %s" % (pc, m, ins.op_str))
        pc = nxt
    raise ValueError("no ret")


def listed(crate):
    ids = set()
    for path in sorted(glob.glob(str(crate) + "/src/**/*.rs", recursive=True)):
        found = re.search(r"pub enum NamedChain \{(.*?)\n\}", Path(path).read_text(), re.S)
        if found:
            ids |= set(int(x.replace("_", "")) for x in re.findall(r"[=]\s*([0-9_]+)\s*,", found.group(1)))
    return ids


def main(crates):
    node = Node()
    releases = dict((Path(c).name, listed(c)) for c in crates)
    every = set().union(*releases.values())
    known = set(i for i in every if lookup(node, i) == i)
    assert all(lookup(node, i) in (0, i) for i in every)
    print("node knows", len(known), "of", len(every), "listed IDs; returns the ID itself or 0")
    order = lambda n: tuple(int(x) for x in n.rsplit("-", 1)[1].split("."))
    for release in sorted(releases, key=order):
        ids = releases[release]
        print(release, "lists", len(ids), "| node lacks", len(ids - known), "| node has more", len(known - ids))


if __name__ == "__main__":
    main(sys.argv[1:])

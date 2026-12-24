#!/usr/bin/env python3
"""Interpret #115's transaction-index string decoder over a fixed corpus.

The instructions 0x26e65f3..0x26e6a4d of 0x26e6440 are decoded with Capstone
and interpreted here. Nothing from the target is executed. `--write` renews
vectors.tsv; the default compares with it.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FUNCTION, LENGTH = 0x26E6440, 1842
ENTRY = 0x26E65F3          # string pointer in rcx, length at [rsp+0x20]
RETURN = 0x26E6A4D         # eax = 0 with the index in rcx, eax = 1 on error
DEC_ERROR = 0x26E6A32      # call of the ParseIntError constructor, kind in edi
HEX_ERROR = 0x26E6A61
CALLERS = (0x1D6C1E7, 0x1EBC1D9, 0x1EBC280, 0x1F1F44B, 0x1F1F4F6)
MASK = (1 << 64) - 1
TEXT_AT = 0x10000
REGS = {}
for q, d, w, b in (("rax", "eax", "ax", "al"), ("rcx", "ecx", "cx", "cl"), ("rdx", "edx", "dx", "dl"),
                   ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"), ("rsp", "esp", "sp", "spl")):
    REGS.update({q: (q, 8), d: (q, 4), w: (q, 2), b: (q, 1)})
for n in ("r8", "r9", "r10"):
    REGS.update({n: (n, 8), n + "d": (n, 4), n + "w": (n, 2), n + "b": (n, 1)})


def load():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit("target digest mismatch")
    phoff, phnum = struct.unpack_from("<Q", data, 32)[0], struct.unpack_from("<H", data, 56)[0]
    segments = [struct.unpack_from("<IIQQQQ", data, phoff + 56 * i) for i in range(phnum)]

    def read(address, size):
        for kind, _, offset, vaddr, _, filesz in segments:
            if kind == 1 and vaddr <= address and address + size <= vaddr + filesz:
                return data[offset + address - vaddr:offset + address - vaddr + size]
        raise SystemExit(f"unmapped {address:#x}")

    return read


def decode(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return {i.address: i for i in md.disasm(code[ENTRY - FUNCTION:], ENTRY)}


class Fault(Exception):
    pass


def run(program, text):
    """Return ("ok", index) or ("err", ParseIntError kind)."""
    regs = dict.fromkeys(("rax", "rcx", "rdx", "rsi", "rdi", "rsp", "r8", "r9", "r10"), 0)
    regs["rcx"] = TEXT_AT
    cf = zf = of = 0
    pc = ENTRY

    def address(ins, op):
        mem = op.mem
        base = regs[REGS[ins.reg_name(mem.base)][0]] if mem.base else 0
        index = regs[REGS[ins.reg_name(mem.index)][0]] if mem.index else 0
        return (base + index * mem.scale + mem.disp) & MASK

    def get(ins, op):
        if op.type == capstone.x86.X86_OP_IMM:
            return op.imm & ((1 << 8 * op.size) - 1)
        if op.type == capstone.x86.X86_OP_REG:
            reg, size = REGS[ins.reg_name(op.reg)]
            return regs[reg] & ((1 << 8 * size) - 1)
        at = address(ins, op)
        if at == 0x20 and op.size == 8:     # [rsp+0x20]
            return len(text)
        if not TEXT_AT <= at <= TEXT_AT + len(text) - op.size:
            raise Fault(f"read outside the string at {ins.address:#x}")
        return int.from_bytes(text[at - TEXT_AT:at - TEXT_AT + op.size], "little")

    def put(ins, op, value):
        reg, size = REGS[ins.reg_name(op.reg)]
        value &= (1 << 8 * size) - 1
        regs[reg] = value if size >= 4 else regs[reg] & ~((1 << 8 * size) - 1) | value

    for _ in range(100000):
        if pc == RETURN:
            return ("ok", regs["rcx"]) if regs["rax"] & 0xFFFFFFFF == 0 else ("err", None)
        if pc in (DEC_ERROR, HEX_ERROR):
            return "err", regs["rdi"] & 0xFF
        ins = program.get(pc)
        if ins is None:
            raise Fault(f"no instruction at {pc:#x}")
        m, ops, pc = ins.mnemonic, ins.operands, pc + ins.size
        if m == "nop" or m == "xchg":       # xchg ax, ax
            continue
        if m == "jmp" or m[0] == "j":
            taken = {"jmp": 1, "jb": cf, "jae": not cf, "je": zf, "jne": not zf,
                     "ja": not cf and not zf, "jo": of}[m]
            pc = ops[0].imm if taken else pc
            continue
        if m == "mul":
            product = regs["rax"] * get(ins, ops[0])
            regs["rax"], regs["rdx"] = product & MASK, product >> 64
            cf = of = int(product > MASK)
            continue
        bits = 8 * ops[0].size
        limit = (1 << bits) - 1
        if m == "lea":
            put(ins, ops[0], address(ins, ops[1]))
        elif m in ("mov", "movzx"):
            put(ins, ops[0], get(ins, ops[1]))
        elif m == "cmovae":
            put(ins, ops[0], get(ins, ops[1]) if not cf else get(ins, ops[0]))
        elif m == "sete":
            put(ins, ops[0], zf)
        elif m in ("inc", "neg"):
            old = get(ins, ops[0])
            new = (old + 1 if m == "inc" else -old) & limit
            cf = cf if m == "inc" else int(old != 0)
            zf = int(new == 0)
            put(ins, ops[0], new)
        elif m in ("shl", "shr"):
            a, n = get(ins, ops[0]), get(ins, ops[1])
            new = (a << n if m == "shl" else a >> n) & limit
            zf = int(new == 0)
            put(ins, ops[0], new)
        else:
            a, b = get(ins, ops[0]), get(ins, ops[1]) & limit
            wide = {"cmp": a - b, "sub": a - b, "add": a + b, "adc": a + b + cf,
                    "and": a & b, "test": a & b, "or": a | b, "xor": a ^ b}[m]
            cf, zf = int(wide != wide & limit), int(wide & limit == 0)
            if m not in ("cmp", "test"):
                put(ins, ops[0], wide)
    raise Fault("step limit")


def corpus():
    heads = ("", "0x", "0X", "+", "-", "0x+", "0x-", "+0x", "00x", " ", "0x ", "0x0x")
    tails = ("", "0", "1", "00", "0000", "0001", "9", "10", "a", "A", "aF", "Ff", "g", "G", ":", "/", "@", "`",
             "1_0", "1 ", "+1", "-1", "ffffffffffffffff", "FFFFFFFFFFFFFFFF", "10000000000000000",
             "0ffffffffffffffff", "00000000000000000001", "18446744073709551615", "18446744073709551616",
             "018446744073709551615", "99999999999999999999", "9999999999999999", "99999999999999999",
             "1844674407370955161a", "ffffffffffffffffg", "é")
    return sorted({h + t for h in heads for t in tails} | {"latest", "x1", "0b1", "0o7"})


def outcome(program, text):
    kind, value = run(program, text.encode())
    return str(value) if kind == "ok" else "err"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    read = load()
    code = read(FUNCTION, LENGTH)
    print(f"node #115 {SHA256}")
    print(f"function {FUNCTION:#x}, {LENGTH} bytes, sha256 {hashlib.sha256(code).hexdigest()}")
    for site in CALLERS:
        raw = read(site, 5)
        target = site + 5 + struct.unpack("<i", raw[1:])[0]
        if raw[0] != 0xE8 or target != FUNCTION:
            raise SystemExit(f"{site:#x} does not call the decoder")
        print(f"call site {site:#x} -> {target:#x}")
    program = decode(code)
    rows = [(text, outcome(program, text)) for text in corpus()]
    table = "".join(f"{json.dumps(t)}\t{r}\n" for t, r in rows)
    path = HERE / "vectors.tsv"
    if args.write:
        path.write_text(table)
    if path.read_text() != table:
        raise SystemExit("vectors.tsv differs from the interpreted target")
    accepted = sum(r != "err" for _, r in rows)
    print(f"{len(rows)} strings: {accepted} accepted, {len(rows) - accepted} refused")
    for text in ("0x1", "0X1", "0xA", "0x0001", "0x+1", "5", "05", "+5", "0x", ""):
        print(f"  {json.dumps(text)} -> {outcome(program, text)}")
    controls = (
        (0x26E6601, 0x30, 0x31, "first prefix byte 0 -> 1"),
        (0x26E6602, 0x78, 0x58, "second prefix byte x -> X"),
        (0x26E69AC, 0xDF, 0xFF, "hex loop stops folding letter case"),
        (0x26E697E + 3, 0x2B, 0x2D, "hex sign byte + -> -"),
        (0x26E66A6, 0xD0, 0xD1, "decimal digit base"),
    )
    for at, old, new, what in controls:
        changed = bytearray(code)
        if changed[at - FUNCTION] != old:
            raise SystemExit(f"{at:#x} holds {changed[at - FUNCTION]:#x}, not {old:#x}")
        changed[at - FUNCTION] = new
        altered, differing = decode(bytes(changed)), 0
        for text, expected in rows:
            try:
                differing += outcome(altered, text) != expected
            except (Fault, KeyError):
                differing += 1
        if not differing:
            raise SystemExit(f"control not detected: {what}")
        print(f"control {at:#x} {old:#04x} -> {new:#04x} ({what}): {differing} strings differ")
    print("ok")


if __name__ == "__main__":
    sys.exit(main())

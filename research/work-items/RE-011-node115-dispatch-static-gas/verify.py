#!/usr/bin/env python3
"""Verify the RE-011 dispatch static-gas packet against node #115.

Static checks on the pinned ELF (parsed and decoded with Capstone, never
run): target digest, FDE extents, instruction facts of the two table
builders, both dispatch loops, the halt routine and the spec-byte stores,
relocations and imports, the rodata price runs, and a whole-.text scan for
RIP-relative references to the two opcode tables and the price runs (with
no RELATIVE relocation naming them). Every instruction and data fact has a
corruption control: one flipped byte must break it. Then `emulate.py`
regenerates the executed vectors, which must equal the committed files, and
its code-byte controls must each change them or fail a generator check.

    python3 verify.py [--binary-only]
"""
import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

FDES = {
    0x2962AA0: 0x296754D,  # driver A (eth_call), table 0x6441210
    0x29A1290: 0x29A5FCA,  # driver B, table 0x6441f00
    0x22D9070: 0x22D949C,  # dispatch loop A
    0x432CD90: 0x432CF66,  # halt routine (GOT 0x64e4e40)
    0x5ADF8B0: 0x5ADF8B1,  # no-op (GOT 0x64e4e50)
    0x29837A0: 0x298632D,  # frame initializer called by driver A
}

# (address, Capstone text, meaning)
INSNS = [
    # driver A: spec byte, price selection, table block, loop call
    (0x2962B45, "movzx r12d, byte ptr [rsp + 0xf88]", "A spec byte (copy of argument rcx+0x148)"),
    (0x2962EFE, "mov byte ptr [rsp + 0xda8], r12b", "A spec at context 0xb40 + 0x268"),
    (0x2962F18, "cmp r12b, 2", "A first price set below 2"),
    (0x2962F1C, "jb 0x2962f53", "A below 2"),
    (0x2962F26, "cmp r12b, 6", "A cutoff 6"),
    (0x2962F2F, "jb 0x2962f80", "A 2..=5"),
    (0x2962F31, "jne 0x2962fa0", "A from 7"),
    (0x2962F58, "mov word ptr [rsp + 0x28], 0x32", "A SLOAD 50 below 2"),
    (0x2962F80, "mov word ptr [rsp + 0x28], 0xc8", "A SLOAD 200 at 2..=5"),
    (0x2962F33, "mov word ptr [rsp + 0x28], 0x320", "A SLOAD 800 at 6"),
    (0x2962FB2, "mov word ptr [rsp + 0x28], 0x64", "A SLOAD 100 from 7"),
    (0x2962FD5, "lea rsi, [rip + 0x3ade234]", "A opcode table 0x6441210"),
    (0x2962FE4, "mov edx, 0x800", "A copies 256 handler pointers"),
    (0x2962FEF, "movups xmm0, xmmword ptr [rip - 0x23615ae]", "A prices 0x00.. from 0x601a48"),
    (0x296305A, "call qword ptr [rip + 0x3b7c420]", "A allocates the block (GOT 0x64df480)"),
    (0x2963079, "mov edx, 0x862", "A copies pointers and prices 0x00..=0x30"),
    (0x2963109, "movzx eax, word ptr [rsp + 0x28]", "A SLOAD price"),
    (0x296310E, "mov word ptr [r13 + 0x8a8], ax", "A SLOAD price at block +0x800 + 2*0x54"),
    (0x2963119, "add rdi, 0x8aa", "A prices 0x55.. at block +0x8aa"),
    (0x2963120, "lea rsi, [rip - 0x2361635]", "A prices 0x55..=0xf0 from 0x601af2"),
    (0x2963127, "mov edx, 0x138", "A 156 prices"),
    (0x2963284, "mov qword ptr [rsp + 0x1460], r13", "A keeps the block"),
    (0x2963233, "lea rdi, [rsp + 0xff0]", "A context copy destination"),
    (0x296323B, "lea rsi, [rsp + 0xb40]", "A context copy source"),
    (0x2963243, "mov edx, 0x3e0", "A context copy length"),
    (0x2964585, "lea rsi, [rsp + 0xff0]", "A frame initializer context"),
    (0x2964595, "call 0x29837a0", "A frame initializer"),
    (0x296472D, "mov r8, qword ptr [rsp + 0x1460]", "A loop table argument"),
    (0x2964749, "lea r9, [r8 + 0x800]", "A loop price argument"),
    (0x296476B, "call 0x22d9070", "A dispatch loop"),
    # frame initializer: interpreter +0x1a9 from context +0x268
    (0x29840B7, "movzx ebx, byte ptr [rcx + 0x268]", "frame init reads context +0x268"),
    (0x2984190, "mov byte ptr [rsp + 0x38], bl", "frame init keeps it"),
    (0x2984EA1, "movzx eax, byte ptr [rsp + 0x38]", "frame init reloads it"),
    (0x2984EA6, "mov byte ptr [r14 + 0x1a9], al", "frame init writes interpreter +0x1a9"),
    (0x29849E1, "movzx r13d, byte ptr [rdx + 0x268]", "frame init reads context +0x268 (second path)"),
    (0x2985B04, "mov byte ptr [r14 + 0x1a9], r13b", "frame init writes interpreter +0x1a9 (second path)"),
    # loop A
    (0x22D90A5, "mov rax, qword ptr [rbx + 0x18]", "A step counter"),
    (0x22D90A9, "test eax, 0x3ff", "A clock read every 1024 steps"),
    (0x22D90B4, "movzx ecx, byte ptr [rbx + 0x20]", "A timeout flag"),
    (0x22D90B8, "inc rax", "A counter + 1"),
    (0x22D90BB, "mov qword ptr [rbx + 0x18], rax", "A counter stored"),
    (0x22D90BF, "test cl, cl", "A flag tested after the increment"),
    (0x22D9130, "cmp byte ptr [rbx + 0x20], 1", "A clock path skipped when the flag is set"),
    (0x22D9151, "call qword ptr [rip + 0x42080f1]", "A clock_gettime (GOT 0x64e1248)"),
    (0x22D9242, "mov byte ptr [rbx + 0x20], cl", "A flag from the clock"),
    (0x22D9249, "inc rax", "A counter + 1 after the clock"),
    (0x22D925A, "or rax, 1", "A counter + 1 (low bits zero) when the flag was set"),
    (0x22D9265, "mov esi, 0x20", "A timeout halts with 0x20"),
    (0x22D90C7, "cmp byte ptr [r15 + 0x149], 1", "A running flag"),
    (0x22D90D5, "mov rax, qword ptr [r15 + 0x118]", "A pc"),
    (0x22D90DC, "movzx ebx, byte ptr [rax]", "A opcode"),
    (0x22D90DF, "inc rax", "A pc advance"),
    (0x22D90E9, "mov rax, qword ptr [r13 + rbx*8]", "A handler"),
    (0x22D90EE, "movzx ecx, word ptr [r12 + rbx*2]", "A static price"),
    (0x22D90F3, "sub qword ptr [r15 + 0x188], rcx", "A charge (stored before the test)"),
    (0x22D90FA, "jb 0x22d9280", "A borrow"),
    (0x22D9106, "call rax", "A handler call"),
    (0x22D9108, "test al, al", "A status"),
    (0x22D9280, "mov al, 0x20", "A out of gas"),
    (0x22D9282, "cmp byte ptr [r15 + 0x110], 0x38", "A no pending action"),
    (0x22D9296, "call qword ptr [rip + 0x420bba4]", "A halt (GOT 0x64e4e40)"),
    # driver B
    (0x29A12E1, "movzx ebp, byte ptr [rsp + 0xd78]", "B spec byte"),
    (0x29A1438, "lea rdi, [rsp + 0x230]", "B context"),
    (0x29A1457, "mov byte ptr [rsp + 0x498], bpl", "B spec at context 0x230 + 0x268"),
    (0x29A14A1, "cmp bpl, 2", "B first price set below 2"),
    (0x29A14AC, "cmp bpl, 6", "B cutoff 6"),
    (0x29A14E4, "mov word ptr [rsp + 8], 0x32", "B SLOAD 50 below 2"),
    (0x29A1503, "mov word ptr [rsp + 8], 0xc8", "B SLOAD 200 at 2..=5"),
    (0x29A14BB, "mov word ptr [rsp + 8], 0x320", "B SLOAD 800 at 6"),
    (0x29A1517, "mov word ptr [rsp + 8], 0x64", "B SLOAD 100 from 7"),
    (0x29A1535, "lea rsi, [rip + 0x3aa09c4]", "B opcode table 0x6441f00"),
    (0x29A15BA, "call qword ptr [rip + 0x3b3dec0]", "B allocates the block (GOT 0x64df480)"),
    (0x29A1673, "movzx eax, word ptr [rsp + 8]", "B SLOAD price"),
    (0x29A1678, "mov word ptr [r15 + 0x8a8], ax", "B SLOAD price at block +0x8a8"),
    (0x29A168A, "lea rsi, [rip - 0x239fb9f]", "B prices 0x55..=0xf0 from 0x601af2"),
    (0x29A17F5, "mov qword ptr [rsp + 0xef0], r15", "B keeps the block"),
    # loop B
    (0x29A336C, "mov rbx, qword ptr [rsp + 0xef0]", "B loop table"),
    (0x29A3390, "mov rax, qword ptr [rbp + 0x118]", "B pc"),
    (0x29A3397, "movzx ecx, byte ptr [rax]", "B opcode"),
    (0x29A33A4, "mov rax, qword ptr [rbx + rcx*8]", "B handler"),
    (0x29A33A8, "movzx ecx, word ptr [rbx + rcx*2 + 0x800]", "B static price"),
    (0x29A33B0, "sub qword ptr [rbp + 0x188], rcx", "B charge (stored before the test)"),
    (0x29A33B7, "jb 0x29a33c7", "B borrow"),
    (0x29A33BF, "call rax", "B handler call"),
    (0x29A33C3, "je 0x29a3390", "B continues on status 0"),
    (0x29A33C7, "mov al, 0x20", "B out of gas"),
    (0x29A33D0, "cmp cl, 0x38", "B no pending action"),
    (0x29A3750, "call qword ptr [rip + 0x3b416ea]", "B halt (GOT 0x64e4e40)"),
    # halt routine
    (0x432CDA0, "cmp bl, 0x20", "halt: out of gas?"),
    (0x432CDA5, "mov qword ptr [r14 + 0x188], 0", "halt: gas word zeroed"),
    (0x432CDED, "mov byte ptr [r14 + 0x149], 0", "halt: running flag cleared"),
    (0x432CE89, "mov byte ptr [r14 + 0x110], bl", "halt: status recorded"),
]

# RIP-relative operands: instruction -> target
RIP = {
    0x2962FD5: 0x6441210, 0x29A1535: 0x6441F00, 0x2962FEF: 0x601A48, 0x2963120: 0x601AF2, 0x29A168A: 0x601AF2,
    0x296305A: 0x64DF480, 0x29A15BA: 0x64DF480, 0x22D9296: 0x64E4E40, 0x29A3750: 0x64E4E40, 0x22D9151: 0x64E1248,
}

# Every RIP-relative operand in .text that points into these ranges: the two
# 256-slot opcode tables and the rodata price runs (instruction start -> target).
A_RUNS = (0x2962FEF, 0x2962FFE, 0x296300D, 0x296301C, 0x296302B, 0x296303A, 0x2963097, 0x29630E9, 0x29630F8, 0x2963120)
B_RUNS = (0x29A154F, 0x29A155E, 0x29A156D, 0x29A157C, 0x29A158B, 0x29A159A, 0x29A1601, 0x29A1653, 0x29A1662, 0x29A168A)
RUN_TARGETS = (0x601A48, 0x601A58, 0x601A68, 0x601A78, 0x601A88, 0x601A98, 0x601AAC, 0x601AC8, 0x601AD8, 0x601AF2)
REFERENCES = {
    (0x6441210, 0x6441A10): {0x2962FD5: 0x6441210},
    (0x6441F00, 0x6442700): {0x29A1535: 0x6441F00},
    (0x601A48, 0x601C2A): {**dict(zip(A_RUNS, RUN_TARGETS)), **dict(zip(B_RUNS, RUN_TARGETS))},
}

RELOCATIONS = {
    0x6441210 + 8 * 0x54: 0x2993FF0, 0x6441210 + 8 * 0x55: 0x2994990,
    0x6441F00 + 8 * 0x54: 0x2993BD0, 0x6441F00 + 8 * 0x55: 0x2994490,
    0x64E4E40: 0x432CD90, 0x64E4E48: 0x5ADF700, 0x64E4E50: 0x5ADF8B0, 0x64DF480: 0x6355830,
}
IMPORTS = {0x64DF508: "memcpy", 0x64E1248: "clock_gettime"}

# rodata price runs (u16 little-endian): opcodes 0x00..=0x2f, 0x32..=0x39,
# 0x40..=0x4f and 0x55..=0xf0 (byte count, SHA-256)
DATA = {
    0x601A48: (0x60, "e4547d96e0313eec5a31bdab51449b1d6e4024399decbecb432fad1482c56cbc"),
    0x601AAC: (0x10, "2958782ada9d188b6cb270f5f6330116bc5527b5f54d08203c761bf8b7728ca1"),
    0x601AC8: (0x20, "30f5b1f0a40ed1567af3090b959567f04623f49f60c15a2d729f6b95bc0e0ea7"),
    0x601AF2: (0x138, "f7c0967e384b502d57218a69e2af6c536de4a804a4e9964e678086f18aeb0a92"),
}


# README claims re-derived from the executed table builds: the four price sets
# (spec 0..=1, 2..=5, 6, 7..=255, the same for both drivers), the opcodes of
# each price from spec 7 and the ten opcodes whose price depends on the set.
SETS = ((0, 1), (2, 5), (6, 6), (7, 255))
SPEC7_GROUPS = {
    0: "00 0c-0f 1f 21-2f 4c-4f 55 a5-e5 e9-f0 f3 f5-f9 fb-fe",
    1: "5b",
    2: "30 32-34 36 38 3a 3d 41-46 48 4a-4b 50 58-5a 5f",
    3: "01 03 10-1d 35 37 39 3e 49 51-53 5e 60-9f e6-e8",
    5: "02 04-07 0b 1e 47",
    8: "08-09 56",
    10: "0a 57",
    20: "40",
    30: "20",
    100: "31 3b-3c 3f 54 5c-5d f1-f2 f4 fa",
    375: "a0-a4",
    5000: "ff",
}
SPEC_DEPENDENT = {0x31: (20, 400, 700, 100), 0x3B: (20, 700, 700, 100), 0x3C: (20, 700, 700, 100),
                  0x3F: (400, 400, 700, 100), 0x54: (50, 200, 800, 100), 0xF1: (40, 700, 700, 100),
                  0xF2: (40, 700, 700, 100), 0xF4: (40, 700, 700, 100), 0xFA: (40, 700, 700, 100),
                  0xFF: (0, 5000, 5000, 5000)}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def opcodes(ranges):
    out = []
    for part in ranges.split():
        lo, _, hi = part.partition("-")
        out += range(int(lo, 16), int(hi or lo, 16) + 1)
    return out


def check_price_claims(text):
    """The price sets, the spec-7 groups and the spec-dependent opcodes stated in the README."""
    tables, by_spec = [], {}
    for line in text.splitlines():
        f = line.split(" ")
        if f[0] == "table":
            tables.append(tuple(map(int, f[2].split(","))))
        elif f[0] == "spec":
            require(f[2] == f[3], "drivers A and B build the same table at spec %s" % f[1])
            by_spec[int(f[1])] = tables[int(f[2])]
    require(sorted(by_spec) == list(range(256)), "one table per spec byte")
    sets = [by_spec[lo] for lo, _ in SETS]
    require(len(set(sets)) == 4, "four distinct price sets")
    for (lo, hi), table in zip(SETS, sets):
        require(all(by_spec[s] == table for s in range(lo, hi + 1)), "set %d..=%d" % (lo, hi))
    grouped = {op: price for price, ranges in SPEC7_GROUPS.items() for op in opcodes(ranges)}
    require(len(grouped) == 256 and all(sets[3][op] == grouped[op] for op in range(256)), "spec-7 price groups")
    differing = {op for op in range(256) if len({t[op] for t in sets}) > 1}
    require(differing == set(SPEC_DEPENDENT), "spec-dependent opcodes")
    require(all(tuple(t[op] for t in sets) == SPEC_DEPENDENT[op] for op in differing), "spec-dependent prices")
    return {"price_sets": len(sets), "spec_dependent_opcodes": len(differing)}


def decode(blob, image, va):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    o = image.offset(va)
    row = next(decoder.disasm(bytes(blob[o:o + 16]), va, 1), None)
    require(row is not None, "decode %#x" % va)
    return row


def rip_target(row):
    for op in row.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return row.address + row.size + op.mem.disp
    return None


def check_insn(blob, image, va, text):
    row = decode(blob, image, va)
    require("%s %s" % (row.mnemonic, row.op_str) == text, "%#x is %r" % (va, text))
    if va in RIP:
        require(rip_target(row) == RIP[va], "%#x names %#x" % (va, RIP[va]))
    return row.size


def check_data(blob, image, va):
    size, digest = DATA[va]
    o = image.offset(va)
    data = bytes(blob[o:o + size])
    require(hashlib.sha256(data).hexdigest() == digest, "price run %#x" % va)
    return digest


def references(image, ranges):
    """RIP-relative operands in .text pointing into each range (linear byte scan of every disp32,
    confirmed by decoding the longest instruction that ends after it)."""
    text = image.named[".text"]
    off, size, addr = text["offset"], text["size"], text["address"]
    raw = np.frombuffer(image.blob, dtype=np.uint8, count=size, offset=off).astype(np.int64)
    disp = raw[:-3] | raw[1:-2] << 8 | raw[2:-1] << 16 | raw[3:] << 24
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    at = np.arange(len(disp), dtype=np.int64) + addr
    found = {}
    for lo, hi in ranges:
        hits = {}
        for tail in range(6):
            target = at + 4 + tail + disp
            for i in np.nonzero((target >= lo) & (target < hi))[0]:
                d = addr + int(i)
                best = None
                for back in range(1, 8):
                    try:
                        row = decode(image.blob, image, d - back)
                    except ValueError:
                        continue
                    t = rip_target(row) if row.size == back + 4 + tail else None
                    if t is not None and lo <= t < hi and (best is None or row.size > best.size):
                        best = row
                if best is not None:
                    hits[best.address] = rip_target(best)
        found[lo, hi] = hits
    return found


def check_binary(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x..%#x" % (start, end))
    blob = image.blob
    sizes = {va: check_insn(blob, image, va, text) for va, text, _ in INSNS}
    rel = image.relative()
    for slot, target in RELOCATIONS.items():
        require(rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
    emulate = load_emulate()
    for slot, name in IMPORTS.items():
        require(emulate.import_name(image, slot) == name, "import %#x %s" % (slot, name))
    digests = {va: check_data(blob, image, va) for va in DATA}
    for lo, hi in REFERENCES:
        require(not any(lo <= target < hi for target in rel.values()), "no RELATIVE relocation into %#x..%#x" % (lo, hi))
    found = references(image, REFERENCES)
    for span, hits in REFERENCES.items():
        require(found[span] == hits, "references into %#x..%#x: %s" % (span + (sorted(map(hex, found[span])),)))
    # corruption controls: one flipped byte breaks each instruction and data fact
    rejected = 0
    for va, text, label in INSNS:
        copy = bytearray(blob)
        o = image.offset(va) + sizes[va] - 1
        copy[o] ^= 0x01
        try:
            check_insn(copy, image, va, text)
        except (ValueError, StopIteration):
            rejected += 1
            continue
        raise ValueError("corruption accepted: " + label)
    for va in DATA:
        copy = bytearray(blob)
        copy[image.offset(va) + DATA[va][0] - 2] ^= 0x01
        try:
            check_data(copy, image, va)
        except ValueError:
            rejected += 1
            continue
        raise ValueError("data corruption accepted at %#x" % va)
    return {"fdes": len(FDES), "instructions": len(INSNS), "relocations": len(RELOCATIONS), "imports": len(IMPORTS),
            "price_runs": len(digests),
            "references": {"%#x..%#x" % span: len(hits) for span, hits in found.items()},
            "corruptions_rejected": rejected}


def load_emulate():
    spec = importlib.util.spec_from_file_location("re11_dispatch_emulate", HERE / "emulate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_emulation():
    emulate = load_emulate()
    texts, stats = emulate.build()
    for name, text in texts.items():
        require((emulate.TESTS / name).read_text() == text, name + " equals the regenerated emulation")
    text = texts["dispatch-tables.txt"]
    stats["price_claims"] = check_price_claims(text)
    # controls: one changed price in a table, or one spec moved to another set, must be rejected
    lines = text.splitlines()
    table3 = next(k for k, line in enumerate(lines) if line.startswith("table 3 "))
    prices = lines[table3].split(" ")[2].split(",")
    prices[0x55] = "1"
    bad_price = lines[:table3] + ["table 3 " + ",".join(prices)] + lines[table3 + 1:]
    bad_set = [line.replace("spec 6 2 2", "spec 6 3 3") for line in lines]
    for bad in (bad_price, bad_set):
        require(bad != lines, "price-claim control changes the table text")
        try:
            check_price_claims("\n".join(bad))
        except ValueError:
            continue
        raise ValueError("price-claim corruption accepted")
    controls = emulate.run_controls(emulate.CONTROL_COUNTS)
    return stats, len(controls)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary-only", action="store_true")
    args = parser.parse_args()
    image = X.load_image()
    result = {"sha256": X.SHA256, "binary": check_binary(image)}
    if not args.binary_only:
        result["emulation"], result["emulation_controls_rejected"] = check_emulation()
    for key, value in result.items():
        print(key, value)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        print("verify: " + str(error), file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
"""RE-004 #3913: the distributor's ledger key and the daily settlement of ledger word T, node #115.

Reads the pinned ELF only; the binary is never executed.

1. Dataflow (register and [rsp+disp] slot definitions over the CFG of each FDE, direct branches
   only; the sweep and transfer function are those of ../RE-004-i3913-token-ledger-fields, with
   calls through the allocation-error slot 0x64df498 treated as not returning): the key that the
   fill-fee distributor 0x3c1ae50 passes to its four ledger entries is its third argument, and
   both callers pass the same value as their own ledger credits (perp: meta.collateralToken,
   spot: tokens[1]). The daily drivers 0x54c7b10 / 0x54c6f10 / 0x2bed270 read the exchange from
   their first argument.
2. Static: the apply loop of the three reassess drivers takes the cell of token 0 in the user's
   ledger "T" (user value +0xa0) and moves cell word T (+0x28) either into word U (+8) or into a
   running total that is added to exchange +0x5b0 key 0. The ExchangeCompact serializer
   0x3c2e340 writes "scl" from +0x80 (0x3bfd020) and "ftr" from +0x7d8 (0x3c1cf50); 0x3bfd020
   writes "token_fees_collected" from +0x530, so exchange +0x5b0 is scl.token_fees_collected.
   0x54c6f10 equals 0x54c7b10 instruction by instruction except listed displacements (+0xb70).
3. Interpreted: the apply loop of 0x54c7b10 (0x54c7fff up to the batch exit 0x54c8443) and its
   final credit (0x54c85ab up to the epilogue 0x54c85e8) run as target code with
   tools/x86_115.py on generated record batches; the same cases run on the twin 0x54c6f10
   (0x54c73ff..0x54c7843, 0x54c79ab..0x54c79e8) with the user index 0xb70 higher. The index probe
   is target code; the hybrid-map entries 0x3cd7aa0/0x3f14bc0 and 0x4dc0cd0/0x4da6840 with every
   function they reach are target code. Hooked: the user hash 0x4ef4560 (argument-checked), the
   index insert 0x4ef4ce0 (argument-checked; appends the entry the caller built), the allocator,
   memcpy/memmove/memset, the overflow report slot 0x64e4ea8 (logged) and the panic slots.

    python3 -B research/work-items/RE-004-i3913-daily-ledger-settlement/verify.py [--write]

--write regenerates cases.tsv; without it the file must equal the regenerated text.
"""

import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

import capstone
from capstone import x86 as cx

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    "token_ledger_fields", HERE.parent / "RE-004-i3913-token-ledger-fields" / "verify.py")
tlf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(tlf)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
I64_MIN = 1 << 63
H = x.HEAP_BASE
MB = x.MARK_BASE

EX = H + 0x1000                      # exchange (0x2000 bytes)
RECORDS = H + 0x4000                 # record batch
ENTRIES = H + 0x8000                 # user entries, 0x100 bytes each
ENTRY_CAP = 16
TABLE = H + 0x9400                   # index slots (8 * 16) then 32 control bytes
CTRL = TABLE + 0x80
MASK16 = 15
FIXTURE_LOW, FIXTURE_HIGH = H + 0xA000, H + 0x40000
ALLOC_LOW, ALLOC_HIGH = H + 0x40000, H + 0x300000
USED = ALLOC_HIGH - H
FRAME = x.STACK_TOP - 0x2000         # rsp of the driver frame
K0, K1 = 0x1111, 0x2222              # hash keys at user index +0x38/+0x40

HASH_FN, INSERT_FN = 0x4EF4560, 0x4EF4CE0
ALLOC_SLOT, DEALLOC_SLOT, REALLOC_SLOT, REPORT_SLOT = 0x64DF480, 0x64DF4A0, 0x64DF588, 0x64E4EA8
PANIC_SLOTS = (0x64DF490, 0x64DF498, 0x64DF580, 0x64DF590, 0x64DF598, 0x64DF4C0, 0x64DF520, 0x64DF620,
               0x64DF6B8, 0x64DF730, 0x64DF770, 0x64DF830)
MEMCPY, MEMMOVE, MEMSET = 0x63F0A60, 0x63F0A70, 0x63F0A90
MEMCPY_SLOT, MEMMOVE_SLOT, MEMSET_SLOT, MEMCMP_SLOT = 0x64DF508, 0x64DF568, 0x64DF750, 0x64DFB50
MARK_ALLOC, MARK_DEALLOC, MARK_PANIC = MB + 0x500, MB + 0x600, MB + 0x700
MARK_COPY, MARK_SET, MARK_REALLOC, MARK_REPORT, MARK_CMP = MB + 0x800, MB + 0x900, MB + 0xA00, MB + 0xB00, MB + 0xC00
LOC_ADD = 0x6487460                  # l1/src/qtys/mod.rs:835:1, the saturating add report

# variant -> (loop head, batch exit, credit start, epilogue, user index base)
VARIANTS = {
    "0x54c7b10": (0x54C7FFF, 0x54C8443, 0x54C85AB, 0x54C85E8, 0x888),
    "0x54c6f10": (0x54C73FF, 0x54C7843, 0x54C79AB, 0x54C79E8, 0x888 + 0xB70),
}
TFC = 0x5B0                          # exchange +0x5b0 in both variants

ROW, VALUE, LEAF, INTERNAL, CAP = 56, 48, 0x278, 0x2D8, 11
REC = 0x98


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Panic(Exception):
    pass


def raw(image, va, count):
    offset = image.offset(va)
    require(0 <= offset and 0 <= count and offset + count <= len(image.blob), "raw extent")
    return bytes(image.blob[offset:offset + count])


# ---------------------------------------------------------------- static facts

FDES = {
    0x54C7B10: 0x54C870B, 0x54C6F10: 0x54C7B0B, 0x2BED270: 0x2BEDCA2, 0x3C1AE50: 0x3C1B378,
    0x3C2E340: 0x3C2E7D5, 0x3BFD020: 0x3BFD340, 0x3C1CF50: 0x3C1D246, 0x4DC0CD0: 0x4DC10B3,
    0x4DA6840: 0x4DA690E, 0x4EF4560: 0x4EF46CB, 0x4EF4CE0: 0x4EF50F8, 0x3CD7AA0: 0x3CD7E79,
    0x3F14BC0: 0x3F14CC9, 0x141E264: 0x141E279,
}

# (address, instruction bytes, AT&T text) checked with capstone
FACTS = [
    # 0x54c7b10: apply loop over one batch of 0x98-byte records
    (0x54C7FFF, "48891424", "movq %rdx, (%rsp)"),
    (0x54C8003, "4d85f6", "testq %r14, %r14"),
    (0x54C8013, "0f842a040000", "je 0x54c8443"),
    (0x54C8019, "4969c698000000", "imulq $0x98, %r14, %rax"),
    (0x54C8023, "4889442418", "movq %rax, 0x18(%rsp)"),
    (0x54C8028, "4d89fc", "movq %r15, %r12"),
    (0x54C8041, "450fb67500", "movzbl (%r13), %r14d"),
    (0x54C8046, "4180fe03", "cmpb $3, %r14b"),
    (0x54C805A, "8b4504", "movl 4(%rbp), %eax"),
    (0x54C80CA, "488b5c2410", "movq 0x10(%rsp), %rbx"),
    (0x54C80CF, "488bbbc0080000", "movq 0x8c0(%rbx), %rdi"),
    (0x54C80D6, "488bb3c8080000", "movq 0x8c8(%rbx), %rsi"),
    (0x54C80E0, "e87bc4a2ff", "callq 0x4ef4560"),
    (0x54C8101, "488bab90080000", "movq 0x890(%rbx), %rbp"),
    (0x54C8108, "488bb398080000", "movq 0x898(%rbx), %rsi"),
    (0x54C8116, "488b8ba8080000", "movq 0x8a8(%rbx), %rcx"),
    (0x54C811D, "488b93a0080000", "movq 0x8a0(%rbx), %rdx"),
    (0x54C8195, "48c1e708", "shlq $8, %rdi"),
    (0x54C8199, "f30f6f943de8000000", "movdqu 0xe8(%rbp, %rdi), %xmm2"),
    (0x54C81AB, "660f6ea43df8000000", "movd 0xf8(%rbp, %rdi), %xmm4"),
    (0x54C8213, "48c7450001000000", "movq $1, (%rbp)"),
    (0x54C8283, "4180fe02", "cmpb $2, %r14b"),
    (0x54C8287, "0f84a3fdffff", "je 0x54c8030"),
    (0x54C828D, "488db5a0000000", "leaq 0xa0(%rbp), %rsi"),
    (0x54C829F, "31d2", "xorl %edx, %edx"),
    (0x54C82A1, "e8faf780fe", "callq 0x3cd7aa0"),
    (0x54C82A9, "e812c9a4fe", "callq 0x3f14bc0"),
    (0x54C82B1, "41f6c601", "testb $1, %r14b"),
    (0x54C82B5, "7429", "je 0x54c82e0"),
    (0x54C82B7, "4d8b7708", "movq 8(%r15), %r14"),
    (0x54C82BB, "498b5f28", "movq 0x28(%r15), %rbx"),
    (0x54C82C2, "4801d8", "addq %rbx, %rax"),
    (0x54C82CB, "49894708", "movq %rax, 8(%r15)"),
    (0x54C82E0, "4d8b7728", "movq 0x28(%r15), %r14"),
    (0x54C82E4, "49c7472800000000", "movq $0, 0x28(%r15)"),
    (0x54C82EC, "8b442420", "movl 0x20(%rsp), %eax"),
    (0x54C82F0, "8985c0000000", "movl %eax, 0xc0(%rbp)"),
    (0x54C82F9, "4d01e7", "addq %r12, %r15"),
    (0x54C82FC, "0f8331fdffff", "jae 0x54c8033"),
    (0x54C83DC, "e8ffc8a2ff", "callq 0x4ef4ce0"),
    # 0x54c7b10: after the last batch
    (0x54C85AB, "4d85ff", "testq %r15, %r15"),
    (0x54C85B0, "488b742410", "movq 0x10(%rsp), %rsi"),
    (0x54C85B5, "4881c6b0050000", "addq $0x5b0, %rsi"),
    (0x54C85C7, "31d2", "xorl %edx, %edx"),
    (0x54C85C9, "e802878fff", "callq 0x4dc0cd0"),
    (0x54C85D1, "e86ae28dff", "callq 0x4da6840"),
    (0x54C85DC, "4c01f9", "addq %r15, %rcx"),
    (0x54C85E5, "488908", "movq %rcx, (%rax)"),
    # selection 0x54c2af0: where the record tag and dword +4 come from (not run here)
    (0x54C3D4D, "40b702", "movb $2, %dil"),
    (0x54C3D50, "897c2420", "movl %edi, 0x20(%rsp)"),
    (0x54C3E66, "c744242000000000", "movl $0, 0x20(%rsp)"),
    (0x54C3E73, "b001", "movb $1, %al"),
    (0x54C3E75, "89442420", "movl %eax, 0x20(%rsp)"),
    (0x54C40B6, "8b542420", "movl 0x20(%rsp), %edx"),
    (0x54C40BA, "881408", "movb %dl, (%rax, %rcx)"),
    (0x54C40BD, "8b542414", "movl 0x14(%rsp), %edx"),
    (0x54C40C1, "89540804", "movl %edx, 4(%rax, %rcx)"),
    # 0x2bed270: the same steps with other registers and its own map instances
    (0x2BED288, "48897c2408", "movq %rdi, 8(%rsp)"),
    (0x2BED7A5, "4180fe03", "cmpb $3, %r14b"),
    (0x2BED96C, "4180fe02", "cmpb $2, %r14b"),
    (0x2BED979, "4881c6a0000000", "addq $0xa0, %rsi"),
    (0x2BED988, "31d2", "xorl %edx, %edx"),
    (0x2BED98A, "e811a10e01", "callq 0x3cd7aa0"),
    (0x2BED997, "e824723201", "callq 0x3f14bc0"),
    (0x2BED99F, "41f6c601", "testb $1, %r14b"),
    (0x2BED9A5, "4d8b7708", "movq 8(%r15), %r14"),
    (0x2BED9A9, "498b6f28", "movq 0x28(%r15), %rbp"),
    (0x2BED9B5, "49894708", "movq %rax, 8(%r15)"),
    (0x2BED9C0, "4d8b7728", "movq 0x28(%r15), %r14"),
    (0x2BED9C4, "49c7472800000000", "movq $0, 0x28(%r15)"),
    (0x2BED9D0, "418985c0000000", "movl %eax, 0xc0(%r13)"),
    (0x2BED9DA, "4901dd", "addq %rbx, %r13"),
    (0x2BEDBB0, "488b742408", "movq 8(%rsp), %rsi"),
    (0x2BEDBB5, "4881c6b0050000", "addq $0x5b0, %rsi"),
    (0x2BEDBC4, "31d2", "xorl %edx, %edx"),
    (0x2BEDBC6, "e8c5d31c00", "callq 0x2dbaf90"),
    (0x2BEDBCE, "e8dd6b83ff", "callq 0x24247b0"),
    (0x2BEDBD9, "4c01e9", "addq %r13, %rcx"),
    (0x2BEDBDE, "488908", "movq %rcx, (%rax)"),
    # ExchangeCompact serializer 0x3c2e340 and the spot clearinghouse serializer 0x3bfd020
    (0x3C2E414, "488db3c0070000", "leaq 0x7c0(%rbx), %rsi"),
    (0x3C2E47D, "488dbb80000000", "leaq 0x80(%rbx), %rdi"),
    (0x3C2E4B5, "e866ebfcff", "callq 0x3bfd020"),
    (0x3C2E4E6, "488dbbd8070000", "leaq 0x7d8(%rbx), %rdi"),
    (0x3C2E51E, "e82deafeff", "callq 0x3c1cf50"),
    (0x3BFD18F, "488d8b30050000", "leaq 0x530(%rbx), %rcx"),
    (0x3BFD1A0, "ba14000000", "movl $0x14, %edx"),
    # the distributor's four ledger entries
    (0x3C1AE64, "4889d3", "movq %rdx, %rbx"),
    (0x3C1AF2A, "48895c2408", "movq %rbx, 8(%rsp)"),
    (0x3C1AF32, "e869cb0b00", "callq 0x3cd7aa0"),
    (0x3C1B0FB, "e8a0c90b00", "callq 0x3cd7aa0"),
    (0x3C1B29B, "e8b0efffff", "callq 0x3c1a250"),
    (0x3C1B315, "e836efffff", "callq 0x3c1a250"),
    (0x4489D7D, "4c89e2", "movq %r12, %rdx"),
    (0x4489D83, "e8c81079ff", "callq 0x3c1ae50"),
    (0x3C10BC4, "488b542448", "movq 0x48(%rsp), %rdx"),
    (0x3C10BC9, "e882a20000", "callq 0x3c1ae50"),
]

# RIP-relative leas that load a field name: (lea address, length, string)
NAMES = [
    (0x3C2E3F6, 3, b"cls"), (0x3C2E45F, 3, b"scl"), (0x3C2E4C8, 3, b"ftr"),
    (0x3BFD196, 20, b"token_fees_collected"),
]

# RIP-relative leas that load the add-overflow Location
LOCATIONS = [0x54C8304, 0x54C8411, 0x54C8662, 0x2BED9E5]

# 0x54c6f10 differs from 0x54c7b10 only in these memory displacements (0x54c7b10 value + 0xb70)
# and in one direct call (closure driver 0x5b33240 instead of 0x5b33d50)
TWIN_DISP = {0xB9A, 0x884, 0x7D0, 0x7C8, 0x970, 0x888, 0x8A0, 0x8C0, 0x8C8, 0x890, 0x898, 0x8A8}
TWIN_CALLS = {(0x5B33240, 0x5B33D50)}


def _cs():
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.syntax = capstone.CS_OPT_SYNTAX_ATT
    cs.detail = True
    return cs


def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    cs = _cs()
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(raw(image, va, len(data)) == data, "bytes at %#x: %s" % (va, raw(image, va, len(data)).hex()))
        insn = next(cs.disasm(data, va, 1))
        require("%s %s" % (insn.mnemonic, insn.op_str) == text, "text at %#x" % va)
    names = []
    for va, n, want in NAMES:
        target = tlf.lea_target(image, va)
        require(raw(image, target, n) == want, "name at %#x" % va)
        names.append("%#x %#x %s" % (va, target, want.decode()))
    for va in LOCATIONS:
        require(tlf.lea_target(image, va) == LOC_ADD, "Location at %#x" % va)
    # 0x141e264 (slot 0x64df498) has no ret: both paths end in calls, then int3 padding
    body = tlf.sweep(image, 0x141E264, 0x141E279)
    require(not any(i.mnemonic.startswith("ret") for i in body.values()), "0x141e264 returns")
    require(image.relative()[0x64DF498] == 0x141E264, "slot 0x64df498")
    return names


def twin_compare(image):
    main = tlf.sweep(image, 0x54C7B10, 0x54C870B)
    twin = tlf.sweep(image, 0x54C6F10, 0x54C7B0B)
    require(len(main) == len(twin), "same instruction count")
    shift = 0x54C7B10 - 0x54C6F10
    counts = {"same": 0, "branch": 0, "rip": 0, "disp": 0, "call": 0, "target": 0}
    for (va, a), (vb, b) in zip(sorted(twin.items()), sorted(main.items())):
        require(vb - va == shift and a.size == b.size and a.mnemonic == b.mnemonic, "shape at %#x" % va)
        if a.bytes == b.bytes:
            counts["same"] += 1
            continue
        oa, ob = a.operands, b.operands
        require(len(oa) == len(ob), "operands at %#x" % va)
        kind = None
        for p, q in zip(oa, ob):
            if p.type == cx.X86_OP_IMM and q.type == cx.X86_OP_IMM and p.imm != q.imm:
                if FDES[0x54C6F10] > p.imm >= 0x54C6F10:
                    require(q.imm - p.imm == shift, "branch at %#x" % va)
                    kind = "branch"
                else:
                    require((p.imm, q.imm) in TWIN_CALLS, "call at %#x" % va)
                    kind = "call"
            elif p.type == cx.X86_OP_MEM and q.type == cx.X86_OP_MEM and p.mem.disp != q.mem.disp:
                if p.mem.base == cx.X86_REG_RIP:
                    require(va + a.size + p.mem.disp == vb + b.size + q.mem.disp, "rip target at %#x" % va)
                    kind = "rip"
                else:
                    require(q.mem.disp in TWIN_DISP and p.mem.disp - q.mem.disp == 0xB70, "disp at %#x" % va)
                    kind = "disp"
            else:
                require(p.type == q.type and (p.type != cx.X86_OP_REG or p.reg == q.reg), "operand at %#x" % va)
        if kind is None:
            require(a.mnemonic in ("callq", "jmp", "jmpq") and oa[0].type == cx.X86_OP_IMM
                    and oa[0].imm == ob[0].imm, "unexplained difference at %#x" % va)
            kind = "target"
        counts.setdefault(kind, 0)
        counts[kind] += 1
    return len(main), counts


# ---------------------------------------------------------------- dataflow

NORETURN_SLOTS = {0x64DF498}


def successors(insn, end):
    if insn.mnemonic in ("callq", "call") and insn.operands[0].type == cx.X86_OP_MEM \
            and insn.operands[0].mem.base == cx.X86_REG_RIP \
            and insn.address + insn.size + insn.operands[0].mem.disp in NORETURN_SLOTS:
        return []
    return tlf.successors(insn, end)


def dataflow(image, start, end):
    insns = tlf.sweep(image, start, end)
    before = {start: {reg: "entry:" + reg for reg in tlf.REGS64}}
    work = [start]
    while work:
        va = work.pop()
        out = tlf.transfer(insns[va], before[va])
        for succ in successors(insns[va], end):
            require(start <= succ < end and succ in insns, "branch target %#x" % succ)
            new = out if succ not in before else tlf.meet(before[succ], out)
            if succ not in before or new != before[succ]:
                before[succ] = new
                work.append(succ)
    return before


PERP_KEY, SPOT_KEY = "def@0x4489b3e", "def@0x3c1064e"
FLOW = [
    (0x44896F0, 0x448A362, 0x4489B71, "rdx", PERP_KEY, "perp: key of the 0x3c1a3f0 credit (+0x58)"),
    (0x44896F0, 0x448A362, 0x4489D83, "rdx", PERP_KEY, "perp: distributor key is the same +0x58 word"),
    (0x3C10000, 0x3C1128E, 0x3C10834, "rdx", SPOT_KEY, "spot: key of the first word-0 credit"),
    (0x3C10000, 0x3C1128E, 0x3C10BC9, "rdx", SPOT_KEY, "spot: distributor key is the same tokens[1]"),
    (0x3C1AE50, 0x3C1B378, 0x3C1AF32, "rdx", "entry:rdx", "distributor: user entry key"),
    (0x3C1AE50, 0x3C1B378, 0x3C1B0FB, "rdx", "entry:rdx", "distributor: recipient entry key"),
    (0x3C1AE50, 0x3C1B378, 0x3C1B29B, "rdx", "entry:rdx", "distributor: row credit key"),
    (0x3C1AE50, 0x3C1B378, 0x3C1B315, "rdx", "entry:rdx", "distributor: remainder credit key"),
    (0x3C1AE50, 0x3C1B378, 0x3C1AF2A, ("slot", 8, 8), None, "control: [rsp+8] before its store"),
    (0x54C7B10, 0x54C870B, 0x54C80CF, "rbx", "entry:rdi", "driver: user index base is the exchange"),
    (0x54C7B10, 0x54C870B, 0x54C85B5, "rsi", "entry:rdi", "driver: +0x5b0 of the exchange"),
    (0x54C6F10, 0x54C7B0B, 0x54C74CF, "rbx", "entry:rdi", "twin: user index base is the argument"),
    (0x54C6F10, 0x54C7B0B, 0x54C79B5, "rsi", "entry:rdi", "twin: +0x5b0 of the argument"),
    (0x2BED270, 0x2BEDCA2, 0x2BEDBB5, "rsi", "entry:rdi", "0x2bed270: +0x5b0 of the argument"),
]


def flow_facts(image):
    cache, out = {}, []
    for fn, end, va, loc, want, label in FLOW:
        if fn not in cache:
            cache[fn] = dataflow(image, fn, end)
        state = cache[fn].get(va)
        require(state is not None, "%#x reached" % va)
        got = state.get(loc)
        if want is None:
            require(got is None, "%s: %r" % (label, got))
        else:
            require(got == want, "%s: %r" % (label, got))
        out.append("%#x %s %s" % (va, loc if isinstance(loc, str) else "[rsp+%#x]" % loc[1], got or "unknown"))
    return out


# ---------------------------------------------------------------- fixtures

def user_key(i):
    return bytes(((i + 1) * 37 + 11 * j) & 0xFF for j in range(20))


# (h1 bucket, h2 tag) per user; users 0 and 1 share both, so the probe must compare keys
HASHES = [(3, 0x11), (3, 0x11), (15, 0x22), (0, 0x33), (7, 0x44), (9, 0x55), (12, 0x66), (5, 0x77)]


def hash_of(i):
    h1, h2 = HASHES[i]
    return h2 << 57 | (0x1230 << 4) | h1


def payload(r):
    return tuple(((r + 1) << 32) | (j + 1) for j in range(15))


def filler(key, word):
    return (key * 0x9E3779B97F4A7C15 + word * 0x1234567 + 0x55) & U64


class Heap:
    def __init__(self, mem):
        self.mem = mem
        self.next = FIXTURE_LOW
        self.blocks = {}

    def take(self, size, align=16):
        self.next = (self.next + align - 1) & -align
        at = self.next
        self.next += size
        require(self.next <= FIXTURE_HIGH, "fixture area")
        self.mem.put_bytes(at, bytes([0xA5]) * size)
        self.blocks[at] = size
        return at


def put_deque(mem, heap, at, rows, cap, head, width):
    """rows: (key, words) with `width` u64 per row including the key."""
    size = 8 * width
    ptr = heap.take(size * cap, 8) if cap else 8
    for i, (key, words) in enumerate(rows):
        mem.put_bytes(ptr + size * ((head + i) % cap), struct.pack("<%dQ" % width, key, *words))
    mem.put_bytes(at, struct.pack("<4Q", cap, ptr, head if cap else 0, len(rows)))


def put_tree(mem, heap, at, rows, leaves):
    require(sum(leaves) + len(leaves) - 1 == len(rows), "tree layout")
    root = heap.take(INTERNAL, 8)
    pos, nodes, seps = 0, [], []
    for k, n in enumerate(leaves):
        leaf = heap.take(LEAF, 8)
        for i in range(n):
            key, words = rows[pos + i]
            mem.put_bytes(leaf + VALUE * i, struct.pack("<6Q", *words))
            mem.write(leaf + 0x218 + 8 * i, 8, key)
        mem.write(leaf + 0x210, 8, root)
        mem.write(leaf + 0x270, 2, k)
        mem.write(leaf + 0x272, 2, n)
        nodes.append(leaf)
        pos += n
        if k < len(leaves) - 1:
            seps.append(rows[pos])
            pos += 1
    for i, (key, words) in enumerate(seps):
        mem.put_bytes(root + VALUE * i, struct.pack("<6Q", *words))
        mem.write(root + 0x218 + 8 * i, 8, key)
    mem.write(root + 0x210, 8, 0)
    mem.write(root + 0x272, 2, len(seps))
    for i, leaf in enumerate(nodes):
        mem.write(root + 0x278 + 8 * i, 8, leaf)
    mem.put_bytes(at, struct.pack("<4Q", I64_MIN, root, 1, len(rows)))


def read_tree(mem, node, height, out):
    length = mem.read(node + 0x272, 2)
    require(1 <= length <= CAP, "node length")
    for i in range(length + 1):
        if height:
            read_tree(mem, mem.read(node + 0x278 + 8 * i, 8), height - 1, out)
        if i < length:
            out.append((mem.read(node + 0x218 + 8 * i, 8),
                        struct.unpack("<6Q", mem.bytes_at(node + VALUE * i, VALUE))))


def read_ledger(mem, at):
    w0, w1, w2, w3 = struct.unpack("<4Q", mem.bytes_at(at, 32))
    if w0 == I64_MIN:
        rows = []
        if w1:
            read_tree(mem, w1, w2, rows)
        require(len(rows) == w3, "tree length word")
        return "tree", tuple(rows)
    rows = []
    for i in range(w3):
        data = struct.unpack("<7Q", mem.bytes_at(w1 + ROW * ((w2 + i) % w0), ROW))
        rows.append((data[0], data[1:]))
    return "deque", tuple(rows)


def read_amounts(mem, at):
    cap, ptr, head, count = struct.unpack("<4Q", mem.bytes_at(at, 32))
    require(cap != I64_MIN, "token_fees_collected stays a deque in these cases")
    return tuple(struct.unpack("<2Q", mem.bytes_at(ptr + 16 * ((head + i) % cap), 16)) for i in range(count))


# ---------------------------------------------------------------- run

class Everything:
    def __init__(self, hooked):
        self.hooked = frozenset(hooked)

    def __contains__(self, target):
        return target < MB and target not in self.hooked

    def __or__(self, other):
        return self


_GOT = {}


def got_values(image):
    if not _GOT:
        got = image.named[".got"]
        low, high = got["address"], got["address"] + got["size"]
        _GOT.update({slot: value for slot, value in image.relative().items() if low <= slot < high})
    return _GOT


class Run:
    def __init__(self, image, case, patches=None):
        self.case = case
        head, exit_, credit, end, base = VARIANTS[case["variant"]]
        self.addrs = head, exit_, credit, end
        self.base = base
        m = x.Machine(image, patches)
        self.m = m
        mem = m.memory
        mem.reset(USED)
        heap = Heap(mem)
        mem.put_bytes(EX, bytes(0x2000))
        mem.write(EX + base + 0x38, 8, K0)
        mem.write(EX + base + 0x40, 8, K1)
        mem.put_bytes(ENTRIES, bytes([0xA5]) * (0x100 * ENTRY_CAP))
        mem.put_bytes(TABLE, bytes([0xEE]) * 0x80 + bytes([0xFF]) * 32)
        mem.put_bytes(EX + base, struct.pack("<3Q", ENTRY_CAP, ENTRIES, 0))
        mem.put_bytes(EX + base + 0x18, struct.pack("<4Q", CTRL, MASK16, MASK16, 0))
        self.order = []
        for user, spec, ell in case["users"]:
            at = self.append_entry(user, None)
            mem.put_bytes(at, struct.pack("<Q", 1) + struct.pack("<15Q", *payload(100 + user)))
            mem.put_bytes(at + 0x80, struct.pack("<4Q", *(filler(user, 40 + i) for i in range(4))))
            if spec["kind"] == "tree":
                put_tree(mem, heap, at + 0xA0, spec["rows"], spec["leaves"])
            else:
                put_deque(mem, heap, at + 0xA0, spec["rows"], spec["cap"], spec.get("head", 0), 7)
            mem.write(at + 0xC0, 4, ell)
            mem.write(at + 0xC4, 1, 1)
        tfc = case["tfc"]
        put_deque(mem, heap, EX + TFC, tfc["rows"], tfc["cap"], tfc.get("head", 0), 2)
        for r, (tag, dword, user) in enumerate(case["records"]):
            at = RECORDS + REC * r
            mem.put_bytes(at, bytes([tag, 0xA5, 0xA5, 0xA5]) + struct.pack("<I", dword)
                          + struct.pack("<15Q", *payload(r)) + user_key(user) + bytes([0xA5]) * 4)
        self.fixture_blocks = dict(heap.blocks)
        self.untouched = {at: mem.bytes_at(at + 0x80, 0x20) + mem.bytes_at(at + 0xC4, 0x24)
                          for at in self.order_addrs()}
        self.heap_next = ALLOC_LOW
        self.allocs, self.frees = {}, []
        self.calls, self.reports = [], []
        mem.statics.update(got_values(image))
        for slot, mark, hook in ((MEMCPY_SLOT, MARK_COPY, self.on_copy), (MEMMOVE_SLOT, MARK_COPY, self.on_copy),
                                 (MEMSET_SLOT, MARK_SET, self.on_set), (ALLOC_SLOT, MARK_ALLOC, self.on_alloc),
                                 (DEALLOC_SLOT, MARK_DEALLOC, self.on_dealloc),
                                 (REALLOC_SLOT, MARK_REALLOC, self.on_realloc),
                                 (REPORT_SLOT, MARK_REPORT, self.on_report), (MEMCMP_SLOT, MARK_CMP, self.on_cmp)):
            mem.statics[slot] = mark
            m.slots[mark] = hook
        for slot in PANIC_SLOTS:
            mem.statics[slot] = MARK_PANIC + (slot & 0xFFF)
            m.slots[MARK_PANIC + (slot & 0xFFF)] = self.on_panic
        m.calls.update({MEMCPY: self.on_copy, MEMMOVE: self.on_copy, MEMSET: self.on_set,
                        HASH_FN: self.on_hash, INSERT_FN: self.on_insert})
        m.real = Everything(set(m.calls))

    def order_addrs(self):
        return [ENTRIES + 0x100 * i for i in range(len(self.order))]

    def append_entry(self, user, value):
        mem = self.m.memory
        index = len(self.order)
        require(index < ENTRY_CAP, "entry capacity")
        at = ENTRIES + 0x100 * index
        mem.put_bytes(at, bytes(0x100))
        if value is not None:
            mem.put_bytes(at, value)
        mem.put_bytes(at + 0xE8, user_key(user))
        h1, h2 = HASHES[user]
        slot = next(s for s in ((h1 + k) & MASK16 for k in range(16)) if mem.read(CTRL + s, 1) == 0xFF)
        mem.write(CTRL + slot, 1, h2)
        mem.write(CTRL + 16 + slot, 1, h2)
        mem.write(CTRL - 8 * (slot + 1), 8, index)
        mem.write(EX + self.base + 0x10, 8, index + 1)
        self.order.append(user)
        self.slot = slot
        return at

    # hooks
    def on_hash(self, m):
        require((m.regs[x.RDI], m.regs[x.RSI]) == (K0, K1), "hash keys are index +0x38/+0x40")
        key = m.memory.bytes_at(m.regs[x.RDX], 20)
        user = next((i for i in range(len(HASHES)) if user_key(i) == key), None)
        require(user is not None, "hash of a record user")
        self.calls.append("hash")
        m.regs[x.RAX] = hash_of(user)

    def on_insert(self, m):
        mem = m.memory
        out, table, entries, h = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]
        require(table == EX + self.base + 0x18 and entries == EX + self.base, "insert into the user index")
        key = mem.bytes_at(m.regs[x.R8], 20)
        user = next((i for i in range(len(HASHES)) if user_key(i) == key), None)
        require(user is not None and h == hash_of(user), "insert key and hash")
        require(user not in self.order, "insert of a present user")
        self.calls.append("insert")
        self.append_entry(user, mem.bytes_at(m.regs[x.R9], 0xC8))
        mem.put_bytes(out, struct.pack("<2Q", EX + self.base, CTRL - 8 * self.slot))

    def on_report(self, m):
        require(m.regs[x.RDI] == 0, "report kind 0")
        self.reports.append(m.regs[x.RSI])

    def on_panic(self, m):
        raise Panic("panic entry reached")

    def on_alloc(self, m):
        size = m.regs[x.RDI]
        require(0 < size < 0x100000, "alloc size %#x" % size)
        self.alloc(m, size)

    def alloc(self, m, size):
        at = (self.heap_next + 15) & -16
        self.heap_next = at + size
        require(self.heap_next <= ALLOC_HIGH, "allocator area")
        m.memory.put_bytes(at, bytes([0xA5]) * size)
        self.allocs[at] = size
        m.regs[x.RAX] = at

    def on_realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        known = self.allocs.get(old, self.fixture_blocks.get(old))
        require(known is not None and 0 < size < 0x100000, "realloc of %#x" % old)
        data = m.memory.bytes_at(old, min(known, size))
        self.alloc(m, size)
        m.memory.put_bytes(m.regs[x.RAX], data)
        self.frees.append(old)

    def on_dealloc(self, m):
        at, size = m.regs[x.RDI], m.regs[x.RSI]
        known = self.allocs.get(at, self.fixture_blocks.get(at))
        require(known is not None and size <= known, "dealloc of %#x" % at)
        self.frees.append(at)
        m.memory.put_bytes(at, bytes([0x5A]) * size)

    def on_copy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    def on_cmp(self, m):
        a, b = (m.memory.bytes_at(m.regs[r], m.regs[x.RDX]) for r in (x.RDI, x.RSI))
        m.regs[x.RAX] = (a > b) - (a < b) & 0xFFFFFFFF

    def on_set(self, m):
        dst, byte, n = m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, bytes([byte]) * n)
        m.regs[x.RAX] = dst

    def region(self, pc, stop):
        m = self.m
        limit = 400000
        while pc != stop:
            limit -= 1
            if limit < 0:
                raise x.Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = x.decode(m.read_code, pc)
                m.cache[pc] = row
            m.seen.add(pc)
            pc = m.step(row)
            require(pc < MB, "left the code")

    def run(self):
        m, mem = self.m, self.m.memory
        head, exit_, credit, end = self.addrs
        m.regs = [x.POISON] * 16
        m.regs[x.RSP] = FRAME
        m.regs[x.RDX] = len(self.case["records"])          # batch capacity
        m.regs[x.R13] = RECORDS
        m.regs[x.R14] = len(self.case["records"])          # batch length
        m.regs[x.R15] = self.case["carry"]
        mem.write(FRAME + 0x10, 8, EX)
        mem.write(FRAME + 0x80, 8, EX + self.base + 0x18)
        mem.write(FRAME + 0x88, 8, EX + self.base)
        self.region(head, exit_)
        require(m.regs[x.RSP] == FRAME, "frame restored at the batch exit")
        total = m.regs[x.R15]
        batch_reports = len(self.reports)
        self.region(credit, end)
        require(m.regs[x.RSP] == FRAME, "frame restored at the epilogue")
        users = []
        for i, at in enumerate(self.order_addrs()):
            require(mem.bytes_at(at + 0xE8, 20) == user_key(self.order[i]), "entry key")
            if i < len(self.case["users"]):
                require(mem.bytes_at(at + 0x80, 0x20) + mem.bytes_at(at + 0xC4, 0x24) == self.untouched[at],
                        "entry bytes outside +0..+0x80, the ledger and +0xc0 changed")
            words = struct.unpack("<16Q", mem.bytes_at(at, 0x80))
            users.append((self.order[i], words[0], words[1:], read_ledger(mem, at + 0xA0), mem.read(at + 0xC0, 4)))
        return {"users": tuple(users), "total": total, "tfc": read_amounts(mem, EX + TFC),
                "reports": (tuple(self.reports[:batch_reports]), tuple(self.reports[batch_reports:])),
                "calls": tuple(self.calls)}


# ---------------------------------------------------------------- cases

def cells(keys, u=None, t=None):
    out = []
    for i, k in enumerate(keys):
        uu = u[i] if u is not None else 1000 + 7 * k
        tt = t[i] if t is not None else 50 + 3 * k
        out.append((k, (filler(k, 0), uu, filler(k, 2), filler(k, 3), filler(k, 4), tt)))
    return out


def deque(keys, cap, head=0, u=None, t=None):
    return {"kind": "deque", "rows": cells(keys, u, t), "cap": cap, "head": head}


def tree(keys, leaves, t0=None):
    return {"kind": "tree", "rows": cells(keys, t=None if t0 is None else [t0] + [50 + 3 * k for k in keys[1:]]),
            "leaves": leaves}


EMPTY = {"kind": "deque", "rows": [], "cap": 0}


def tfc(rows, cap, head=0):
    return {"rows": [(k, (v,)) for k, v in rows], "cap": cap, "head": head}


TFC0 = tfc([], 0)
TFC_SOME = tfc([(0, 1_000_000), (2, 77)], 4, 3)
EVEN = lambda n: [2 * i for i in range(n)]     # noqa: E731

BASE_CASES = [
    ("tag 2 leaves the ledger", [(0, deque([0, 5], 4), 9)], [(2, 41, 0)], 0, TFC0),
    ("tag 1 moves T to U", [(0, deque([0, 5], 4), 9)], [(1, 41, 0)], 0, TFC0),
    ("tag 0 moves T to the total", [(0, deque([0, 5], 4), 9)], [(0, 41, 0)], 0, TFC_SOME),
    ("tag 0 into an empty collected map", [(0, deque([0, 5], 4), 9)], [(0, 41, 0)], 0, TFC0),
    ("tag 0 with T 0 credits nothing", [(0, deque([0, 5], 4, t=[0, 8]), 9)], [(0, 41, 0)], 0, TFC_SOME),
    ("key 0 absent: zero cell created", [(0, deque([3, 5], 4), 9)], [(0, 41, 0), (1, 42, 0)], 0, TFC_SOME),
    ("empty ledger", [(0, EMPTY, 9)], [(1, 41, 0)], 0, TFC0),
    ("only key 0 settles", [(0, deque([0, 1, 2, 3], 8, 6), 9)], [(0, 41, 0)], 0, TFC_SOME),
    ("users 0 and 1 share a hash", [(0, deque([0], 2), 1), (1, deque([0], 2, t=[900]), 2)],
     [(0, 41, 1), (0, 42, 0)], 0, TFC_SOME),
    ("wrapped probe group", [(2, deque([0], 2, t=[33]), 1), (3, deque([0], 2, t=[44]), 2)],
     [(0, 7, 2), (0, 8, 3)], 0, TFC0),
    ("mixed batch", [(0, deque([0, 4], 4), 1), (1, deque([0], 2, t=[700]), 2),
                     (2, deque([0, 9], 4, t=[11, 5]), 3), (4, deque([1], 2), 4)],
     [(1, 10, 0), (0, 11, 1), (2, 12, 2), (0, 13, 2), (0, 14, 4)], 0, TFC_SOME),
    ("same user twice", [(0, deque([0], 2, t=[60]), 1)], [(0, 21, 0), (0, 22, 0), (1, 23, 0)], 0, TFC_SOME),
    ("tag 3 ends the batch", [(0, deque([0], 2, t=[60]), 1), (1, deque([0], 2, t=[70]), 2)],
     [(0, 21, 0), (3, 0, 1), (0, 22, 1)], 0, TFC_SOME),
    ("tag 3 first", [(0, deque([0], 2, t=[60]), 1)], [(3, 0, 0), (0, 22, 0)], 0, TFC_SOME),
    ("carry from earlier batches", [(0, deque([0], 2, t=[60]), 1)], [(2, 5, 0)], 12345, TFC_SOME),
    ("carry, no records", [], [], 5, TFC_SOME),
    ("nothing to credit", [], [], 0, TFC_SOME),
    ("absent user is inserted", [(0, deque([0], 2, t=[60]), 1)], [(0, 31, 5), (1, 32, 6), (2, 33, 0)], 0, TFC0),
    ("absent user then present", [], [(2, 31, 5), (0, 32, 5)], 0, TFC0),
    ("U saturates", [(0, deque([0], 2, u=[U64 - 10], t=[100]), 1)], [(1, 41, 0)], 0, TFC0),
    ("total saturates", [(0, deque([0], 2, t=[U64 - 5]), 1), (1, deque([0], 2, t=[100]), 2)],
     [(0, 41, 0), (0, 42, 1)], 0, TFC0),
    ("collected saturates", [(0, deque([0], 2, t=[500]), 1)], [(0, 41, 0)], 0, tfc([(0, U64 - 10)], 2)),
    ("collected key 0 inserted first", [(0, deque([0], 2, t=[500]), 1)], [(0, 41, 0)], 0,
     tfc([(1, 10), (5, 20)], 4, 2)),
    ("tree of 40 with key 0", [(0, tree(EVEN(40), [9, 9, 9, 10]), 1)], [(1, 41, 0)], 0, TFC0),
    ("tree of 31 becomes a deque", [(0, tree(EVEN(31), [7, 7, 7, 7]), 1)], [(0, 41, 0)], 0, TFC0),
    ("tree of 40 without key 0", [(0, tree([2 * i + 1 for i in range(40)], [9, 9, 9, 10]), 1)],
     [(1, 41, 0)], 0, TFC0),
    ("deque of 64 without key 0", [(0, deque([2 * i + 1 for i in range(64)], 64, 10), 1)], [(0, 41, 0)], 0, TFC0),
    ("only bit 0 of other tags counts", [(0, deque([0], 2, t=[70]), 1), (1, deque([0], 2, t=[80]), 2)],
     [(5, 51, 0), (4, 52, 1)], 0, TFC0),
    ("dword written only for tags 0 and 1", [(0, deque([0], 2), 0x77), (1, deque([0], 2), 0x88)],
     [(2, 0xDEAD, 0), (1, 0xBEEF, 1)], 0, TFC0),
]

CASES = [dict(label=label, variant=v, users=users, records=records, carry=carry, tfc=t)
         for v in VARIANTS for label, users, records, carry, t in BASE_CASES]


def run_all(image, patches=None, variants=tuple(VARIANTS)):
    rows, seen = {}, set()
    for case in CASES:
        if case["variant"] not in variants:
            continue
        run = Run(image, case, patches)
        key = case["variant"] + " " + case["label"]
        try:
            rows[key] = run.run()
        except (x.Halt, ValueError, x.EvidenceError, Panic, StopIteration) as error:
            rows[key] = ("stopped", type(error).__name__, str(error))
        seen |= run.m.seen
    return rows, seen


# ---------------------------------------------------------------- model

def model(case):
    """Independent expectation from the static reading."""
    reports_batch, reports_tail = [], []
    entries = []
    for user, spec, ell in case["users"]:
        rows = {k: list(w) for k, w in spec["rows"]}
        entries.append([user, 1, payload(100 + user), spec["kind"], rows, ell])
    total = case["carry"]
    for r, (tag, dword, user) in enumerate(case["records"]):
        if tag == 3:
            break
        entry = next((e for e in entries if e[0] == user), None)
        if entry is None:
            entry = [user, 0, (0,) * 15, "deque", {}, 0]
            entries.append(entry)
        entry[1], entry[2] = 1, payload(r)
        if tag == 2:
            continue
        rows = entry[4]
        if entry[3] == "tree" and len(rows) < 32:
            entry[3] = "deque"
        if entry[3] == "deque" and 0 not in rows and len(rows) >= 64:
            entry[3] = "tree"
        cell = rows.setdefault(0, [0] * 6)
        if tag & 1:
            s = cell[1] + cell[5]
            if s > U64:
                reports_batch.append(LOC_ADD)
            cell[1] = min(s, U64)
            amount = 0
        else:
            amount = cell[5]
        cell[5] = 0
        entry[5] = dword
        s = total + amount
        if s > U64:
            reports_batch.append(LOC_ADD)
        total = min(s, U64)
    collected = {k: v[0] for k, v in case["tfc"]["rows"]}
    if total:
        s = collected.get(0, 0) + total
        if s > U64:
            reports_tail.append(LOC_ADD)
        collected[0] = min(s, U64)
    users = tuple((u, f, p, (kind, tuple((k, tuple(rows[k])) for k in sorted(rows))), ell)
                  for u, f, p, kind, rows, ell in entries)
    return {"users": users, "total": total, "tfc": tuple(sorted(collected.items())),
            "reports": (tuple(reports_batch), tuple(reports_tail))}


def check_rows(rows):
    for case in CASES:
        key = case["variant"] + " " + case["label"]
        got = rows[key]
        require(not isinstance(got, tuple), "%s: %r" % (key, got))
        want = model(case)
        for name in ("users", "total", "tfc", "reports"):
            require(got[name] == want[name], "%s: %s differs from the model:\n%r\n%r" % (key, name, got[name], want[name]))


CONTROLS = [
    (0x54C8288, 0x84, 0x85, "tag-2 skip inverted"),
    (0x54C82B5, 0x74, 0x75, "bit-0 test inverted"),
    (0x54C82BE, 0x28, 0x20, "U gains F instead of T"),
    (0x54C82E7, 0x28, 0x20, "F cleared instead of T"),
    (0x54C82F2, 0xC0, 0xC4, "dword stored at +0xc4"),
    (0x54C8049, 0x03, 0x02, "end tag 2 instead of 3"),
    (0x54C82FC + 1, 0x83, 0x82, "total carry test inverted"),
    (0x54C85AE, 0x74, 0x75, "zero-total test inverted"),
    (0x54C85B8, 0xB0, 0xB8, "collected map at +0x5b8"),
    (0x54C829F, 0x31, 0x89, "key register not zeroed (movl %edx, %edx)"),
]


def digest(rows):
    return hashlib.sha256(repr(sorted((k, v if isinstance(v, tuple) else sorted(v.items()))
                                      for k, v in rows.items())).encode()).hexdigest()


def fmt_cells(rows):
    return ",".join("%d:%s" % (k, ":".join(str(w) for w in words)) for k, words in rows) or "-"


def tsv(rows):
    lines = ["# RE-004-i3913-daily-ledger-settlement: interpreted apply loop and final credit of the daily",
             "# reassess drivers 0x54c7b10 and 0x54c6f10 (records tag:dword:user; ledger rows key:V:U:C:r:F:T;",
             "# entry F = record whose payload the entry holds, 'u<i>' = the fixture payload of user i)",
             "# variant, label, carry, records, collected before (key:amount), users before (user|kind|l|rows),",
             "# total at the batch exit, collected after, users after (user|F|kind|l|rows), batch reports, final reports"]
    for case in CASES:
        got = rows[case["variant"] + " " + case["label"]]
        before = ";".join("%d|%s|%d|%s" % (u, s["kind"], ell, fmt_cells(s["rows"])) for u, s, ell in case["users"]) or "-"
        after = []
        for user, flag, words, (kind, cells_), ell in got["users"]:
            source = "-" if not flag else next(
                ("%d" % r for r in range(len(case["records"])) if payload(r) == words),
                "u%d" % user if words == payload(100 + user) else "?")
            after.append("%d|%s|%s|%d|%s" % (user, source, kind, ell, fmt_cells(cells_)))
        lines.append("\t".join([
            case["variant"], case["label"], str(case["carry"]),
            ",".join("%d:%d:%d" % r for r in case["records"]) or "-",
            ",".join("%d:%d" % (k, v[0]) for k, v in case["tfc"]["rows"]) or "-",
            before, str(got["total"]), ",".join("%d:%d" % kv for kv in got["tfc"]) or "-",
            ";".join(after) or "-",
            ",".join("%#x" % r for r in got["reports"][0]) or "-",
            ",".join("%#x" % r for r in got["reports"][1]) or "-"]))
    return "\n".join(lines) + "\n"


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    names = static_facts(image)
    count, twin = twin_compare(image)
    flows = flow_facts(image)
    rows, seen = run_all(image)
    check_rows(rows)
    base = digest(rows)
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x" % address)
        mutated, _ = run_all(image, {address: replacement}, ("0x54c7b10",))
        main = {k: v for k, v in rows.items() if k.startswith("0x54c7b10")}
        require(digest(mutated) != digest(main), "control not detected: " + label)
        detected.append(label)
    text = tsv(rows)
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from the interpreted cases")
    ran = {}
    for va in seen:
        try:
            start, _ = image.fde(va)
        except x.EvidenceError:
            continue
        ran[start] = ran.get(start, 0) + 1
    return {
        "target_sha256": SHA,
        "fdes_checked": len(FDES),
        "instruction_facts": len(FACTS),
        "names": names,
        "twin_instructions": count,
        "twin_differences": twin,
        "dataflow": flows,
        "cases": len(rows),
        "functions_run_as_target_code": len(ran),
        "distinct_instructions_run": sum(ran.values()),
        "instructions_run_in": {"%#x" % k: v for k, v in sorted(ran.items())},
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "outputs_sha256": base,
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))

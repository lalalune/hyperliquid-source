#!/usr/bin/env python3
"""RE-004 #3913: names and key of the node #115 per-user token ledger at user value +0xa0.

Reads the pinned ELF only; the binary is never executed.

1. Static: the JSON serializers of FeeTracker (0x3c1cf50), of the user_states value (0x3c1ca20)
   and of the ledger cell (0x3c1df50) bind the ledger to the user field "T" and the six cell
   words to the wire keys V, U, C, r, F, T. The Clearinghouse serializer 0x2750910 and its meta
   serializer 0x2924270 name the perp writer's key word +0x58 collateralToken; the spot meta
   serializer 0x3c43ae0 and SpotInfo serializer 0x3c434c0 name the spot key tokens[1].
2. Register and stack-slot dataflow over the CFG of 0x44896f0 and 0x3c10000 (linear sweep of the
   FDE, direct branches only) shows which value reaches the key argument of the ledger entry.
3. Interpreted: the cell serializer 0x3c1df50 and the ledger field writer 0x4655f10 (with the
   sequence writer 0x4638270, the B-tree step 0x37c6220 and both u64 formatters) run as target
   code with tools/x86_115.py on cells and on deque and B-tree ledgers. Only memcpy and the
   panic slots are hooked; the output vector is large enough that no reserve call happens
   (a reserve call stops the case).

    python3 -B research/work-items/RE-004-i3913-token-ledger-fields/verify.py [--write]

--write regenerates cases.tsv; without it the file must equal the regenerated text.
"""

import hashlib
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

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
I64_MIN = 1 << 63
H = x.HEAP_BASE
MB = x.MARK_BASE
VEC, INDENT, SER, COMP, NAME, CELL, LEDGER = (H + 0x100, H + 0x180, H + 0x200, H + 0x300, H + 0x380,
                                              H + 0x400, H + 0x600)
BUF, BUF_CAP = H + 0x10000, 0x20000
FIXTURE = H + 0x40000
USED = 0x80000
CELL_WRITER, FIELD_WRITER = 0x3C1DF50, 0x4655F10
MEMCPY_SLOT = 0x64DF508
RESERVE = 0x43BD910
PANIC_SLOTS = (0x64DF730, 0x64DF520, 0x64DF848, 0x64DF498)
KEYS = ("V", "U", "C", "r", "F", "T")
ROW, VALUE, LEAF, INTERNAL = 56, 48, 0x278, 0x2D8


def require(condition, label):
    if not condition:
        raise ValueError(label)


def raw(image, va, count):
    offset = image.offset(va)
    return bytes(image.blob[offset:offset + count])


# ---------------------------------------------------------------- static facts

FDES = {
    0x3C1CF50: 0x3C1D246,   # FeeTracker JSON serializer
    0x3D2D4E0: 0x3D2D517,   # its collected_builder_fees field writer
    0x464F440: 0x464FAF7,   # user_states map writer
    0x3C1CA20: 0x3C1CEC9,   # user_states value serializer
    0x4655F10: 0x465606A,   # field writer of "T"
    0x4638270: 0x46389FE,   # sequence of (key, cell)
    0x3C1DF50: 0x3C1E39F,   # cell serializer
    0x4301950: 0x4301A92,   # u64 formatter (keys, U..T)
    0x46EF580: 0x46EF6C2,   # u64 formatter (V)
    0x37C6220: 0x37C6448,   # B-tree step
    0x2750910: 0x2750E12,   # Clearinghouse serializer
    0x282D660: 0x282D697,   # its usdc_ntl_scale field writer
    0x2924270: 0x29243EC,   # Clearinghouse meta serializer
    0x44896F0: 0x448A362,   # perp volume writer
    0x3C43AE0: 0x3C43DE3,   # spot meta serializer
    0x3D2D390: 0x3D2D3C7,   # its token_to_approx_usdc_pxs field writer
    0x4645480: 0x464583E,   # spot_infos writer
    0x3C434C0: 0x3C43775,   # SpotInfo serializer
    0x464B6D0: 0x464BB47,   # tokens writer (two u64)
    0x3C10000: 0x3C1128E,   # spot fee-credit caller
}

FACTS = [
    # FeeTracker 0x3c1cf50: user_states at +0xb0, collected_builder_fees at +0x138
    (0x3C1D06F, "488d8bb0000000", "leaq 0xb0(%rbx), %rcx"),
    (0x3C1D080, "ba0b000000", "movl $0xb, %edx"),
    (0x3C1D085, "e8b623a300", "callq 0x464f440"),
    (0x3C1D133, "488db338010000", "leaq 0x138(%rbx), %rsi"),
    (0x3C1D13D, "e89e031100", "callq 0x3d2d4e0"),
    (0x464F76D, "e8aed25cff", "callq 0x3c1ca20"),
    # user_states value 0x3c1ca20: F +0, m +0x80, T +0xa0, l +0xc0, r +0xc4
    (0x3C1CA77, "488dbba0000000", "leaq 0xa0(%rbx), %rdi"),
    (0x3C1CA9D, "48897c2440", "movq %rdi, 0x40(%rsp)"),
    (0x3C1CC8F, "ba01000000", "movl $1, %edx"),
    (0x3C1CC94, "488b4c2440", "movq 0x40(%rsp), %rcx"),
    (0x3C1CC99, "e87292a300", "callq 0x4655f10"),
    (0x3C1CB56, "498d8ec4000000", "leaq 0xc4(%r14), %rcx"),
    (0x3C1CB9F, "4c89f1", "movq %r14, %rcx"),
    (0x3C1CBFB, "498d8e80000000", "leaq 0x80(%r14), %rcx"),
    (0x3C1CC1F, "4981c6c0000000", "addq $0xc0, %r14"),
    # "T" writer and the (key, cell) sequence
    (0x4655FC4, "486bf938", "imulq $0x38, %rcx, %rdi"),
    (0x4656018, "e85322feff", "callq 0x4638270"),
    (0x46383C5, "e856de18ff", "callq 0x37c6220"),
    (0x4638586, "e8c593ccff", "callq 0x4301950"),
    (0x463866D, "e8de585eff", "callq 0x3c1df50"),
    # cell 0x3c1df50: V +0, U +8, C +0x10, r +0x18, F +0x20, T +0x28
    (0x3C1E03F, "4889d9", "movq %rbx, %rcx"),
    (0x3C1E0AB, "488d4b08", "leaq 8(%rbx), %rcx"),
    (0x3C1E0E1, "488d4b10", "leaq 0x10(%rbx), %rcx"),
    (0x3C1E11B, "488d4b18", "leaq 0x18(%rbx), %rcx"),
    (0x3C1E155, "488d4b20", "leaq 0x20(%rbx), %rcx"),
    (0x3C1E18F, "4883c328", "addq $0x28, %rbx"),
    # Clearinghouse 0x2750910: meta at +0, usdc_ntl_scale at +0x4e0; meta: collateralToken +0x58
    (0x27509AD, "4889df", "movq %rbx, %rdi"),
    (0x27509B3, "e8b8381d00", "callq 0x2924270"),
    (0x2750C6F, "488db3e0040000", "leaq 0x4e0(%rbx), %rsi"),
    (0x2750C79, "e8e2c90d00", "callq 0x282d660"),
    (0x292433D, "488d4b58", "leaq 0x58(%rbx), %rcx"),
    (0x292434D, "ba0f000000", "movl $0xf, %edx"),
    # perp writer 0x44896f0
    (0x4489707, "4989fd", "movq %rdi, %r13"),
    (0x4489862, "f2410f1085e0040000", "movsd 0x4e0(%r13), %xmm0"),
    (0x4489B3E, "4d8b6558", "movq 0x58(%r13), %r12"),
    (0x4489B69, "4c89e2", "movq %r12, %rdx"),
    (0x4489B71, "e87a0879ff", "callq 0x3c1a3f0"),
    # spot meta 0x3c43ae0: spot_infos +0, token_to_approx_usdc_pxs +0x288,
    # liquid_base_tokens +0x328, liquid_quote_tokens +0x340; SpotInfo: tokens +0
    (0x3C43B40, "4889d9", "movq %rbx, %rcx"),
    (0x3C43B43, "e83819a000", "callq 0x4645480"),
    (0x3C43C3E, "488db388020000", "leaq 0x288(%rbx), %rsi"),
    (0x3C43C60, "488d8b28030000", "leaq 0x328(%rbx), %rcx"),
    (0x3C43CBE, "488d8b40030000", "leaq 0x340(%rbx), %rcx"),
    (0x464548E, "4989cf", "movq %rcx, %r15"),
    (0x46454A6, "4d8b7708", "movq 8(%r15), %r14"),
    (0x46454AA, "4d8b6710", "movq 0x10(%r15), %r12"),
    (0x464561F, "e89cde5fff", "callq 0x3c434c0"),
    (0x3C43526, "4889d9", "movq %rbx, %rcx"),
    (0x3C43529, "e8a281a000", "callq 0x464b6d0"),
    (0x464B7F0, "e85b61cbff", "callq 0x4301950"),
    (0x464B8E3, "e86860cbff", "callq 0x4301950"),
    # spot caller 0x3c10000 (A = rdi; spot meta at A+0x10)
    (0x3C1001D, "4c8ba658020000", "movq 0x258(%rsi), %r12"),
    (0x3C10024, "488b7720", "movq 0x20(%rdi), %rsi"),
    (0x3C10047, "4c8d7f10", "leaq 0x10(%rdi), %r15"),
    (0x3C1004B, "488b4f18", "movq 0x18(%rdi), %rcx"),
    (0x3C10052, "48c1e505", "shlq $5, %rbp"),
    (0x3C10056, "4c8b6c2908", "movq 8(%rcx, %rbp), %r13"),
    (0x3C1006C, "488b8f50030000", "movq 0x350(%rdi), %rcx"),
    (0x3C1021B, "488b8138030000", "movq 0x338(%rcx), %rax"),
    (0x3C105EF, "488b4118", "movq 0x18(%rcx), %rax"),
    (0x3C1064E, "488b442808", "movq 8(%rax, %rbp), %rax"),
    (0x3C10653, "4889442448", "movq %rax, 0x48(%rsp)"),
    (0x3C1081D, "488db0a0000000", "leaq 0xa0(%rax), %rsi"),
    (0x3C1082F, "488b542448", "movq 0x48(%rsp), %rdx"),
    (0x3C10834, "e867720c00", "callq 0x3cd7aa0"),
    (0x3C10841, "488b18", "movq (%rax), %rbx"),
    (0x3C10847, "48034c2410", "addq 0x10(%rsp), %rcx"),
    (0x3C10927, "488db0a0000000", "leaq 0xa0(%rax), %rsi"),
    (0x3C10939, "488b542448", "movq 0x48(%rsp), %rdx"),
    (0x3C1093E, "e85d710c00", "callq 0x3cd7aa0"),
    (0x3C10951, "48034c2410", "addq 0x10(%rsp), %rcx"),
]

# (address of a RIP-relative lea, field name it loads; the name is the prefix of the target)
NAMES = [
    (0x3C1D076, "user_states"),
    (0x3D2D4E8, "collected_builder_fees"),
    (0x3C1CB5D, "r"), (0x3C1CB8E, "F"), (0x3C1CBEA, "m"), (0x3C1CC26, "l"), (0x3C1CC83, "T"),
    (0x3C1E030, "V"), (0x3C1E0AF, "U"), (0x3C1E0E5, "C"), (0x3C1E11F, "r"), (0x3C1E159, "F"),
    (0x3C1E193, "T"),
    (0x2750961, "meta"), (0x282D668, "usdc_ntl_scale"), (0x2924341, "collateralToken"),
    (0x3C43B31, "spot_infos"), (0x3D2D398, "token_to_approx_usdc_pxs"),
    (0x3C43C67, "liquid_base_tokens"), (0x3C43CC5, "liquid_quote_tokens"),
    (0x3C43515, "tokens"),
]


def lea_target(image, va):
    data = raw(image, va, 7)
    require(data[0] in (0x48, 0x4C) and data[1] == 0x8D and data[2] & 0xC7 == 0x05, "rip lea at %#x" % va)
    return va + 7 + struct.unpack_from("<i", data, 3)[0]


def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(raw(image, va, len(data)) == data, "bytes at %#x (%s)" % (va, text))
    names = {}
    for va, name in NAMES:
        target = lea_target(image, va)
        require(raw(image, target, len(name)) == name.encode(), "name %r at %#x" % (name, va))
        names["%#x" % va] = "%#x %s" % (target, name)
    return names


# ---------------------------------------------------------------- dataflow

CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
REGS64 = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
          "r13", "r14", "r15")
_PARENT = {}
for _r in REGS64:
    _PARENT[_r] = _r
for _a, _b in (("ax", "rax"), ("bx", "rbx"), ("cx", "rcx"), ("dx", "rdx")):
    for _n in ("e" + _a, _a, _a[0] + "l", _a[0] + "h"):
        _PARENT[_n] = _b
for _a in ("si", "di", "bp", "sp"):
    for _n in ("e" + _a, _a, _a + "l"):
        _PARENT[_n] = "r" + _a
for _i in range(8, 16):
    for _s in ("d", "w", "b"):
        _PARENT["r%d%s" % (_i, _s)] = "r%d" % _i


def sweep(image, start, end):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.syntax = capstone.CS_OPT_SYNTAX_ATT
    cs.detail = True
    code = raw(image, start, end - start)
    insns = {}
    va = start
    while va < end:
        insn = next(cs.disasm(code[va - start:], va, 1), None)
        require(insn is not None, "decode at %#x" % va)
        insns[va] = insn
        va += insn.size
    require(va == end, "sweep ends at the FDE end")
    return insns


def successors(insn, end):
    m = insn.mnemonic
    nxt = insn.address + insn.size
    if m in ("ret", "retq", "int3", "ud2", "hlt"):
        return []
    if m.startswith("j"):
        op = insn.operands[0]
        require(op.type == cx.X86_OP_IMM, "indirect jump at %#x" % insn.address)
        return [op.imm] if m in ("jmp", "jmpq") else [op.imm, nxt]
    return [nxt] if nxt < end else []


def transfer(insn, state):
    """state: location -> value id. Locations are 64-bit register names and ("slot", disp, size)
    for [rsp + disp]. A 64-bit register or slot copy keeps the id; other writes make a new id."""
    va = insn.address
    out = dict(state)
    m = insn.mnemonic
    ops = insn.operands
    if m in ("callq", "call"):
        for reg in CALLER_SAVED:
            out[reg] = "call@%#x" % va
        return out
    copy = None
    if m == "movq" and len(ops) == 2:
        src, dst = ops
        if src.type == cx.X86_OP_REG and insn.reg_name(src.reg) in REGS64:
            copy = state.get(insn.reg_name(src.reg))
        elif src.type == cx.X86_OP_MEM and insn.reg_name(src.mem.base) == "rsp" and not src.mem.index:
            copy = state.get(("slot", src.mem.disp, 8))
    _, written = insn.regs_access()
    for reg in written:
        name = insn.reg_name(reg)
        parent = _PARENT.get(name)
        if parent is None:
            continue
        if parent == "rsp":
            for loc in [k for k in out if isinstance(k, tuple)]:
                del out[loc]
            continue
        whole = name == parent and m == "movq"
        out[parent] = copy if (whole and copy is not None) else "def@%#x" % va
    for op in ops:
        if op.type == cx.X86_OP_MEM and op.access & capstone.CS_AC_WRITE:
            base = insn.reg_name(op.mem.base) if op.mem.base else None
            if base != "rsp" or op.mem.index:
                continue
            lo, hi = op.mem.disp, op.mem.disp + op.size
            for loc in [k for k in out if isinstance(k, tuple)]:
                if loc[1] < hi and lo < loc[1] + loc[2]:
                    del out[loc]
            value = None
            if m == "movq" and op.size == 8 and ops[0].type == cx.X86_OP_REG:
                value = state.get(insn.reg_name(ops[0].reg))
            out[("slot", lo, op.size)] = value or "def@%#x" % va
    return out


def meet(a, b):
    return {k: v for k, v in a.items() if b.get(k) == v}


def dataflow(image, start, end):
    insns = sweep(image, start, end)
    entry = {reg: "entry:" + reg for reg in REGS64}
    before = {start: entry}
    work = [start]
    while work:
        va = work.pop()
        out = transfer(insns[va], before[va])
        for succ in successors(insns[va], end):
            require(start <= succ < end and succ in insns, "branch target %#x" % succ)
            new = out if succ not in before else meet(before[succ], out)
            if succ not in before or new != before[succ]:
                before[succ] = new
                work.append(succ)
    return before


# (function, query address, location, expected value id, label); expected None = must be unknown
FLOW = [
    (0x44896F0, 0x4489862, "r13", "entry:rdi", "perp writer reads +0x4e0 of its first argument"),
    (0x44896F0, 0x4489B3E, "r13", "entry:rdi", "perp key is +0x58 of its first argument"),
    (0x44896F0, 0x44897CE, "r13", None, "control: r13 is overwritten on the 0x44897a0 path"),
    (0x3C10000, 0x3C1004B, "rdi", "entry:rdi", "row table read from A+0x18"),
    (0x3C10000, 0x3C10056, "rcx", "def@0x3c1004b", "row base is A+0x18"),
    (0x3C10000, 0x3C10056, "rbp", "def@0x3c10052", "row offset is index << 5"),
    (0x3C10000, 0x3C1006C, "rdi", "entry:rdi", "liquid_quote_tokens read from A+0x350"),
    (0x3C10000, 0x3C105EF, "rcx", "entry:rdi", "second row table read from A+0x18"),
    (0x3C10000, 0x3C1064E, "rax", "def@0x3c105ef", "key row base"),
    (0x3C10000, 0x3C1064E, "rbp", "def@0x3c10052", "key row offset is the same index << 5"),
    (0x3C10000, 0x3C1082F, ("slot", 0x48, 8), "def@0x3c1064e", "first credit key is row word 1"),
    (0x3C10000, 0x3C10939, ("slot", 0x48, 8), "def@0x3c1064e", "second credit key is row word 1"),
    (0x3C10000, 0x3C10F82, ("slot", 0x48, 8), None, "control: the 4-byte store 0x3c10c05 kills it"),
]


def flow_facts(image):
    cache, out = {}, []
    for fn, va, loc, want, label in FLOW:
        if fn not in cache:
            cache[fn] = dataflow(image, fn, FDES[fn])
        state = cache[fn].get(va)
        require(state is not None, "%#x reached" % va)
        got = state.get(loc)
        if want is None:
            require(got is None, "%s: %r" % (label, got))
        else:
            require(got == want, "%s: %r" % (label, got))
        out.append("%#x %s %s" % (va, loc if isinstance(loc, str) else "[rsp+%#x]" % loc[1], got or "unknown"))
    return out


# ---------------------------------------------------------------- interpretation

class Stop(Exception):
    pass


def got_values(image):
    got = image.named[".got"]
    low, high = got["address"], got["address"] + got["size"]
    return {slot: value for slot, value in image.relative().items() if low <= slot < high}


def put_tree(mem, at, rows, leaves):
    """Height-1 B-tree: leaves[i] keys per leaf, one separator between consecutive leaves."""
    require(sum(leaves) + len(leaves) - 1 == len(rows), "tree layout")
    nxt = [FIXTURE]

    def take(size):
        block = (nxt[0] + 15) & -16
        nxt[0] = block + size
        mem.put_bytes(block, bytes([0xA5]) * size)
        return block
    root = take(INTERNAL)
    pos, nodes, seps = 0, [], []
    for k, n in enumerate(leaves):
        leaf = take(LEAF)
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


def put_deque(mem, at, rows, cap, head):
    for i, (key, words) in enumerate(rows):
        mem.put_bytes(FIXTURE + ROW * ((head + i) % cap), struct.pack("<7Q", key, *words))
    mem.put_bytes(at, struct.pack("<4Q", cap, FIXTURE if cap else 8, head, len(rows)))


def interpret(image, case, patches=None):
    m = x.Machine(image, patches)
    mem = m.memory
    mem.reset(USED)
    mem.statics.update(got_values(image))

    def on_copy(machine):
        dst, src, n = machine.regs[x.RDI], machine.regs[x.RSI], machine.regs[x.RDX]
        if n:
            machine.memory.put_bytes(dst, machine.memory.bytes_at(src, n))
        machine.regs[x.RAX] = dst

    def on_stop(machine):
        raise Stop("panic or reserve reached")
    mem.statics[MEMCPY_SLOT] = MB + 0x800
    m.slots[MB + 0x800] = on_copy
    for slot in PANIC_SLOTS:
        mem.statics[slot] = MB + 0x700 + (slot & 0xFF)
        m.slots[MB + 0x700 + (slot & 0xFF)] = on_stop
    m.calls[RESERVE] = on_stop

    class Real:
        def __contains__(self, target):
            return target < MB and target not in m.calls

        def __or__(self, other):
            return self
    m.real = Real()
    indent = case["indent"].encode()
    mem.put_bytes(BUF, bytes(64))
    mem.put_bytes(VEC, struct.pack("<3Q", BUF_CAP, BUF, 0))
    mem.put_bytes(INDENT, indent)
    mem.put_bytes(SER, struct.pack("<4Q", VEC, INDENT, len(indent), case["level"]) + b"\x00" * 8)
    if case["kind"] == "cell":
        mem.put_bytes(CELL, struct.pack("<6Q", *case["words"]))
        m.run(CELL_WRITER, {x.RDI: CELL, x.RSI: SER})
    else:
        if case["layout"] == "tree":
            put_tree(mem, LEDGER, case["rows"], case["leaves"])
        else:
            put_deque(mem, LEDGER, case["rows"], case["cap"], case["head"])
        mem.put_bytes(NAME, b"T")
        mem.put_bytes(COMP, bytes([0, case["state"]]) + bytes(6) + struct.pack("<Q", SER))
        m.run(FIELD_WRITER, {x.RDI: COMP, x.RSI: NAME, x.RDX: 1, x.RCX: LEDGER})
    status = m.regs[x.RAX]
    length = mem.read(VEC + 16, 8)
    return {"status": status, "out": mem.bytes_at(BUF, length), "level": mem.read(SER + 24, 8),
            "has_value": mem.read(SER + 32, 1), "state": mem.read(COMP + 1, 1)}, m.seen


# ---------------------------------------------------------------- independent model

def model_cell(words, indent, level):
    present = [(k, w) for k, w in zip(KEYS, words) if w]
    if not present:
        return "{}"
    inner = indent * (level + 1)
    body = ",".join('\n%s"%s": %d' % (inner, k, w) for k, w in present)
    return "{" + body + "\n" + indent * level + "}"


def model_field(rows, indent, level, state):
    lead = "\n" if state == 1 else ",\n"
    out = lead + indent * level + '"T": '
    if not rows:
        return out + "[]"
    one, two = indent * (level + 1), indent * (level + 2)
    items = ["\n%s[\n%s%d,\n%s%s\n%s]" % (one, two, key, two, model_cell(words, indent, level + 2), one)
             for key, words in rows]
    return out + "[" + ",".join(items) + "\n" + indent * level + "]"


def expected(case):
    if case["kind"] == "cell":
        return model_cell(case["words"], case["indent"], case["level"]).encode(), case["level"], 0
    rows = sorted(case["rows"]) if case["layout"] == "tree" else list(case["rows"])
    return model_field(rows, case["indent"], case["level"], case["state"]).encode(), case["level"], 1


# ---------------------------------------------------------------- cases

def words_of(mask, base):
    return tuple(base[i] if mask >> i & 1 else 0 for i in range(6))


BASE = (12345, 2, 30000, 400, 5000000, 60)
EDGES = (9, 10, 99, 100, 9999, 10000, 99999999, 100000000, 1 << 63, U64)


def cell_cases():
    out = []
    for mask in range(64):
        out.append({"kind": "cell", "label": "mask %02x" % mask, "words": words_of(mask, BASE),
                    "indent": "  ", "level": 1})
    for i, value in enumerate(EDGES):
        words = tuple(EDGES[(i + j) % len(EDGES)] for j in range(6))
        out.append({"kind": "cell", "label": "edges %d" % i, "words": words, "indent": "  ", "level": 1})
    out.append({"kind": "cell", "label": "level 0", "words": BASE, "indent": "  ", "level": 0})
    out.append({"kind": "cell", "label": "level 3 tab", "words": BASE, "indent": "\t", "level": 3})
    out.append({"kind": "cell", "label": "empty level 4", "words": (0,) * 6, "indent": "\t", "level": 4})
    return out


def row(key, mask=0x3F):
    return key, words_of(mask, tuple((key % 1000 + 1) * b for b in (1, 7, 2, 9, 3, 5)))


def ledger_cases():
    out = []

    def add(label, layout, rows, state=1, level=1, indent="  ", **shape):
        case = {"kind": "ledger", "label": label, "layout": layout, "rows": rows, "state": state,
                "level": level, "indent": indent}
        case.update(shape)
        out.append(case)
    add("empty deque", "deque", [], cap=0, head=0)
    add("empty deque after a field", "deque", [], state=2, cap=0, head=0)
    add("one zero cell", "deque", [(0, (0,) * 6)], cap=4, head=0)
    add("two rows wrapped", "deque", [row(5), row(2)], cap=4, head=3)
    add("full deque", "deque", [row(1), row(3), row(0x10), row(U64)], cap=4, head=1)
    add("after a field, level 2 tab", "deque", [row(7, 0x01), row(8, 0x22)], state=2, level=2,
        indent="\t", cap=8, head=6)
    add("max key and words", "deque", [(U64, (U64,) * 6)], cap=1, head=0)
    add("tree 12 rows", "tree", [row(3 * k + 1, k % 64) for k in range(12)], leaves=[5, 6])
    add("tree 40 rows", "tree", [row(2 * k, (k * 7) % 64) for k in range(40)], leaves=[9, 9, 9, 10])
    return out


CASES = cell_cases() + ledger_cases()


def run_all(image, patches=None):
    results, seen = [], set()
    for case in CASES:
        try:
            result, s = interpret(image, case, patches)
            seen |= s
        except (x.Halt, x.EvidenceError, Stop, ValueError) as error:
            result = {"stopped": type(error).__name__}
        results.append(result)
    return results, seen


def check_results(results):
    for case, got in zip(CASES, results):
        require("stopped" not in got, case["label"] + ": stopped")
        out, level, has_value = expected(case)
        require(got["status"] == 0, case["label"] + ": status")
        require(got["out"] == out, case["label"] + ": output %r, model %r" % (got["out"], out))
        require(got["level"] == level, case["label"] + ": indent level restored")
        if case["kind"] == "ledger":
            require(got["has_value"] == has_value and got["state"] == 2,
                    case["label"] + ": serializer flags")


CONTROLS = [
    (0x3C1E0AE, 0x08, 0x10, "U reads word 2"),
    (0x3C1E192, 0x28, 0x20, "T reads word 4"),
    (0x3C1E033, 0xE3, 0xE4, "V written under the name U"),
    (0x3C1E05D, 0x75, 0x74, "U written when zero, skipped when not"),
    (0x4655FC7, 0x38, 0x30, "deque rows of 48 bytes"),
    (0x3C1DFF8, 0x75, 0x74, "empty-cell test inverted"),
]


def digest(results):
    return hashlib.sha256(repr([sorted(r.items()) for r in results]).encode()).hexdigest()


def tsv(results):
    lines = ["# RE-004-i3913-token-ledger-fields: interpreted output of the #115 cell serializer 0x3c1df50",
             "# (kind cell: six words) and of the field writer 0x4655f10 for \"T\" (kind ledger: rows",
             "# key:w0:..:w5 in stored order, layout deque capacity/head or tree leaves, compound state",
             "# 1 = first field, 2 = later field). indent is hex; output is the exact bytes in hex.",
             "# kind\tlabel\tinput\tlayout\tstate\tindent\tlevel\toutput"]
    for case, got in zip(CASES, results):
        if case["kind"] == "cell":
            inp, layout, state = ":".join(str(w) for w in case["words"]), "-", "-"
        else:
            inp = ",".join(":".join(str(v) for v in (k,) + tuple(w)) for k, w in case["rows"]) or "-"
            if case["layout"] == "tree":
                layout = "tree/" + "+".join(str(n) for n in case["leaves"])
            else:
                layout = "deque/%d/%d" % (case["cap"], case["head"])
            state = str(case["state"])
        lines.append("\t".join([case["kind"], case["label"], inp, layout, state, case["indent"].encode().hex(),
                                str(case["level"]), got["out"].hex()]))
    return "\n".join(lines) + "\n"


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    names = static_facts(image)
    flows = flow_facts(image)
    results, seen = run_all(image)
    check_results(results)
    base = digest(results)
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x" % address)
        mutated, _ = run_all(image, {address: replacement})
        require(digest(mutated) != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(results)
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
        "byte_facts": len(FACTS),
        "field_names": names,
        "dataflow": flows,
        "cases": {"cell": sum(c["kind"] == "cell" for c in CASES),
                  "ledger": sum(c["kind"] == "ledger" for c in CASES)},
        "functions_run_as_target_code": {"%#x" % k: v for k, v in sorted(ran.items())},
        "distinct_instructions_run": sum(ran.values()),
        "model_agreement": "%d of %d" % (len(results), len(CASES)),
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "outputs_sha256": base,
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))

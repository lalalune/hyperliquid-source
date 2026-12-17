#!/usr/bin/env python3
"""RE-009: the #115 value P (0xf0 bytes, visitor 0x4719570) under slot 32 `vtg`.

Reads artifacts/node/115/hl-node as data (never executes it).

Static part: FDE extents and body digests; the 114 jump-table entries at
0x7d972c; a symbolic walk of every arm (lea/mov/add/jmp up to the helper
call) that yields arms.tsv: variant, arm address, discriminant, helper, and
per field the child index, offset in P, descriptor and field kind; the words
of every field descriptor; the instructions the README cites.

Option fields: a field descriptor whose short visitor calls the two-list
runner 0x41ae280 is walked statically on both paths; the walk yields its None
rule, the payload offset and the payload descriptor, which is classified like
any field descriptor.

Dynamic part (tools/x86_115.py through emulate_p.py):
* every arm is dispatched by interpreting 0x4719570 with the helpers hooked;
  the captured item lists must equal arms.tsv;
* each item-list helper and the two-list runner 0x41ae280 run with recording
  descriptors (item count, create when absent, early returns);
* each option visitor runs alone with 0x41ae280 hooked on field images on
  both sides of its rule; the two lists it hands over must equal the walk;
* P create, P visit, the helpers and the field writers run on their own
  bytes for every variant whose fields are fixed-width, for accumulations of
  several values in one node and for whole slot 32 trackers with Some
  records and non-empty +0xf0 maps; every tree read back must equal
  p_reference.py, whose reduction gives oracle.tsv.
Controls: filler bytes, result codes and two byte mutations.
`--write` regenerates arms.tsv, records.json and oracle.tsv.
"""

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TRAVERSAL = HERE.parent / "RE-009-node115-tracker-map-traversal"
VTG_PACKET = HERE.parent / "RE-009-node115-vtg-record-root"
sys.path[:0] = [str(ROOT / "tools"), str(TRAVERSAL), str(VTG_PACKET), str(HERE)]

import capstone  # noqa: E402
from capstone import x86 as cx  # noqa: E402
import x86_115 as X  # noqa: E402
import emulate as E  # noqa: E402  (traversal packet)
import emulate_vtg as V  # noqa: E402  (vtg-record-root packet)
import emulate_p as P  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINS = {
    "tools/x86_115.py": "9bcfa7339e2ba137e47f7be9172dc14fd22a135e5352e9647961a9e97b346a0f",
    "research/work-items/RE-009-node115-tracker-map-traversal/emulate.py":
        "09fd4ef13010c577504967c7e0601a7b2aa7f00bf434738b1c03403f3913e937",
    "research/work-items/RE-009-node115-vtg-record-root/emulate_vtg.py":
        "02a50dab31c0b84c6cdedf57fca565cf710af27d760903b33b4766fed77c7239",
    "research/work-items/RE-009-node115-vtg-record-root/vtg_reference.py":
        "4f9aceca82c19f29eb40493020e283061ccc8ed315068c5f359be0d8b56e1bf3",
    "research/work-items/RE-009-node115-tracker-map-traversal/records.json":
        "febac22803dd98ff0503d65ec3d11ece82e2702a1fd02293fa41ce4a17842ef2",
}
TABLE, COUNT = 0x7D972C, 114
P_DESCRIPTOR = 0x649C858
FUNCTIONS = {
    0x4719570: "P visitor: jump table 0x7d972c on qword +0 (minus 0x14, or 0x4d below 0x14)",
    0x47194F0: "P create: branch of 156 absent children (0xea0 bytes)",
    0x41AF890: "item-list helper, 1 item", 0x41AED60: "item-list helper, 2 items",
    0x41AF100: "item-list helper, 3 items", 0x41AEEA0: "item-list helper, 4 items",
    0x41B0670: "item-list helper, 5 items", 0x41AF2D0: "item-list helper, 9 items",
    0x41C70D0: "collector node drop (returns at once for an absent node)",
    0x1419D40: "u8 writer", 0x14199B0: "u64 writer (LE64)", 0x141B3C0: "8-byte writer",
    0x1419C90: "4-byte writer", 0x141BD00: "4-byte writer (0x15b3fd0 child 0)",
    0x141B9B0: "20-byte writer", 0x15B3FD0: "tagged 4-byte visit: [0] 4 bytes, [1] LE64(0)",
    0x15B3F80: "tagged 4-byte create: branch of two absent children",
    0x14193F0: "leaf create", 0x14196D0: "leaf create", 0x141A020: "leaf create", 0x1419A60: "leaf create",
    0x459C980: "string visit: 4 only on a leaf, LE64 length then the bytes through 0x141a8c0",
    0x141A8C0: "string writer: LE64 length, then memcpy of the bytes",
    0x4507070: "string visit, second copy of 0x459c980 (same instructions, calls 0x141a8c0)",
    0x4534020: "string drop, second copy of 0x46ec7c0",
    0x41AE280: "two-list runner: leaf -> 1, child count other than 2 -> 3; list 0 into child 0, "
               "list 1 into child 1 (create when absent); a visit result other than 4 is returned",
    0x4512FF0: "option visit: dword 1 at +0 selects the qword at +8 (0x648e698)",
    0x4514170: "option visit: dword 1 at +0 selects the dword at +4 (0x648e3a8)",
    0x4514570: "option visit: capacity 1 << 63 is None, else the string at +0 (0x648ec60)",
    0x4513670: "option visit: capacity 1 << 63 is None, else the string at +0 (0x648e8a0)",
    0x4514670: "option visit: capacity 1 << 63 is None, else the string at +0 (0x648ecb0)",
    0x4514C70: "option visit: dword 1 at +0 selects the qword at +8 (0x648ee40)",
    0x4512D70: "option visit: qword 0 is None, else the qword at +0 (0x648e5b0)",
    0x45142F0: "option visit: byte 2 is None, else the byte at +0 (0x648ebe8)",
    0x45127D0: "option create: branch of two absent children", 0x4512C30: "option create (same body)",
    0x45070A0: "option create (same body)", 0x450ED50: "option create (same body)",
    0x4512910: "option create (same body)", 0x4512870: "option create (same body)",
    0x46EA240: "option string drop: frees unless the capacity is 0 or 1 << 63",
    0x41ADC70: "three-list runner: leaf -> 1, child count other than 3 -> 3; list k into child k",
    0x451D0A0: "map field visit: jmp 0x3c67a00", 0x451D040: "map field create: branch of three absent children",
    0x3C67A00: "map visitor (ring or tree; traversal packet): keys, values, count to 0x41adc70",
    0x37C3FE0: "tree iterator of 0x3c67a00", 0x3D09A70: "string drop, third copy of 0x46ec7c0",
    0x3D106B0: "option string drop, second copy of 0x46ea240",
    0x451CFE0: "map field create of 0x6494168 and 0x6494190: branch of three absent children",
    0x451D140: "map field visit: jmp 0x3c56810", 0x451D1A0: "map field visit: jmp 0x3c5f2f0",
    0x3C56810: "map visitor (traversal packet): keys, option values (0x64772f0), count to 0x41adc70",
    0x3C5F2F0: "map visitor (traversal packet): keys, option values (0x6475bb0), count to 0x41adc70",
    0x4513FF0: "option string visit of the map values 0x64772f0: eq64 1 << 63, payload 0x648eb20",
}
KIND_BY_VISIT = {0x1419D40: "u8", 0x14199B0: "u64", 0x141B3C0: "raw8", 0x1419C90: "raw4",
                 0x141B9B0: "addr20", 0x15B3FD0: "tagged4", 0x459C980: "string", 0x4507070: "string"}
WIDTH = {"u8": 1, "u64": 8, "raw8": 8, "raw4": 4, "addr20": 0x14, "tagged4": 4, "string": 0x18}
STRING_DROP = 0x46EC7C0
STRING_DROPS = (STRING_DROP, 0x4534020, 0x3D09A70)
# Map fields: a visit that is a five-byte `jmp` to a map visitor whose
# hand-over the traversal packet established with runner 0x41adc70; its key,
# value and count descriptors come from that packet's records (pinned).
MAP_COUNT_WORDS = (0, 8, 8, 0x14199B0, 0x14196D0)
# (key kind, value kind) -> map kind; equal to p_reference.MAP_KINDS (checked).
MAP_KIND_NAMES = {("string", "string"): "map_str_str", ("string", "opt_string"): "map_str_optstr"}
# Option fields: the visitor hands 0x41ae280 [(payload, descriptor)] or [] as
# list 0 and one (pointer, 0x648e1f0) pair as list 1, read from SOME_PAIR or
# NONE_PAIR; their pointers lead to the qwords 1 and 0.
SOME_PAIR, NONE_PAIR, OPTION_U64 = 0x648E5D8, 0x648E5E8, 0x648E1F0
PAIR_WORDS = {SOME_PAIR: (0x459280, 1), NONE_PAIR: (0x459348, 0)}
OPTION_PAYLOADS = {"u8": "opt_u8", "u64": "opt_u64", "raw8": "opt_raw8", "raw4": "opt_raw4", "string": "opt_string"}
OPTION_STRING_DROP = 0x46EA240
OPTION_STRING_DROPS = (OPTION_STRING_DROP, 0x3D106B0)   # the second: map values of 0x3c56810, 0x3c5f2f0
WIDE = {"eax": "rax", "ecx": "rcx", "edx": "rdx"}
LEAF_CREATES = (0x14193F0, 0x14196D0, 0x141A020, 0x1419A60)
HELPER_ITEMS = {0x41AF890: 1, 0x41AED60: 2, 0x41AF100: 3, 0x41AEEA0: 4, 0x41B0670: 5, 0x41AF2D0: 9}
# (address, instruction text); `->0x...` checks a rip-relative or direct target.
INSTRUCTIONS = [
    (0x47194F4, "mov edi, 0xea0"), (0x4719504, "movabs rcx, 0x8000000000000001"),
    (0x471953D, "mov qword ptr [rbx], 0x9c"), (0x4719548, "mov qword ptr [rbx + 0x10], 0x9c"),
    (0x471957A, "mov rcx, qword ptr [rdi]"), (0x471957D, "sub rcx, 0x14"), (0x4719581, "mov edx, 0x4d"),
    (0x4719586, "cmovae rdx, rcx"), (0x471958D, "lea rcx, ->0x7d972c"),
    (0x4719594, "movsxd rdx, dword ptr [rcx + rdx*4]"), (0x471959B, "jmp rdx"),
    (0x471AA14, "mov qword ptr [rsp + 0x20], rax"), (0x471AA19, "mov qword ptr [rsp + 0x28], 0x9b"),
    (0x471AA22, "lea rax, [rsp + 8]"), (0x471AA2C, "lea rax, ->0x648f680"),
    (0x471AA38, "lea rsi, [rsp + 0x10]"), (0x471AA3D, "call ->0x41aed60"),
    (0x41AED7E, "cmp qword ptr [rdi], rcx"), (0x41AED8D, "test r15, r15"), (0x41AED9F, "cmp rcx, rbp"),
    (0x41AEDD3, "cmp qword ptr [rbx + rax*8], r13"), (0x41AEDE1, "call qword ptr [r12 + 0x20]"),
    (0x41AEDE9, "call ->0x41c70d0"), (0x41AEE06, "call qword ptr [r12 + 0x18]"), (0x41AEE0B, "cmp al, 4"),
    (0x41AEE11, "cmp qword ptr [rsp + 8], 0"), (0x41AEE1B, "cmp qword ptr [rsp + 0x18], rbp"),
    (0x41AEE6E, "call qword ptr [rax + 0x18]"),
    (0x41C70EC, "cmp r12, rcx"), (0x41C70EF, "jne ->0x41c7100"),
    (0x1419D45, "movzx ecx, byte ptr [rdi]"), (0x1419D6B, "mov byte ptr [rdx + rax], cl"),
    (0x141B3C5, "mov rcx, qword ptr [rdi]"), (0x141B3EC, "mov qword ptr [rdx + rax], rcx"),
    (0x1419C95, "mov ecx, dword ptr [rdi]"), (0x1419CBA, "mov dword ptr [rdx + rax], ecx"),
    (0x141BD05, "mov ecx, dword ptr [rdi]"), (0x141BD2A, "mov dword ptr [rdx + rax], ecx"),
    (0x15B3FE5, "mov qword ptr [rsp + 8], 0"), (0x15B4023, "call qword ptr ->0x64df5e8"),
    (0x15B4040, "call qword ptr ->0x64df5f0"), (0x15B404C, "cmp r12, 1"),
    (0x15B4066, "call qword ptr ->0x64df560"), (0x15B4086, "call qword ptr ->0x64df538"),
    (0x15B3F84, "mov edi, 0x30"), (0x15B3FA5, "mov qword ptr [rbx], 2"),
    (0x459C982, "cmp rax, qword ptr [rsi]"), (0x459C98C, "mov rsi, qword ptr [rdi + 8]"),
    (0x459C990, "mov rdx, qword ptr [rdi + 0x10]"), (0x459C997, "call ->0x141a8c0"),
    (0x141A8C9, "mov rbx, rdx"), (0x141A8E8, "mov qword ptr [rcx + rax], rbx"),
    (0x141A90D, "call qword ptr ->0x64df508"),
    # two-list runner 0x41ae280
    (0x41AE29E, "cmp qword ptr [rdi], rcx"), (0x41AE2A7, "mov al, 3"),
    (0x41AE2A9, "cmp qword ptr [rdi + 0x10], 2"), (0x41AE2B4, "mov r14, qword ptr [rdi + 8]"),
    (0x41AE2B8, "mov r15, qword ptr [rsi]"), (0x41AE2BB, "mov rbx, qword ptr [rsi + 8]"),
    (0x41AE2BF, "mov rax, qword ptr [rsi + 0x10]"), (0x41AE2C7, "mov rax, qword ptr [rsi + 0x18]"),
    (0x41AE2D0, "lea rbp, [r14 + 0x18]"), (0x41AE2D4, "shl rbx, 4"),
    (0x41AE310, "cmp qword ptr [r14], rax"), (0x41AE31D, "call qword ptr [r13 + 0x20]"),
    (0x41AE324, "call ->0x41c70d0"), (0x41AE2EA, "call qword ptr [r13 + 0x18]"), (0x41AE2F2, "cmp al, 4"),
    (0x41AE392, "cmp qword ptr [rbp], rax"), (0x41AE39E, "call qword ptr [rbx + 0x20]"),
    (0x41AE36D, "call qword ptr [rbx + 0x18]"), (0x41AE376, "jne ->0x41ae3ad"), (0x41AE3AB, "mov al, 4"),
    # option visitors: the test of each rule, the payload offset, the pairs
    (0x4512FF7, "cmp dword ptr [rdi], 1"), (0x4512FFA, "jne ->0x451302d"), (0x4512FFC, "add rdi, 8"),
    (0x4513005, "lea rcx, ->0x648e698"), (0x4513024, "lea rcx, ->0x648e5d8"),
    (0x451303F, "lea rcx, ->0x648e5e8"), (0x451305C, "call ->0x41ae280"),
    (0x4514177, "cmp dword ptr [rdi], 1"), (0x451417C, "add rdi, 4"), (0x4514185, "lea rcx, ->0x648e3a8"),
    (0x4514577, "xor ecx, ecx"), (0x4514579, "cmp rcx, qword ptr [rdi]"), (0x451457C, "jno 0x4514599"),
    (0x451459E, "lea rcx, ->0x648ec60"), (0x4512D77, "cmp qword ptr [rdi], 0"), (0x4512D7B, "je ->0x4512daa"),
    (0x45142F7, "cmp byte ptr [rdi], 2"), (0x45142FA, "jne ->0x4514317"),
    (0x45127E4, "movabs rcx, 0x8000000000000001"), (0x45127F5, "mov qword ptr [rbx], 2"),
    (0x46EA246, "neg rax"), (0x46EA249, "jo 0x46ea259"),
    # three-list runner 0x41adc70 and the map field 0x6493d08
    (0x41ADC8E, "cmp qword ptr [rdi], rcx"), (0x41ADC97, "mov al, 3"), (0x41ADC99, "cmp qword ptr [rdi + 0x10], 3"),
    (0x41ADCA8, "mov rbp, qword ptr [rsi]"), (0x41ADCC1, "mov rcx, qword ptr [rsi + 0x20]"),
    (0x41ADCD8, "lea rbx, [rax + 0x18]"), (0x41ADD34, "call qword ptr [rbx + 0x20]"),
    (0x41ADCFA, "call qword ptr [rbx + 0x18]"), (0x41ADD54, "add qword ptr [rsp + 8], 0x30"),
    (0x41ADDFA, "call qword ptr [r12 + 0x18]"), (0x41ADE49, "mov al, 4"),
    (0x451D0A0, "jmp ->0x3c67a00"), (0x451D044, "mov edi, 0x48"), (0x451D069, "mov qword ptr [rbx], 3"),
    (0x3C67A11, "mov rdx, qword ptr [rdi + 0x18]"), (0x3C67BAE, "lea r14, ->0x6476d28"),
    (0x3C67BB5, "lea r15, ->0x6475bf0"), (0x3C67CC4, "lea rax, ->0x6473ff8"), (0x3C67D00, "call ->0x41adc70"),
    # the map fields 0x6494168 and 0x6494190 (string keys, option string values)
    (0x451D140, "jmp ->0x3c56810"), (0x451D1A0, "jmp ->0x3c5f2f0"), (0x451CFE4, "mov edi, 0x48"),
    (0x451D009, "mov qword ptr [rbx], 3"), (0x3C569BE, "lea r14, ->0x6476d28"), (0x3C569C5, "lea r15, ->0x64772f0"),
    (0x3C56B10, "call ->0x41adc70"), (0x3C5F49E, "lea r14, ->0x6476d28"), (0x3C5F4A5, "lea r15, ->0x6475bb0"),
    (0x3C5F5F0, "call ->0x41adc70"), (0x4513FF9, "cmp rcx, qword ptr [rdi]"), (0x4513FFC, "jno 0x4514019"),
    (0x451401E, "lea rcx, ->0x648eb20"), (0x451405A, "call ->0x41ae280"),
]
SLOTS = {0x64DF5E8: 0x141BCF0, 0x64DF5F0: 0x141BD00, 0x64DF560: 0x14196D0, 0x64DF538: 0x14199B0,
         0x64DF530: 0x14199B0, 0x64DF550: 0x14196D0, 0x64DF5D0: 0x141B3C0, 0x64DF4F8: 0x141A020,
         0x64DF600: 0x141B9B0, 0x64DF4E8: 0x1419C90, 0x64DF4E0: 0x1419A60}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Static:
    def __init__(self):
        self.img = X.load_image()
        self.rel = self.img.relative()
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def qword(self, va):
        if va in self.rel:
            return self.rel[va]
        return struct.unpack_from("<Q", self.img.blob, self.img.offset(va))[0]

    def insn(self, va):
        off = self.img.offset(va)
        return next(self.md.disasm(bytes(self.img.blob[off:off + 16]), va))

    def body(self, start):
        lo, hi = self.img.exact_fde(start)
        off = self.img.offset(lo)
        return hi, bytes(self.img.blob[off:off + hi - lo])

    def text_at(self, va):
        self.img.fde(va)
        ins = self.insn(va)
        text = f"{ins.mnemonic} {ins.op_str}".strip()
        m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
        if m:
            target = ins.address + ins.size + int(m[2], 16) * (1 if m[1] == "+" else -1)
            text = re.sub(r"\[rip [+-] 0x[0-9a-f]+\]", "->%#x" % target, text)
            text = text.replace("lea rcx, qword ptr ->", "lea rcx, ->")
        elif ins.mnemonic in ("call", "jmp", "jne", "je") and re.fullmatch(r"0x[0-9a-f]+", ins.op_str):
            text = f"{ins.mnemonic} ->{ins.op_str}"
        return text

    def normalized(self, start):
        end, data = self.body(start)
        out = []
        for ins in self.md.disasm(data, start):
            text = f"{ins.mnemonic} {ins.op_str}"
            m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
            if m:
                target = ins.address + ins.size + int(m[2], 16) * (1 if m[1] == "+" else -1)
                text = text.replace(m[0], "%#x" % target)
            elif ins.mnemonic.startswith("j") or ins.mnemonic == "call":
                if re.fullmatch(r"0x[0-9a-f]+", ins.op_str) and start <= int(ins.op_str, 16) < end:
                    text = "%s +%#x" % (ins.mnemonic, int(ins.op_str, 16) - start)
            out.append(text)
        return tuple(out)

    def resolve(self, va):
        """Follow a `jmp qword ptr [rip + X]` thunk through its relocated slot."""
        ins = self.insn(va)
        if ins.mnemonic == "jmp" and ins.operands[0].type == cx.X86_OP_MEM and ins.operands[0].mem.base == cx.X86_REG_RIP:
            slot = ins.address + ins.size + ins.operands[0].mem.disp
            assert self.img.exact_fde(va) == (va, va + ins.size)
            return self.rel[slot]
        return va

    def descriptor(self, at):
        drop, size, align, visit, create = (self.qword(at + 8 * i) for i in range(5))
        return {"drop": drop, "size": size, "align": align, "visit": visit, "create": create}

    def option(self, visit):
        """Option shape of a visitor (cached): None, or its rule, payload
        offset, payload descriptor and the payload's kind."""
        if not hasattr(self, "options"):
            self.options = {}
        if visit not in self.options:
            shape = self._option_walk(visit)
            self.options[visit] = shape
            if shape is not None:
                shape["payload_kind"] = self.kind(self.descriptor(shape["payload_descriptor"]))
        return self.options[visit]

    def _option_walk(self, visit):
        """Walk both paths of a short visitor that calls 0x41ae280, up to the
        call: registers hold ('F', offset) for the field pointer, ('N',) for
        the node, ('C', value) or ('S', stack offset). None unless one path
        hands [(field + offset, descriptor)] with SOME_PAIR and the other an
        empty list with NONE_PAIR, split by one compare of the word at +0."""
        lo, hi = self.img.exact_fde(visit)
        off = self.img.offset(lo)
        code = {i.address: i for i in self.md.disasm(bytes(self.img.blob[off:off + hi - lo]), lo)}
        if hi - lo > 0x80 or not any(i.mnemonic == "call" and i.op_str == "%#x" % P.LIST_RUNNER
                                     for i in code.values()):
            return None
        paths = []

        def walk(pc, regs, stack, test, branch):
            for _ in range(40):
                ins = code.get(pc)
                if ins is None:
                    return False
                ops, nxt, mn = ins.operands, pc + ins.size, ins.mnemonic
                if f"{mn} {ins.op_str}" == "sub rsp, 0x38" and pc == lo:
                    pass
                elif mn in ("mov", "movabs") and ops[0].type == cx.X86_OP_REG:
                    dst = ins.reg_name(ops[0].reg)
                    if ops[1].type == cx.X86_OP_IMM:
                        regs[dst] = ("C", ops[1].imm & E.MASK)
                    elif ops[1].type == cx.X86_OP_REG and ins.reg_name(ops[1].reg) in regs:
                        regs[dst] = regs[ins.reg_name(ops[1].reg)]
                    else:
                        return False
                elif mn == "xor" and ops[0].type == ops[1].type == cx.X86_OP_REG and ops[0].reg == ops[1].reg:
                    regs[WIDE.get(ins.reg_name(ops[0].reg), ins.reg_name(ops[0].reg))] = ("C", 0)
                elif mn == "cmp" and test is None:
                    # One operand is the word at [rdi], the other a constant.
                    mem = [o for o in ops if o.type == cx.X86_OP_MEM]
                    if len(mem) != 1 or ins.reg_name(mem[0].mem.base) != "rdi" or mem[0].mem.disp or regs.get("rdi") != ("F", 0):
                        return False
                    other = [o for o in ops if o.type != cx.X86_OP_MEM][0]
                    value = other.imm & E.MASK if other.type == cx.X86_OP_IMM else regs.get(ins.reg_name(other.reg), ("?",))
                    if isinstance(value, tuple):
                        if value[0] != "C":
                            return False
                        value = value[1]
                    test = (pc, 8 * mem[0].size, value, ops[0].type == cx.X86_OP_MEM)
                elif mn in ("jne", "je", "jno") and test is not None and not branch:
                    for taken in (True, False):
                        target = ops[0].imm if taken else nxt
                        if not walk(target, dict(regs), dict(stack), test, [(pc, mn, taken)]):
                            return False
                    return True
                elif mn == "add" and ins.reg_name(ops[0].reg) == "rdi" and ops[1].type == cx.X86_OP_IMM:
                    if regs.get("rdi", ("?",))[0] != "F":
                        return False
                    regs["rdi"] = ("F", regs["rdi"][1] + ops[1].imm)
                elif mn == "lea":
                    mem, dst = ops[1].mem, ins.reg_name(ops[0].reg)
                    base = ins.reg_name(mem.base)
                    if mem.index or base not in ("rip", "rsp"):
                        return False
                    regs[dst] = ("C", nxt + mem.disp) if base == "rip" else ("S", mem.disp)
                elif mn == "mov" and ops[0].type == cx.X86_OP_MEM:
                    mem = ops[0].mem
                    if ins.reg_name(mem.base) != "rsp" or mem.index or ops[0].size != 8:
                        return False
                    stack[mem.disp] = (("C", ops[1].imm) if ops[1].type == cx.X86_OP_IMM
                                       else regs.get(ins.reg_name(ops[1].reg), ("?",)))
                elif mn == "jmp" and ops[0].type == cx.X86_OP_IMM:
                    nxt = ops[0].imm
                elif mn == "call" and ops[0].type == cx.X86_OP_IMM and ops[0].imm == P.LIST_RUNNER:
                    paths.append({"branch": branch, "test": test, "rdi": regs.get("rdi"), "rsi": regs.get("rsi"),
                                  "stack": stack})
                    return True
                else:
                    return False
                pc = nxt
            return False

        if not walk(lo, {"rdi": ("F", 0), "rsi": ("N",)}, {}, None, []) or len(paths) != 2:
            return None
        some = [p for p in paths if p["stack"].get(0x10) == ("C", 1)]
        none = [p for p in paths if p["stack"].get(0x10) == ("C", 0)]
        if len(some) != 1 or len(none) != 1:
            return None
        some, none = some[0], none[0]
        for path, pair in ((some, SOME_PAIR), (none, NONE_PAIR)):
            if (path["rdi"], path["rsi"], path["stack"].get(0x18), path["stack"].get(0x20)) != (
                    ("N",), ("S", 8), ("C", pair), ("C", 1)):
                return None
        st = some["stack"]
        if st.get(8) != ("S", 0x28) or st.get(0x28, ("?",))[0] != "F" or st.get(0x30, ("?",))[0] != "C":
            return None
        if none["stack"].get(8) != ("C", 8):
            return None
        # The None path's condition on the word w at +0, from the compare and jump.
        (at, bits, value, word_first), (jump_at, mn, taken) = some["test"], none["branch"][0]
        if mn == "jno":
            # cmp 0, w: no overflow unless w is 1 << 63 (signed minimum).
            if word_first or value != 0:
                return None
            jump_true_when, word = "ne", 1 << (bits - 1)
        else:
            jump_true_when, word = ("ne" if mn == "jne" else "eq"), value
        none_when = jump_true_when if taken else {"ne": "eq", "eq": "ne"}[jump_true_when]
        return {"rule": "%s%d:%#x" % (none_when, bits, word), "test": "%#x" % at, "jump": "%#x" % jump_at,
                "payload_offset": st[0x28][1], "payload_descriptor": st[0x30][1]}

    def jump_table(self):
        lo, hi = self.img.exact_fde(P.P_VISIT)
        out = []
        while True:
            rel = struct.unpack_from("<i", self.img.blob, self.img.offset(TABLE + 4 * len(out)))[0]
            target = (TABLE + rel) & (2 ** 64 - 1)
            if not lo <= target < hi:
                return out, target
            out.append(target)

    def walk(self, start):
        """Symbolic walk of one arm. Values: ('P', offset) for the visited
        value (rax at the jump), ('C', constant), ('S', stack offset).
        Returns (helper, {stack offset: value}, addresses walked)."""
        lo, hi = self.img.exact_fde(P.P_VISIT)
        regs = {"rax": ("P", 0)}
        stack, path, pc = {}, [], start
        while len(path) < 64:
            ins = self.insn(pc)
            path.append(pc)
            ops, nxt = ins.operands, pc + ins.size
            if ins.mnemonic == "add" and ops[1].type == cx.X86_OP_IMM:
                reg = ins.reg_name(ops[0].reg)
                kind, value = regs[reg]
                assert kind == "P", (hex(pc), reg)
                regs[reg] = ("P", value + ops[1].imm)
            elif ins.mnemonic == "lea":
                mem, reg = ops[1].mem, ins.reg_name(ops[0].reg)
                assert mem.index == 0, hex(pc)
                base = ins.reg_name(mem.base)
                if base == "rip":
                    regs[reg] = ("C", nxt + mem.disp)
                elif base == "rsp":
                    regs[reg] = ("S", mem.disp)
                else:
                    kind, value = regs[base]
                    assert kind == "P", (hex(pc), base)
                    regs[reg] = ("P", value + mem.disp)
            elif ins.mnemonic == "mov" and ops[0].type == cx.X86_OP_MEM:
                mem = ops[0].mem
                assert ins.reg_name(mem.base) == "rsp" and mem.index == 0 and ops[0].size == 8, hex(pc)
                stack[mem.disp] = ("C", ops[1].imm) if ops[1].type == cx.X86_OP_IMM else regs[ins.reg_name(ops[1].reg)]
            elif ins.mnemonic == "jmp" and ops[0].type == cx.X86_OP_IMM:
                nxt = ops[0].imm
                assert lo <= nxt < hi, hex(pc)
            elif ins.mnemonic == "call" and ops[0].type == cx.X86_OP_IMM:
                assert regs["rsi"] == ("S", 0x10), hex(pc)
                after, ret = self.insn(nxt), self.insn(nxt + 7)
                assert (after.mnemonic, after.op_str, after.size, ret.mnemonic) == ("add", "rsp, 0xe8", 7, "ret")
                return ops[0].imm, stack, path
            else:
                raise AssertionError("unexpected instruction at %#x: %s %s" % (pc, ins.mnemonic, ins.op_str))
            pc = nxt
        raise AssertionError("arm too long: %#x" % start)

    def jump_target(self, va):
        """Target of a function that is one five-byte `jmp rel32`, else None."""
        try:
            lo, hi = self.img.exact_fde(va)
        except Exception:
            return None
        ins = self.insn(va)
        if hi - lo == 5 and ins.mnemonic == "jmp" and ins.operands[0].type == cx.X86_OP_IMM:
            return ins.operands[0].imm
        return None

    def map_shape(self, visit):
        """Key, value and count descriptors of a map field visit, from the
        traversal packet's records; None unless it reaches such a visitor."""
        target = self.jump_target(visit)
        row = TRAVERSAL_EMULATION.get("%#x" % target) if target else None
        if not row or int(row["runner"], 16) != P.THREE_LIST_RUNNER:
            return None
        return {"visitor": target, "stride": int(row["stride"], 16), "value_offset": int(row["value_offset"], 16),
                "key_descriptor": int(row["key_descriptor"], 16), "value_descriptor": int(row["value_descriptor"], 16),
                "count_descriptor": int(row["count_descriptor"], 16), "tree_iterator": int(row["tree_iterator"], 16)}

    def kind(self, desc):
        visit, create = self.resolve(desc["visit"]), self.resolve(desc["create"])
        kind = KIND_BY_VISIT.get(visit, "unmapped")
        if kind == "unmapped" and self.map_shape(visit) is not None:
            shape = self.map_shape(visit)
            value_desc = self.descriptor(shape["value_descriptor"])
            key = self.kind(self.descriptor(shape["key_descriptor"]))
            value = self.kind(value_desc)
            count = self.descriptor(shape["count_descriptor"])
            name = MAP_KIND_NAMES.get((key, value))
            if name is None:
                return kind
            assert tuple(count[k] for k in ("drop", "size", "align", "visit", "create")) == MAP_COUNT_WORDS
            assert (shape["stride"], shape["value_offset"], desc["size"]) == (0x30, 0x18, 0x20), shape
            assert create in P.MAP_CODE and shape["visitor"] in P.MAP_CODE, hex(create)
            assert shape["tree_iterator"] == P.MAP_ITERATOR
            if value.startswith("opt_"):
                # The value's option visitor runs on its own bytes; its layout
                # is checked against the model in build().
                value_visit = self.resolve(value_desc["visit"])
                assert value_visit in P.MAP_CODE + P.OPTION_VISITS, hex(value_visit)
            return name
        if kind == "unmapped":
            shape = self.option(visit)
            if shape is None or shape["payload_kind"] not in OPTION_PAYLOADS:
                return kind
            kind = OPTION_PAYLOADS[shape["payload_kind"]]
            assert desc["drop"] in (OPTION_STRING_DROPS if kind == "opt_string" else (0,)), (kind, desc)
            assert create in P.OPTION_CREATES, (kind, hex(create))
            return kind
        assert desc["size"] == WIDTH[kind], (kind, desc)
        assert desc["drop"] in (STRING_DROPS if kind == "string" else (0,)), (kind, desc)
        if kind == "tagged4":
            assert create == 0x15B3F80, hex(create)
        else:
            assert create in LEAF_CREATES, (kind, hex(create))
        return kind


def build_table(st):
    entries, beyond = st.jump_table()
    assert len(entries) == COUNT == len(set(entries))
    rows, descriptors = [], {}
    for variant, arm in enumerate(entries):
        helper, stack, path = st.walk(arm)
        items, off = [], 0x10
        while off in stack:
            items.append((stack[off], stack[off + 8], stack[off + 0x10]))
            off += 0x18
        assert stack[8] == ("C", variant), (hex(arm), stack[8])
        assert items[-1] == (("C", P.DISC_CHILD), ("S", 8), ("C", P.DISC_DESCRIPTOR)), hex(arm)
        assert len(items) == HELPER_ITEMS[helper], (hex(arm), hex(helper))
        fields = []
        for child, ptr, desc in items[:-1]:
            assert child[0] == "C" and ptr[0] == "P" and desc[0] == "C", hex(arm)
            if desc[1] not in descriptors:
                descriptors[desc[1]] = st.descriptor(desc[1])
            d = descriptors[desc[1]]
            fields.append((child[1], ptr[1], desc[1], st.kind(d), d["size"]))
        rows.append({"variant": variant, "arm": arm, "helper": helper, "fields": fields, "walked": len(path)})
    # Children 0..0x9a: each used once, in variant order then field order.
    children = [f[0] for r in rows for f in r["fields"]]
    assert children == list(range(P.DISC_CHILD)), "children are not consecutive"
    return rows, descriptors, beyond


def arms_tsv(rows):
    lines = ["variant\tarm\tdiscriminant\thelper\titems\tfields(child@+offset:descriptor:kind:width)"]
    for r in rows:
        fields = " ".join("%#04x@+%#x:%#x:%s:%#x" % f for f in r["fields"]) or "-"
        lines.append("%#04x\t%#x\t%#04x\t%#x\t%d\t%s" % (r["variant"], r["arm"], r["variant"], r["helper"],
                                                       len(r["fields"]) + 1, fields))
    return "\n".join(lines) + "\n"


def static_records(st, rows, descriptors, beyond):
    functions = {}
    for start, role in FUNCTIONS.items():
        end, data = st.body(start)
        functions["%#x" % start] = {"fde_end": "%#x" % end, "sha256": sha(data), "role": role}
    for va, expected in INSTRUCTIONS:
        got = st.text_at(va)
        assert got == expected, (hex(va), got, expected)
    for slot, target in SLOTS.items():
        assert st.rel[slot] == target, hex(slot)
    assert st.descriptor(P_DESCRIPTOR) == {"drop": st.qword(P_DESCRIPTOR), "size": 0xF0, "align": 8,
                                           "visit": P.P_VISIT, "create": P.P_CREATE}
    disc = st.descriptor(P.DISC_DESCRIPTOR)
    assert (disc["drop"], disc["size"], disc["align"], disc["visit"], disc["create"]) == (0, 8, 8, 0x14199B0, 0x14196D0)
    shapes = {st.normalized(start) for start in LEAF_CREATES}
    assert len(shapes) == 1
    kinds = {}
    for at, d in descriptors.items():
        kinds.setdefault(st.kind(d), []).append(at)
    desc_rows = {"%#x" % at: {"drop": "%#x" % d["drop"], "size": "%#x" % d["size"], "align": d["align"],
                              "visit": "%#x" % d["visit"], "create": "%#x" % d["create"],
                              "visit_resolved": "%#x" % st.resolve(d["visit"]),
                              "create_resolved": "%#x" % st.resolve(d["create"]), "kind": st.kind(d)}
                 for at, d in sorted(descriptors.items())}
    helpers = {}
    for r in rows:
        helpers.setdefault("%#x" % r["helper"], []).append(r["variant"])
    # Option fields: the pairs, the discriminant qwords, the u64 descriptor of
    # list 1, the second copies and the one create shape.
    for pair, (ptr, value) in PAIR_WORDS.items():
        assert (st.qword(pair), st.qword(pair + 8)) == (ptr, OPTION_U64), hex(pair)
        assert struct.unpack_from("<Q", st.img.blob, st.img.offset(ptr))[0] == value, hex(ptr)
    u64 = st.descriptor(OPTION_U64)
    assert (u64["drop"], u64["size"], u64["align"], u64["visit"], u64["create"]) == (0, 8, 8, 0x14199B0, 0x14196D0)
    assert st.normalized(0x4507070) == st.normalized(0x459C980)
    assert st.normalized(0x4534020) == st.normalized(STRING_DROP)
    creates = {st.normalized(c) for c in P.OPTION_CREATES}
    assert len(creates) == 1
    assert st.normalized(0x3D09A70) == st.normalized(STRING_DROP)
    assert st.normalized(0x3D106B0) == st.normalized(OPTION_STRING_DROP)
    maps = {}
    for at, d in sorted(descriptors.items()):
        shape = st.map_shape(st.resolve(d["visit"]))
        if shape is not None:
            maps["%#x" % at] = dict({k: "%#x" % v for k, v in shape.items()}, kind=st.kind(d),
                                    key_kind=st.kind(st.descriptor(shape["key_descriptor"])),
                                    value_kind=st.kind(st.descriptor(shape["value_descriptor"])))
    # Each mapped map visitor is the one the traversal packet measured.
    for row in maps.values():
        if row["kind"] != "unmapped":
            other = TRAVERSAL_RECORDS["other_runner_visitors"][row["visitor"]]
            end, body = st.body(int(row["visitor"], 16))
            assert ("%#x" % end, sha(body)) == (other["fde_end"], other["sha256"]), row["visitor"]
    # 0x41adc70 is not a copy of the slot runner 0x4e1bea0.
    assert st.normalized(P.THREE_LIST_RUNNER) != st.normalized(0x4E1BEA0)
    options = {}
    for at, d in sorted(descriptors.items()):
        shape = st.option(st.resolve(d["visit"]))
        if shape is not None:
            options["%#x" % at] = {"visit": "%#x" % st.resolve(d["visit"]), "create": "%#x" % st.resolve(d["create"]),
                                   "size": "%#x" % d["size"], "rule": shape["rule"], "test": shape["test"],
                                   "jump": shape["jump"], "payload_offset": "%#x" % shape["payload_offset"],
                                   "payload_descriptor": "%#x" % shape["payload_descriptor"],
                                   "payload_kind": shape["payload_kind"], "kind": st.kind(d)}
    mapped_visits = {int(o["visit"], 16) for o in options.values() if o["kind"] != "unmapped"}
    assert mapped_visits == set(P.OPTION_VISITS), sorted(map(hex, mapped_visits))
    assert {int(o["create"], 16) for o in options.values() if o["kind"] != "unmapped"} == set(P.OPTION_CREATES)
    return {
        "maps": maps,
        "options": options,
        "option_pairs": {"%#x" % pair: {"pointer": "%#x" % ptr, "qword": value, "descriptor": "%#x" % OPTION_U64}
                         for pair, (ptr, value) in PAIR_WORDS.items()},
        "option_create_instructions": len(next(iter(creates))),
        "functions": functions,
        "jump_table": {"table": "%#x" % TABLE, "entries_in_fde": len(rows), "entry_114_target": "%#x" % beyond},
        "helpers_by_arm_count": {k: len(v) for k, v in sorted(helpers.items())},
        "unit_variants": ["%#04x" % r["variant"] for r in rows if not r["fields"]],
        "field_count": sum(len(r["fields"]) for r in rows),
        "descriptors": desc_rows,
        "descriptors_by_kind": {k: len(v) for k, v in sorted(kinds.items())},
        "leaf_constructors": {"addresses": ["%#x" % a for a in LEAF_CREATES],
                              "normalized_instructions": len(next(iter(shapes)))},
        "slots": {"%#x" % k: "%#x" % v for k, v in SLOTS.items()},
        "instructions": [["%#x" % va, text] for va, text in INSTRUCTIONS],
    }


# -- dynamic --------------------------------------------------------------------

def dispatch_runs(col, rows):
    runs = 0
    for r in rows:
        variant = r["variant"]
        tags = [P.TAG_BASE + variant] if variant != P.DATAFUL else [0, 1, 0x13, P.TAG_BASE + P.DATAFUL]
        for tag in tags:
            image = bytearray((i * 7 + 3) & 0xFF for i in range(P.P_SIZE))
            image[0:8] = tag.to_bytes(8, "little")
            helper, items = col.dispatch(bytes(image))
            expect = [(c, o, d, None) for c, o, d, _, _ in r["fields"]] + [(P.DISC_CHILD, None, P.DISC_DESCRIPTOR, variant)]
            assert helper == r["helper"] and items == expect, (hex(variant), hex(tag), hex(helper), items)
            runs += 1
    return runs


def helper_runs(col):
    """Each helper with recording descriptors. Items point to PAYLOADS + 0x10 * i."""
    out = {}
    for helper, n in HELPER_ITEMS.items():
        kids = n + 2
        ptrs = [P.PAYLOADS + 0x10 * i for i in range(n)]
        order = [kids - 1 - i for i in range(n)]
        items = list(zip(order, ptrs))
        trace_all = [step for i in range(n) for step in (("create", ptrs[i]), ("visit", ptrs[i], order[i]))]
        result, trace, words = col.helper(helper, kids, items)
        assert result == 4 and trace == trace_all, (hex(helper), result, trace)
        for i in range(n):
            assert words[order[i]] == (0x4000 + ptrs[i] % 0x1000, 0x5000, 0x6000)
        assert all(words[k][0] == V.ABSENT for k in range(kids) if k not in order)
        # Twelve items offered: the helper visits exactly its own count.
        extra = items + [(0, P.PAYLOADS + 0x800 + 0x10 * i) for i in range(12 - n)]
        result, trace, _ = col.helper(helper, kids, extra)
        assert result == 4 and len([t for t in trace if t[0] == "visit"]) == n, hex(helper)
        # Present children: no create.
        result, trace, _ = col.helper(helper, kids, items, present=order)
        assert result == 4 and trace == [("visit", ptrs[i], order[i]) for i in range(n)]
        # Leaf node: 1, nothing called.
        result, trace, _ = col.helper(helper, kids, items, node_word=V.LEAF)
        assert (result, trace) == (1, [])
        for j in range(n):
            # Null pointer at item j: 4 after the items before it.
            nulled = [(c, 0 if i == j else p) for i, (c, p) in enumerate(items)]
            result, trace, _ = col.helper(helper, kids, nulled)
            assert (result, trace) == (4, trace_all[:2 * j]), (hex(helper), j, result, trace)
            # Child index out of range at item j: 2 after the items before it.
            wide = [(kids + 5 if i == j else c, p) for i, (c, p) in enumerate(items)]
            result, trace, _ = col.helper(helper, kids, wide)
            assert (result, trace) == (2, trace_all[:2 * j]), (hex(helper), j, result, trace)
            # Visit of item j returns 3: stop there.
            result, trace, _ = col.helper(helper, kids, items, results={ptrs[j]: 3})
            assert (result, trace) == (3, trace_all[:2 * j + 2]), (hex(helper), j, result, trace)
        out["%#x" % helper] = {"items": n, "null_pointer": 4, "index_out_of_range": 2, "leaf": 1,
                               "stop_on_result": 3, "create_when_absent_only": True}
    return out


def list_runner_runs(col):
    """0x41ae280 with recording descriptors: list 0 goes to child 0 and list
    1 to child 1, in order, the first element creating an absent child."""
    a = [P.PAYLOADS + 0x10 * i for i in range(3)]
    b = [P.PAYLOADS + 0x400 + 0x10 * i for i in range(2)]

    def mark(ptr):
        return (0x4000 + ptr % 0x1000, 0x5000, 0x6000)

    def steps(ptrs, child, present=False):
        out = []
        for i, ptr in enumerate(ptrs):
            if i == 0 and not present:
                out.append(("create", ptr))
            out.append(("visit", ptr, child))
        return out

    full = steps(a, 0) + steps(b, 1)
    cases = [
        ("one element in each list", 2, [a[:1], b[:1]], {}, {}, (4, steps(a[:1], 0) + steps(b[:1], 1))),
        ("empty list 0", 2, [[], b[:1]], {}, {}, (4, steps(b[:1], 1))),
        ("three and two elements", 2, [a, b], {}, {}, (4, full)),
        ("both lists empty", 2, [[], []], {}, {}, (4, [])),
        ("children present", 2, [a, b], {"present": (0, 1)}, {}, (4, steps(a, 0, True) + steps(b, 1, True))),
        ("leaf node", 2, [a, b], {"node_word": V.LEAF}, {}, (1, [])),
        ("no children", 0, [a, b], {}, {}, (3, [])),
        ("one child", 1, [a, b], {}, {}, (3, [])),
        ("three children", 3, [a, b], {}, {}, (3, [])),
        ("visit of list 0 element 1 returns 3", 2, [a, b], {}, {a[1]: 3}, (3, steps(a[:2], 0))),
        ("visit of list 0 element 0 returns 2", 2, [a, b], {}, {a[0]: 2}, (2, steps(a[:1], 0))),
        ("visit of list 1 element 0 returns 0", 2, [a, b], {}, {b[0]: 0}, (0, steps(a, 0) + steps(b[:1], 1))),
        ("null data pointer is passed on", 2, [[0], b[:1]], {}, {}, (4, steps([0], 0) + steps(b[:1], 1))),
    ]
    out = {}
    for label, children, lists, extra, results, expected in cases:
        result, trace, words = col.lists(children, lists, results=results, **extra)
        assert (result, trace) == expected, (label, result, trace)
        if label == "one element in each list":
            assert words == [mark(a[0]), mark(b[0])]
        if label == "empty list 0":
            assert words[0][0] == V.ABSENT and words[1] == mark(b[0])
        out[label] = {"result": result, "creates": sum(t[0] == "create" for t in trace),
                      "visits": [t[2] for t in trace if t[0] == "visit"]}
    return out


def three_list_runner_runs(col):
    """0x41adc70 with recording descriptors: list k goes to child k."""
    a = [P.PAYLOADS + 0x10 * i for i in range(2)]
    b = [P.PAYLOADS + 0x400 + 0x10 * i for i in range(3)]
    c = [P.PAYLOADS + 0x800]

    def steps(ptrs, child, present=False):
        return [s for i, ptr in enumerate(ptrs)
                for s in ((("create", ptr),) if i == 0 and not present else ()) + (("visit", ptr, child),)]

    full = steps(a, 0) + steps(b, 1) + steps(c, 2)
    cases = [
        ("two, three and one elements", 3, [a, b, c], {}, {}, (4, full)),
        ("empty lists 0 and 1 (an empty map)", 3, [[], [], c], {}, {}, (4, steps(c, 2))),
        ("children present", 3, [a, b, c], {"present": (0, 1, 2)}, {},
         (4, steps(a, 0, True) + steps(b, 1, True) + steps(c, 2, True))),
        ("leaf node", 3, [a, b, c], {"node_word": V.LEAF}, {}, (1, [])),
        ("two children", 2, [a, b, c], {}, {}, (3, [])),
        ("four children", 4, [a, b, c], {}, {}, (3, [])),
        ("visit of list 1 element 1 returns 3", 3, [a, b, c], {}, {b[1]: 3}, (3, steps(a, 0) + steps(b[:2], 1))),
        ("visit of list 2 element 0 returns 0", 3, [a, b, c], {}, {c[0]: 0}, (0, full)),
    ]
    out = {}
    for label, children, lists, extra, results, expected in cases:
        result, trace, words = col.lists(children, lists, results=results, entry=P.THREE_LIST_RUNNER, **extra)
        assert (result, trace) == expected, (label, result, trace)
        if label == "empty lists 0 and 1 (an empty map)":
            assert words[0][0] == words[1][0] == V.ABSENT
        out[label] = {"result": result, "creates": sum(t[0] == "create" for t in trace),
                      "visits": [t[2] for t in trace if t[0] == "visit"]}
    return out


# Map variants run with their map in the tree arm: (variant, map visitor, shapes).
TREE_CASES = (
    (0x13, "0x3c67a00", (1, 3, [2, 1], [1, 2, 3])),
    (0x64, "0x3c56810", (2, [1, 2, 3])),
    (0x6D, "0x3c5f2f0", ([2, 1],)),
)


def map_tree_runs(col, st, maps):
    """Map variants with their map in the tree arm: B-tree node images of the
    traversal packet's layout, entries at its key and value slots; the
    iterator 0x37c3fe0 runs on its own bytes. Entries go in in-order; option
    values alternate between None and Some."""
    runs = []
    for variant, visitor, shapes in TREE_CASES:
        (_, offset, kind, _), = R.ARMS[variant]
        assert offset == 8 and any(m["visitor"] == visitor and m["kind"] == kind for m in maps.values())
        key_kind, value_kind = R.MAP_KINDS[kind]
        row = TRAVERSAL_RECORDS["tree"][visitor]
        layout = {k: int(v, 16) if isinstance(v, str) else v for k, v in row["layout"].items()}
        assert E.iterator_layout(st.img, P.MAP_ITERATOR) == layout
        slots = {k: int(v, 16) for k, v in row["slots"].items()}
        step = 3 if value_kind in R.OPTION_KINDS else 2
        for shape in shapes:
            tree = E.Tree(shape, layout)
            entries = [(R.field_bytes(variant, 2 * i, key_kind, 0, 9),
                        R.field_bytes(variant, step * i + 1, value_kind, 0, 11)) for i in range(len(tree.order))]
            spec = (variant, [entries])
            image, fill = R.p_bytes((variant, [[]]))
            image = bytearray(image)
            image[8:0x28] = b"".join(w.to_bytes(8, "little") for w in (E.TREE_TAG, tree.root, tree.height, tree.size))
            fill = list(fill) + tree.images()
            at_string = P.STRINGS
            for (node, index), (key, value) in zip(tree.order, entries):
                for base, size, data, data_kind in ((slots["key_offset"], slots["key_size"], key, key_kind),
                                                    (slots["value_offset"], slots["value_size"], value, value_kind)):
                    if data is None:
                        fill.append((node + base + size * index, R.none_slot(data_kind)))
                        continue
                    fill.append((at_string, data))
                    triple = (len(data) + 3, at_string, len(data))
                    fill.append((node + base + size * index, b"".join(w.to_bytes(8, "little") for w in triple)))
                    at_string += (len(data) + 16) & ~15
            results, tree_out, kept = col.p_values([(bytes(image), fill)])
            assert results == [V.OK] and not col.leaks(kept), (hex(variant), shape, results)
            assert tree_out == R.p_tree([spec]), (hex(variant), shape)
            runs.append({"variant": "%#x" % variant, "shape": str(shape), "entries": len(entries),
                         "none_values": sum(v is None for _, v in entries)})
    return runs


def option_words(rule):
    """Sample words for an option rule: (None words, Some words)."""
    op, bits, word = rule[:2], int(rule[2:].split(":")[0]), int(rule.split(":")[1], 16)
    top = (1 << bits) - 1
    pool = sorted({0, 1, 2, 3, 0xFF & top, top >> 1, (top >> 1) + 1, top, word, word ^ 1, (word + 0x100) & top})
    if op == "eq":
        return [word], [w for w in pool if w != word]
    return [w for w in pool if w != word], [word]


def option_runs(col, options):
    """Each option visitor alone with 0x41ae280 hooked, on images with the
    tested word on both sides of its rule and filler elsewhere."""
    out = {}
    runs = 0
    for at, o in sorted(options.items()):
        visit, size = int(o["visit"], 16), int(o["size"], 16)
        bits = int(o["rule"][2:].split(":")[0])
        none_words, some_words = option_words(o["rule"])
        for word, is_none in [(w, True) for w in none_words] + [(w, False) for w in some_words]:
            image = bytearray((i * 29 + 7) & 0xFF for i in range(max(size, 0x18)))
            image[0:bits // 8] = word.to_bytes(bits // 8, "little")
            first_ptr, first, second = col.option_lists(visit, bytes(image))
            if is_none:
                assert (first_ptr, first, second) == (8, [], [(0x459348, OPTION_U64, 0)]), (at, hex(word))
            else:
                assert first == [(int(o["payload_offset"], 16), int(o["payload_descriptor"], 16))], (at, hex(word))
                assert second == [(0x459280, OPTION_U64, 1)], (at, hex(word))
            runs += 1
        out[at] = {"none": ["%#x" % w for w in none_words], "some": ["%#x" % w for w in some_words]}
    return out, runs


class Encoder:
    """P images of specs; string bytes are bump-allocated from P.STRINGS,
    map rings from P.MAP_RINGS."""

    def __init__(self):
        self.at, self.rings = P.STRINGS, P.MAP_RINGS

    def __call__(self, spec, filler=0):
        image, fill = R.p_bytes(spec, filler, self.at, self.rings)
        for at, data in fill:
            if P.STRINGS <= at < P.INNER_RINGS:
                self.at = max(self.at, (at + len(data) + 16) & ~15)
            elif P.MAP_RINGS <= at < E.ARENA:
                self.rings = max(self.rings, (at & ~0x3FF) + 0x400)
        assert self.at < P.INNER_RINGS and self.rings <= E.ARENA
        return image, fill


def mapped_runs(col):
    runs = 0
    for variant, seed in [(v, 0) for v in R.mapped_variants()] + R.extra_seeds():
        spec = R.p_spec(variant, seed)
        for filler in (0, 5):
            results, tree, kept = col.p_values([Encoder()(spec, filler)])
            assert results == [V.OK] and not col.leaks(kept), (hex(variant), results)
            assert tree == R.p_tree([spec]), hex(variant)
            runs += 1
    for case in R.ACCUMULATIONS:
        specs = [R.p_spec(v, s) for v, s in case]
        encode = Encoder()
        results, tree, kept = col.p_values([encode(spec, s) for spec, (_, s) in zip(specs, case)])
        assert results == [V.OK] * len(specs) and not col.leaks(kept)
        assert tree == R.p_tree(specs), case
        runs += 1
    return runs


def slot32_runs(col, layout):
    runs = 0
    for case in R.SLOT32_CASES:
        records = R.slot32_records(case)
        expected = R.slot32_tree(case[0].encode(), records)
        encode = Encoder()
        encoded = [((R.none_bytes(r), []) if option is None else encode(option, r),
                    [(encode(key, 7 + e), keys32, keys20) for e, (key, keys32, keys20) in enumerate(entries)])
                   for r, (option, entries) in enumerate(records)]
        arms = [P.ring_records(encoded)]
        arms.append(P.tree_records(encoded, len(encoded), layout))
        for words, fill in arms:
            result, tree, kept = col.slot32(case[0].encode(), words, fill)
            assert result == V.OK and not col.leaks(kept), (case, result)
            assert tree == expected, case
            runs += 1
    return runs


def controls(col):
    out = {}
    image = R.p_bytes(R.p_spec(0x09))
    unit = R.p_bytes(R.p_spec(0x12))
    codes = {
        "P visit on a leaf (variant 0x09)": col.p_values([image], "leaf")[0],
        "P visit on 3 children (variant 0x09, child 9)": col.p_values([image], 3)[0],
        "P visit on 0 children (unit variant 0x12)": col.p_values([unit], 0)[0],
        "P visit on 10 children (unit variant 0x12, child 155)": col.p_values([unit], 10)[0],
    }
    expected = {
        "P visit on a leaf (variant 0x09)": [1],
        "P visit on 3 children (variant 0x09, child 9)": [2],
        "P visit on 0 children (unit variant 0x12)": [2],
        "P visit on 10 children (unit variant 0x12, child 155)": [2],
    }
    assert codes == expected, codes
    out["result_codes"] = codes
    # An unmapped field descriptor is not run: the first such variant stops
    # at an indirect call the interpreter does not model.
    unmapped = next(v for v in sorted(R.ARMS) if not R.mapped(v) and v != P.DATAFUL)
    image = bytearray(R.p_bytes((0x09, [b"\0"]))[0])
    image[0:8] = (P.TAG_BASE + unmapped).to_bytes(8, "little")
    try:
        col.p_values([(bytes(image), [])])
        raise AssertionError("unmapped variant ran")
    except X.Halt as halt:
        assert "unmodelled indirect call" in str(halt)
    out["unmapped_variant_stops"] = "%#04x" % unmapped
    return out


def mutation_controls(st, rows):
    """Patch one arm's discriminant immediate and one arm's child index."""
    out = {}
    by_variant = {r["variant"]: r for r in rows}
    for label, variant, offset, new in (("discriminant of variant 0x01: 1 -> 2", 0x01, 8, 2),
                                        ("child of variant 0x09: 9 -> 10", 0x09, 0x10, 10)):
        va = next(a for a in by_variant[variant]["arm_path"]
                  if st.insn(a).op_str.startswith("qword ptr [rsp + %#x], " % offset if offset > 9 else "qword ptr [rsp + 8], "))
        ins = st.insn(va)
        at = va + ins.size - 4
        old = struct.unpack_from("<I", st.img.blob, st.img.offset(at))[0]
        col = P.PCollector(st.img, {at: new})
        spec = R.p_spec(variant)
        results, tree, _ = col.p_values([R.p_bytes(spec)])
        assert results == [V.OK] and tree != R.p_tree([spec])
        out[label] = {"instruction": "%#x" % va, "old": old, "new": new,
                      "changed_children": [i for i in range(P.P_CHILDREN) if tree[i] != R.p_tree([spec])[i]]}
    return out


def option_mutations(st):
    """Patch the payload offset and the jump of the option visitor 0x4512ff0
    under variant 0x29 (a Some value): only the option's child changes."""
    out = {}
    spec = R.p_spec(0x29, 1)
    assert spec[1][0] is not None
    expected = R.p_tree([spec])
    for label, at, old, new in (("payload offset of 0x4512ffc: add rdi, 8 -> 0x10", 0x4512FFF, 0x08, 0x10),
                                ("jump of 0x4512ffa: jne -> je", 0x4512FFA, 0x75, 0x74)):
        assert st.img.blob[st.img.offset(at)] == old, hex(at)
        col = P.PCollector(st.img, {at: new})
        results, tree, _ = col.p_values([R.p_bytes(spec)])
        assert results == [V.OK] and tree != expected, label
        changed = [i for i in range(P.P_CHILDREN) if tree[i] != expected[i]]
        assert changed == [0x34], (label, changed)
        out[label] = {"byte": "%#x" % at, "old": "%#x" % old, "new": "%#x" % new, "changed_children": changed,
                      "option_child": [None if c is None else bytes(c).hex() for c in tree[0x34]]}
    return out


def map_mutation(st):
    """Patch the value offset of 0x3c67a00's ring loop (`lea rbp, [r13 +
    0x18]`, byte 0x3c67c25) to 0 under variant 0x13 with three entries: the
    keys are handed over as values, and only child 0x12 changes."""
    spec = R.p_spec(0x13, 0)
    assert len(spec[1][0]) == 3
    expected = R.p_tree([spec])
    at, old, new = 0x3C67C25, 0x18, 0x00
    assert st.img.blob[st.img.offset(at)] == old
    col = P.PCollector(st.img, {at: new})
    results, tree, _ = col.p_values([Encoder()(spec)])
    changed = [i for i in range(P.P_CHILDREN) if tree[i] != expected[i]]
    assert results == [V.OK] and changed == [0x12], changed
    assert tree[0x12][0] == expected[0x12][0] and tree[0x12][1] == expected[0x12][0]
    return {"byte": "%#x" % at, "old": "%#x" % old, "new": "%#x" % new, "changed_children": changed,
            "values_child_equals_keys_child": True}


def option_map_mutation(st):
    """`0x4513ffc jno` (71 1b) replaced by two `nop`s under variant 0x64 with
    a Some and a None value: every value takes the None path; only child 0x8d
    changes, and the tree equals the model with every value None."""
    spec = R.p_spec(0x64, 2)
    entries = spec[1][0]
    assert [v is None for _, v in entries] == [False, True]
    at = 0x4513FFC
    assert st.img.blob[st.img.offset(at):st.img.offset(at) + 2] == bytes([0x71, 0x1B])
    col = P.PCollector(st.img, {at: 0x90, at + 1: 0x90})
    results, tree, _ = col.p_values([Encoder()(spec)])
    expected = R.p_tree([spec])
    changed = [i for i in range(P.P_CHILDREN) if tree[i] != expected[i]]
    assert results == [V.OK] and changed == [0x8D], changed
    assert tree == R.p_tree([(0x64, [[(key, None) for key, _ in entries]])])
    return {"bytes": "%#x" % at, "old": "71 1b", "new": "90 90", "changed_children": changed,
            "equals_all_none_model": True}


def traversal_layout(st):
    rows = json.loads((TRAVERSAL / "records.json").read_text())["tree"]
    row = rows["0x4da1ba0"]
    layout = {k: int(v, 16) if isinstance(v, str) else v for k, v in row["layout"].items()}
    assert E.iterator_layout(st.img, V.RECORDS_ITER) == layout
    ring = json.loads((TRAVERSAL / "records.json").read_text())["visitors"]["0x4d9ead0"]
    assert (int(ring["stride"], 16), int(ring["value_offset"], 16)) == (P.ENTRY_STRIDE, 0xF0)
    return layout


def build():
    global TRAVERSAL_RECORDS, TRAVERSAL_EMULATION
    for path, pin in PINS.items():
        assert sha((ROOT / path).read_bytes()) == pin, path
    TRAVERSAL_RECORDS = json.loads((TRAVERSAL / "records.json").read_text())
    TRAVERSAL_EMULATION = TRAVERSAL_RECORDS["emulation"]
    st = Static()
    assert sha(st.img.blob) == SHA256
    rows, descriptors, beyond = build_table(st)
    for r in rows:
        r["arm_path"] = st.walk(r["arm"])[2]
    table = arms_tsv(rows)
    if "--write" in sys.argv:
        (HERE / "arms.tsv").write_text(table)
    assert (HERE / "arms.tsv").read_text() == table, "arms.tsv differs"
    global R
    import p_reference as R  # noqa: E402  (reads arms.tsv)
    assert R.BASE.self_test() == 6
    assert {kinds: name for name, kinds in R.MAP_KINDS.items()} == MAP_KIND_NAMES
    for at, d in descriptors.items():
        kind = st.kind(d)
        if kind in R.MAP_KINDS and R.MAP_KINDS[kind][1] in R.OPTION_KINDS:
            # Option values of a map: the walk of the value descriptor's visit.
            kind, d = R.MAP_KINDS[kind][1], st.descriptor(st.map_shape(st.resolve(d["visit"]))["value_descriptor"])
        if kind in R.OPTION_KINDS:
            shape = st.option(st.resolve(d["visit"]))
            assert (shape["rule"], shape["payload_offset"], d["size"]) == R.OPTION_LAYOUT[kind], (hex(at), shape)
            assert R.OPTION_KINDS[kind] == shape["payload_kind"]
    records = {"target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256}, "pins": PINS}
    records.update(static_records(st, rows, descriptors, beyond))
    records["mapped_variants"] = ["%#04x" % v for v in R.mapped_variants()]
    col = P.PCollector(st.img)
    options, option_count = option_runs(col, records["options"])
    records["emulation"] = {
        "dispatch_runs": dispatch_runs(col, rows),
        "helpers": helper_runs(col),
        "list_runner": list_runner_runs(col),
        "three_list_runner": three_list_runner_runs(col),
        "map_tree_runs": map_tree_runs(col, st, records["maps"]),
        "option_words": options,
        "option_runs": option_count,
        "p_runs": mapped_runs(col),
        "slot32_runs": slot32_runs(col, traversal_layout(st)),
        "controls": controls(col),
        "mutations": mutation_controls(st, rows),
        "option_mutations": option_mutations(st),
        "map_mutation": map_mutation(st),
        "option_map_mutation": option_map_mutation(st),
        "interpreted_steps": col.m.steps,
    }
    return records, R.oracle_lines()


def main():
    records, oracle = build()
    rec_text = json.dumps(records, indent=1, sort_keys=True) + "\n"
    oracle_text = "\n".join(oracle) + "\n"
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(rec_text)
        (HERE / "oracle.tsv").write_text(oracle_text)
    assert (HERE / "records.json").read_text() == rec_text, "records.json differs"
    assert (HERE / "oracle.tsv").read_text() == oracle_text, "oracle.tsv differs"
    emu = records["emulation"]
    print("PASS: node #115 SHA-256", SHA256)
    print("PASS: %d arms walked, %d fields, %d descriptors %s; %d functions, %d instructions" % (
        records["jump_table"]["entries_in_fde"], records["field_count"], len(records["descriptors"]),
        records["descriptors_by_kind"], len(records["functions"]), len(records["instructions"])))
    print("PASS: %d dispatch runs equal arms.tsv; %d helpers decoded by emulation" % (
        emu["dispatch_runs"], len(emu["helpers"])))
    print("PASS: two-list runner 0x41ae280: %d recording runs; %d option visitors (%d mapped) in %d runs" % (
        len(emu["list_runner"]), len(records["options"]),
        sum(o["kind"] != "unmapped" for o in records["options"].values()), emu["option_runs"]))
    print("PASS: three-list runner 0x41adc70: %d recording runs; %d map field descriptors (%d mapped); %d tree-arm runs" % (
        len(emu["three_list_runner"]), len(records["maps"]),
        sum(m["kind"] != "unmapped" for m in records["maps"].values()), len(emu["map_tree_runs"])))
    print("PASS: %d mapped variants; %d P runs and %d slot 32 runs equal the model" % (
        len(records["mapped_variants"]), emu["p_runs"], emu["slot32_runs"]))
    print("PASS: controls %d result codes, unmapped variant %s stops; %d mutations, %d option mutations, 2 map mutations" % (
        len(emu["controls"]["result_codes"]), emu["controls"]["unmapped_variant_stops"], len(emu["mutations"]),
        len(emu["option_mutations"])))
    print("PASS: %d oracle lines reproduced" % len(oracle))


if __name__ == "__main__":
    main()

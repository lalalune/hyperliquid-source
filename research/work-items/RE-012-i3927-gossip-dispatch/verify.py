"""RE-012 #3927. Static listener-to-handler operand checks against Linux node #115."""
from hashlib import sha256
from pathlib import Path
import json
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u
from unwind_compare_115 import require

ACCEPT = 0x2afae20
CONSTRUCTORS = (0x2ad5600, 0x2ad5280)
PARENTS = (0x2ad5980, 0x2ad6560)
CHILDREN = (0x2accee0, 0x2ad0db0)
# Scheduler, task loader, method table and task callback. Both arms carry the same payload.
ROUTES = (
    ((0x2b3f300, 0x2cd1070, 0x6449600, 0x2b1d9a0),
     (0x2b403a0, 0x2cd1970, 0x6449790, 0x2b26920)),
    ((0x2b3f120, 0x2cd0e80, 0x6449a60, 0x2b22010),
     (0x2b3fc30, 0x2cd2670, 0x64498d0, 0x2b24840)),
)
# Clocked writer, call offset, line serializer, literal.
EVENTS = {
    "closing gossip stream because no quorum yet": (0x2d4ebd0, 0x166, 0x25ec3d0, 0x6055cf),
    "rejecting gossip stream because ": (0x2d4d2c0, 0x177, 0x25f4d70, 0x4359f7),
    "closing gossip stream because peer is already connected": (0x2d4e9c0, 0x165, 0x25ed7f0, 0x60567b),
    "abci state request rate limited": (0x2d4e9c0, 0x165, 0x25ed7f0, 0x605853),
    "handle_stream_connection": (0x2d4d540, 0x165, 0x25f0250, 0x605663),
    "could not read tcp greeting": (0x2d4e2a0, 0x17e, 0x25f7350, 0x6055fa),
    "got tcp greeting": (0x2d4d0b0, 0x165, 0x25f6ee0, 0x454700),
    "closing gossip stream because failed to verify peer": (0x2d4cc20, 0x17e, 0x25f4750, 0x605615),
}
COPY = "qword [0x64df508]"


class Trace:
    def __init__(self, image, changes=None):
        self.image, self.changes = image, changes or {}
        self.dec = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.dec.detail = True
        self.code, self.frames, self.used = {}, {}, {}

    def frame(self, start):
        if start not in self.code:
            end = self.image.fdes[start]["end"]
            body = self.changes.get(start, self.image.body(start, end-start))
            ops = {op.address-start: op for op in self.dec.disasm(body, start)}
            require(len(body) == end-start == sum(i.size for i in ops.values()), "incomplete FDE")
            self.frames[hex(start)] = dict(end=hex(end), instructions=len(ops),
                                           sha256=sha256(body).hexdigest())
            self.code[start] = ops
        return self.code[start]

    def at(self, start, off, *expected):
        """Require consecutive instructions. Resolve RIP references and internal branches."""
        ops = self.frame(start)
        for want in expected:
            pc = start + off
            require(off in ops, f"{pc:#x} instruction boundary")
            op = ops[off]
            args = op.op_str
            if "rip" in args:
                args = args.split("[")[0] + f"[{pc+op.size+op.disp:#x}]"
            if op.mnemonic.startswith("j") and args.startswith("0x"):
                args = hex(int(args, 16)-start)
            actual = (op.mnemonic + " " + args.replace(" ptr ", " ").replace(" + ", "+")).strip()
            require(want == actual, f"{pc:#x} expected {want}, saw {actual}")
            self.used[pc] = (start, op.bytes.hex(), actual)
            off += op.size

    def slot(self, slot, expected):
        require(self.image.slots[slot] == hex(expected) and expected in self.image.fdes, "callee slot")

    def copy_path(self, start, first, last):
        """Follow one normal direct-edge route and recover copy arguments from actual LEAs."""
        ops = self.frame(start)
        parent, todo = {first: None}, [first]
        for off in todo:
            if off == last:
                break
            op = ops[off]
            successors = [] if op.mnemonic in ("jmp", "ret", "ud2") else [off+op.size]
            if op.mnemonic.startswith("j") and op.op_str.startswith("0x"):
                successors.append(int(op.op_str, 16)-start)
            for k in successors:
                if first <= k <= last and k in ops and k not in parent:
                    todo.append(k)
                    parent[k] = off
        require(last in parent, "copy path")
        chain, at = [], last
        while at is not None:
            chain.append(at)
            at = parent[at]
        regs, copies = {}, []
        for off in reversed(chain):
            op = ops[off]
            if op.mnemonic == "call":
                if (op.op_str == "r15" and regs.get("r15") == "copy") or (
                    "rip" in op.op_str and op.address+op.size+op.disp == 0x64df508
                ):
                    copies.append([hex(op.address), regs["rsi"], regs["rdi"], regs["rdx"]])
                    self.used[op.address] = (start, op.bytes.hex(), "call memcpy")
                for reg in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                    regs.pop(reg, None)
                continue
            value = None
            if op.mnemonic in ("lea", "mov") and op.operands[0].type == capstone.CS_OP_REG:
                src = op.operands[1]
                if op.mnemonic == "lea" and src.type == capstone.CS_OP_MEM and not src.mem.index:
                    base = op.reg_name(src.mem.base)
                    if base in ("rsp", "rbx"):
                        value = [base, src.mem.disp]
                elif src.type == capstone.CS_OP_IMM:
                    value = src.imm
                elif src.type == capstone.CS_OP_REG:
                    value = regs.get(op.reg_name(src.reg))
                elif "rip" in op.op_str and op.address+op.size+op.disp == 0x64df508:
                    value = "copy"
            for reg in op.regs_access()[1]:
                name = op.reg_name(reg)
                regs.pop({"edx": "rdx", "esi": "rsi", "edi": "rdi"}.get(name, name), None)
            if value is not None:
                name = op.reg_name(op.operands[0].reg)
                regs["rdx" if name == "edx" else name] = value
                self.used[op.address] = (start, op.bytes.hex(), op.mnemonic + " " + op.op_str)
        require([n for _, _, _, n in copies] == [0xf00]*4 + [0xf70]*2, "copy sizes")
        # The saved pointer to handler+0x98 and the four remote address bytes
        # are inside the same future, including when the timer adds a prefix.
        live = {("rbx", 0x2b8, 0x360)}
        for pc, (src, a), (dst, b), n in copies:
            require(a >= 0 and b >= 0 and (src != dst or abs(b-a) >= n), "copy overlap")
            origins = [(ctx, ip) for base, ctx, ip in live if base == src
                       and a <= ctx and ctx+8 <= a+n and a <= ip and ip+4 <= a+n]
            require(len(origins) == 1, "payload outside copy")
            ctx, ip = origins[0]
            # A memcpy does not consume its source. Both the third and
            # fourth calls read the second call's stack destination.
            live = {(base, x, y) for base, x, y in live if base != dst or
                    ((x+8 <= b or x >= b+n) and (y+4 <= b or y >= b+n))}
            live.add((dst, ctx-a+b, ip-a+b))
        require((dst, ctx-a+b, ip-a+b) == ("rbx", 0x2150, 0x21f8), "handler reloads")
        return copies


def listener(t, k):
    p = PARENTS[k]
    tag = ("0x10", "0x18")[k]
    # [rdi+8] is cloned twice. The same reference reaches listener+a8
    # (high lane at stack+120) and listener+d0 (direct store at stack+150).
    c = CONSTRUCTORS[k]
    reg, table = (("r14", 0x64478d8), ("rbx", 0x64478b8))[k]
    shift = 5*k
    t.at(c, 0x32, f"mov {reg}, qword [rdi+8]", f"lock inc qword [{reg}]")
    t.at(c, 0x6c, f"mov qword [rsp+0x48], {reg}")
    t.at(c, 0x8a, f"lock inc qword [{reg}]")
    t.at(c, 0x123-shift, f"mov qword [rsp+0x150], {reg}")
    t.at(c, 0x1c9+shift, "movups xmm0, xmmword [rsp+0x40]", "movups xmm1, xmmword [rsp+0x50]",
         "movaps xmmword [rsp+0x130], xmm1", "movaps xmmword [rsp+0x120], xmm0")
    t.at(c, 0x1fb+shift, "mov rbx, rax", "lea rsi, [rsp+0x80]", "mov edx, 0x340",
         "mov rdi, rax", f"call {COPY}")
    t.at(c, 0x228+shift, f"lea r8, [{table:#x}]", "mov rdi, r15",
         f"mov rsi, qword [rsp+{(0x30, 0x38)[k]:#x}]", "mov edx, 1", "mov rcx, rbx", "call 0x15d6730")
    t.slot(table+24, p)
    for load in (0x1f2, 0x213):
        t.at(p, load, "mov rax, qword [rbx+0xd0]")
    t.at(p, 0x302, "mov qword [rbx+0x190], rax")
    t.at(p, 0x553, "mov r9, qword [rbx+0x190]", "lock inc qword [r9]")
    t.at(p, 0x671, "mov qword [rsp+0xf0], r9")
    t.at(p, 0x78f, "lea rdi, [rsp+0x228]", "lea rsi, [rsp+0x48]", f"mov r12, {COPY}",
         "mov edx, 0xb0", "call r12", "lea rdi, [rsp+0x190]", "lea rsi, [rsp+0xf8]",
         "mov edx, 0x98", "call r12")
    t.at(p, 0x46d, "lea rdi, [rsp+0x370]", "mov rsi, r15", "mov rdx, qword [rsp+0x30]",
         "call 0x2afae20", "cmp dword [rsp+0x370], 2", "je 0x8b2")
    t.at(p, 0x8b2, "mov byte [rbx+0x33a], 3", "mov al, 1")
    t.at(p, 0x4ab, "movzx r14d, word [rsp+0x408]", "mov ebp, dword [rsp+0x40a]")
    t.at(p, 0x549, f"mov word [rsp+{tag}], r14w", "mov dword [rsp+8], ebp")
    t.at(p, 0x6da, f"cmp word [rsp+{tag}], 1", "jne 0x6fe", "lea rdi, [rsp+0x48]",
         f"call {hex((0x2ac7770, 0x2a94d30)[k])}", "lea rdi, [rsp+0xf8]", "call 0x2ab9750",
         "jmp 0x44b", "mov r13, qword [rbx+0xa8]")
    t.at(p, 0x710, "mov qword [rsp+0x20], r13", "lea r12, [r13+0x10]", "mov cl, 1",
         "xor eax, eax", "lock cmpxchg byte [r13+0x10], cl", "mov ebp, dword [rsp+8]", "jne 0x8cd",
         "add r13, 0x18", "lea rax, [0x605663]", "mov qword [rsp+0x370], rax",
         "mov qword [rsp+0x378], 0x18", "mov dword [rsp+0x380], ebp", "lea r15, [rsp+0x6388]",
         "lea rdx, [rsp+0x370]", "mov rdi, r15", "mov rsi, r13", "call 0x2d4d540",
         "xor ecx, ecx", "mov al, 1", "lock cmpxchg byte [r12], cl", "jne 0x8e0")
    t.at(p, 0x8d5, "call qword [0x64e01f8]", "jmp 0x72d")
    t.at(p, 0x8e5, "call qword [0x64e0f38]", "jmp 0x77e")
    t.at(p, 0x7c3, "mov r12, qword [rsp+0x20]")
    t.at(p, 0x7fe, "lea r13, [rsp+0x3390]", "lea rsi, [rsp+0x190]", "mov edx, 0x148",
         "mov rdi, r13", f"call {COPY}", "mov qword [rsp+0x34d8], r12",
         "mov qword [rsp+0x34e0], r14", "mov dword [rsp+0x34e8], ebp",
         f"mov word [rsp+0x34ec], {k}")
    t.at(p, 0x972, "lea rsi, [rsp+0x3390]", "lea rdi, [rsp+0x9390]", "mov edx, 0x2ff8",
         f"call {COPY}", "mov rdx, qword [r15]", "add r12, 0x10", "cmp r14d, 1", "jne 0x9af")
    for arm, (scheduler, loader, table, callback) in enumerate(ROUTES[k]):
        t.at(p, (0x99a, 0x9af)[arm], "lea rsi, [rsp+0x9390]", "mov rdi, r12", f"call {scheduler:#x}")
        t.at(scheduler, (0x28, 0x2f)[arm], f"call {loader:#x}")
        for start, end in [(scheduler, (0x28, 0x2f)[arm]), (loader, 0xb3)]:
            for off, op in t.frame(start).items():
                if off < end:
                    require(op.mnemonic != "call" and not {"rsi", "esi", "si", "sil"}.intersection(
                        op.reg_name(reg) for reg in op.regs_access()[1]), "changed payload argument")
        t.at(loader, 0x9f, "lea rdi, [rsp+0x3158]", f"mov r12, {COPY}", "mov edx, 0x2ff8", "call r12")
        t.at(loader, 0xce, f"lea rax, [{table:#x}]", "mov qword [rsp+0x90], rax")
        t.at(loader, 0x104, "lea rdi, [rsp+0xb4]", "lea rsi, [rsp+0x3154]", "mov edx, 0x2ffc", "call r12")
        t.at(loader, 0x158, "lea rsi, [rsp+0x80]", "mov edx, 0x3080", "mov rdi, rax", f"call {COPY}")
        t.slot(table, callback)
        t.at(callback, 0x68, "mov rbx, rdi")
        t.at(callback, 0x1db, "lea rdi, [rbx+0x38]", "mov qword [rsp+0x38], r13",
             "lea rsi, [rsp+0x18]", f"call {CHILDREN[k]:#x}")


def handler(t, k):
    h = CHILDREN[k]
    delta = (3, 0)[k]
    t.at(h, 0xa4+delta, "lea r15, [rbx+0x98]", "mov ebp, dword [rbx+0x158]")
    t.at(h, 0x171+delta, "mov qword [rbx+0x2b8], r15", "mov dword [rbx+0x360], ebp")
    copies = t.copy_path(h, 0x1bd+delta, 0x41a+delta)
    t.at(h, (0x49c, 0x62a)[k], "mov rax, qword [rbx+0x2150]", "mov qword [rbx+0x2158], rax",
         "lea r15, [rbx+0x21fc]", "mov eax, dword [rbx+0x21f8]", "mov dword [rbx+0x21fc], eax")
    t.at(h, (0x4e0, 0x66e)[k], f"mov byte [rbx+0x2205], {k}")
    t.at(h, (0x1633, 0x1783)[k], "movzx eax, byte [rbx+0x15c]")
    t.at(h, (0x56e, 0x6fc)[k], "mov qword [rbx+0x2248], 0x3e8")
    record = (0x2d0, 0x2a0)[k]
    t.at(h, (0x5a2, 0x732)[k], "call 0x2b79e30", f"movzx r15d, byte [rsp+{record:#x}]",
         "cmp r15b, 2", f"jne {hex((0x613, 0x753)[k])}")
    flag = ("r12b", "r14b")[k]
    t.at(h, (0x613, 0x753)[k], f"movzx {('r12d', 'r14d')[k]}, byte [rsp+{record+1:#x}]")
    t.at(h, (0x65c, 0x79b)[k], "test r15b, 1", f"je {hex((0x8d5, 0x904)[k])}",
         "mov rax, qword [rbx+0x2158]", "mov r14, qword [rax+0xa8]")
    t.at(h, (0x688, 0x7c7)[k], "mov r15d, dword [rbx+0x21fc]")
    t.at(h, (0x6f5, 0x828)[k], "call 0x1456ae0")
    t.at(h, (0x8d5, 0x904)[k], "mov eax, dword [rbx+0x21fc]", "mov dword [rbx+0x2200], eax",
         f"and {flag}, 1", f"mov byte [rbx+0x2206], {flag}")
    t.at(h, (0x912, 0x941)[k], "mov rax, qword [rbx+0x2158]", "mov r14, qword [rax+0xa8]")
    t.at(h, (0x93d, 0x967)[k], "mov eax, dword [rbx+0x2200]", "movzx ecx, byte [rbx+0x2206]")
    for pc, buf, label, length, ip in [
        ((0x728, 0x855)[k], record, 0x6055fa, 27, "r15d"),
        ((0x94a, 0x974)[k], record, 0x454700, 16, "eax"),
        ((0xc2f, 0xc7d)[k], (0x3258, 0x2320)[k], 0x605615, 51, "r14d"),
    ]:
        reg = "rdx" if ip == "eax" else "rax"
        t.at(h, pc, f"lea {reg}, [{label:#x}]", f"mov qword [rsp+{buf:#x}], {reg}",
             f"mov qword [rsp+{buf+8:#x}], {length:#x}", f"mov dword [rsp+{buf+16:#x}], {ip}")
    t.at(h, (0x750, 0x880)[k], f"lea rdx, [rsp+{record:#x}]", "mov rsi, r14", "call 0x2d4e2a0")
    t.at(h, (0x96c, 0x996)[k], f"mov byte [rsp+{record+20:#x}], cl")
    t.at(h, (0x97b, 0x9a5)[k], f"lea rdx, [rsp+{record:#x}]", "mov rsi, r14",
         "call 0x2d4d0b0", "xor ecx, ecx", "mov al, 1",
         "lock cmpxchg byte [r15], cl")
    t.at(h, (0x9a1, 0x9cb)[k], f"cmp byte [{('rax', 'rdi')[k]}+0x90], 4",
         f"je {hex((0xa95, 0xade)[k])}")
    if k:
        t.at(h, 0x9e3, "cmp byte [rbx+0x2206], 1", "jne 0xa01", "add rdi, 0xa0",
             "call qword [0x64e7348]", "test al, al", "je 0xf2d")
    t.at(h, (0x9e1, 0xa2b)[k], "call 0x2ae0920")
    t.at(h, (0xa62, 0xaab)[k], f"cmp {('r15b', 'bpl')[k]}, 0x44", f"jne {hex((0xb1f, 0xb67)[k])}")
    t.at(h, (0xa87, 0xad0)[k], "call qword [0x64e7318]")
    t.at(h, (0xb7f, 0xbc7)[k], "mov rax, qword [rbx+0x2158]", "mov rbp, qword [rax+0xa8]")
    t.at(h, (0xba0, 0xbe8)[k], "mov r14d, dword [rbx+0x2200]")
    t.at(h, (0xc01, 0xc49)[k], "call qword [0x64e6e88]")
    t.at(h, (0xc5a, 0xca8)[k], f"lea rdx, [rsp+{(0x3258, 0x2320)[k]:#x}]",
         "mov rsi, rbp", "call 0x2d4cc20")
    return copies


def rejections(t):
    """Registered handler. +0x78 on the saved context is handler+0x110."""
    h = CHILDREN[1]
    t.at(h, 0x9d8, "lea rax, [rdi+0x78]", "mov qword [rbx+0x2210], rax")
    t.at(h, 0xab5, "mov rdi, qword [rbx+0x2210]", "mov esi, dword [rbx+0x2200]",
         "movzx edx, byte [rbx+0x2206]", "mov rcx, qword [rbx+0x2158]",
         "call qword [0x64e7318]", "cmp al, 3", "jne 0xd19")
    t.at(h, 0xd19, "mov byte [rsp+0x88], al", "cmp al, 2", "lea r12, [rbx+0x2048]",
         "jne 0xdca", "mov rax, qword [rbx+0x2158]", "mov r14, qword [rax+0xa8]")
    t.at(h, 0xd55, "movzx eax, byte [rsp+0x88]", "shl eax, 3", "lea rcx, [0x606f30]",
         "mov rcx, qword [rax+rcx]", "lea rdx, [0x644b090]", "mov rax, qword [rax+rdx]",
         "mov edx, dword [rbx+0x2200]", "mov qword [rsp+0x2a0], rax",
         "mov qword [rsp+0x2a8], rcx", "mov dword [rsp+0x2b0], edx",
         "lea rdi, [rsp+0x2320]", "lea rdx, [rsp+0x2a0]", "mov rsi, r14", "call 0x2d4e9c0")
    strings = ("max peers reached", "not validator or sentry", "abci state request rate limited")
    lengths = struct.unpack_from("<3Q", t.image.data, t.image._offset(".rodata", 0x606f30))
    for i, (label, n) in enumerate(zip(strings, lengths)):
        at = t.image._offset(".rodata", int(t.image.slots[0x644b090+8*i], 16))
        require(t.image.data[at:at+n] == label.encode(), "reason table")
    t.slot(0x64e7320, 0x5aabaf0)
    t.at(h, 0xdca, "mov rax, qword [rbx+0x2158]", "mov rbp, qword [rax+0xa8]")
    t.at(h, 0xdf0, "lea rax, [rsp+0x88]", "mov qword [rsp+0x50], rax",
         "mov rax, qword [0x64e7320]", "mov qword [rsp+0x58], rax", "lea rsi, [0x4359f6]",
         "lea rdi, [rsp+0x2320]", "lea rdx, [rsp+0x50]", "call qword [0x64df6e8]")
    t.at(h, 0xe3b, "mov r15d, dword [rbx+0x2200]", "mov rdi, qword [rbx+0x2210]",
         "call qword [0x64e7328]", "add rbp, 0x18", "mov qword [rsp+0x2a0], r14",
         "mov qword [rsp+0x2a8], r13", "mov qword [rsp+0x2b0], r12", "mov dword [rsp+0x2b8], r15d",
         "mov qword [rsp+0x2c0], rax", "lea rdi, [rsp+0xc0]", "lea rdx, [rsp+0x2a0]",
         "mov rsi, rbp", "call 0x2d4d2c0")
    t.at(h, 0xf2d, "mov rax, qword [rbx+0x2158]", "mov r14, qword [rax+0xa8]")
    t.at(h, 0xf4f, "mov ebp, dword [rbx+0x2200]", "mov rdi, qword [rbx+0x2210]",
         "lea r12, [rbx+0x2048]", "call qword [0x64e7328]", "add r14, 0x18",
         "lea rcx, [0x6055cf]", "mov qword [rsp+0x2a0], rcx", "mov qword [rsp+0x2a8], 0x2b",
         "mov dword [rsp+0x2b0], ebp", "mov qword [rsp+0x2b8], rax", "lea rdi, [rsp+0x2320]",
         "lea rdx, [rsp+0x2a0]", "mov rsi, r14", "call 0x2d4ebd0")
    t.slot(0x64e7328, 0x4fac6a0)
    t.at(0x4fac6a0, 1, "mov rbx, qword [rdi]", "mov rax, qword [rbx+0x10]")
    t.at(0x4fac6a0, 0x3a, "mov rax, qword [rbx+0x30]", "mov rcx, 0xfffffffffffffff0",
         "lock xadd qword [rbx+0x10], rcx")
    t.at(0x5a628d0, 0x13, "mov rbx, rdi")
    t.at(0x5a628d0, 0x405, "mov rdi, rbx", "call 0x4fabf60", "cmp rax, qword [rsp+0x70]")
    t.at(0x4fabf60, 0x11, "mov r15, qword [rdi]")
    t.at(0x4fabf60, 0x4c, "mov rax, qword [r15+0x18]", "mov rcx, rax", "neg rcx", "jno 0x7b")
    t.at(0x4fabf60, 0x69, "mov r8, qword [r15+0x30]", "mov rdi, qword [r15+0x28]")
    t.at(0x4fabf60, 0x7b, "mov rsi, qword [r15+0x30]", "test rsi, rsi", "je 0xac")
    t.at(h, 0xb1, "lea r12, [rbx+0x168]")
    t.at(h, 0x163, "mov qword [rsp+0x48], r12")
    t.at(h, 0xade, "mov r14d, dword [rbx+0x2200]")
    t.at(h, 0xd0b, "mov r13d, r14d")
    t.at(h, 0x12b9, "mov dword [rbx+0x168], r13d")
    t.at(h, 0x12f7, "lea r15, [rbx+0x110]", "cmp byte [rbx+0x128], 4", "jne 0x131c")
    t.at(h, 0x131c, "lea rdi, [rsp+0x150]", "mov rsi, r15", "mov edx, r13d",
         "call qword [0x64e7338]", "cmp qword [rsp+0x150], 0", "je 0x1637")
    t.slot(0x64e7338, 0x4fac710)
    t.at(0x4fac710, 0xf, "mov r15, qword [rsi]")
    t.at(0x4fac710, 0x25, "lea rsi, [r15+0x18]", "lea rdi, [rsp+8]", "mov edx, ebp",
         "call 0x4dccf20", "lea rdi, [rsp+8]", "call 0x4da6c80", "mov rcx, qword [rax]",
         "cmp rcx, 2", "jae 0x5d", "inc rcx", "mov qword [rax], rcx")
    t.at(0x4fac710, 0x5d, "mov qword [r14], 0")
    t.at(h, 0x1637, "mov r14, qword [rbx+0x148]")
    t.at(h, 0x1656, "mov rax, qword [rsp+0x48]", "mov eax, dword [rax]", "lea rcx, [0x60567b]",
         "mov qword [rsp+0x2a0], rcx", "mov qword [rsp+0x2a8], 0x37",
         "mov dword [rsp+0x2b0], eax", "lea rdi, [rsp+0x50c8]", "lea rdx, [rsp+0x2a0]",
         "mov rsi, r14", "call 0x2d4e9c0")
    return strings


def report(image, changes=None):
    t = Trace(image, changes)
    for slot, callee in [(0x64e7348, 0x4fb98f0), (0x64e7318, 0x5a628d0),
                         (0x64e6e88, 0x564ad60), (0x64e7540, 0x4784d00)]:
        t.slot(slot, callee)
    for label, (writer, offset, line, addr) in EVENTS.items():
        at = image._offset(".rodata", addr)
        require(image.data[at:at+len(label)] == label.encode(), "event text")
        t.at(writer, offset, f"call {line:#x}")
        t.frame(line)
    t.at(ACCEPT, 0x1c, "mov qword [rsp+0x90], rdi")
    t.at(ACCEPT, 0x9a5, "mov edx, ebp", "call qword [0x64e7540]", "shr r15, 0x30")
    t.at(ACCEPT, 0x8eb, "mov word [rbx+0xa0], 0", "mov dword [rbx+0xa2], ebp",
         "mov word [rbx+0xa6], r15w")
    t.at(ACCEPT, 0x92a, "lea rsi, [rbx+8]", "mov edx, 0xb8", "mov rdi, qword [rsp+0x90]", f"call {COPY}")
    copies = {}
    for k in (0, 1):
        listener(t, k)
        copies[hex(CHILDREN[k])] = handler(t, k)
    reasons = rejections(t)
    details = dict(reasons=reasons, target=u.SHA256, decoder=capstone.__version__, frames=t.frames, copies=copies,
                   events=EVENTS, constructors=CONSTRUCTORS, routes=ROUTES)
    lines = ["address\tfunction\tbytes\tdecoded"]
    lines += [f"{pc:#x}\t{start:#x}\t{raw}\t{op}" for pc, (start, raw, op) in sorted(t.used.items())]
    return {"records.json": json.dumps(details, indent=2, sort_keys=True) + "\n", "sites.tsv": "\n".join(lines) + "\n"}


if __name__ == "__main__":
    results = report(u.load_target())
    for name, text in results.items():
        require(text == (HERE / name).read_text(), name)
    print("node115", u.SHA256, len(json.loads(results["records.json"])["frames"]), "complete FDEs")
    print(len(results["sites.tsv"].splitlines())-1, "sites, 4 task routes, 12 handler copies, 8 event types")

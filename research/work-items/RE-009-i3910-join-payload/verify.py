"""RE-009 #3910. Static witness checks for node #115 JoinError payload ownership."""
import bisect
import collections
import functools
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path("tools").resolve()))
import unwind_compare_115 as uc
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
file = Path(__file__).with_name("records.json")
elf = uc.load_target()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
seen = {}
sha = lambda data: hashlib.sha256(data).hexdigest()


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def data(section, a, n):
    s = elf.secs[section]
    k = a - s["address"]
    check(0 <= k <= s["size"] - n, f"{section} {a:#x}")
    return elf.data[s["offset"]+k:s["offset"]+k+n]


@functools.cache
def ins(a):
    raw = elf.body(a, elf.fdes[a]["end"]-a)
    seq = {i.address-a: i for i in cs.disasm(raw, a)}
    check(sum(i.size for i in seq.values()) == len(raw), "truncated FDE")
    return seq


def op(i):
    return (i.mnemonic+" "+i.op_str).strip()


def take(a, o, expect=None):
    i = ins(a)[o]
    if expect is not None:
        check(op(i) == expect, f"expected {expect} at {a+o:#x}, got {op(i)}")
    seen[hex(i.address)] = op(i)
    return i


def check_ops(a, pattern):
    for k, t in pattern.items():
        take(a, k, t)


def rip(i):
    check(any(p.type == X86_OP_MEM and p.mem.base == X86_REG_RIP for p in i.operands), "RIP operand")
    return i.address+i.size+i.disp


def rel(slot):
    return int(elf.slots[slot], 16)


def edge(a, off, dst):
    i = take(a, off)
    check(i.mnemonic in ("call", "jmp") and (i.operands[0].imm if i.operands[0].type == X86_OP_IMM
          else rel(rip(i))) == dst, f"call binding at {a+off:#x}")


def pad(a, offset, action=None):
    [(dest, kind)] = [(d, t) for lo, n, d, t in elf.frame(a)["sites"] if lo <= offset < lo+n]
    check(dest in ins(a) and (action is None or action == kind), "exception route")
    return dest


def route(a, start, end, fall=()):
    # One intraprocedural branch path, with calls returning normally.
    seq = ins(a)
    q, visited = collections.deque([(start, [])]), set()
    while q:
        p, path = q.popleft()
        if p in visited or p not in seq:
            continue
        visited.add(p)
        i = seq[p]
        path = path + [p]
        if p == end:
            return path
        if p not in fall and i.group(CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            q.append((i.operands[0].imm-a, path))
        if i.mnemonic not in ("ret", "jmp", "int3", "ud2"):
            q.append((p+i.size, path))
    raise ValueError(f"no route {a+start:#x} to {a+end:#x}")


def callers():
    # Check any E8/E9 displacement against the containing decoded FDE.
    s = elf.secs[".text"]
    base = s["address"]
    raw = data(".text", base, s["size"])
    starts = sorted(elf.fdes)
    out = []
    for m in re.finditer(rb"[\xe8\xe9]", raw):
        p = m.start()
        if p+5 > len(raw):
            continue
        target = base+p+5+struct.unpack_from("<i", raw, p+1)[0]
        if target in (0x29b0880, 0x2c7f720):
            root = starts[bisect.bisect_right(starts, base+p)-1]
            if base+p-root in ins(root):
                edge(root, base+p-root, target)
                out.append((root, base+p-root))
    return out


def imports():
    names = [n for n, _, _ in elf._symtab(".dynsym", ".dynstr")]
    for sec in (".rela.dyn", ".rela.plt"):
        s = elf.secs[sec]
        for a, info, _ in struct.iter_unpack("<QQq", data(sec, s["address"], s["size"])):
            if info >> 32:
                yield a, names[info >> 32]


symbols = dict(imports())


def cleanup(a, diagnostic, alternate):
    # Normal disposal, formatter failure, destructor failure and double panic.
    check_ops(a, {9: "mov r15, rsi", 0x1c: "mov qword ptr [rsp + 0x10], rsi",
                  0x3f: "mov rbx, qword ptr [r15 + 8]", 0x43: "test rbx, rbx",
                  0x46: f"je {a+0x83:#x}", 0x48: "mov r15, qword ptr [r15 + 0x10]",
                  0x4c: "mov rax, qword ptr [r15]", 0x4f: "test rax, rax",
                  0x52: f"je {a+0x59:#x}", 0x54: "mov rdi, rbx", 0x57: "call rax",
                  0x59: "mov rsi, qword ptr [r15 + 8]", 0x5d: "test rsi, rsi",
                  0x60: f"je {a+0x83:#x}", 0x62: "mov rax, qword ptr [r15 + 0x10]",
                  0x7a: "mov rdi, rbx", 0x83: "mov rax, r14", 0x8f: "ret",
                  0x93: "mov rsi, qword ptr [r15 + 8]", 0x97: "test rsi, rsi",
                  0x9a: f"je {a+0xd5:#x}", 0xb4: "mov rdi, rbx",
                  0xc8: "mov rdi, qword ptr [r15 + 8]", 0xcc: "mov rsi, qword ptr [r15 + 0x10]"})
    check(rel(rip(take(a, 0x21))) == 0x5ce1860, "JoinError Display")
    for p, d in ((0x37, diagnostic), (0x7d, 0x635de30), (0xb7, 0x635de30),
                 (0xc0, 0x63f0a50), (0xd0, alternate), (0xd8, 0x63f0a50), (0xdd, 0x1680cab)):
        edge(a, p, d)
    check([pad(a, p) for p in (0x37, 0x57, 0xd0)] == [0xc5, 0x90, 0xdd], "wrapper LSDA")
    check_ops(alternate, {5: "test rdi, rdi", 8: f"je {alternate+0x4c:#x}",
                          0x10: "mov rax, qword ptr [rsi]", 0x13: "test rax, rax",
                          0x16: f"je {alternate+0x1d:#x}", 0x1b: "call rax",
                          0x1d: "mov rsi, qword ptr [r14 + 8]", 0x24: f"je {alternate+0x4c:#x}",
                          0x55: "mov rsi, qword ptr [r14 + 8]", 0x5c: f"je {alternate+0x7f:#x}"})
    check(pad(alternate, 0x1b) == 0x52, "format-unwind payload LSDA")
    for p in (0x46, 0x79):
        edge(alternate, p, 0x635de30)
    edge(alternate, 0x82, 0x63f0a50)
    return dict(normal=hex(a+0x57), alternate=hex(alternate+0x1b),
                wrapper_lsda=elf.frame(a)["sites"], alternate_lsda=elf.frame(alternate)["sites"])


def span(a, start, end):
    return [hex(a+o) for o in route(a, start, end) if take(a, o)]


def panic_pair():
    # The formatting entry distinguishes an encoded odd length from an aligned pointer.
    check_ops(0x1680e60, {4: "lea rsi, [rsi*2 + 1]"})
    edge(0x1680e60, 12, 0x1680e80)
    check_ops(0x1680e80, {8: "mov qword ptr [rbp - 0x10], rdi", 12: "mov qword ptr [rbp - 8], rsi",
                          0x14: "mov qword ptr [rbp - 0x28], rax", 0x1c: "mov word ptr [rbp - 0x18], 1"})
    edge(0x1680e80, 0x26, 0x5c826c0)
    edge(0x5c826c0, 0x17, 0x5c78380)
    edge(0x5c78380, 4, 0x5c812d0)
    check_ops(0x5c812d0, {9: "mov rcx, qword ptr [rdi]", 12: "mov rax, qword ptr [rcx + 8]",
                          16: "test al, 1", 18: "jne 0x5c8131a", 0x4d: "shr rax, 1"})
    check_ops(0x5c9b316, {0x20: "mov qword ptr [rbp - 0x40], rsi", 0x69: "mov r12, qword ptr [rbp - 0x40]",
                         0x9b: "mov r12, qword ptr [rbp - 0x40]", 0xda: "test bl, bl",
                         0xdc: "je 0x5c9b4b7", 0xe2: "mov rdi, r15", 0xe5: "mov rsi, r12"})
    edge(0x5c9b316, 0xe8, 0x5c825b0)
    edge(0x5c825b0, 8, 0x5bb1950)
    raise_fn, take_fn = 0x5bb1950, 0x5bb19f0
    check_ops(raise_fn, {10: "call qword ptr [rsi + 0x20]", 13: "mov r14, rax", 16: "mov rbx, rdx",
                         19: "mov edi, 0x38", 0x23: "movabs rcx, 0x54535552005a4f4d",
                         0x49: "mov qword ptr [rax + 0x20], rcx", 0x4d: "mov qword ptr [rax + 0x28], r14",
                         0x51: "mov qword ptr [rax + 0x30], rbx"})
    check(symbols[rip(take(raise_fn, 0x62))] == "_Unwind_RaiseException", "raise")
    check_ops(take_fn, {7: "movabs rax, 0x54535552005a4f4d", 17: "cmp qword ptr [rdi], rax",
                        20: "jne 0x5bb1a33", 29: "cmp qword ptr [rdi + 0x20], rax",
                        33: "jne 0x5bb1a39", 35: "mov rbx, qword ptr [rdi + 0x28]",
                        39: "mov r14, qword ptr [rdi + 0x30]", 43: "mov esi, 0x38",
                        56: "mov rax, rbx", 59: "mov rdx, r14"})
    check(rip(take(raise_fn, 0x42)) == rip(take(take_fn, 22)) == 0x93fcd3, "exception marker")
    edge(take_fn, 0x32, 0x635de30)
    display = 0x5ce1860
    check_ops(display, {0x11: "mov r15, qword ptr [rdi + 8]", 0x18: "je 0x5ce18ae",
                        0x1a: "mov rax, qword ptr [r14 + 0x10]", 0x1e: "mov r12, qword ptr [rax + 0x18]",
                        0x28: "call r12", 0x41: "jne 0x5ce18d1", 0x77: "call r12", 0x99: "jne 0x5ce1942"})
    return dict(dispatch=span(0x5c812d0, 0, 18), transport=span(0x5c826c0, 8, 0x17),
                raise_pair=span(raise_fn, 10, 0x62), take_pair=span(take_fn, 7, 0x42))


def payload(owned):
    offset, size, source, box_site, compare = (0x37, 24, 0x5caa170, 0xa9, 0x30) if owned else (
        0x69, 16, 0x5ca6200, 0x25, 0x7f)
    wrapper = rip(take(0x5c812d0, offset))
    edge(0x5c812d0, offset+11, 0x5c9b316)
    check(rel(wrapper+32) == source, "boxing callback")
    alloc = 0x93 if owned else 0x13
    take(source, alloc-5, f"mov edi, {size:#x}")
    edge(source, alloc, 0x6355830)
    check(op(take(source, box_site)).startswith("lea rdx, "), "boxed table return")
    table = rip(take(source, box_site))
    free, actual, align = struct.unpack("<QQQ", data(".data.rel.ro", table, 24))
    check(free == 0 and (actual, align) == (size, 8), "allocation layout")
    drop = rel(table) if table in elf.slots else 0
    check(drop == (0x5c74660 if owned else 0), "nullable payload destructor")
    if drop:
        check_ops(drop, {0: "mov rsi, qword ptr [rdi]", 3: "test rsi, rsi",
                         6: "je 0x5c74674", 8: "mov rdi, qword ptr [rdi + 8]"})
        edge(drop, 14, 0x635de30)
    type_fn = rel(table+24)
    check_ops(type_fn, {0: "mov rax, rdi", 10: "movups xmmword ptr [rdi], xmm0", 13: "ret"})
    const = rip(take(type_fn, 3))
    check(const == rip(take(0x5ce1860, compare)), "JoinError TypeId comparator")
    return dict(panic_table=hex(wrapper), boxing=hex(source), descriptor=hex(table),
                drop=hex(drop) if drop else None, layout=[actual, align], type_probe=hex(type_fn),
                type_id=data(".rodata", const, 16).hex(), allocation=span(source, alloc-5, box_site))


def worker_witnesses():
    # Conditional branches only. No claim that the predicate occurs on actual input.
    out = []
    for a, branch, call, d, resume in [(0x2698000, 0xf0, 0x4e5, 0x1680c10, 0x5bb),
                                       (0x29c87b0, 0xbe, 0x60f, 0x1680ba0, 0x99e),
                                       (0x29c1ee0, 0xbe, 0x60f, 0x1680ba0, 0x99e),
                                       (0x1535fd0, None, 0x2c2, 0x5c84a40, 0x649),
                                       (0x5c84a40, 0x99e, 0x1398, 0x1680e60, 0x2587)]:
        edge(a, call, d)
        edge(a, resume, 0x63f0a50)
        pred = []
        if branch:
            br = take(a, branch)
            check(br.mnemonic in ("je", "jae"), "worker guard")
            pred = span(a, list(ins(a))[list(ins(a)).index(branch)-1], branch)
            pred += span(a, br.operands[0].imm-a, call)
        out.append(dict(worker=hex(a), guard=pred, call=hex(a+call), target=hex(d),
                        unwind=span(a, pad(a, call, 0), resume)))
    take(0x1680c10, 14, "mov esi, 0x2b")
    take(0x5c84a40, 0x1393, "mov esi, 0x21")
    edge(0x1680c10, 19, 0x1680e60)
    take(0x1680ba0, 0x25, "lea rsi, [rbp - 0x18]")
    edge(0x1680ba0, 0x29, 0x1680e80)
    return out


# Caller, spawn, join poll, pending branch, slow-drop branch, second test,
# JoinError conversion, handle field, poll result buffer, pending and error tags.
HIGH = 1 << 63
CALLS = [
    (0x2a0acc0, 0x315, 0x33a, 0x348, 0x38c, 0x39b, 0x3bb, 0xa8, 0x20, 2, 1),
    (0x2a191e0, 0x16e, 0x18f, 0x1a0, 0x216, 0x21f, 0x256, 0x98, 0x90, 4, 3),
    (0x2a225c0, 0x429, 0x451, 0x462, 0x5a0, 0x5af, 0x5e5, 0x690, 0x160, 39, 38),
    (0x2a2a0e0, 0x444, 0x474, 0x492, 0x604, 0x617, 0x65e, 0x690, 0x240, HIGH+4, HIGH+3),
    (0x2c7fa40, 0x126, 0x144, 0x14e, 0x18d, 0x196, 0x1b3, 0x88, 0x20, 1, 0),
]


def name(i, r):
    s = i.reg_name(r)
    for base in ("ax", "bx", "cx", "dx", "bp", "di", "si"):
        if s in (base, "r"+base, "e"+base, base+"l"):
            return "r"+base
    return s.rstrip("dwb") if s and s[1:2].isdigit() else s


def carry(a, steps, src, dst, count):
    # Track byte origins, never values. Includes overlapping unaligned dword moves.
    origins = {(src[0], src[1]+n): n for n in range(count)}
    for j in steps:
        i = take(a, j)
        def keys(o):
            if o.type == X86_OP_REG:
                return [(name(i, o.reg), n) for n in range(o.size)]
            if o.type == X86_OP_MEM and not o.mem.index:
                return [("@" + str(name(i, o.mem.base)), o.mem.disp+n) for n in range(o.size)]
            return []
        modified = {name(i, r) for r in i.regs_access()[1]}
        if i.mnemonic == "call":
            modified.update("rax rcx rdx rsi rdi r8 r9 r10 r11".split())
            modified.update(f"xmm{n}" for n in range(16))
        incoming = []
        if i.mnemonic in ("mov", "movzx", "movups", "movaps", "movdqu", "movdqa", "movq"):
            incoming = [origins.get(x) for x in keys(i.operands[1])]
        if i.mnemonic == "punpcklqdq":
            incoming = [origins.get(x) for o in i.operands for x in keys(o)[:8]]
        origins = {k: v for k, v in origins.items() if k[0] not in modified}
        # Capstone 5.0.7 can label a MOVUPS memory destination as read-only.
        if i.operands and (incoming or i.operands[0].access & 2):
            out = keys(i.operands[0])
            for k in out:
                origins.pop(k, None)
            origins.update((k, v) for k, v in zip(out, incoming) if v is not None)
    result = [origins.get((dst[0], dst[1]+j)) for j in range(count)]
    check(result == list(range(count)), f"payload changed at {a:#x} {result}")
    return [hex(a+j) for j in steps]


def factory(a):
    seq = list(ins(a).items())
    # Unique local table with seven relocated callback pointers.
    [(pos, off, i)] = [(k, off, i) for k, (off, i) in enumerate(seq) if i.mnemonic == "lea"
                       and "rip" in i.op_str and all(rip(i)+8*j in elf.slots for j in range(7))]
    reg = i.reg_name(i.operands[0].reg)
    q = rip(take(a, off))
    take(a, seq[pos+1][0], f"mov qword ptr [rsp + 0x90], {reg}")
    [copy] = [p for p, i in seq if i.mnemonic == "call" and "rip" in i.op_str and
              symbols.get(rip(i)) == "memcpy"]
    edge(a, next(p for p, i in seq if i.mnemonic == "call" and "rip" in i.op_str
                 and elf.slots.get(rip(i)) == "0x63577f0"), 0x63577f0)
    take(a, copy-16, "lea rsi, [rsp + 0x80]")
    take(a, copy-3, "mov rdi, r15")
    take(a, copy)
    ret = next(p for p, i in seq if op(i) == "mov rax, r15")
    check(off < copy < ret, "factory copy before return")
    take(a, ret)
    return q, [rel(q+8*k) for k in range(7)]


def parent(k):
    a, spawn, poll, branch, slow, test, call, field, buf, pending, error = CALLS[k]
    factory_fn, poll_fn = (take(a, p).operands[0].imm for p in (spawn, poll))
    take(a, spawn+5, f"mov qword ptr [rbx + {field:#x}], rax")
    between = [op(take(a, p)) for p in ins(a) if spawn+5 < p < poll]
    register = "r15" if k in (2, 3) else "r13"
    check(f"lea {register}, [rbx + {field:#x}]" in between and f"mov rsi, {register}" in between and
          f"lea rdi, [rsp + {buf:#x}]" in between, "poll arguments")
    wrapper = 0x2c7f720 if k == 4 else 0x29b0880
    edge(a, call, wrapper)
    take(a, call-(5 if buf == 32 else 8), f"lea rsi, [rsp + {buf:#x}]")
    pending_check = [op(take(a, p)) for p in ins(a) if poll < p <= branch]
    if k == 3:
        check_ops(a, {0x479: "movabs r13, 0x7ffffffffffffff1", 0x48b: "lea rax, [r13 + 0x13]",
                      0x48f: "cmp r14, rax", 0x613: "add r13, 0x12", test: "cmp r14, r13"})
        check((pending, error) == (0x7ffffffffffffff1+19, 0x7ffffffffffffff1+18), "tag bias")
    elif k == 4:
        check(pending_check[0] == "cmp byte ptr [rsp + 0x20], 0", "ready word")
        check_ops(a, {test: "test r14, r14", test+3: "je 0x2c7fbfb"})
    else:
        check(take(a, test).operands[1].imm == error and
              any(i.mnemonic == "cmp" and i.operands[1].imm == pending
                  for p, i in ins(a).items() if poll < p < branch), "ready tags")
    check(take(a, branch).mnemonic == ("je" if k == 4 else "jne"), "pending branch")
    start = ins(a)[branch].operands[0].imm-a
    fast = take(a, slow)
    check(fast.mnemonic == "je" and fast.operands[0].imm-a <= test, "fast release")
    paths = {}
    for which, fall in (("fast", ()), ("slow", (slow,))):
        path = route(a, start, call, fall)[:-1]
        check(any(op(ins(a)[o]) == "call qword ptr [rax + 0x20]" for o in path) ==
              (which == "slow"), "slow release dispatch")
        paths[which] = carry(a, path, ("@rsp", buf+8), ("@rsp", buf), 24)
    q, callbacks = factory(factory_fn)
    return dict(caller=hex(a), spawn=hex(factory_fn), table=hex(q), callbacks=list(map(hex, callbacks)),
                join_poll=hex(poll_fn), pending=hex(pending), error=hex(error), wrapper_call=hex(a+call),
                ready_paths=paths), callbacks, poll_fn


# Worker call and final catch, first output store, stage copy, slot 3 and cancellation.
WORK = [
    (0x257, 0x2698000, 0x67b, 0x4ac, 0x50, 0x4cd, 0x38, 0x40, 0x2b316b0),
    (0x218, 0x2698f40, 0x636, 0x3cb, 0x470, 0x469, 0x38, 0x3e8, 0x2b31de0),
    (0x242, 0x29c87b0, 0x98e, 0x632, 0x580, 0x73c, 0x40, 0x250, 0x2b31bc0),
    (0x242, 0x29c1ee0, 0x9e3, 0x687, 0x1d0, 0x787, 0x40, 0x250, 0x2b32450),
    (0x1e3, 0x1535fd0, 0x4ee, 0x2a9, 8, 0x319, 0x38, 0x28, 0x2b328a0),
]


def destination(a, p):
    opnd = take(a, p).operands[0]
    check(opnd.type == X86_OP_MEM, "output location")
    return opnd.mem.disp


def memcpy(a, p, n):
    check(symbols.get(rip(take(a, p))) == "memcpy" and
          any(op(take(a, j)) == f"mov edx, {n:#x}" for j in ins(a) if p-16 <= j < p), "copy size")


def catch(a, fault, caught, last, payload, base, fall=()):
    edge(a, caught, 0x5bb19f0)
    protected = route(a, pad(a, fault), caught, fall)
    carry(a, protected[:-1], ("rax", 0), ("rdi", 0), 8)
    after = route(a, caught, last)[1:]
    carry(a, after, ("rax", 0), ("@rsp", payload), 8)
    carry(a, after, ("rdx", 0), ("@rsp", payload+8), 8)
    carry(a, after, base, ("@rsp", payload-8), 8)
    return dict(fault=hex(a+fault), take=hex(a+caught), exception_path=[hex(a+x) for x in protected],
                writes=[hex(a+x) for x in after], payload=hex(payload))


def num(x):
    return str(x) if x < 10 else hex(x)


def publish(k, a):
    worker_call, worker, caught, stores, buf, end, stage, n, swap = WORK[k]
    edge(a, worker_call, worker)
    fields = 0x20 if k in (2, 3) else 0x18 if k < 2 else 0x10
    finish = [0x4bc, 0x3e8, 0x64a, 0x69f, 0x2b8][k]
    info = catch(a, worker_call, caught, finish, buf+fields, ("@rbx", 0x30), (0x935, 0x967))
    path = route(a, stores, end)
    check(any(op(take(a, j)) == f"mov dword ptr [rsp + {num(buf)}], 1" for j in path), "Finished state")
    if k == 0:
        edge(a, end, swap)
        take(a, 0x4c9, "lea rdi, [rbx + 0x20]")
        take(swap, 0x65, "lea rbp, [r15 + 0x18]")
        carry(swap, route(swap, 0xb5, 0xd4), ("@r14", 0), ("@rbp", 0), 64)
    elif k == 4:
        take(a, 0x2e9, "lea rbp, [rbx + 0x38]")
        carry(a, route(a, 0x302, end), ("@rsp", buf), ("@rbp", 0), 40)
    else:
        memcpy(a, end, n)
        reg = "r12" if k == 1 else "r13"
        take(a, end-3, f"mov rdi, {reg}")
        take(a, end-16, f"lea rsi, [rsp + {buf:#x}]")
        take(a, (0, 0x44d, 0x93f, 0x976)[k], f"lea {reg}, [rbx + {stage:#x}]")
    secondary = (0x4cd, 0x454, 0x727, 0x772, 0x2fd)[k]
    drop = (0x591, 0x591, 0x85d, 0x89d, 0x43f)[k]
    local = drop-0x34
    edge(a, local, 0x5bb19f0)
    inner = route(a, pad(a, secondary), local)
    carry(a, inner[:-1], ("rax", 0), ("rdi", 0), 8)
    local_path = route(a, local, drop)
    carry(a, local_path[1:-1], ("rax", 0), ("rdi", 0), 8)
    check_ops(a, {drop-11: "mov rax, qword ptr [rdx]", drop-8: "test rax, rax",
                  drop-5: f"je {a+drop+2:#x}", drop: "call rax"})
    check(local != caught, "worker and publication exceptions conflated")
    return dict(worker=hex(worker), stage=hex(stage), packet=hex(buf), copy=hex(a+end),
                bytes=n, data_field=hex(fields), catch_path=info,
                publication_failure=dict(fault=hex(a+secondary), local_drop=hex(a+drop),
                                         path=[hex(a+x) for x in inner[:-1]+local_path]))


def cancellation(k, a):
    # Shutdown selects the same state cell. If dropping the old future fails,
    # this catch supplies real RAX and RDX instead of the normal null RAX.
    _, _, _, _, _, _, stage, n, transition = WORK[k]
    if k:
        check_ops(a, {0x51: "lea rax, [rdi + 0x20]", 0x58: "mov rdi, rax"})
        edge(a, 0x5b, transition)
        a = transition
    else:
        take(a, 0x58, "lea r14, [rbx + 0x20]")
        edge(a, 0x6c, transition)
        edge(a, 0x9f, transition)
    zero, caught, fault, last, dest, final = (
        (0x71, 0x116, 0x6c, 0x8f, 0x20, 0x9f),
        (0xbe, 0x1ef, 0x76, 0xdc, 0x28, 0x133),
        (0xbe, 0x1eb, 0x76, 0xd8, 0x30, 0x12f),
        (0xbe, 0x1f5, 0x76, 0xe2, 0x30, 0x139),
        (0xc1, 0x1ff, 0x70, 0xd6, 0x10, 0x137))[k]
    take(a, zero, "xor eax, eax")
    check(op(take(a, last)).endswith(", 1"), "cancelled output")
    info = catch(a, fault, caught, last, dest, ("@r14", 16) if k else ("@rbx", 48))
    normal = route(a, zero, last)[1:]
    carry(a, normal, ("rax", 0), ("@rsp", dest), 8)
    check(hex(a+zero) not in info["writes"], "destructor panic overwrote payload")
    if k in (1, 2, 3):
        take(a, final-25, f"add r14, {stage-32:#x}")
        take(a, final-13, "lea rsi, [rsp + 0x10]")
        memcpy(a, final, n)
    elif k == 4:
        take(a, 0x114, "add r14, 0x18")
        carry(a, route(a, 0x120, final), ("@rsp", 0), ("@r14", 0), n)
    else:
        check_ops(a, {0x97: "lea rsi, [rsp + 8]", 0x9c: "mov rdi, r14"})
    return dict(normal_null=hex(a+zero), copy=hex(a+final), catch_path=info)


def read_output(k, a, poll):
    # The task callback sees a Pending destination, so follows the copy branch
    # without destructing an old result. A successful readiness check is required.
    stage, size = WORK[k][6:8]
    ready, branch, guard, fill, method, buf = (
        (0x11, 0x4b, 0x65, 0x72, 0x9a, 8),
        (0x1b, 0x43, 0x6a, 0xc6, 0x9d, 0x18),
        (0x1b, 0x45, 0x97, 0xf7, 0x9a, 16),
        (0x1b, 0x48, 0x7c, 0xd7, 0xa7, 16),
        (0x15, 0x44, 0x61, 0x66, 0x9a, 8))[k]
    saved = (7, 14, 14, 14, 11)[k]
    check_ops(a, {saved: "mov rbx, rsi", saved+3: "mov r14, rdi"})
    take(poll, 0x14 if k in (1, 3) else 0x11, "mov r12, rsi")
    edge(a, ready, 0x5cdb250)
    take(a, ready+6, "test al, al")
    check(take(a, ready+8).mnemonic == "je", "readiness branch")
    take(a, branch-8, f"mov dword ptr [r14 + {stage:#x}], 2")
    cmp = take(a, branch)
    check(cmp.mnemonic == "cmp" and cmp.operands[1].imm == 1 and
          take(a, branch+cmp.size).mnemonic == "jne", "finished gate")
    check(op(take(a, guard)).startswith("cmp"), "old result tag")
    decision = take(a, guard+ins(a)[guard].size)
    check(decision.mnemonic == "je" and ((decision.operands[0].imm == a+fill) if k != 4
          else decision.address+decision.size == a+fill), "skip old result")
    pending = CALLS[k][-2]
    if k != 3:
        check(pending == (1 if k == 4 else ins(a)[guard].operands[1].imm)
              and take(poll, 0x1c if k == 1 else 0x17).operands[1].imm == pending, "Pending tag")
    else:
        check_ops(a, {0x56: "movabs r15, 0x8000000000000003", 0x78: "lea rcx, [r15 + 1]"})
        take(poll, 0x1c, "movabs rax, 0x8000000000000004")
    check_ops(poll, {method-16: "mov rdi, qword ptr [r12]", method-9: "mov rax, qword ptr [rdi + 0x10]",
                     method-5: f"lea rsi, [rsp + {num(buf)}]", method: "call qword ptr [rax + 0x18]"})
    if k in (1, 3):
        n = (0x3e0 if k == 1 else 0xa0)
        take(a, 0x29, f"lea rsi, [r14 + {stage:#x}]")
        memcpy(a, 0x35 if k == 1 else 0x3a, size)
        take(a, 0x4d if k == 1 else 0x60, f"add r14, {stage+(8 if k == 1 else 16):#x}")
        memcpy(a, 0x61 if k == 1 else 0x6f, n)
        memcpy(a, 0xd6 if k == 1 else 0xe2, n)
        copy = 0xb8 if k == 1 else 0xcc
        take(a, 0x5e if k == 1 else 0x6c, "mov rsi, r14")
        take(a, 0xd3 if k == 1 else 0xdf, "mov rdi, rbx")
        take(poll, copy-15, f"lea rsi, [rsp + {buf:#x}]")
        slot = "0x10" if k == 1 else "8"
        take(poll, 0x17, f"mov qword ptr [rsp + {slot}], rdi")
        take(poll, copy-5, f"mov rdi, qword ptr [rsp + {slot}]")
        memcpy(poll, copy, n)
    else:
        take(poll, 0x14, "mov rbx, rdi")
        if k == 2:
            memcpy(a, 0x37, size)
        src, limit, out, stop = {0: (0x52, 0x61, 0x7f, 0xb3), 2: (0x6a, 0x90, 0x128, 0xd7),
                                 4: (0x4f, 0x5d, 0x7a, 0xb0)}[k]
        steps = route(a, src, limit) + route(a, fill, out)
        carry(a, steps, ("@r14", stage + (16 if k == 2 else 8) + (0 if k == 4 else 8)),
              ("@rbx", 8), 24)
        carry(poll, route(poll, method+3, stop), ("@rsp", buf+8), ("@rbx", 8), 24)
    return dict(try_read=hex(a), dispatch=hex(poll+method), finished=hex(a+branch), copy=hex(a+fill))


def collect():
    check(sha(elf.data) == SHA, "node digest")
    check(callers() == [(r[0], r[6]) for r in CALLS], "direct caller set")
    result = dict(target_sha256=SHA, sites=[cleanup(0x29b0880, 0x2a02770, 0x29e25b0),
                  cleanup(0x2c7f720, 0x2cd4190, 0x2c86ea0)], panic=panic_pair(), borrowed=payload(False),
                  owned=payload(True), worker_branches=worker_witnesses(), tasks=[])
    for k in range(5):
        row, callbacks, poll = parent(k)
        row.update(caught=publish(k, callbacks[0]), shutdown=cancellation(k, callbacks[6]),
                   delivery=read_output(k, callbacks[3], poll))
        result["tasks"].append(row)
    for site in result["sites"]:
        site.update(pc=site["normal"], classification="dynamic", mechanism="join_error_payload_drop",
                    conditional_drop=[result["owned"]["drop"]], exhaustive=False)
    result["instructions"] = dict(sorted(seen.items(), key=lambda x: int(x[0], 16)))
    return result


def controls():
    # Alter only one decoded instruction or one interpreted table entry in memory.
    def reject(title, test):
        try:
            test()
        except ValueError as exc:
            print("REJECT", title, str(exc)[:90])
            return
        raise ValueError("accepted " + title)

    def mutate(a, off, index, label, test):
        original = ins(a)[off]
        altered = bytearray(original.bytes)
        altered[index] ^= 1
        [new] = cs.disasm(altered, a+off)
        try:
            ins(a)[off] = new
            reject(label, test)
        finally:
            ins(a)[off] = original

    first = lambda: cleanup(0x29b0880, 0x2a02770, 0x29e25b0)
    second = lambda: cleanup(0x2c7f720, 0x2cd4190, 0x2c86ea0)
    mutate(0x29b0880, 0x46, 0, "inverted cancellation branch", first)
    mutate(0x2c7f720, 0x52, 0, "inverted null destructor branch", second)
    mutate(0x29b0880, 0x60, 0, "inverted size branch", first)
    mutate(0x2c7f720, 0xcc, -1, "wrong unwind metadata", second)
    mutate(0x5bb19f0, 39, -1, "shifted exception metadata", panic_pair)
    mutate(0x2b31de0, 0xd7, -1, "damaged cancel catch store", lambda: cancellation(1, 0x2b2ea10))
    mutate(0x2b1d460, 0x2b3, -1, "damaged task catch store", lambda: publish(4, 0x2b1d460))
    mutate(0x2a2a0e0, 0x63c, -1, "shifted split-pointer reload", lambda: parent(3))
    mutate(0x2a0acc0, 0x398, -1, "lost slow-path register restore", lambda: parent(0))
    mutate(0x2e4adb0, 0x9a, -1, "wrong task method", lambda: read_output(4, 0x2b15630, 0x2e4adb0))
    try:
        elf.slots[0x64c3e20] = "0x5c74660"
        reject("borrowed descriptor assigned owned destructor", lambda: payload(False))
    finally:
        del elf.slots[0x64c3e20]
    probe = elf.slots[0x64c4138]
    try:
        elf.slots[0x64c4138] = elf.slots[0x64c3e38]
        reject("swapped owned type probe", lambda: payload(True))
    finally:
        elf.slots[0x64c4138] = probe


def main():
    record = collect()
    print("Linux x86-64 node #115", SHA)
    for row in record["tasks"]:
        path = row["caught"]
        print("task", row["caller"], row["table"], path["worker"], path["catch_path"]["take"],
              row["shutdown"]["normal_null"], row["shutdown"]["catch_path"]["take"],
              path["publication_failure"]["local_drop"], row["wrapper_call"])
    print("sites", [s["normal"] for s in record["sites"]], "distinct instruction PCs", len(seen))
    for k in ("borrowed", "owned"):
        print(k, record[k]["descriptor"], "drop", record[k]["drop"], "layout", record[k]["layout"])
    controls()
    raw = (json.dumps(record, indent=2) + "\n").encode()
    if sys.argv[1:] == ["--write"]:
        file.write_bytes(raw)
    check(file.read_bytes() == raw, "records differ")
    print("PASS", sha(raw), file.name)


if __name__ == "__main__":
    main()

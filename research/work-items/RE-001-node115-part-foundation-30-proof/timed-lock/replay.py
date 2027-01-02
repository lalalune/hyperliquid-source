"""Static FDE and operand replay, including the initial clock relocation."""
import itertools
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
shard = runpy.run_path(str(HERE.parent / "shard-visit/replay.py"))
arena = shard["arena"]
from verify import TARGET, MASK, ELFFile, cs, dest, show, imported, read


def load():
    parent = shard["load"]()
    if not (dest(parent[0x63b94b3]) == 0x63bf680):
        raise AssertionError()
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        for pc, name in [(0x63f0b60, "pthread_mutex_lock"), (0x63f0b10, "clock_gettime"),
                         (0x63f0d70, "__stack_chk_fail")]:
            if not (imported(elf, pc) == name):
                raise AssertionError()
        rel = elf.get_section_by_name(".rela.dyn")
        slot = 0x64df1e8
        r, = [x for x in rel.iter_relocations() if x["r_offset"] == slot]
        if not ((r["r_info"], r["r_addend"]) == (8, 0x63bfa70)):
            raise AssertionError()
        print("RELATIVE", hex(slot), hex(r["r_addend"]))
        if not (read(elf, ".rodata", 0xb9e838, 8) == bytes(8)):
            raise AssertionError()
        code = {}
        for record in [(0x390c8c, 0x63bf680, 366), (0x390dd0, 0x63bfa70, 110),
                       (0x390e84, 0x63bfbf0, 11), (0x390e98, 0x63bfc00, 25),
                       (0x390eac, 0x63bfc20, 11), (0x390ed4, 0x63bfc40, 11),
                       (0x390f50, 0x63bfcf0, 92)]:
            code.update(arena["pair"].body(elf, *record))
        for i in code.values():
            show(i)
        return code


def trace(code, status, queued, count, peak, sec, nano, extra):
    # Logical mutex base zero. Force the single-CPU edge into the timed region.
    m = {0: count, 8: peak, 16: count, 24: count, 32: peak, 36: queued, 104: 7,
         0x6511730: 1, 0x64df1e8: 0x63bfa70, 0xb9e838: 0}
    r = dict(rsp=0x800000, rdi=0, rbx=0, rbp=0, r12=0, r13=0, r14=0)
    samples = iter([(1, 9), (sec, nano)])
    log = []
    pc = 0x63bf680
    aliases = dict(eax="rax", al="rax", ebx="rbx", edx="rdx", dl="rdx", edi="rdi")

    def key(a):
        name = i.reg_name(a.reg)
        return aliases.get(name, name)

    def addr(a):
        if not (not a.mem.index):
            raise AssertionError()
        return r[i.reg_name(a.mem.base)] + a.mem.disp

    def get(a):
        if a.type == cs.CS_OP_IMM:
            return a.imm
        if a.type == cs.CS_OP_REG:
            return r[key(a)] & ((1 << (8*a.size))-1)
        if a.mem.segment:
            if not (i.reg_name(a.mem.segment) == "fs" and a.mem.disp == 40):
                raise AssertionError()
            return 123
        return m[addr(a)]

    def put(a, x):
        x &= (1 << (8*a.size))-1
        if a.type == cs.CS_OP_REG:
            r[key(a)] = x
        else:
            m[addr(a)] = x
        return x

    def push(x):
        r["rsp"] -= 8
        m[r["rsp"]] = x

    def pop():
        r["rsp"] += 8
        return m[r["rsp"]-8]

    for _ in range(300):
        i = code[pc]
        pc += i.size
        r["rip"] = pc
        op, args = i.mnemonic, i.operands
        if op == "endbr64":
            continue
        a = args[0] if args else None
        if op == "push":
            push(get(a))
        elif op == "pop":
            put(a, pop())
        elif op == "lea":
            put(a, addr(args[1]))
        elif op in ("mov", "cmove", "cmovne"):
            if op == "mov" or z == (op == "cmove"):
                put(a, get(args[1]))
        elif op == "xor":
            if not (key(a) == key(args[1])):
                raise AssertionError()
            put(a, 0)
        elif op == "imul":
            put(a, get(args[1])*get(args[2]))
        elif op in ("lock xadd", "lock sub", "add", "sub", "sbb"):
            x, y = map(get, args)
            if op == "lock xadd":
                put(args[1], x)
            z = put(a, x+y if op.endswith("add") else x-y-int(op == "sbb" and cf)) == 0
        elif op in ("test", "cmp"):
            x, y = map(get, args)
            z = x == y if op == "cmp" else (x & y) == 0
            cf = x < y
            sign = bool((x & y) >> (8*a.size-1))
        elif op == "setb":
            put(a, int(cf))
        elif op in ("je", "jne", "js", "jns", "jb", "jae", "jmp"):
            if dict(je=z, jne=not z, js=sign, jns=not sign, jb=cf, jae=not cf, jmp=True)[op]:
                pc = dest(i)
        elif op == "call":
            target = get(a)
            if target in code:
                push(pc)
                pc = target
                continue
            event = {0x63f0b10: "Clock", 0x63f17b0: "Retry", 0x63f0b60: "Block"}[target]
            log.append(f"{event}({m[36]},{m[104]})")
            if not (r["rdi"] == (6 if event == "Clock" else 64)):
                raise AssertionError()
            if event == "Clock":
                m[r["rsi"]], m[r["rsi"]+8] = next(samples)
            if event == "Block":
                m[36] = (m[36]+extra) & 0xffffffff
            r["rax"] = status if event == "Retry" else 0
        elif op == "ret":
            if r["rsp"] == 0x800000:
                return " ".join(log+[str(m[k]) for k in (0, 8, 16, 24, 32, 36, 104)])
            pc = pop()
        else:
            raise ValueError(i.address, op)
    raise AssertionError("unexpected cycle")


if __name__ == "__main__":
    inputs = [(s, q, n, p, a, b, e) for s, q, n, p, (a, b), e in itertools.product(
        [0, 16, 1 << 32], [0, 3, 0xffffffff], [0, MASK], [0, 5, 0xffffffff],
        [(0, 99), (1, 9), (1, 14), (2, 0), (18446744074, 0), (1 << 54, 20)], [0, 2])]
    arena["compare"](load(), inputs, trace, [(0x63bf757, "75"), (0x63bf7b9, "79"),
        (0x63bf7c0, "0f82"), (0x63bfabb, "480f45"), (0x63bf74d, "83c302")], HERE/"probe.rs")

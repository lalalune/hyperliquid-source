"""Static projection for the arena visit. Calls with unknown bodies are events."""
from pathlib import Path
import itertools
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "interval-pair"))
import replay as pair
from verify import MD, MASK, TARGET, ELFFile, cs, dest, show, imported


def load():
    caller, _ = pair.load()
    for pc in (0x636829d, 0x63689ee):
        show(caller[pc])
        if not (dest(caller[pc]) == 0x6361170):
            raise AssertionError()
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        if not (imported(elf, 0x63f17b0) == "pthread_mutex_trylock"):
            raise AssertionError()
        if not (imported(elf, 0x63f0b70) == "pthread_mutex_unlock"):
            raise AssertionError()
        code = {}
        for record in [(0x387094, 0x6361170, 310), (0x38efb0, 0x63b0510, 12),
                       (0x391a1c, 0x63c1c40, 30)]:
            code.update(pair.body(elf, *record))
        for i in code.values():
            show(i)
        return code


def project(code, pc, mem, event):
    # Single synthetic arena at base zero, separate stack, System V arguments.
    regs = dict(rdi=42, rsi=0, rsp=0x800000)
    stack = []
    names = {"eax": "rax", "esi": "rsi", "edx": "rdx", "r9d": "r9", "al": "rax"}

    def key(op):
        n = i.reg_name(op.reg)
        return names.get(n, n)

    def addr(op):
        m = op.mem
        if not (not m.index):
            raise AssertionError()
        return regs[i.reg_name(m.base)] + m.disp

    def get(op):
        if op.type == cs.CS_OP_IMM:
            return op.imm
        if op.type == cs.CS_OP_REG:
            return regs[key(op)] & ((1 << (8*op.size))-1)
        return mem[addr(op)]

    def put(op, word):
        word &= (1 << (8*op.size))-1
        if op.type == cs.CS_OP_REG:
            regs[key(op)] = word
        else:
            mem[addr(op)] = word
        return word

    for _ in range(140):
        i = code[pc]
        pc += i.size
        regs["rip"] = pc
        op, args = i.mnemonic, i.operands
        if op == "endbr64":
            continue
        if op == "push":
            regs["rsp"] -= 8
            mem[regs["rsp"]] = get(args[0]) if args[0].type == cs.CS_OP_IMM else -1
        elif op == "pop":
            regs["rsp"] += 8  # restored register dead
        elif op in ("mov", "movzx", "lea", "cmove"):
            if op != "cmove" or zero:
                put(args[0], addr(args[1]) if op == "lea" else get(args[1]))
        elif op in ("add", "sub", "xor"):
            if op == "xor":
                if not (key(args[0]) == key(args[1])):
                    raise AssertionError()
                result = 0
            else:
                result = get(args[0]) + (1 if op == "add" else -1)*get(args[1])
            zero = put(args[0], result) == 0
        elif op in ("cmp", "test"):
            a, b = map(get, args)
            zero = a == b if op == "cmp" else (a & b) == 0
            if op == "test":
                positive = 0 < (a & b) < 1 << (args[0].size*8-1)
        elif op in ("jne", "je", "jg", "jle"):
            if (op == "jne" and not zero or op == "je" and zero or
                    op == "jg" and positive or op == "jle" and not positive):
                pc = dest(i)
        elif op == "ret":
            if not stack:
                return
            pc = stack.pop()
        elif op in ("call", "jmp"):
            target = dest(i)
            if target in code:
                if op == "call":
                    stack.append(pc)  # leaf getters do not access stack
                pc = target
            else:
                regs["rax"] = event(target, regs, mem)
                if op == "jmp":
                    if not (regs["rsp"] == 0x800000):
                        raise AssertionError()
                    return
        else:
            raise ValueError(i.address, op)
    raise AssertionError("unexpected cycle")


def trace(code, status, last, count, a, b, millis):
    mem = {0x10ef0: count, 0x10ef8: last, 0x10f00: count, 0x10f30: 7,
           0x11cc0: 500, 0x6711ab8: 9, 0x9bf0: a, 0xc1a8: b, 0x11638: millis}
    log = []

    def state():
        return ",".join(str(mem[k]) for k in (0x10ef0, 0x10ef8, 0x10f00, 0x10f30))

    def event(target, r, m):
        label, expected = {
            0x63f17b0: ("", [0x10f08]),
            0x63c19a0: ("Purge", [42, 0x29b0, 0x10ec8, 500, 0x29e8, 0]),
            0x63f0b70: ("Unlock", [0x10f08]),
            0x635fb50: ("Decay", [42, 0, 0x115c0, 524, 0x75d8, 1]),
            0x63c0430: ("Shard", [42, 0x2998]),
        }[target]
        if not ([r[n] for n in "rdi rsi rdx rcx r8 r9".split()[:len(expected)]] == expected):
            raise AssertionError()
        if label == "Decay":
            if not (m[r["rsp"]] == 0):
                raise AssertionError()
        if label:
            log.append(f"{label}({state()})")
        return status

    class Arena(dict):
        def __getitem__(self, k):
            if k in (0x9bf0, 0xc1a8, 0x11638):
                label = "DecayMillis" if k == 0x11638 else f"Pages({k})"
                log.append(f"{label}({state()})")
            return super().__getitem__(k)

    mem = Arena(mem)
    project(code, 0x6361170, mem, event)
    return " ".join(log+[state()])


def compare(code, inputs, run, mutations, path):
    cases = {}
    for row in inputs:
        result = run(code, *row)
        cases[" ".join(map(str, row))] = result
    for pc, opcode in mutations:
        i = code[pc]
        changed = next(MD.disasm(bytes.fromhex(opcode)+i.bytes[len(bytes.fromhex(opcode)):], pc))
        if not (changed.size == i.size):
            raise AssertionError()
        altered = {**code, pc: changed}
        witness = next(row for row in inputs if run(altered, *row) != run(code, *row))
        print("rejected", hex(pc), changed.bytes.hex(), witness)
    for key in dict.fromkeys(cases.values()):
        print(next(row for row in cases if cases[row] == key), "=>", key)
    pair.probe(path, cases)


if __name__ == "__main__":
    inputs = list(itertools.product([0, 16, 0xffffffff], [42, 0], [0, MASK],
                                    [0, 1, MASK], [0, 1, MASK], [0, 1, MASK, 1 << 63]))
    compare(load(), inputs, trace, [(0x63611ae, "0f84"), (0x63611c3, "75"),
                                    (0x636122b, "75"), (0x63612a2, "7e")], HERE/"probe.rs")

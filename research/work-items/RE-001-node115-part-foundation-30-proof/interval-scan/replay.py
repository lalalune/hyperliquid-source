"""Project the four #115 scan paths from decoded operands and control flow."""
from pathlib import Path
import itertools
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "interval-pair"))
import replay as pair
from verify import MD, TARGET, ELFFile, MASK, cs, show, dest, reachable

RANGES = [(0x6367fb9, 0x636803b), (0x6368270, 0x63682d6),
          (0x63685fe, 0x6368683), (0x63689b0, 0x6368a2e)]
TABLE = 0x65096c0
DEPTH = 0x65096b0
STEP = 0x6711aa8


def lift(code, site, flag, slots, stride):
    frame, state, context = 0x10000, 0x20000, 0x30000
    pc = RANGES[site*2][0]
    regs = {"rbp": frame, "r15": state}
    mem = {frame-0x198: state+0xac, state+0xac: flag, frame-0x188: context,
           frame-0x190: 0, STEP: stride, DEPTH: len(slots)*stride}
    ptrs = {}
    trace = []

    def reg(n):
        return {"eax": "rax", "edi": "rdi", "esi": "rsi", "ecx": "rcx",
                "al": "rax", "r10b": "r10"}.get(n, n.removesuffix("d"))

    def value(op, address=False):
        if op.type == cs.CS_OP_IMM:
            return op.imm & MASK
        if op.type == cs.CS_OP_REG:
            return regs[reg(i.reg_name(op.reg))] & ((1 << (8*op.size))-1)
        m = op.mem
        addr = m.disp + (regs[reg(i.reg_name(m.base))] if m.base else 0)
        if m.index:
            addr += regs[reg(i.reg_name(m.index))]*m.scale
        if address:
            return addr
        if addr >= TABLE and addr != STEP:
            n, rem = divmod(addr-TABLE, 8*stride)
            if not (rem == 0 and op.size == 8):
                raise AssertionError()
            trace.append(f"L{n}")
            if slots[n] is None:
                return 0
            ptr = (10+n)*65536
            ptrs[ptr] = n
            return ptr
        return mem[addr]

    for _ in range(150):
        if pc in (0x63681f0, 0x636893c):
            return f"{MASK}:"  # separately checked untimed blocks
        if pc == RANGES[site*2][1]:
            return f"{regs['rbx' if site else 'r15']}:{''.join(trace)}"
        i = code[pc]
        pc += i.size
        regs["rip"] = pc
        op, args = i.mnemonic, i.operands
        if op.endswith("nop") or op == "xchg":
            continue
        if op in ("mov", "movzx", "lea", "add", "cmova"):
            if op == "cmova" and not left > right:
                continue
            result = value(args[1], op == "lea")
            if op == "add":
                result = (value(args[0])+result) & ((1 << (args[0].size*8))-1)
            if args[0].type == cs.CS_OP_MEM:
                mem[value(args[0], True)] = result
            else:
                regs[reg(i.reg_name(args[0].reg))] = result
        elif op in ("test", "cmp"):
            left, right = map(value, args)
            if op == "test":
                left, right = left & right, 0
        elif op.startswith("j"):
            if {"jmp": True, "je": left == right, "jne": left != right,
                "jae": left >= right, "jb": left < right, "jbe": left <= right,
                "ja": left > right}[op]:
                pc = dest(i)
        elif op == "call":
            fn = dest(i)
            if fn == 0x634eba0:
                regs["rax"] = mem[DEPTH]
                continue
            if not (fn in (0x6361170, 0x63c0450) and regs["rdi"] == context):
                raise AssertionError()
            query = fn == 0x63c0450
            n = ptrs[regs["rsi"] - (0x2998 if query else 0)]
            trace.append(("Q" if query else "V")+str(n))
            regs["rax"] = slots[n] if query else 0
        else:
            raise ValueError(i.op_str, op)
    raise AssertionError(hex(pc))


caller, _ = pair.load()
with TARGET.open("rb") as stream:
    elf = ELFFile(stream)
    depth = pair.body(elf, 0x38653c, 0x634eba0, 11)
    pair.body(elf, 0x387094, 0x6361170, 310)
    for i in depth.values():
        show(i)
    if not (depth[0x634eba4].address + 6 + depth[0x634eba4].disp == DEPTH):
        raise AssertionError()
seen = reachable(caller)
for a, b in RANGES + [(0x63681f0, 0x6368269), (0x636893c, 0x63689ab)]:
    if not (a in seen):
        raise AssertionError()
    for pc, i in caller.items():
        if a <= pc < b:
            show(i)
if not (dest(caller[0x6368264]) == dest(caller[0x63689a6]) == 0x63f17e0):
    raise AssertionError()
cases = {}
for size in range(4):
    for slots in itertools.product([None, 0, 1, 99999999, 100000000, 100000001, 1 << 63, MASK],
                                   repeat=size):
        for flag in [0, 1, 128]:
            key = " ".join(map(str, [flag]+["-" if x is None else x for x in slots]))
            results = {lift(caller, site, flag, slots, stride)
                       for site in [0, 1] for stride in [1, 3]}
            if not (len(results) == 1):
                raise AssertionError((key, results))
            cases[key] = results.pop()
pair.probe(HERE / "probe.rs", cases)
for key in ["0 100000000 - 1", "128 100000000 - 1", "0 - 0 1"]:
    print(key, cases[key])
for site, pc, flag in [(0, 0x6367fdb, 0), (1, 0x6368627, 0),
                       (0, 0x6368013, 1), (0, 0x63682a9, 0),
                       (1, 0x636865b, 1), (1, 0x63689fa, 0)]:
    raw = bytearray(caller[pc].bytes)
    raw[int(raw[0] == 15)] ^= 1
    changed = next(MD.disasm(bytes(raw), pc))
    altered = caller.copy()
    altered[pc] = changed
    if not (lift(altered, site, flag, [100000000, 1], 1) != cases[f"{flag} 100000000 1"]):
        raise AssertionError()
    print("rejected", hex(pc), changed.mnemonic)

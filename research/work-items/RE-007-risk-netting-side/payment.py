"""RE-007 #3916. Compare control-flow paths of the two full transition bodies."""
from collections import Counter
from contextlib import redirect_stdout
from io import StringIO

import events
import price
from events import MOVE, P, decode, elf, need

# One symbolic input per live quantity. The post-DIV remainder is dead.
# No initial stack facts. A report kills the volatile registers and flags.
START = (0x484, 0x471)
RETURN = (0x68f, 0x943)
LOW = {"al": "rax", "dl": "rdx", "bpl": "rbp"}
SAVED = {"rbp", "rbx", "r12", "r13", "r14", "r15", "rsp"}


def expr(op, a, b):
    if op == "add" and repr(a) > repr(b):
        a, b = b, a
    return (op, a, b)


def paths(ops, side, residual=False, fold=None, arm="payment"):
    need(arm in ("payment", "plain", "close"), "arm")
    closing = arm == "close"
    plain = arm == "plain"
    sites, calls = {}, {}
    pairs = events.EDGES[MOVE]
    edges = pairs[-11:-9] if residual else pairs[-9:]
    if fold is not None:
        edges = pairs[-3:]
    if closing:
        edges = [pairs[1], *pairs[4:11]]
    if plain:
        edges = [pairs[0], *pairs[2:4]]
    for pair in edges:
        branch = {0x1b1: "jne", 0x1d4: "jno", 0x27d: "jno"}.get(pair[0], "jo")
        load, call = events.edge(ops, pair[side], branch)
        sites[load.address] = calls[call.address] = pair[2]
    saved_price = ("r15", "r12")[side]
    initial = dict(rdi="out", rsi="row", rsp="stack", rax="fee", rbx="size",
                   rcx="delta", r8="cash", r9="floor", r14="exposure")
    initial[saved_price] = "price"
    start, stops = START[side], {RETURN[side]}
    if residual:
        start = (0x3d9, 0x3cd)[side]
        stops = ({0x3f5, 0x947}, {0x3ef, 0x8b9})[side]
        initial = dict(rdi="out", rsi="row", rsp="stack", rbx="size", rcx="delta",
                       r8="cash", r9="floor", rdx="price", r11="closed")
    if fold is not None:
        # At the direct floor exits the object has a zero/nonzero
        # sentinel in R15. The target has the equality bit in BPL.
        initial = dict(rdi="out", rsi="row", rsp="stack", r8="cash", r9="floor")
        if side:
            initial["rbp"] = ("low", fold)
            start = 0x8eb if fold else 0x4e6
        else:
            initial["r15"] = int(not fold)
            start = 0x4f2
    if closing:
        start, stops = 0xba, {(0x3d9, 0x3cd)[side], RETURN[side]}
        initial = dict(rdi="out", rsi="row", rsp="stack", rbx="size", rcx="delta",
                       r8="cash", r9="floor", rdx="price", r11="closed",
                       rbp="old_abs", r13="delta_abs", r14="part")
    if plain:
        start = 0x17
        initial = dict(rdi="out", rsi="row", rsp="stack", rcx="delta",
                       r8="cash", r9="floor", rdx="price")
    memory = {("row", n): ("field", n) for n in range(0, 64, 8)}
    seen = set()
    need(len(calls) == len(sites) == len(edges), "report count")
    names = {}
    for ins in ops.values():
        for arg in ins.operands:
            if arg.type == 1:
                names[arg.reg] = ins.reg_name(arg.reg)
            if arg.type == 3:
                for r in [arg.mem.base, arg.mem.index]:
                    if r:
                        names[r] = ins.reg_name(r)

    def walk(pc, regs, mem, flags, effects, guards, route):
        def addr(m):
            need(not m.index and not m.segment, "simple addressing")
            base = regs[names.get(m.base)]
            need(base in ("row", "stack", "out"), "base")
            return base, m.disp

        def read(arg):
            if arg.type == 2:
                return arg.imm & ((1 << 64)-1)
            if arg.type == 3:
                base, offset = addr(arg.mem)
                need(offset % 8 == 0 and arg.size in (8, 16), "load")
                if arg.size == 16:
                    # The low half of the first vector aliases the size store.
                    return ("pair", mem[base, offset], mem[base, offset+8])
                return mem[base, offset]
            name = names.get(arg.reg)
            v = regs[LOW.get(name, name)]
            if name in LOW:
                need(v[0] == "low", "byte")
                return v[1]
            need(not isinstance(v, tuple) or v[0] != "low", "partial register")
            return v

        while pc not in stops:
            need(pc not in route, "cycle")
            route += (pc,)
            seen.add(pc)
            if plain and pc == 0x36:
                # legs.py checks the identical signum sequence and cross edge.
                # Record the common predicate as one term. The mode is zero.
                eq = ("same_signum", regs["r15"], regs["rbx"])
                pc = 0x53
                flags = {"zf": eq}
                continue
            if plain and pc == 0x5d:
                pc = 0x1ae
                flags = {}
                continue
            if closing and pc == 0xf9:
                # legs.py separately verifies both floating-point blocks,
                # their PC32 constants and outgoing edges. Use one term
                # for their common output. Discard all other scratch values.
                regs["rbp"] = ("allocation", regs["r14"], regs["rbp"], regs["r12"])
                regs["r13"] = (1 << 63)-1
                for scratch in ("r10", "rax", "r14"):
                    regs.pop(scratch, None)
                flags = {}
                pc = (0x24f, 0x24b)[side]
                continue
            i = ops[pc]
            op, args = i.mnemonic, i.operands
            pc += i.size
            if op == "jmp":
                pc = read(args[0])
                continue
            if op.startswith("j"):
                # Always visit the false predicate first regardless of polarity.
                pred, positive = {
                    "jo": ("of", True), "jno": ("of", False),
                    "js": ("sf", True), "jns": ("sf", False),
                    "je": ("zf", True), "jne": ("zf", False),
                    "jg": ("positive", True), "jle": ("positive", False), "ja": ("above", True), "jbe": ("above", False),
                    "jb": ("below", True), "jae": ("below", False),
                    "jge": ("lt", False), "jl": ("lt", True),
                }[op]
                dst = read(args[0])
                condition = flags[pred]
                while isinstance(condition, tuple) and condition[0] == "not":
                    condition, positive = condition[1], not positive
                if plain and i.address == 0x1b1:
                    # The prior JO and the BPL test consume the same OF.
                    need(guards[0][0] == condition, "saved overflow")
                    condition = guards[0][1]
                if isinstance(condition, bool):
                    if condition == positive:
                        pc = dst
                    continue
                for choice in (False, True):
                    yield from walk(dst if choice == positive else pc, regs.copy(), mem.copy(),
                                    flags, effects, guards+((condition, choice),), route)
                return
            if op == "call":
                site = calls[i.address]
                need((regs["rdi"], regs["rsi"]) == (0, ("site", site)), "report args")
                effects += (("report", site),)
                regs = {k: v for k, v in regs.items() if k in SAVED}
                flags = {}
                continue
            dst = args[0]
            name = names.get(dst.reg) if dst.type == 1 else None
            if op == "seto":
                need(name == "bpl", "overflow bit")
                regs["rbp"] = ("low", flags["of"])
                continue
            if op in ("setns", "sete", "setne"):
                need(name in LOW, "low byte")
                flag = ("not", flags["sf"]) if op == "setns" else flags["zf"]
                regs[LOW[name]] = ("low", ("not", flag) if op == "setne" else flag)
                continue
            a, b = args
            if op == "xor" and i.op_str == "edi, edi":
                regs["rdi"], flags = 0, {}
                continue
            if op == "movzx":
                extensions = {"eax, al": "rax", "edx, dl": "rdx", "r8d, al": "r8", "r10d, al": "r10"}
                regs[extensions[i.op_str]] = read(b)
                continue
            if op == "test":
                need(a.type == b.type == 1 and a.reg == b.reg, "self test")
                v = read(a)
                if isinstance(v, int):
                    flags = {"zf": v == 0}
                    continue
                # TEST BPL follows SETE or SETO. Its ZF is the inverse of
                # the saved flag. No new arithmetic operand is tested.
                flags = {"zf": ("not", v)} if name == "bpl" else {
                    "zf": ("zero", v), "sf": ("negative", v), "positive": ("positive", v)}
                continue
            if op == "cmp":
                need(a.size == b.size == 8, "compare width")
                flags = {"lt": ("signed_lt", read(a), read(b)),
                         "above": ("unsigned_lt", read(b), read(a)),
                         "below": ("unsigned_lt", read(a), read(b)),
                         "of": ("overflow", expr("sub", read(a), read(b)))}
                continue
            if op == "mov" and i.op_str.startswith("dword ptr [rdi], "):
                need(regs["rdi"] == "out", "tag")
                effects += (("out", 0, 4, read(b)),)
                continue
            need(a.size == (16 if op == "movupd" else 8), "width")
            if op == "lea":
                if i.address in sites:
                    value = ("site", sites[i.address])
                else:
                    m = b.mem
                    need(m.index and m.scale == 1 and not m.disp and not m.segment, "sum")
                    value = expr("add", regs[names.get(m.base)], regs[names.get(m.index)])
            elif op in ("mov", "movabs", "movupd"):
                value = read(b)
            elif op in ("sub", "add", "imul", "sar", "xor"):
                value = expr(op, read(a), read(b))
                flags = {"of": ("overflow", value), "sf": ("negative", value)} if op in (
                    "add", "sub", "imul") else {}
            else:
                need(op == "cmovo", op)
                value = ("if", flags["of"], read(b), read(a))
            if name:
                regs[name] = value
            else:
                key = (*addr(a.mem), a.size)
                if key[0] == "stack":
                    need(key[1] in (0, 8, 16, 24, 32, 40, 48, 56, 64) and key[2] == 8, "spill")
                else:
                    effects += ((*key, value),)
                need(key[1] % 8 == 0, "store")
                if key[2] == 16:
                    need(value[0] == "pair", "vector copy")
                    mem[key[:2]], mem[key[0], key[1]+8] = value[1:]
                else:
                    mem[key[:2]] = value
        need(regs["rdi"] == "out" and regs["rsp"] == "stack", "return registers")
        if residual:
            remaining, size = (("r14", "r15"), ("rcx", "rbx"))[side]
            need(all(regs[k] == initial[k] for k in ("rsi", "rdx", "r8", "r9")), "live inputs")
            need(mem["row", 16] == regs[size], "guard uses stored size")
            effects += (("guard", regs[remaining], regs[size]),)
        if closing and pc != RETURN[side]:
            need(all(regs[k] == initial[k] for k in ("rsi", "rdx", "rcx", "r9", "rbx", "r11")),
                 "residual inputs")
            effects += (("remaining", regs["r8"], mem["row", 8]),)
        yield guards, effects, route

    return walk(start, initial, memory, {}, (), (), ()), seen


def compare(obj, raw, verbose=True):
    sides = decode(obj), decode(raw)
    (left, xs), (right, ys) = [paths(ops, n) for n, ops in enumerate(sides)]
    counts = Counter()
    boundaries = set()
    for (a, out, route), (b, expect, via) in zip(left, right, strict=True):
        need(a == b, ("conditions", len(a), len(b), hex(via[-1])))
        need(out == expect, ("effects", len(out), len(expect), hex(via[-1])))
        reject = expect[-1] == ("out", 0, 4, 2)
        n = sum(x[0] == "report" for x in expect)
        counts[reject, n] += 1
        writes = [x[1:3] for x in expect if x[0] == "out"]
        need(writes == ([(0, 4)] if reject else
                        [(48, 16), (32, 16), (16, 16), (0, 8), (8, 8), (64, 8)]), "output")
        if reject:
            need([x[1:3] for x in expect if x[0] == "row"] == [(8, 8)], "rejected writes")
        else:
            sizes = [e[3] for e in expect if e[:3] == ("row", 16, 8)]
            copied = [e[3][1] for e in expect if e[:3] == ("out", 16, 16)]
            need(len(sizes) == 1 and sizes == copied, "size copied")
        if verbose and (reject, n) in ((False, 0), (False, 9), (True, 2)) and (reject,n) not in boundaries:
            boundaries.add((reject,n))
            print("reject", reject, "reports", n, "effects",
                  [hex(e[1]) if e[0] == "report" else e[:3] for e in expect])
    if verbose:
        print("paths", sum(counts.values()), "by (rejected, reports)", sorted(counts.items()))
        for seen, ops, base in zip((xs, ys), sides, (0, MOVE)):
            print("instructions", len(seen), "bytes", sum(ops[a].size for a in seen))
            spans = []
            for a in sorted(seen):
                if spans and spans[-1][1] == a:
                    spans[-1][1] += ops[a].size
                else:
                    spans.append([a, a+ops[a].size])
            print("spans", " ".join(f"{base+a:#x}..{base+b:#x}" for a,b in spans))
        need(sum(counts.values()) == 968 and counts[False, 9] == 1, "path count")
    return counts


def bodies():
    rows = (P/"flat.log").read_text().splitlines()
    x, = [bytes.fromhex(s.split()[1]) for s in rows if s.startswith("object ")]
    t = elf.Target()
    y = t.read(MOVE, t.fde_extent(MOVE))
    need("target "+y.hex() in rows, "target")
    return x, y


def main():
    # Rebuild both archives, bind calls and Location fields independently.
    # events.callers requires exact membership of the resulting function
    # bytes in flat.log, which supplies the unrelocated body below.
    log = StringIO()
    with redirect_stdout(log):
        events.main()
    need(log.getvalue() == (P/"events.log").read_text(), "archive replay")
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    print("two builds and report fields reproduced", elf.sha(log.getvalue().encode()))
    x, y = bodies()
    print(hex(MOVE), "unmatched", len(x), len(y), elf.sha(x), elf.sha(y))
    price.compare(decode(x), decode(y))
    need(x[RETURN[0]:RETURN[0]+18] == y[RETURN[1]:RETURN[1]+18], "epilogue")
    compare(x, y)
    for a, b, size in [(0x4ba, 0x4a7, 56), (0x541, 0x913, 48), (0x68f, 0x943, 18)]:
        u, v = x[a:a+size], y[b:b+size]
        print("local", hex(a), hex(MOVE+b), size, "raw", sum(i == j for i,j in zip(u,v)),
              u.hex(), v.hex())
    # Same instruction lengths, legal encodings, unchanged report locations.
    for off, bit in [(0x48c, 0x28), (0x4ab, 0x28), (0x4b7, 0x28), (0x4c7, 0x28), (0x4d7, 0x28),
                     (0x4e4, 1), (0x4ea, 1), (0x4f3, 0x28), (0x503, 0x28),
                     (0x61b, 1), (0x670, 8), (0x8fa, 1), (0x904, 0x28), (0x942, 8), (0x91e, 0x30)]:
        bad = bytearray(y)
        bad[off] ^= bit
        old, new = decode(y), decode(bad)
        pc = max(a for a in old if a <= off)
        need(old.keys() == new.keys(), "mutation boundaries")
        try:
            compare(x, bad, False)
        except ValueError as exc:
            print("rejected", hex(MOVE+pc), old[pc].bytes.hex(), new[pc].bytes.hex(), str(exc))
            continue
        raise ValueError(hex(off))


if __name__ == "__main__":
    main()

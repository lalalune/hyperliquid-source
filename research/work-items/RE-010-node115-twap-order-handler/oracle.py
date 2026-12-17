"""Concrete #115 TWAP admission prefixes. No node code runs natively."""
from itertools import product
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import order_gate_checks_115 as c

# Probe marker for reaching the end of the slice. Later checks may fail.
FORWARD = 0x1a2
USER = b"\x71" * 20


def check(ok):
    if not ok:
        raise ValueError("unexpected gate arguments or control flow")


def start(image, hooks, enabled, minutes, size, reduce, index):
    m = c.new_machine(image, hooks)
    for r, v in ((c.RDI, c.OUT), (c.RSI, c.REC1), (c.RDX, c.KEYP), (c.RCX, c.STATE)):
        m.set_reg(r, v)
    c.put(m, c.KEYP, USER)
    c.put_word(m, c.REC1 + 0x38, index)
    c.put_word(m, c.REC1 + 0x40, size)
    c.put_word(m, c.REC1 + 0x48, minutes)
    m.mem[c.STATE + 0x39fd] = enabled
    m.mem[c.REC1 + 0x50] = 1
    m.mem[c.REC1 + 0x51] = reduce
    return m


def enter(m, callee):
    insn = m.image.fetch(m.pc)
    check(insn.key == 0xe8 and insn.target == callee)
    rsp = m.get(c.cpu.RSP, 64) - 8
    m.set_reg(c.cpu.RSP, rsp)
    m.store(rsp, 8, m.pc + insn.size)
    m.pc = callee


def error(m, buf):
    code = m.load(buf, 2)
    return code, m.load(buf + 8, 8) if code == 0xd1 else 0


def perp(image, enabled, minutes, size, decimals, reduce, halted):
    # 0x44e0810 consumes the temporary lookup error on a valid DEX.
    m = start(image, {0x44e0810: lambda m: None}, enabled, minutes, size, reduce, 1)
    dex, meta, tree = c.REC2, c.TBL, c.NODES
    for a, v in [(c.STATE + 0x7d0, 1), (c.STATE + 0x7c8, dex), (dex + 0x50, 0),
                 (dex + 8, meta), (dex + 16, 2), (dex + 0x4c8, tree if halted else 0),
                 (dex + 0x4d0, 0), (tree + 8, 1)]:
        c.put_word(m, a, v)
    c.put_word(m, tree + 0x62, 1, 2)
    m.mem[meta + 32 + 0x1d] = decimals
    m.pc = 0x22e56a0
    lots = None
    for _ in range(300):
        if m.pc == 0x22e585a:
            lots = m.get(c.R8, 64)
            check(m.get(c.R9, 64) == reduce and m.get(c.RCX, 64) == 1)
            check(m.get(c.RSI, 64) == dex)
            ptr = m.get(c.RDX, 64)
            check(bytes(m.mem[ptr+i] for i in range(20)) == USER)
            enter(m, 0x2753840)
        if m.pc == 0x27538e4:
            return FORWARD, lots
        if m.pc == 0x22e5806:
            return error(m, c.OUT)
        if m.pc == 0x2753a4a:
            return error(m, m.get(c.cpu.RBX, 64))
        m.step()
    raise ValueError("perpetual step bound")


def spot(image, enabled, minutes, size, decimals, reduce, halted, vault):
    results = []

    def resolve(m):
        check(m.get(c.RSI, 64) == size and m.get(c.RDX, 64) == 0)
        check(m.get(c.RCX, 64) == c.STATE + 0x90)
        # Run the callee on a separate memory image, then copy its result.
        args = c.Box(index=[1], kinds=[8, decimals], idx=0, value=size)
        kind, tag, lots, _ = c.resolve_actual(image, args)
        check(kind == "ret")
        result = m.get(c.RDI, 64)
        c.put(m, result, bytes(0x70))
        c.put_word(m, result, tag, 2)
        if tag == 0x1a2:
            results.append(lots)
            c.put_word(m, result + 8, lots)

    def halt(m):
        check(m.get(c.RDI, 64) == c.STATE + 0x80 and m.get(c.RSI, 64) == 0)
        return halted

    hooks = {0x29aea00: resolve, image.slots[c.SLOT_CHECK_A]: halt}
    m = start(image, hooks, enabled, minutes, size, reduce, 0)
    # Single-leaf tree with either the original user or an unrelated key.
    c.put_word(m, c.STATE + 0xa18, 1 << 63)
    c.put_word(m, c.STATE + 0xa20, c.NODES)
    c.put_word(m, c.STATE + 0xa28, 0)
    c.put_word(m, c.NODES + 0x8ce, 1, 2)
    c.put(m, c.NODES + 0x7f0, USER if vault else b"\x91" * 20)
    m.pc = 0x22e5c90
    for _ in range(260):
        if m.pc == 0x22e5d56:
            check(m.get(c.R8, 64) == results[0] and m.get(c.R9, 64) == reduce)
            check(m.get(c.RDX, 64) == c.KEYP and m.get(c.RCX, 64) == 0)
            check(m.get(c.RSI, 64) == c.STATE + 0x80)
            enter(m, 0x22e7f80)
        if m.pc == 0x22e80ce:
            return FORWARD, results[0]
        if m.pc == 0x22e5cd1:
            return error(m, c.OUT)
        if m.pc == 0x22e8194:
            return error(m, m.get(c.cpu.RBX, 64))
        m.step()
    raise ValueError("spot step bound")


def cases():
    maximum = (1 << 64) - 1
    for book in (0, 1):
        for flag, minutes in product(range(2), (0, 4, 5, 10_080, 10_081, maximum)):
            yield book, flag, minutes, 1000, 5, 0, 0, 0
        for dec in (*range(11), 255):
            step = 10 ** max(0, 8 - dec)
            for n in sorted({0, 1, step-1, step, step+1, 77*step, 1 << 32, maximum//step*step, maximum}):
                yield book, 1, 30, n, dec, 0, 0, 0
        for n, reduce, halted, vault in product((0, 1, 1000), range(2), range(2), range(2)):
            yield book, 1, 5, n, 5, reduce, halted, vault


def vectors(data):
    image = c.cpu.Image(data)
    lines = ["spot\tenabled\tminutes\tquantity\tdecimals\treduce\thalted\tvault\tstatus\tvalue"]
    for book, *args, vault in cases():
        result = spot(image, *args, vault) if book else perp(image, *args)
        lines.append("\t".join(map(str, (book, *args, vault, *result))))
    return "\n".join(lines) + "\n"

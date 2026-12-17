#!/usr/bin/env python3
"""Execute the node #115 opcode-table builders, both dispatch loops and the
halt routine with tools/x86_115.py, and write exact vectors for
`src/node115-sstore-journaled` (tests/dispatch-tables.txt, dispatch-loops.txt).

Real #115 code (interpreted from the authenticated ELF, never run natively):
* the instruction-table part of driver A 0x2962aa0, slice [0x2962f18,
  0x2963184), and of driver B 0x29a1290, slice [0x29a14a1, 0x29a16eb), for
  every value 0..255 of the spec byte (A: r12b, B: bpl);
* dispatch loop A, the whole function 0x22d9070 (step counter and timeout
  flag included), and dispatch loop B, the slice [0x29a3390, 0x29a3756) of
  driver B, each over a table its driver's slice built;
* the halt routine 0x432cd90 (GOT 0x64e4e40) and the no-op 0x5adf8b0 (GOT
  0x64e4e50) the loops call.
Stubbed, with arguments checked: memcpy (GOT 0x64df508; image source bytes
are read with their R_X86_64_RELATIVE relocations applied), malloc 0x6355830
(GOT 0x64df480) and every opcode handler, keyed by its relocated table entry
(scripted raw status in al, upper rax bits poisoned). The clock read (GOT
0x64e1248), the log hook 0x5adf700 (GOT 0x64e4e48), the frees and the panic
entries must not run.

    python3 emulate.py           # write the vectors
    python3 emulate.py --check   # regenerate, compare, run code-byte controls
"""
import argparse
import hashlib
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

TESTS = ROOT / "src/node115-sstore-journaled/tests"
M64 = (1 << 64) - 1
MEMCPY_SLOT, MEMCPY = 0x64DF508, 0x7E0000010
CLOCK_SLOT, CLOCK = 0x64E1248, 0x7E0000020
MALLOC_SLOT, MALLOC = 0x64DF480, 0x6355830
HALT_SLOT, HALT = 0x64E4E40, 0x432CD90
LOG_SLOT, LOG_HOOK = 0x64E4E48, 0x5ADF700
NOOP_SLOT, NOOP = 0x64E4E50, 0x5ADF8B0
FREE_SLOT, FREE = 0x64DF4A0, 0x635DE30
PANICS = (0x64DF6A0, 0x64DF770)
LOOP_A = 0x22D9070
LOOP_B = (0x29A3390, 0x29A3756)
# Code that loop B's slice may run: the loop, its exit test and the halt call.
LOOP_B_RANGES = ((0x29A3390, 0x29A33D9), (0x29A374A, 0x29A3756))
NO_ACTION = 0x38
OUT_OF_GAS = 0x20
LOGS = range(0xA0, 0xA5)

DRIVERS = {
    "A": {"fn": 0x2962AA0, "table": 0x6441210, "start": 0x2962F18, "stop": 0x2963184,
          "spec": X.R12, "block": X.R13, "copy": 0xFF0},
    "B": {"fn": 0x29A1290, "table": 0x6441F00, "start": 0x29A14A1, "stop": 0x29A16EB,
          "spec": X.RBP, "block": X.R15, "copy": 0xB10},
}
STATIC_SOURCE = 0x601AF2   # u16 prices of opcodes 0x55..0xf0, copied to block +0x8aa
BLOCK = 0xA00              # 256 handler pointers, then 256 u16 static prices
UNWRITTEN = 0xA5A5         # heap fill: an unwritten price would read as this


class Fail(Exception):
    pass


def require(condition, label):
    if not condition:
        raise Fail(label)


class Arena:
    def __init__(self, memory):
        self.memory = memory
        self.top = X.HEAP_BASE

    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) // align * align
        at = self.top
        self.top += size
        require(self.top <= X.HEAP_BASE + X.HEAP_SIZE, "arena exhausted")
        return at


class Env:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = X.Machine(image, patches)
        self.memory = self.m.memory
        self.rel = image.relative()
        require(import_name(image, MEMCPY_SLOT) == "memcpy", "memcpy import slot")
        require(import_name(image, CLOCK_SLOT) == "clock_gettime", "clock_gettime import slot")
        for slot, target in ((MALLOC_SLOT, MALLOC), (HALT_SLOT, HALT), (LOG_SLOT, LOG_HOOK), (NOOP_SLOT, NOOP),
                             (FREE_SLOT, FREE)):
            require(self.rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
            self.memory.statics[slot] = target
        self.memory.statics[MEMCPY_SLOT] = MEMCPY
        self.memory.statics[CLOCK_SLOT] = CLOCK
        self.m.real = frozenset({LOOP_A, HALT, NOOP})
        self.m.slots = {MEMCPY: self.memcpy, MALLOC: self.malloc}
        for target in (CLOCK, LOG_HOOK, FREE) + tuple(self.rel.get(p, p) for p in PANICS):
            self.m.slots[target] = self.forbidden
        self.handlers = {}
        stubs = set(self.m.slots) | set(self.m.real)
        for name, d in DRIVERS.items():
            fns = [self.rel.get(d["table"] + 8 * op) for op in range(256)]
            require(all(fns), "every slot of table %#x is relocated" % d["table"])
            self.handlers[name] = fns
            for target in set(fns):
                require(target not in stubs, "handler %#x is another stub" % target)
                self.m.slots[target] = lambda m, target=target: self.handler(m, target)
        self.reset()

    def reset(self):
        self.memory.reset()
        self.arena = Arena(self.memory)
        self.copies, self.mallocs = [], []
        self.case = None

    # -- stubs -----------------------------------------------------------------

    def forbidden(self, m):
        raise X.Halt("forbidden callee reached")

    def source(self, src, n):
        """Bytes as the process sees them: image bytes with RELATIVE relocations applied."""
        data = bytearray(self.memory.bytes_at(src, n))
        if self.memory.locate(src, n)[0] is None:
            for slot in range(src - src % 8, src + n, 8):
                if slot in self.rel:
                    require(src <= slot and slot + 8 <= src + n, "memcpy splits a relocated word")
                    data[slot - src:slot - src + 8] = self.rel[slot].to_bytes(8, "little")
        return bytes(data)

    def memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        self.copies.append((dst, src, n))
        m.memory.put_bytes(dst, self.source(src, n))
        m.regs[X.RAX] = dst

    def malloc(self, m):
        size = m.regs[X.RDI]
        require(size == BLOCK, "malloc size %#x" % size)
        at = self.arena.alloc(size)
        m.memory.put_bytes(at, UNWRITTEN.to_bytes(2, "little") * (size // 2))
        self.mallocs.append(at)
        m.regs[X.RAX] = at

    def handler(self, m, target):
        c = self.case
        require(c is not None, "handler outside a dispatch case")
        require((m.regs[X.RDI], m.regs[X.RSI]) == (c["interp"], c["host"]), "handler arguments")
        pc = m.memory.read(c["interp"] + 0x118, 8)
        op = m.memory.read(pc - 1, 1)
        require(c["fns"][op] == target, "handler of the fetched opcode")
        require(c["script"], "a scripted status for every handler call")
        status = c["script"].pop(0)
        c["calls"].append((op, m.memory.read(c["interp"] + 0x188, 8)))
        m.regs[X.RAX] = (X.POISON & ~0xFF) | status


def import_name(image, slot):
    import struct
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    for where, kind, _, symbol in image.relocations():
        if where == slot and kind == 6:
            name = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * symbol)[0]
            start = dynstr["offset"] + name
            return image.blob[start:image.blob.index(b"\0", start)].decode()
    return None


def run_slice(env, start, stop, ranges, regs):
    """Run #115 code from `start` until pc reaches `stop`; pc must stay in `ranges`
    or in a real callee. Flags are undefined on entry."""
    m = env.m
    m.regs = [X.POISON] * 16
    for reg, value in regs.items():
        m.regs[reg] = value
    m.xmm = [X.POISON | X.POISON << 64] * 16
    m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
    allowed = tuple(ranges) + tuple(env.image.exact_fde(va) for va in m.real)
    pc, limit = start, 100000
    while pc != stop:
        limit -= 1
        if limit < 0:
            raise X.Halt("step limit")
        require(any(lo <= pc < hi for lo, hi in allowed), "left the slice at %#x" % pc)
        row = m.cache.get(pc)
        if row is None:
            row = X.decode(m.read_code, pc)
            m.cache[pc] = row
        m.seen.add(pc)
        m.steps += 1
        pc = m.step(row)


# ----------------------------------------------------------------------------
# table builders


def build_table(env, name, spec, rng):
    """Run the driver's table slice for one spec byte; returns (block, handlers, prices)."""
    d = DRIVERS[name]
    env.reset()
    rsp = X.STACK_TOP - 0x2000
    regs = {X.RSP: rsp, d["spec"]: (rng.getrandbits(64) & ~0xFF) | spec}
    if name == "A":
        shadow = env.arena.alloc(0x80)      # *(rsp+0x58): the code reads +0x00, +0x60, +0x68
        env.memory.put_bytes(shadow, bytes(rng.getrandbits(8) for _ in range(0x80)))
        env.memory.write(rsp + 0x58, 8, shadow)
    run_slice(env, d["start"], d["stop"], [(d["start"], d["stop"])], regs)
    require(len(env.mallocs) == 1, "one table allocation")
    block = env.mallocs[0]
    require(env.m.regs[d["block"]] == block, "table register holds the allocation")
    require(env.copies == [(rsp + d["copy"], d["table"], 0x800), (block, rsp + d["copy"], 0x862),
                           (block + 0x8AA, STATIC_SOURCE, 0x138)], "builder copies")
    fns = [env.memory.read(block + 8 * op, 8) for op in range(256)]
    require(fns == env.handlers[name], "handler half equals the relocated table %#x" % d["table"])
    prices = [env.memory.read(block + 0x800 + 2 * op, 2) for op in range(256)]
    require(UNWRITTEN not in prices, "every static price written")
    return block, fns, prices


def run_tables(env):
    rng = random.Random(0x2962F18)
    tables, ids, rows, built = [], {}, [], {}
    for spec in range(256):
        row = []
        for name in "AB":
            _, _, prices = build_table(env, name, spec, rng)
            key = tuple(prices)
            if key not in ids:
                ids[key] = len(tables)
                tables.append(key)
            row.append(ids[key])
            built[name, spec] = prices
        rows.append("spec %d %d %d" % (spec, row[0], row[1]))
    lines = ["table %d %s" % (i, ",".join(map(str, t))) for i, t in enumerate(tables)]
    return lines + rows, built, len(tables)


# ----------------------------------------------------------------------------
# dispatch loops

FINAL = (0x01, 0x02, 0x03, OUT_OF_GAS, 0x21, 0x2C, 0x36, 0x50, 0xFF)


def put_interp(env, rng, code, gas, spec):
    a = env.arena
    interp = a.alloc(0x200)
    env.memory.put_bytes(interp, bytes(rng.getrandbits(8) for _ in range(0x200)))
    code_at = a.alloc(len(code) + 16)
    env.memory.put_bytes(code_at, bytes(code) + bytes(rng.getrandbits(8) for _ in range(16)))
    env.memory.write(interp + 0x110, 1, NO_ACTION)
    env.memory.write(interp + 0x118, 8, code_at)
    env.memory.write(interp + 0x149, 1, 1)
    env.memory.write(interp + 0x188, 8, gas)
    env.memory.write(interp + 0x1A9, 1, spec)
    return interp, code_at


def choose_case(rng, prices, logs_allowed):
    n = rng.randint(1, 12)
    pool = [op for op in range(256) if logs_allowed or op not in LOGS]
    code = [rng.choice((0x54, 0x55)) if rng.random() < 0.45 else rng.choice(pool) for _ in range(n)]
    calls = rng.randint(1, n)
    script = [0] * (calls - 1) + [rng.choice(FINAL)]
    total = [0]
    for op in code:
        total.append(total[-1] + prices[op])
    j = rng.randint(1, n)
    mode = rng.random()
    if mode < 0.55:
        gas = total[j] + rng.choice((-1, -1, 0, 1))
    elif mode < 0.7:
        gas = rng.choice((0, 1, M64, M64 - 1))
    else:
        gas = rng.getrandbits(rng.choice((8, 12, 16, 64)))
    return code, script, gas & M64


def interp_snapshot(env):
    return env.memory.bytes_at(X.HEAP_BASE, env.arena.top - X.HEAP_BASE)


def check_writes(env, before, allowed, label):
    after = interp_snapshot(env)
    changed = [i for i in range(len(before)) if before[i] != after[i]]
    for i in changed:
        at = X.HEAP_BASE + i
        require(any(lo <= at < hi for lo, hi in allowed), "%s wrote outside its fields at %#x" % (label, at))


ACTION_FIELDS = (0xB8, 0x120)   # action +0xb8..+0x117 and the pc pointer +0x118


def run_loop(env, name, spec, block, fns, prices, rng, case):
    a = env.arena
    code, script, gas = choose_case(rng, prices, name == "B")
    interp, code_at = put_interp(env, rng, code, gas, spec)
    host = a.alloc(0x40)
    env.case = {"interp": interp, "host": host, "fns": fns, "script": list(script), "calls": []}
    allowed = [(interp + ACTION_FIELDS[0], interp + ACTION_FIELDS[1]), (interp + 0x149, interp + 0x14A),
               (interp + 0x188, interp + 0x190)]
    flag = counter = None
    if name == "A":
        timer = a.alloc(0x28)
        env.memory.put_bytes(timer, bytes(rng.getrandbits(8) for _ in range(0x28)))
        flag = 1 if rng.random() < 0.04 else 0
        counter = rng.getrandbits(54) << 10 | rng.randint(1, 0x3FF - 14)
        env.memory.write(timer + 0x18, 8, counter)
        env.memory.write(timer + 0x20, 1, flag)
        out = a.alloc(0x60)
        allowed += [(timer + 0x18, timer + 0x20), (out, out + 0x60)]
        before = interp_snapshot(env)
        env.m.run(LOOP_A, {X.RDI: out, X.RSI: host, X.RDX: interp, X.RCX: timer, X.R8: block, X.R9: block + 0x800})
        check_writes(env, before, allowed, "loop A")
        require(env.memory.read(interp + 0x110, 1) == NO_ACTION, "loop A takes the action")
        require(env.memory.read(interp + 0x149, 1) == 1, "loop A leaves the running flag set")
        status = env.memory.read(out + 0x58, 1)
        require(env.memory.read(out + 0x38, 8) == env.memory.read(interp + 0x188, 8), "action carries the gas word")
        counter_after = env.memory.read(timer + 0x18, 8)
    else:
        before = interp_snapshot(env)
        run_slice(env, LOOP_B[0], LOOP_B[1], LOOP_B_RANGES,
                  {X.RSP: X.STACK_TOP - 0x2000, X.RBX: block, X.RBP: interp, X.R15: host})
        check_writes(env, before, allowed, "loop B")
        require(env.memory.read(interp + 0x149, 1) == 0, "halt clears the running flag")
        status = env.memory.read(interp + 0x110, 1)
        require(env.memory.read(interp + 0xF0, 8) == env.memory.read(interp + 0x188, 8), "action carries the gas word")
    c = env.case
    env.case = None
    fetched = env.memory.read(interp + 0x118, 8) - code_at
    gas_after = env.memory.read(interp + 0x188, 8)
    calls = ";".join("%02x:%d" % call for call in c["calls"]) or "-"
    return "%d %s %d %d %s %s %s %s | %s %02x %d %d %s" % (
        case, name, spec, gas, "-" if flag is None else flag, "-" if counter is None else counter,
        bytes(code).hex(), ",".join("%02x" % s for s in script), calls, status, gas_after, fetched,
        "-" if counter is None else counter_after)


LOOP_SPECS = (0, 1, 2, 5, 6, 6, 7, 7, 8, 11, 0x0E, 0x80, 0xFF)


def run_loops(env, built, count):
    rng = random.Random(0x22D9070)
    lines, stats = [], {}
    for case in range(count):
        name = "AB"[case % 2]
        spec = rng.choice(LOOP_SPECS) if rng.random() < 0.8 else rng.getrandbits(8)
        env.reset()
        block, fns, prices = build_table(env, name, spec, rng)
        require(prices == built[name, spec], "rebuilt table equals the first build")
        line = run_loop(env, name, spec, block, fns, prices, rng, case)
        lines.append(line)
        e = line.split(" | ")[1].split()
        calls = 0 if e[0] == "-" else e[0].count(";") + 1
        fetched = int(e[3])
        kind = "timeout" if fetched == 0 else "static borrow" if fetched > calls else "handler"
        key = "%s %s %s" % (name, kind, e[1])
        stats[key] = stats.get(key, 0) + 1
    return lines, stats


# ----------------------------------------------------------------------------

COUNTS = {"loops": 3000}
FILES = ("dispatch-tables.txt", "dispatch-loops.txt")


def header(title):
    return ["# %s" % title,
            "# generated by research/work-items/RE-011-node115-dispatch-static-gas/emulate.py from node #115",
            "# %s; executed #115 code, stubbed callees" % X.SHA256]


def build(patches=None, counts=COUNTS, image=None):
    env = Env(image or X.load_image(), patches)
    tables, built, distinct = run_tables(env)
    loops, loop_stats = run_loops(env, built, counts["loops"])
    files = {
        "dispatch-tables.txt": header("static prices from the table slices of drivers 0x2962aa0 (A) / 0x29a1290 (B): "
                                      "table <id> <256 u16>; spec <byte> <id A> <id B>") + tables,
        "dispatch-loops.txt": header("dispatch loops 0x22d9070 (A) / 0x29a3390 (B) over the built tables: case driver "
                                     "spec gas flag counter code script | calls(op:gas) status gas fetched counter") + loops,
    }
    require(tuple(files) == FILES, "vector file set")
    texts = {name: "\n".join(lines) + "\n" for name, lines in files.items()}
    return texts, {"distinct_tables": distinct, "loop_outcomes": dict(sorted(loop_stats.items())),
                   "steps": env.m.steps, "coverage": coverage(env)}


def coverage(env):
    """Executed / decoded instructions per real function or slice (Capstone rows)."""
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    spans = {"A table slice": (DRIVERS["A"]["start"], DRIVERS["A"]["stop"]),
             "B table slice": (DRIVERS["B"]["start"], DRIVERS["B"]["stop"]),
             "B loop slice": LOOP_B_RANGES[0], "B halt call": LOOP_B_RANGES[1],
             "0x22d9070": env.image.exact_fde(LOOP_A), "0x432cd90": env.image.exact_fde(HALT)}
    out = {}
    for label, (start, end) in spans.items():
        code = env.image.blob[env.image.offset(start):env.image.offset(end)]
        rows = [r.address for r in decoder.disasm(code, start)]
        out[label] = "%d/%d" % (len(env.m.seen.intersection(rows)), len(rows))
    return out


# Code-byte controls: each patch must change a vector or fail a generator check.
CONTROLS = [
    ("A SLOAD price at spec 6 0x320 -> 0x321 (0x2962f33)", 0x2962F38, "2003", "2103"),
    ("A spec cutoff 6 -> 7 (0x2962f26)", 0x2962F29, "06", "07"),
    ("A old-spec cutoff 2 -> 3 (0x2962f18)", 0x2962F1B, "02", "03"),
    ("B SLOAD price above spec 6 0x64 -> 0x65 (0x29a1517)", 0x29A151C, "6400", "6500"),
    ("B old-spec cutoff 2 -> 3 (0x29a14a1)", 0x29A14A4, "02", "03"),
    ("A POP price 2 -> 3 (0x29630d8)", 0x29630DA, "0200", "0300"),
    ("loop A charge borrow test jb -> jbe (0x22d90fa)", 0x22D90FA, "0f82", "0f86"),
    ("loop A price index scale 2 -> 1 (0x22d90ee)", 0x22D90EE, "410fb70c5c", "410fb70c1c"),
    ("loop B price array at +0x802 (0x29a33a8)", 0x29A33AC, "0008", "0208"),
    ("loop B charge borrow test jb -> jbe (0x29a33b7)", 0x29A33B7, "720e", "760e"),
    ("halt keeps the gas on out of gas (0x432cda0)", 0x432CDA2, "20", "21"),
]
CONTROL_COUNTS = {"loops": 400}


def patched(image, label, va, old, new):
    old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
    require(image.blob[image.offset(va):image.offset(va) + len(old_b)] == old_b, "control anchor " + label)
    require(len(old_b) == len(new_b) and old_b != new_b, "control changes bytes in place " + label)
    return {va + i: b for i, b in enumerate(new_b)}


def build_control(image, control, counts=COUNTS):
    try:
        return build(patched(image, *control), counts, image)[0], None
    except (Fail, X.Halt, X.EvidenceError, X.Panicked) as error:
        return None, "%s: %s" % (type(error).__name__, error)


def run_controls(counts):
    image = X.load_image()
    base = build(None, counts, image)[0]
    results = []
    for control in CONTROLS:
        texts, error = build_control(image, control, counts)
        changed = [error] if error else sorted(name for name in texts if texts[name] != base[name])
        require(changed, "code-byte control survived: " + control[0])
        results.append((control[0], changed))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and run the controls")
    args = parser.parse_args()
    texts, stats = build()
    if args.check:
        for name, text in texts.items():
            require((TESTS / name).read_text() == text, name + " equals the regenerated emulation")
        for label, changed in run_controls(CONTROL_COUNTS):
            print("control rejected:", label, "->", ", ".join(changed))
        stats["controls_rejected"] = len(CONTROLS)
    else:
        for name, text in texts.items():
            (TESTS / name).write_text(text)
    for name, text in texts.items():
        stats[name] = {"lines": text.count("\n"), "sha256": hashlib.sha256(text.encode()).hexdigest()}
    for key in sorted(stats):
        print(key, stats[key])


if __name__ == "__main__":
    try:
        main()
    except Fail as error:
        print("emulate: " + str(error), file=sys.stderr)
        sys.exit(1)

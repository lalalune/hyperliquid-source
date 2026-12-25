"""Interpret #115 Exchange map visitor and named compact/expanded writer fields offline."""

import hashlib
import importlib.util
import itertools
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = HERE.parents[2]


def packet(name):
    spec = importlib.util.spec_from_file_location(
        name, ITEMS / ("RE-012-i11358-state-file-" + name) / "verify.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


trackers = packet("trackers")
maps, guards, gas, emulate = trackers.maps, trackers.guards, trackers.gas, trackers.emulate
small, scalars, times = packet("small-records"), packet("scalars"), packet("times")
X = trackers.x86_115
BASE = X.HEAP_BASE + 0x200000
SER, VEC, OUT = BASE + 0x5000, BASE + 0x5100, BASE + 0x5200
RECORDS = json.loads((ITEMS / "RE-009-node115-checkpoint-to-root-slots" / "records.json").read_bytes())
EXCHANGE = {r["index"]: r for r in RECORDS if r["scope"] == "exchange"}
LOCUS = {r["index"]: r for r in RECORDS if r["scope"] == "locus"}
H = bytes.fromhex
s = maps.s
T = maps.TIME
u = maps.bin20
a = maps.fixarr
d = maps.fixmap
NIL = b"\xc0"


# These five helpers all receive the same scratch address at +0xb38.
# Their result is intact when the one-entry reader returns to its map loop.
EXTRA = {
    3: (0x315A860, 360),
    6: (0x318DB60, 144),
    18: (0x3235F10, 88),
    48: (0x3387290, 64),
    58: (0x31050E0, 248),
}
emulate.READERS.update({i: addr for i, (addr, _) in EXTRA.items()})

# Visitor arm, call to reader, and final destination in that visitor's frame.
ARM_COPIES = {
    3: (0x2FD86FD, 0x2FD8722, 0x4478),
    6: (0x2FD8C4B, 0x2FD8C70, 0x3CF8),
    18: (0x2FD8D1D, 0x2FD8D42, 0x1C60),
    48: (0x2FD80BC, 0x2FD80D7, 0x5C0),
    58: (0x2FD8149, 0x2FD8164, 0x3D88),
}

# The seven insertion-ordered tables fetch two words of initialized thread
# state and increment the first word. Model only these FS operands, keeping
# the original compare, loads, stores, index lookups and row comparisons.
THREAD_OPS = (
    (0x46FBA31, 0x46FBA3D, 0x46FBA41, 0x46FBA4B),
    (0x47121BF, 0x47121CB, 0x47121D0),
    (0x4706510, 0x470651C, 0x4706520, 0x4706529),
    (0x46FC791, 0x46FC79D, 0x46FC7A2),
    (0x46FBEE3, 0x46FBEEF, 0x46FBEF3, 0x46FBEFD),
    (0x470F262, 0x470F26E, 0x470F273),
    (0x4708670, 0x470867C, 0x4708680, 0x4708689),
)


def thread_state(image):
    fs = X.HEAP_BASE + 0xF000

    def read_at(va, n):
        at = image.offset(va)
        return image.blob[at : at + n]

    def hook(pc):
        require(read_at(pc, 1) == H("64"), "FS segment override")
        instruction = X.decode(read_at, pc + 1)
        operand = instruction.a if instruction.a[0] == "m" else instruction.b
        require(operand[0] == "m" and operand[2] is None and not operand[-1], "base-relative FS access")
        address = (*operand[:4], operand[4] + fs, False)
        if instruction.a[0] == "m":
            instruction.a = address
        else:
            instruction.b = address

        def step(m, _row):
            if not getattr(m, "thread_initialized", False):
                m.memory.put_bytes(fs - 0x450, bytes(range(16)) + H("01"))
                m.thread_initialized = True
            require(fs - 0x450 <= m.address(address) < fs - 0x450 + 17, "FS offset")
            return m.step(instruction)

        return step

    for pcs in THREAD_OPS:
        for pc in pcs:
            emulate.base.PC_HOOKS[pc] = hook(pc)


def pairs(rows):
    return a([a([k, v]) for k, v in rows])


def pair(k, v):
    return pairs([(k, v)])


def agent_input():
    removals = pairs([(u(9), T), (u(6), T), (u(6), s("1970-01-01T00:00:00"))])
    names = a([a([s("a"), NIL, u(4)]), a([s(""), T, u(3)]), a([s("both"), T, u(10)]), a([s(""), NIL, u(11)])])
    return a(
        [
            pairs([(u(4), a([T, u(8)])), (u(1), a([NIL, u(2)]))]),
            pair(u(2), names),
            pair(u(8), u(4)),
            pair(u(4), H("93040506")),
            pair(u(3), removals),
        ]
    )


def twap_input():
    def schedule(r=False, upper=False, side="A", price=NIL):
        return a(
            [
                H("c3" if r else "c2"),
                H("c3" if upper else "c2"),
                H("0a"),
                s(side),
                H("0b"),
                H("ca3f800000"),
                price,
            ]
        )

    def running(sched):
        return a([u(1), sched, H("08"), T, H("06"), H("05"), H("04")])

    def pending(above, sched):
        return a([u(2), a([H("c3" if above else "c2"), H("03")]), sched, H("04")])

    def key(i, k, t=T):
        return a([t, u(i), bytes([k])])

    return a(
        [
            a([key(4, 5), key(5, 3), key(6, 2), key(7, 1), key(4, 1), key(2, 3, s("1970-01-01T00:00:00"))]),
            pair(
                u(1),
                pairs(
                    [
                        (H("02"), running(schedule(False, True))),
                        (H("01"), running(schedule(True, True, "B", H("02")))),
                    ]
                ),
            ),
            pair(
                u(2),
                pairs(
                    [
                        (H("02"), pending(False, schedule())),
                        (H("01"), pending(True, schedule(True, False, "B", H("01")))),
                    ]
                ),
            ),
        ]
    )


def misc_input():
    return a(
        [
            d([(u(3), a([H("08"), s("treasury")])), (u(2), a([H("04"), s("technical")]))]),
            a([a([H("91920102"), H("90"), H("92920304920506")]), s("ReferenceOracle")]),
            H("ca80000000"),
            H("920308"),
            H("c3"),
            H("c2"),
            H("9209c3"),
            H("ccff"),
            T,
            a([u(4), u(2)]),
            d([(u(9), a([u(8), T])), (u(7), a([NIL, T]))]),
            H("01"),
        ]
    )


def cases():
    values = {
        3: agent_input(),
        6: a([pairs([(u(3), a([a([s("name"), u(4), u(3)])])), (u(2), a([]))]), pair(u(4), u(3))]),
        18: twap_input(),
        48: a([a([d([(u(5), a([T, H("02")]))]), H("03"), H("920102")])]),
        58: misc_input(),
        4: H("920506"),
        5: H("920708"),
        14: H("92090a"),
        20: H("920b0c"),
        33: H("920d0e"),
        43: H("920f10"),
        7: a([u(1), u(2)]),
        11: a([H("ca3fc00000"), T, NIL]),
        12: H("ca3f800000"),
        13: H("cfffff000012345678"),
        15: T,
        16: s("2024-02-29T03:04:05.123456"),
        17: H("cc7f"),
        19: d([(u(1), s("Alex")), (u(2), s("Bob"))]),
        21: d([(u(1), a([T, H("07")])), (u(2), H("80"))]),
        22: a([d([(H("01"), H("92029292030492c005")), (H("08"), NIL)]), H("92090a")]),
        23: H("c3"),
        24: H("ce00010000"),
        25: H("cb8000000000000000"),
        26: H("9107"),
        27: H("920708"),
        28: H("969205060708090a0b"),
        29: H("9692060708c00a0b0c"),
        30: NIL,
        34: d([(u(1), a([H("03"), H("04"), H("c3"), T])), (u(2), H("80"))]),
        35: a([d([(u(1), a([a([u(5), u(4)]), H("02")]))])]),
        36: d([(H("01"), a([H("03"), H("04"), H("05"), a([H("06"), H("07"), H("08"), T, H("09")])]))]),
        37: H("ca3fc00000"),
        38: H("c2"),
        40: a(
            [
                d(
                    [
                        (u(i), d([(s(k), a([u(4 - i)]))]))
                        for i, k in enumerate(["Requested", "TradingUser", "StakingUser"], 1)
                    ]
                )
            ]
        ),
        42: H("96010203040506"),
        44: a([u(2), u(3)]),
        45: s("1970-01-01T00:00:00"),
        46: H("c3"),
        47: H("9109"),
        49: d([(u(1), H("9103"))]),
        50: H("c2"),
        51: a([s("e"), H("02"), H("03"), H("04")]),
        52: a([a([T, a([a([a([a([T, H("03"), H("04")])] * 3)])])])]),
        54: u(2),
        55: H("cd0018"),
    }
    return dict(sorted(values.items()))


def memory_value(index, res):
    def part(at, size=8):
        return res.m.memory.bytes_at(res.frame + at, size)

    if index in EXTRA:
        target, size = EXTRA[index]
        arm, call, dest = ARM_COPIES[index]
        require(res.arm == arm and (call, target) in res.calls, "Exchange helper")
        stored = part(dest, size)
        require(stored == part(0xB38, size), f"scratch to stored copy {index}")
        return stored
    if index in scalars.FIELDS:
        _, codec, optional, _, flag, at = scalars.FIELDS[index]
        return (part(flag) if optional else b"") + part(at, 1 if codec == "bool" else 8)
    if index in times.FIELDS:
        _, _, date, clock = times.FIELDS[index]
        return part(date, 4) + part(clock)
    if index in guards.BUCKET_FIELDS:
        _, _, millis, last = guards.BUCKET_FIELDS[index]
        return part(millis) + part(last)
    if index == 11:
        return part(guards.ERR_DUR[4], 32)
    if index in gas.FIELDS:
        _, _, tag, end0, end1, millis, lr, st, mn = gas.FIELDS[index]
        return (
            part(tag) + part(end0, 1) + part(end1, 7) + part(millis) + part(lr, 16) + part(st, 16) + part(mn)
        )
    if index in (7, 44):
        return part(0x778 if index == 7 else 0x4D8, 24)
    if index == 27:
        return part(0x4A8) + part(0x4A0)
    if index == 42:
        return part(0x158) + part(0x2BD0, 32) + part(0x768)
    if index == 47:
        return part(0x68)
    if index == 51:
        return part(0x118) + part(0x760) + part(0x288) + part(0x490) + part(0xBB, 1) + bytes(7)
    if index == 54:
        return part(0xBC, 1) + part(0x840, 20)
    if index in maps.SLOTS:
        return part(maps.SLOTS[index][1], 32)
    if index in trackers.SLOTS:
        return part(trackers.SLOTS[index][1], 48 if index == 22 else 32)
    raise AssertionError(index)


def variants():
    guard = H("920001")
    zero = s("1970-01-01T00:00:00")
    return {
        3: H("959090909090"),
        6: H("929090"),
        18: H("93909090"),
        48: H("919390c0920102"),
        58: a([H("80"), a([a([H("90")] * 3), s("Oracle")])]),
        4: guard,
        5: guard,
        7: H("90"),
        11: a([H("00"), NIL, NIL]),
        12: H("cb7ff0000000000001"),
        13: NIL,
        14: guard,
        15: s("1999-12-31T23:59:60.123456789"),
        16: s("-0001-12-29T03:04:05.000000003"),
        17: H("00"),
        19: H("80"),
        20: guard,
        21: d([(u(1), a([T, H("00")])), (u(2), H("92c004"))]),
        22: a([d([(H("00"), H("92009192c001"))]), guard]),
        23: H("c2"),
        24: H("cfffffffffffffffff"),
        25: H("cb0000000000000001"),
        26: NIL,
        27: H("920000"),
        28: NIL,
        29: NIL,
        30: H("9692000100c0000100"),
        33: guard,
        34: d(
            [
                (
                    u(i),
                    a(
                        [
                            H("01" if i == 1 else "00"),
                            H("02" if i == 2 else "00"),
                            H("c3" if i == 3 else "c2"),
                            T if i == 4 else zero,
                        ]
                    ),
                )
                for i in (4, 3, 2, 1)
            ]
        ),
        35: a([d([(u(1), H("929000"))])]),
        36: d([(H("00"), H("9400000095000000c000"))]),
        37: NIL,
        38: H("c3"),
        40: a([H("80")]),
        42: H("96000000000100"),
        43: guard,
        44: H("90"),
        45: s("+10000-02-29T03:04:05.000000003"),
        46: H("c2"),
        47: H("00"),
        49: H("80"),
        50: H("c3"),
        51: H("80"),
        52: a([a([zero, a([a([a([a([zero, H("01"), H("01")])] * 3)])])])]),
        54: NIL,
        55: H("00"),
    }


def offset(image, row, layout):
    src = int(row[layout]["source_args"][0][0], 16)
    ins = X.decode(lambda va, n: image.blob[image.offset(va) : image.offset(va) + n], src)
    if ins.op == "mov" and ins.b == ("r", X.R15):
        return 0
    if ins.op == "add" and ins.a == ("r", X.R15):
        return ins.b[1]
    require(ins.b[0] == "m" and ins.b[1] == X.R15, "writer source register")
    return ins.b[4]


# After the Locus map arm finishes, before its required-field checks. The
# Context and LocusMisc result buffers are still live in this one-entry run.
LOCUS_EXIT = 0x332DE6E
LOCUS_SLOTS = {
    0: (0xC70, 128, 0x30D1C60),
    5: (0xF, 1, 0x2F35C20),
    6: (0x98, 1, 0x37CE740),
    7: (0xE8, 32, 0x32DA770),
    9: (0x208, 24, 0x325EC80),
    13: (0x90, 1, 0x2F3AFC0),
    14: (0x2A8, 8, 0x14B7AA0),
    15: (0xC70, 64, 0x328F250),
}


def locus_inputs(exchange, variant):
    restrictions = [
        d([(s("Perp"), H("01"))]),
        d([(s("Perp"), H("cd0100"))]),
        d([(s("Spot"), H("02"))]),
        d([(s("Token"), H("03"))]),
        d([(s("Pdi"), H("04"))]),
        s("ActivateDexAbstraction"),
        s("ActivateUnifiedAccount"),
        s("AllBoleTokens"),
    ]
    ctx = a(
        [
            H("0b"),
            H("920c0d"),
            H("0e"),
            H("cd8888") if variant else NIL,
            H("0f"),
            exchange[15],
            exchange[16],
            H("10"),
            H("11"),
            H("12"),
            H("13"),
            H("c2") if variant else H("c3"),
            H("14"),
        ]
    )
    flag, inv = (H("c2"), H("c3")) if variant else (H("c3"), H("c2"))
    return {
        0: ctx,
        5: s("Mainnet" if variant else "Testnet"),
        6: inv,
        7: H("90") if variant else d([(u(0xAB), a(restrictions[::-1]))]),
        9: exchange[7],
        13: s("reduceOnly" if variant else "enabled"),
        14: H("cf") + struct.pack(">Q", 2**64 - 1 - int(variant)),
        15: a(
            [
                H("cb8000000000000000"),
                flag,
                inv,
                bytes([int(variant)]),
                H("ccc8"),
                H("90") if variant else d([(u(1), H("03"))]),
                flag,
            ]
        ),
    }


def read(reader, scope, index, data):
    if scope == "exchange":
        return reader.run(EXCHANGE[index]["key"], data)
    saved = emulate.base.LOOP_EXIT
    try:
        emulate.base.LOOP_EXIT = LOCUS_EXIT
        res = reader.run("locus", d([(s(LOCUS[index]["key"]), data)]))
    finally:
        emulate.base.LOOP_EXIT = saved
    callee = LOCUS_SLOTS[index][2]
    require(any(0x332C430 <= pc < 0x3331800 and dst == callee for pc, dst in res.calls), "Locus field arm")
    return res


def locus_material(index, res):
    off, size, _ = LOCUS_SLOTS[index]
    return res.m.memory.bytes_at(res.m.regs[X.RSP] + off, size)


def detail(index, raw, res):
    for group in scalars, times, guards, gas:
        if index in group.FIELDS:
            return group.outcome(index, raw, res)[2]
    for group in small, maps, trackers:
        if index in group.FIELDS:
            return group.accepted(index, res)
    raise AssertionError(index)


def require(ok, reason):
    if not ok:
        raise X.EvidenceError(reason)


def write_frame(reader, material, memory, layout, trace):
    entry = {"compact": 0x5480950, "expanded": 0x5481900}[layout]
    st, en = reader.im.exact_fde(entry)
    calls = {int(r[layout]["value_call"][0], 16): r for r in RECORDS}
    returns = {pc + 5 for pc in calls}

    class Writer(X.Machine):
        def step(m, row):
            pc = row.va
            if pc in returns:
                require(m.memory.read(m.regs[X.RSP], 8) == 0x8000000000000004, "field result")
                trace[-1]["end"] = m.memory.read(VEC + 16, 8)
            if pc in calls:
                f = calls[pc]
                k = f[layout]["key_call"]
                already = k is not None and st <= int(k[0], 16) < en
                start = m.memory.read(VEC + 16, 8)
                require(row.op == "call" and st <= pc < en, "field call")
                trace.append(
                    {
                        "scope": f["scope"],
                        "index": f["index"],
                        "call": hex(pc),
                        "target": hex(row.target),
                        "begin": start if already else start + len(s(f["key"])),
                    }
                )
                if (f["scope"], f["index"]) not in material and f["key"] != "aux":
                    # Model exactly one successful write of a positive fixint
                    # for each unimplemented child. Never enter its target.
                    value = bytes([f["index"] + (15 if f["scope"] == "exchange" else 0)])
                    data = (b"" if already else s(f["key"])) + value
                    pos = m.memory.read(VEC + 16, 8)
                    m.memory.put_bytes(OUT + pos, data)
                    m.memory.write(VEC + 16, 8, pos + len(data))
                    m.memory.write(m.regs[X.RDI], 8, 0x8000000000000004)
                    return row.next
            if row.op in ("call", "calli", "jmpi"):
                target = row.target if row.op == "call" else m.get(row.a, 8)
                if row.op != "call" and not target and row.a[0] == "m":
                    slot = m.address(row.a)
                    name = reader.syms.get(slot)
                    if name in emulate.base.LIBC:
                        target = 0x7600002000 + 16 * list(emulate.base.LIBC).index(name)
                        m.memory.statics[slot] = target
                        m.slots[target] = emulate.base.LIBC[name]
                if target not in m.calls and target not in m.slots:
                    m.real.add(target)
            return super().step(row)

    m = Writer(reader.im)
    m.real = set()
    m.memory.reset()
    m.memory.statics.update(reader.im.relative())
    m.heap = emulate.Heap()
    m.heap.next = X.HEAP_BASE + 0x170000
    for table in (m.slots, m.calls):
        table.update(
            {emulate.ALLOC: m.heap.alloc, emulate.REALLOC: m.heap.realloc, emulate.FREE: m.heap.free}
        )
    mem = m.memory
    mem.heap[:0x170000] = memory.heap[:0x170000]
    mem.put_bytes(SER, struct.pack("<Q", VEC) + H("0004000100"))
    mem.put_bytes(VEC, struct.pack("<QQQ", 0x100000, OUT, 0))
    mem.write(SER + 16, 8, BASE)
    for row in RECORDS:
        key = row["scope"], row["index"]
        if key in material:
            off = offset(reader.im, row, layout)
            mem.put_bytes(BASE + off, material[key])
    ret = m.run(entry, {X.RDI: SER + 32, X.RSI: SER + 16, X.RDX: SER})
    require(ret == SER + 32 and mem.read(ret, 8) == 0x8000000000000004, "writer result")
    require(
        [(r["scope"], r["index"]) for r in trace] == [(r["scope"], r["index"]) for r in RECORDS],
        "writer order",
    )
    return mem.bytes_at(OUT, mem.read(VEC + 16, 8))


def derive(reader, variant):
    exchange = variants() if variant else cases()
    inputs = {("exchange", i): v for i, v in exchange.items()}
    inputs.update({("locus", i): v for i, v in locus_inputs(exchange, variant).items()})
    require(len(inputs) == 54, "typed scope")
    image = reader.im
    combined = reader._machine(image)
    material, details = {}, {}
    inner = reader._machine

    # Put each visitor's live allocations at disjoint heap addresses and keep
    # their contents for the two writers. No pointers need translating.
    class Alloc(inner):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.heap.next = combined.heap.next

    reader._machine = Alloc
    try:
        for key, raw in inputs.items():
            scope, index = key
            r = read(reader, scope, index, raw)
            require(r.status == "accepted" and not r.left, f"input {key} {r.status}")
            if scope == "exchange":
                if index not in EXTRA:
                    details[index] = detail(index, raw, r)
                material[key] = memory_value(index, r)
            else:
                material[key] = locus_material(index, r)
            end = r.m.heap.next
            base = combined.heap.next
            require(base <= end < X.HEAP_BASE + 0x170000, "allocation bounds")
            combined.memory.put_bytes(base, r.m.memory.bytes_at(base, end - base))
            combined.heap.next = end
    finally:
        reader._machine = inner
    traces = {}
    output = []
    for layout in ("compact", "expanded"):
        traces[layout] = []
        output.append(write_frame(reader, material, combined.memory, layout, traces[layout]))
    require(output[0] == output[1], "compact and expanded disagree")
    frame = output[0]
    rows = []
    # Read the emitted values back through both real map dispatchers. A bad
    # marker of the same length as a scalar is a separate refusal control.
    for f, c, e in zip(RECORDS, traces["compact"], traces["expanded"], strict=True):
        key = f["scope"], f["index"]
        scope, i = key
        require(
            (c["begin"], c["end"], c["target"]) == (e["begin"], e["end"], e["target"]),
            "writer field boundary",
        )
        value = frame[c["begin"] : c["end"]]
        header = s(f["key"])
        require(value and frame[c["begin"] - len(header) : c["begin"]] == header, "key")
        if key not in material:
            placeholder = bytes([i + (15 if scope == "exchange" else 0)])
            require(value == (H("90") if f["key"] == "aux" else placeholder), "uninterpreted child")
            continue
        r = read(reader, scope, i, value)
        require(r.status == "accepted" and not r.left, f"writer not consumed {key}")
        if scope == "exchange":
            if i in EXTRA:
                # A second pass over the *writer output* through the reader
                # and a fresh writer must agree even when pointers, table
                # capacities, hash seeds, omitted values and padding change.
                trace = []
                again = write_frame(reader, {key: memory_value(i, r)}, r.m.memory, "compact", trace)
                item = next(row for row in trace if (row["scope"], row["index"]) == key)
                require(again[item["begin"] : item["end"]] == value, f"second pass {key}")
            else:
                require(detail(i, value, r) == details[i], f"changed {key}")
            dispatch = r.arm
        else:
            dispatch = LOCUS_SLOTS[i][2]
            before, after = material[key], locus_material(i, r)
            # Padding bytes, absent payloads and pointers may differ.
            if i == 0:
                require(
                    before[:8] + before[16:121] == after[:8] + after[16:121]
                    and (not variant or before[8:16] == after[8:16]),
                    "Context words",
                )
            elif i == 15:
                require(before[32:59] == after[32:59], "LocusMisc words")
                if not variant:
                    wrong = read(reader, scope, i, value.replace(s("scri"), s("scr")))
                    require(
                        wrong.status == "accepted" and before[58] == 1 and locus_material(i, wrong)[58] == 0,
                        "LocusMisc truncated key must default",
                    )
            elif i not in (7, 9):
                require(before == after, "Locus scalar")
        bad = (
            H("05")
            if key in (("locus", 6), ("exchange", 23), ("exchange", 38), ("exchange", 46), ("exchange", 50))
            else H("c3")
        )
        err = read(reader, scope, i, bad)
        require(err.status in ("rejected", "returned") and err.error is not None, f"bad marker {key}")
        rows.append(
            [
                scope,
                i,
                f["key"],
                hex(dispatch),
                c["call"],
                e["call"],
                c["target"],
                hex(offset(image, f, "compact")),
                hex(offset(image, f, "expanded")),
                inputs[key].hex(),
                value.hex(),
                bad.hex(),
            ]
        )
    return frame, rows


def check_fields(image):
    def read_at(va, length):
        start = image.offset(va)
        return image.blob[start : start + length]

    # A check of just the first three bytes at 0x45a1c4 would also accept
    # "scr", which has a different meaning in the reader.
    key = X.decode(read_at, 0x5677CB6)
    count = X.decode(read_at, 0x5677CC2)
    call = X.decode(read_at, 0x5677CCA)
    require(key.op == "lea" and key.a == ("r", X.RDX) and key.b[4] == 0x45A1C4, "scri pointer")
    require(count.op == "mov" and count.a == ("r", X.RCX) and count.b == ("i", 4), "scri length")
    require(read_at(key.b[4], 4) == b"scri" and call.op == "call" and call.target == 0x56783A0, "scri target")
    for start in (0x2FD7260, 0x332C430, 0x5480950, 0x5481900):
        image.exact_fde(start)
    require(image.fde(LOCUS_EXIT)[0] == 0x332C430, "Locus loop exit")
    for record in RECORDS:
        for layout in ("compact", "expanded"):
            info = record[layout]
            for address, raw in [info["value_call"], *info["source_args"]]:
                expected = H(raw)
                require(read_at(int(address, 16), len(expected)) == expected, "writer operand")


def operands(image):
    """Recover the arm calls, copied extents and nonce assertion operands."""
    rows = ["meaning\tva\tfile_offset\tbytes"]

    def take(name, va, size):
        at = image.offset(va)
        raw = image.blob[at : at + size]
        rows.append(f"{name}\t{va:#x}\t{at:#x}\t{raw.hex()}")
        return raw

    for i, (arm, call, dest) in ARM_COPIES.items():
        target, size = EXTRA[i]
        image.exact_fde(target)
        require(image.fde(call)[0] == 0x2FD7260, "Exchange caller")
        raw = take(f"slot {i} to frame +{dest:#x} ({size} bytes)", arm, call + 5 - arm)
        require(raw[-18:-5] == H("488dbc24380b00004c89ee31d2"), "reader scratch +0xb38")
        require(raw[-5] == 0xE8 and call + 5 + struct.unpack("<i", raw[-4:])[0] == target, "callee")
        for layout in ("compact", "expanded"):
            row = EXCHANGE[i][layout]
            pc = int(row["value_call"][0], 16)
            data = take(f"slot {i} {layout} call", pc, 5)
            require(data[0] == 0xE8, "direct writer call")
            image.exact_fde(pc + 5 + struct.unpack("<i", data[1:])[0])

    # The strict increase test is not an rmp decoding error. With a bad
    # input stop at the assertion call, before any failure handling.
    image.exact_fde(0x4227D30)
    image.exact_fde(0x1680E80)
    require(take("nonce previous < next", 0x4227E15, 15) == H("4c8b4af84c3b0a488d520872eeeb20"), "unsigned jb")
    require(take("nonce wrap < next", 0x4227E35, 15) == H("488b12483b164889f2488d760872ec"), "wrapped jb")
    require(take("assert call and ud2", 0x4227E57, 8) == H("ff155b782b020f0b"), "assert call")
    require(image.relative()[0x64DF6B8] == 0x1680E80, "assert relocation")
    require(take("assert message", 0x7C958C, 15) == b"nonce invariant", "message")
    loc = take("assert location", 0x6483FF8, 24)
    require(image.relative()[0x6483FF8] == 0x4424EB, "Location relocation")
    require(struct.unpack("<QII", loc[8:]) == (19, 141, 13), "source location")
    require(take("source file", 0x4424EB, 19) == b"l1/src/nonce_set.rs", "file name")
    return ("\n".join(rows) + "\n").encode()


def extra_inputs():
    """Boundary cases for the five Exchange arms. Every input is one complete value."""
    empty = a([])
    user = u(2)
    epoch = s("1970-01-01T00:00:00")
    maximum = H("cfffffffffffffffff")
    nan = H("cb7ff0000000000001")
    neg_zero = H("cb8000000000000000")

    def agent(i, table):
        fields = [empty] * 5
        fields[i] = table
        return a(fields)

    for i, row in enumerate([a([NIL, u(3)]), empty, u(4), a([H("01")]), empty]):
        yield 3, f"duplicate-table-{i}", "error", agent(i, pairs([(user, row), (user, row)]))
    for name, nonces, outcome in (
        ("increasing", a([H("00"), H("7f"), H("cc80"), H("cdffff"), H("ce00010000"), maximum]), "ok"),
        ("negative", H("91ff"), "error"),
        ("equal", H("93040405"), "invariant"),
        ("descending", H("93060405"), "invariant"),
        ("last-descending", H("93050604"), "invariant"),
    ):
        yield 3, f"nonce-{name}", outcome, agent(3, pair(user, nonces))
    for name, rows in (
        ("same", [(user, T), (user, T)]),
        ("by-user", [(u(3), epoch), (user, T)]),
        ("by-time", [(user, T), (user, epoch)]),
    ):
        yield 3, f"removals-{name}", "ok", agent(4, pair(user, pairs(rows)))

    for name, text, outcome in (
        ("empty", s(""), "ok"),
        ("fixstr", s("a" * 31), "ok"),
        ("str8", s("b" * 32), "ok"),
        ("utf8", s("é"), "ok"),
        ("str16", H("da0100") + b"c" * 256, "ok"),
        ("non-utf8", H("a1ff"), "error"),
        ("nil", NIL, "error"),
    ):
        yield 6, f"name-{name}", outcome, a([pair(user, a([a([text, u(3), user])])), empty])
    yield 6, "duplicate-users", "error", a([pairs([(user, empty)] * 2), empty])
    yield 6, "duplicate-masters", "error", a([empty, pairs([(user, u(3)), (user, u(4))])])

    for name, rows in (
        ("equal", [(T, 5, 1), (T, 5, 1)]),
        ("time", [(T, 1, 1), (epoch, 5, 1)]),
        ("user", [(T, 5, 1), (T, 1, 3)]),
        ("id", [(T, 2, 7), (T, 2, 4)]),
    ):
        keys = [a([clock, u(who), bytes([n])]) for clock, who, n in rows]
        yield 18, f"heap-{name}", "ok", a([a(keys), empty, empty])

    def waiting(index, value, trigger=H("03")):
        schedule = [H("c2"), H("c2"), H("0a"), s("B"), H("0b"), H("01"), H("02")]
        schedule[index] = value
        item = a([user, a([H("c2"), trigger]), a(schedule), H("04")])
        return a([empty, empty, pair(user, pair(H("01"), item))])

    for name, i, good, bad in (
        ("duration", 5, [H("00"), neg_zero, H("cb0000000000000001")], [H("ff"), nan, NIL]),
        ("price", 6, [NIL, maximum], [H("00"), H("ff")]),
        ("size", 4, [H("00"), maximum], [H("ff")]),
        ("side", 3, [H("01")], [s("Buy")]),
        ("asset", 2, [maximum], [H("ff")]),
        ("flag", 1, [H("c3")], [H("00")]),
    ):
        for outcome, values in [("ok", good), ("error", bad)]:
            for j, raw in enumerate(values):
                yield 18, f"schedule-{name}-{outcome}-{j}", outcome, waiting(i, raw)
    yield 18, "zero-trigger", "error", waiting(6, NIL, H("00"))
    running = a([user, a([H("c2"), H("c2"), maximum, s("A"), maximum, neg_zero, NIL]),
                 maximum, T, maximum, maximum, maximum])
    yield 18, "running-max", "ok", a([empty, pair(user, pair(maximum, running)), empty])

    def rate(values, median, bucket=H("920102")):
        return a([a([values, median, bucket])])

    for name, raw in (("nan", nan), ("infinity", H("cb7ff0000000000000")), ("negative", H("ff"))):
        yield 48, name, "ok", rate(pair(user, a([T, raw])), raw)
    yield 48, "sorted", "ok", rate(pairs([(u(3), a([T, H("02")])), (u(1), a([T, H("01")]))]), NIL)
    yield 48, "duplicate", "error", rate(pairs([(user, a([T, H("02")]))] * 2), NIL)
    yield 48, "missing-value", "error", rate(pair(user, a([T, NIL])), NIL)
    yield 48, "invalid-clock", "error", rate(pair(user, a([s("2024-02-30T12:00:00"), H("01")])), NIL)
    yield 48, "zero-bucket", "error", rate(empty, NIL, H("920100"))

    oracle = a([a([empty] * 3), s("Oracle")])
    for name, duration, outcome in (
        ("negative", H("ff"), "error"),
        ("nan", nan, "error"),
        ("infinite", H("cb7ff0000000000000"), "error"),
        ("subnormal", H("cb0000000000000001"), "ok"),
    ):
        yield 58, f"duration-{name}", outcome, a([empty, oracle, duration])
    yield 58, "zero-guard", "error", a([empty, oracle, NIL, H("920100")])
    yield 58, "zero-price", "error", a([empty, a([a([H("91920100"), empty, empty]), s("Oracle")])])
    yield 58, "account-case", "error", a([pair(user, a([H("01"), s("Treasury")])), oracle])
    yield 58, "source-case", "error", a([empty, a([a([empty] * 3), s("oracle")])])
    for name, aci, outcome in (("zero", H("00"), "error"), ("max", maximum, "ok")):
        yield 58, f"aci-{name}", outcome, d([(s("uta"), empty), (s("mou"), oracle), (s("aci"), aci)])


def named_changes(emitted):
    """Perturb nested children of the actual populated writer results."""
    def change(slot, name, outcome, before, after):
        canonical = emitted[slot]
        require(before in canonical, f"{name} original bytes")
        return slot, name, outcome, canonical.replace(before, after, 1)

    address = s("0x" + "02" * 20)
    yield change(3, "named-explicit-nil", "ok", H("81") + s("a") + address,
                 H("82") + s("v") + NIL + s("a") + address)
    yield change(3, "named-nonce-duplicate", "invariant", H("93040506"), H("93040405"))
    yield change(3, "named-nonce-unsorted", "invariant", H("93040506"), H("93060405"))
    yield change(3, "named-agent-clock", "error", s("v") + T, s("v") + s("invalid"))

    yield change(6, "named-str8", "ok", s("name"), H("d904") + b"name")
    yield change(6, "named-bad-name", "error", s("name"), H("a1ff"))
    yield change(6, "named-invalid-master", "error", s("m") + s("0x" + "03" * 20), s("m") + NIL)

    yield change(18, "named-explicit-false", "ok", H("85") + s("a") + H("0a"),
                 H("86") + s("r") + H("c2") + s("a") + H("0a"))
    yield change(18, "named-zero-price", "error", s("sp") + H("02"), s("sp") + H("00"))
    yield change(18, "named-zero-trigger", "error", s("p") + H("03"), s("p") + H("00"))
    yield change(18, "named-duration", "error", s("d") + H("cb3ff0000000000000"), s("d") + H("ff"))
    yield change(18, "named-side", "error", s("s") + s("B"), s("s") + s("C"))

    yield change(48, "named-median-width", "ok", s("m") + H("cb4008000000000000"), s("m") + H("03"))
    yield change(48, "named-clock", "error", s("t") + T, s("t") + NIL)
    yield change(48, "named-zero-bucket", "error", s("bucket_millis") + H("02"), s("bucket_millis") + H("00"))

    yield change(58, "named-aci-width", "ok", s("aci") + H("01"), s("aci") + H("cc01"))
    yield change(58, "named-zero-aci", "error", s("aci") + H("01"), s("aci") + H("00"))
    yield change(58, "named-variant", "error", s("ReferenceOracle"), s("referenceOracle"))
    yield change(58, "named-zero-oracle", "error", s("u") + H("9391920102"), s("u") + H("9391920100"))
    yield change(58, "named-duration", "error", s("sgd") + H("cb8000000000000000"), s("sgd") + H("ff"))


def boundaries(reader, emitted):
    rows = ["slot\tcase\toutcome\tremaining\terror_tag\tinput\tencoded"]
    counts = {"ok": 0, "error": 0, "invariant": 0}
    for slot, name, expected, raw in itertools.chain(extra_inputs(), named_changes(emitted)):
        key = "exchange", slot
        label = f"{slot} {name}"
        counts[expected] += 1
        tag, value = "", b""
        if expected == "invariant":
            # Reuse the harness stop condition at the assertion entry. Its
            # usual 'accepted' label does not describe this stop.
            saved = emulate.base.LOOP_EXIT
            try:
                emulate.base.LOOP_EXIT = 0x1680E80
                r = read(reader, *key, raw)
            finally:
                emulate.base.LOOP_EXIT = saved
            require(r.calls[-1] == (0x4227E57, 0x1680E80) and r.left > 0, label)
            require([r.m.regs[i] for i in (X.RDI, X.RSI, X.RDX)] == [0x7C958C, 31, 0x6483FF8], label)
        else:
            r = read(reader, *key, raw)
            if expected == "error":
                require(r.status == "returned" and r.result_tag == 2 and r.error is not None,
                        f"{label}: {r.status}")
                tag = r.error[0]
            else:
                require(r.status == "accepted" and not r.left, f"{label}: {r.status}")
                material = memory_value(slot, r)
                for layout in ("compact", "expanded"):
                    trace = []
                    frame = write_frame(reader, {key: material}, r.m.memory, layout, trace)
                    row = next(x for x in trace if (x["scope"], x["index"]) == key)
                    actual = frame[row["begin"] : row["end"]]
                    require(actual and (not value or value == actual), label)
                    value = actual
                if name.startswith("named-"):
                    require(emitted[slot] == value != raw, f"{label} canonicalization")
                again = read(reader, *key, value)
                require(again.status == "accepted" and not again.left, f"{label} re-read")
                memory_value(slot, again)
        require(r.arm == ARM_COPIES[slot][0], f"{label} dispatch")
        rows.append("\t".join(map(str, [slot, name, expected, r.left, tag, raw.hex(), value.hex() or "-"])))
    print("five Exchange slots, additional boundary cases", counts)
    return ("\n".join(rows) + "\n").encode()


def main():
    image = X.load_image()
    require(X.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "release")
    check_fields(image)
    trackers._psllq(image)
    thread_state(image)
    reader = maps.Reader(image)
    print("node #115", X.SHA256)
    rows = [
        "fixture\tscope\tindex\tkey\treader_arm_or_locus_helper\tcompact_call\texpanded_call\tvalue_helper\tcompact_offset\texpanded_offset\tinput\tencoded\trefused"
    ]
    files = {"operands.tsv": operands(image)}
    for variant, name in enumerate(["populated", "alternate"]):
        frame, records = derive(reader, bool(variant))
        if not variant:
            emitted = {r[1]: H(r[-2]) for r in records if r[0] == "exchange" and r[1] in EXTRA}
        files[name + ".rmp"] = frame
        rows += ["\t".join(map(str, [name, *row])) for row in records]
        print(
            name,
            len(frame),
            hashlib.sha256(frame).hexdigest(),
            "typed",
            len(records),
            "typed bytes",
            sum(len(row[-2]) // 2 for row in records),
            "changed",
            sum(row[-3] != row[-2] for row in records),
        )
    files["boundaries.tsv"] = boundaries(reader, emitted)
    files["replay.tsv"] = ("\n".join(rows) + "\n").encode()
    for name, raw in files.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, name + " differs")
    print("54 typed fields, 20 explicit stand-ins, two named writers, 108 wrong-type controls")


if __name__ == "__main__":
    main()

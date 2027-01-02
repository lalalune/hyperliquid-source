#!/usr/bin/env python3
"""RE-004 #3908: machine replay of the #115 spot quantity advance block in 0x2d30eb0.

Reads the pinned ELF as data and interprets [0x2d31338, call) of 0x2d30eb0 with
tools/x86_115.py: the 12-byte time store, the saturating count, the reached test, the
minute limit from binary64 seconds and the choice between the signal call 0x2d31455
(0x2d32af0) and the queue call 0x2d31517 (0x24b96e0). The run stops at either call
instruction. Results are compared with an independent Python reading and written as
vectors that src/node115-spot-scalar-conversions/tests/advance_vectors.rs replays
through advance_side_two. The captured binary is never executed.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS = ROOT / "src/node115-spot-scalar-conversions/tests/advance_vectors.tsv"
RECORDS = HERE / "records.json"

ADVANCE, ADVANCE_END = 0x2d30eb0, 0x2d3152e
START, SIGNAL_CALL, QUEUE_CALL = 0x2d31338, 0x2d31455, 0x2d31517
SIGNAL, QUEUE = 0x2d32af0, 0x24b96e0
CONSTANTS = {0x459718: 60.0, 0x459090: 2.0 ** 64, 0x459360: 2.0 ** 63,
             0x458d58: float.fromhex("0x1.fffffffffffffp+63")}
# Registers live across the block, set before 0x2d31122 on every path into it.
SETUP = [(0x2d3101b, "49beffffffffffffff7f"),  # movabs r14,0x7fffffffffffffff
         (0x2d3110e, "49bf000000000000f0ff"),  # movabs r15,0xfff0000000000000
         (0x2d31118, "49bdffffffffffff0f00"),  # movabs r13,0xfffffffffffff
         (0x2d31077, "4c897c2438"),  # mov [rsp+0x38],r15 | account = argument two
         (0x2d30f9e, "4c89742428"),  # mov [rsp+0x28],r14 | argument one
         (0x2d30fc9, "4c896c2430"),  # mov [rsp+0x30],r13 (tree path)
         (0x2d30f99, "4c896c2430"),  # mov [rsp+0x30],r13 (ring path)
         (0x2d310fa, "498d542448"),  # lea rdx,[r12+0x48]
         (0x2d31324, "498d542448")]  # lea rdx,[r12+0x48]
ANCHORS = [
    (0x2d31338, "8b442408"), (0x2d3133c, "894208"), (0x2d3133f, "488b0424"), (0x2d31343, "488902"),
    (0x2d31346, "498b4c2440"),  # count +64
    (0x2d3134b, "48ffc1"), (0x2d3134e, "48c7c0ffffffff"), (0x2d31355, "480f45c1"),
    (0x2d31359, "498b4c2430"),  # +48
    (0x2d3135e, "4989442440"), (0x2d31363, "493b4c2408"),  # cmp with +8
    (0x2d3136d, "0f83bd000000"),  # jae signal
    (0x2d31373, "f2410f104c2410"),  # movsd xmm1,[r12+0x10]
    (0x2d3137a, "f20f5e0d968372fd"),  # divsd xmm1,[0x459718]
    (0x2d3138d, "49c1ef35"), (0x2d3139c, "0f89f3000000"), (0x2d313a5, "4181ffff030000"),
    (0x2d313d0, "f20f5dd1"), (0x2d313d4, "f2480f2cca"), (0x2d31401, "660f2e154f7972fd"),
    (0x2d3141d, "4801c9"), (0x2d31420, "48ffc1"), (0x2d31427, "4839c8"), (0x2d3142a, "0f86b3000000"),
    (0x2d31430, "48b80000000000000080"), (0x2d3143a, "4883c002"),
]
PATCHES = {
    "reached jae -> jb": {0x2d3136e: 0x82},
    "sign test jns -> js": {0x2d3139d: 0x88},
    "limit jbe -> jb": {0x2d3142b: 0x82},
    "count cmovne -> cmove": {0x2d31357: 0x44},
    "limit +1 dropped (inc -> nop)": {0x2d31420: 0x90, 0x2d31421: 0x90, 0x2d31422: 0x90},
}
MAX = (1 << 64) - 1
H = x.HEAP_BASE
VALUE, ACCOUNT, ARG1 = H + 0x100, H + 0x200, H + 0x300


def require(condition, message):
    if not condition:
        raise SystemExit("verify: " + message)


def blob_at(image, va, size):
    off = image.offset(va)
    return bytes(image.blob[off:off + size])


def b2f(bits):
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


def pattern(index):
    """Value bytes other than +8, +16, +48 and +64, and the 12-byte time and 20-byte account."""
    value = bytearray((index * 7 + 3 * j + 0x21) & 0xFF for j in range(104))
    time = bytes((index * 5 + j + 0x40) & 0xFF for j in range(12))
    account = bytes((index * 11 + j + 0x80) & 0xFF for j in range(20))
    return value, time, account


def compose(index, w8, w16, w48, w64):
    value, time, account = pattern(index)
    for offset, word in ((8, w8), (16, w16), (48, w48), (64, w64)):
        value[offset:offset + 8] = word.to_bytes(8, "little")
    return bytes(value), time, account


def spec(w8, w16, w48, w64, mut=frozenset()):
    """Action ('S' or 'Q') and the stored count."""
    require(all(0 <= w <= MAX for w in (w8, w16, w48, w64)), "word range")
    count = (w64 + 1) & MAX if "wrapping" in mut else min(w64 + 1, MAX)
    reached = w48 > w8 if "strict" in mut else w48 >= w8
    q = b2f(w16) / 60.0
    if "no_normal" in mut:
        normal = not math.isnan(q)
    else:
        normal = math.isfinite(q) and abs(q) >= 2.0 ** -1022
    if not normal or q <= 0:
        whole = 0
    elif q >= 2.0 ** 64:
        whole = MAX
    else:
        whole = int(q) if "round" not in mut else min(int(q + 0.5), MAX)
    limit = min(whole * 2 + (0 if "no_plus_one" in mut else 1), MAX)
    over = count >= limit if "inclusive" in mut else count > limit
    return ("S" if reached or over else "Q"), count


def static_checks(image):
    require(image.exact_fde(ADVANCE) == (ADVANCE, ADVANCE_END), "FDE")
    for va, value in CONSTANTS.items():
        require(struct.unpack("<d", blob_at(image, va, 8))[0] == value, "constant %#x" % va)
    for va, want in SETUP + ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    for va, dest in ((SIGNAL_CALL, SIGNAL), (QUEUE_CALL, QUEUE)):
        require(blob_at(image, va, 1) == b"\xe8", "call %#x" % va)
        require(va + 5 + struct.unpack("<i", blob_at(image, va + 1, 4))[0] == dest, "call %#x" % va)
    return {"fde": [hex(ADVANCE), hex(ADVANCE_END),
                    hashlib.sha256(blob_at(image, ADVANCE, ADVANCE_END - ADVANCE)).hexdigest()],
            "anchors": len(SETUP) + len(ANCHORS), "constants": {hex(k): v for k, v in CONSTANTS.items()},
            "calls": {hex(SIGNAL_CALL): hex(SIGNAL), hex(QUEUE_CALL): hex(QUEUE)}}


def interpret(m, index, w8, w16, w48, w64, key):
    mem = m.memory
    mem.reset(0x1000)
    value, time, account = compose(index, w8, w16, w48, w64)
    mem.put_bytes(VALUE, value)
    mem.put_bytes(ACCOUNT, account)
    m.regs = [x.POISON] * 16
    rsp = x.STACK_TOP - 0x1000
    m.regs[x.RSP], m.regs[x.R12], m.regs[x.RBX] = rsp, VALUE, key
    m.regs[x.RDX] = VALUE + 0x48
    m.regs[x.R13], m.regs[x.R14], m.regs[x.R15] = 0xFFFFFFFFFFFFF, (1 << 63) - 1, 0xFFF0000000000000
    mem.put_bytes(rsp, time)
    mem.write(rsp + 0x28, 8, ARG1)
    mem.write(rsp + 0x30, 8, 0x5151)
    mem.write(rsp + 0x38, 8, ACCOUNT)
    m.unsupported_flags = set()
    pc, steps = START, 0
    while pc not in (SIGNAL_CALL, QUEUE_CALL):
        require(START <= pc < ADVANCE_END and steps < 200, "left the block at %#x" % pc)
        row = m.cache.get(pc)
        if row is None:
            row = x.decode(m.read_code, pc)
            m.cache[pc] = row
        pc = m.step(row)
        steps += 1
    after = mem.bytes_at(VALUE, 104)
    require(m.regs[x.RDI] == ARG1, "first argument")
    if pc == SIGNAL_CALL:
        require(m.regs[x.RSI] == ACCOUNT and m.regs[x.RDX] == key, "signal arguments")
        payload = mem.read(m.regs[x.RCX], 8)
        action = ("S", payload)
    else:
        entry = mem.bytes_at(m.regs[x.RSI], 40)
        require(entry == key.to_bytes(8, "little") + time + account, "queue entry")
        action = ("Q", None)
    expected = bytearray(value)
    expected[72:84] = time
    count = int.from_bytes(after[64:72], "little")
    expected[64:72] = count.to_bytes(8, "little")
    require(after == bytes(expected), "bytes other than the count and time changed")
    return action, count


def inputs(rng, count):
    secs = [0.0, -0.0, 5e-324, -5e-324, 2.0 ** -1022 * 60.0, 2.0 ** -1022 * 59.0, 1e-300, 59.999999, 60.0,
            60.000001, 119.99999999999999, 120.0, 299.99, 300.0, 600.0, 3600.0, 86400.0, -60.0, -1e-310,
            2.0 ** 63 * 60.0, 2.0 ** 64 * 60.0, 2.0 ** 64 * 61.0, 1.7976931348623157e308, -1.7976931348623157e308,
            math.inf, -math.inf]
    special_bits = [0x7FF8000000000000, 0x7FF0000000000001, 0xFFF8000000000000, 0x000FFFFFFFFFFFFF,
                    0x0010000000000000, 0x8010000000000000]
    words = [0, 1, 2, 3, 1 << 32, (1 << 63) - 1, 1 << 63, MAX - 1, MAX]
    out = []
    for i in range(count):
        roll = rng.random()
        if roll < 0.45:
            w16 = struct.unpack("<Q", struct.pack("<d", rng.choice(secs)))[0]
        elif roll < 0.55:
            w16 = rng.choice(special_bits)
        elif roll < 0.8:
            w16 = struct.unpack("<Q", struct.pack("<d", rng.uniform(0, 7200)))[0]
        else:
            w16 = rng.getrandbits(64)
        q = b2f(w16) / 60.0
        whole = int(q) if math.isfinite(q) and 2.0 ** -1022 <= q < 2.0 ** 64 else 0
        limit = min(2 * whole + 1, MAX)
        roll = rng.random()
        if roll < 0.5:
            w64 = max(0, min(limit + rng.choice([-2, -1, 0, 1]), MAX))
        elif roll < 0.7:
            w64 = rng.choice(words)
        else:
            w64 = rng.getrandbits(rng.choice([4, 16, 64]))
        w8 = rng.choice(words + [rng.getrandbits(64)])
        w48 = rng.choice([w8, (w8 - 1) & MAX, (w8 + 1) & MAX, 0, MAX, rng.getrandbits(64)])
        if rng.random() < 0.5:
            w48 = min(w48, w8 - 1) if w8 else 0  # keep the limit decisive
        out.append((i, w8, w16, w48, w64, rng.getrandbits(64)))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=2048)
    parser.add_argument("--seed", type=int, default=3908)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    facts = static_checks(image)
    rng = random.Random(args.seed)
    cases = inputs(rng, args.cases)
    m = x.Machine(image)
    lines, results, kinds = [], [], {}
    for case in cases:
        index, w8, w16, w48, w64, key = case
        (kind, payload), count = interpret(m, *case)
        if kind == "S":
            require(payload == (1 << 63) + 2, "signal payload")
        want = spec(w8, w16, w48, w64)
        require((kind, count) == want, "case %d: native %s spec %s" % (index, (kind, count), want))
        results.append((kind, count))
        reason = "queue" if kind == "Q" else ("reached" if w48 >= w8 else "limit")
        kinds[reason] = kinds.get(reason, 0) + 1
        lines.append("\t".join(["%x" % v for v in (w8, w16, w48, w64, key)] + [kind, "%x" % count]))
    classes = {}
    for _, _, w16, _, _, _ in cases:
        q = b2f(w16) / 60.0
        name = ("nan" if math.isnan(q) else "inf" if math.isinf(q) else "zero" if q == 0 else
                "subnormal" if abs(q) < 2.0 ** -1022 else "normal")
        name = ("-" if math.copysign(1, q) < 0 else "+") + name
        classes[name] = classes.get(name, 0) + 1
    patch_effects = {}
    for name, patch in PATCHES.items():
        pm = x.Machine(image, patch)
        changed = 0
        for case, base in zip(cases, results):
            try:
                got = interpret(pm, *case)
                got = (got[0][0], got[1])
            except (Exception, SystemExit) as exc:  # noqa: BLE001
                got = ("error", str(exc))
            changed += got != base
        require(changed > 0, "patch %r changes nothing" % name)
        patch_effects[name] = changed
    # The limit divisor is data; substitute 61.0 through the static overlay.
    dm = x.Machine(image)
    dm.memory.statics[0x459718] = struct.unpack("<Q", struct.pack("<d", 61.0))[0]
    patch_effects["divisor 60.0 -> 61.0"] = sum(
        1 for case, base in zip(cases, results) if (lambda g: (g[0][0], g[1]))(interpret(dm, *case)) != base)
    require(patch_effects["divisor 60.0 -> 61.0"] > 0, "divisor substitution changes nothing")
    mutant_effects = {}
    for mut in ("wrapping", "strict", "no_normal", "round", "no_plus_one", "inclusive"):
        changed = sum(1 for (_, w8, w16, w48, w64, _) in cases if spec(w8, w16, w48, w64, {mut}) != spec(w8, w16, w48, w64))
        require(changed > 0, "mutant %s changes nothing" % mut)
        mutant_effects[mut] = changed
    text = ("# RE-004 #3908 advance vectors from machine replay of #115 [0x2d31338, call) in 0x2d30eb0 (see\n"
            "# research/work-items/RE-004-node115-spot-quantity-advance-replay). Row n uses pattern(n) for the other\n"
            "# value bytes, the time and the account. kind S = call 0x2d31455, Q = call 0x2d31517. Hex fields.\n"
            "w8\tw16\tw48\tw64\tkey\tkind\tcount\n" + "\n".join(lines) + "\n")
    records = {"target": TARGET, "seed": args.seed, "static": facts,
               "cases": len(cases), "outcomes": dict(sorted(kinds.items())), "seconds_classes": dict(sorted(classes.items())),
               "patch_effects": patch_effects, "mutant_effects": mutant_effects,
               "vectors_sha256": hashlib.sha256(text.encode()).hexdigest()}
    out = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.check:
        require(VECTORS.read_text() == text and RECORDS.read_text() == out, "committed files differ")
        print("verify: committed vectors and records reproduced")
    else:
        VECTORS.write_text(text)
        RECORDS.write_text(out)
    print(json.dumps({k: records[k] for k in ("cases", "outcomes", "seconds_classes", "patch_effects",
                                              "mutant_effects", "vectors_sha256")}, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()

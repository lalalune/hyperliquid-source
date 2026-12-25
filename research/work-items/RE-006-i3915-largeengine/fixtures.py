"""New synthetic #115 checks for the special counters, priority and completion."""
import subprocess
import sys
from collections import Counter

from common import (ADD, HERE, LIMIT, LargePerp, LargeSpot, PERP, REMOVE_P, REMOVE_S,
                    SCRATCH, SHA, SPOT, World, cr, digest, image, require, s, v, x)

MAX = 2**64 - 1
KINDS = ((LargePerp, World, cr.Copy), (LargeSpot, s.Spot, s.SpotCopy))


def base(w, offset):
    return w.S + w.field(offset)


def setup(im, index, market, patches=None):
    if market is None:
        w = KINDS[0][index](im, patches)
        w.empty_ctrl = 0x5f7170
        w.S = w.zero(0x2000)
        w.index_map(base(w, 0x968))
    else:
        w = KINDS[market][index](im, patches)
        users = [v.r.USERS[n] for n in "ABC"]
        if market:
            w.build(users, [(s.FUNDS, s.FUNDS)] * 3)
        else:
            w.build(users)
        w.memory.write(base(w, 0xa70), 1, 1)
    w.ring(base(w, 0xa38))
    w.ring(base(w, 0x9f8))
    return w


def users(w):
    return {w.b(a + 0x48, 20): a + 8 for a in w.index_rows(base(w, 0x968), 96)}


def tree(w, at, count_offset, item):
    root, height, n = (w.q(at + 8*i) for i in range(3))
    require(n <= 1024 and (not n or height < 6), "fixture tree limit")
    out = []

    def visit(node, h):
        count = w.u(node + count_offset, 2)
        require(count <= 11, "B-tree count")
        for i in range(count + 1):
            if h:
                visit(w.q(node + ((count_offset + 9) & ~7) + 8*i), h - 1)
            if i < count:
                out.append(item(node, i))

    if n:
        visit(root, height)
    require(len(out) == n, "B-tree length")
    return out


def table(w, pending):
    # Deque key at 0, payload at +24. Tree: a parent, 11 values, 11 keys.
    stride = 48 if pending else 32
    at = base(w, 0x9f8 if pending else 0xa38)
    large = w.q(at) == LIMIT
    if not large:
        rows = [(w.b(a, 20), a+24) for a in w.ring_rows(at, stride)]
    else:
        size = stride - 24
        rows = tree(w, at+8, 0x1ee if pending else 0x13e,
                    lambda a, i: (w.b(a + 8 + 11*size + 20*i, 20), a + 8 + size*i))
    require(rows == sorted(rows) and len(dict(rows)) == len(rows), "table key order")
    return int(large), dict(rows)


def snapshot(w, check_default=False):
    src = users(w)
    require(len(src) == w.q(base(w, 0x978)), "duplicate primary key")
    total = w.q(base(w, 0xa68))
    line = f" total={total} users"
    for user, a in sorted(src.items()):
        line += f" {user[-1]}={w.q(a+32)}"
        if check_default:
            # Leave byte 63 (padding) unobserved.
            require(w.b(a, 32) == bytes(32) and w.q(a+40) == 0 and w.q(a+48) == 0xf6401a
                    and w.b(a+56, 7) == bytes([0, 0, 0, 0, 0, 2, 0]), "primary default")
    large, selected = table(w, False)
    line += f" selected{large}"
    for user, a in selected.items():
        line += f" {user[-1]}={w.q(a)}"
    large, pending = table(w, True)
    line += f" pending{large}"
    for user, a in pending.items():
        vals = tree(w, a, 0xba, lambda node, i: (w.q(node+16*i), w.q(node+16*i+8)))
        for tag, key in vals:
            line += f" {user[-1]}={tag}/{key}"
    return line


def counter_cases():
    yield "limits", [
        ("add", 7, 9), ("add", 7, 11), ("add", 7, 266), ("add", 7, MAX),
        ("add", 8, 10), ("add", 8, 10), ("remove", 8, 10, 0, 11),
        ("remove", 8, 10, 1, 11), ("remove", 8, 10, 1, 11),
        ("remove", 17, 10, 0, 0), ("add", 8, 10), ("seed", 8, MAX-1),
        ("add", 8, 10), ("add", 8, 10), ("remove", 8, 10, 0, MAX),
        ("seed", 8, 0), ("remove", 8, 10, 0, 1), ("remove", 7, 266, 1, 0)]
    keys = [(i*17) % 70 for i in range(70)]
    yield "promote-demote", [
        *(("add", i, 10) for i in keys),
        ("add", keys[0], 10), ("remove", keys[0], 10, 1, 2),
        *(("remove", i, 10, i % 2, 11) for i in keys),
        *(("remove", 31, 0, i % 2, (17*i) % 19) for i in range(40)),
    ]


def counter(w, index, op):
    kind, user, code, *tail = op
    key = bytes([17])*19 + bytes([user])
    if kind == "seed":
        w.words(users(w)[key]+32, code)
        w.words(base(w, 0xa68), code)
        w.words(table(w, False)[1][key], code)
    else:
        k = w.new(20, key)
        if kind == "add":
            w.call(ADD[index], (k, code, w.S))
        else:
            tag, value = tail
            w.call((REMOVE_P, REMOVE_S)[tag][index], (w.S, k, value, code))
    return snapshot(w, True)


def order_cases(market):
    n = 40000 if market else 1000
    for side in (0, 1):
        for a, b, c in ((0, 0, 0), (5, 7, 7), (6, 4, 0), (0, 5, 4)):
            name = f"side{side}-bids{a}{b}{c}"
            makers = [(u, side, n, code, bid) for u, code, bid in
                      (("A", 10, a), ("B", 10, b), ("A", 0, c))]
            takers = [("C", 1-side, qty, 0, 0) for qty in (n//2, n, 3*n//2)]
            yield name, makers + takers


def submit(w, market, index, op):
    who, side, qty, code, bid = op
    arg, reply, ev = w.zero(0xe0), w.zero(0x100), w.zero(24)
    w.words(arg, 1, qty, 0, 0, 0, 0, 0, 8, 0, code, 0, LIMIT)
    w.words(arg+0x90, 50000, 25000)
    w.memory.write(arg+0xb2, 1, side)
    w.memory.put_bytes(arg+0xc8, v.r.USERS[who])
    w.memory.write(arg+0xdc, 1, 0 if bid else 2)
    w.words(ev, 0, 8, 0)
    engine = (PERP, SPOT)[market][index]
    w.call(engine, (reply, w.B, arg, int(bool(bid)), bid, w.S, ev))
    require(w.q(reply) != LIMIT, f"unexpected rejection {w.q(reply+8):#x}")
    require(not w.logs, "unexpected log")
    line = f"oid={w.q(reply+0x38)} fills"
    for j in range(w.q(reply+16)):
        f = w.q(reply+8) + j*(0x288 if market else 0x278)
        first = f + (0xf8 if market else 0xf0)
        second = first + (0x128 if market else 0x120)
        line += f" {w.q(first)}/{w.q(second)}={w.q(f+(0x260 if market else 0x250))}"
    rests = w.u(reply+0x51, 1)
    line += f" rests={rests}"
    if rests:
        require(w.q(ev+16) == 1, "one insertion event")
        new = w.q(ev+8)
        require(w.q(new) == 2 and w.q(new+8) in (0, 1), "new journal entry")
        line += f" before={w.q(new+16) if w.q(new+8) else 0}"
    line += " queue"
    w.state()  # validates owner and object maps, back-links, totals and quantities
    for off in (0xa8, 0xc8):
        for _, level in w.level_rows(w.B+off):
            link = level
            while w.q(link) & 1:
                slot = w.q(w.B+0x88) + 0x110*w.q(link+8)
                amount = w.q(slot+0xe0)
                priority = w.u(slot+0xdc, 4) if w.u(slot+0xd8, 4) else 0
                line += f" {w.q(slot+0xf0)}={w.u(slot+0x10b,1)}/{amount}/{priority}/{w.q(slot+0x68)}"
                link = slot+0x10
    return line + snapshot(w)


def encode(rows):
    return ("\n".join(rows)+"\n").encode()


def collect(im, index):
    inputs, outputs = [], []
    stats, hit = Counter(), set()
    for market in (None, 0, 1):
        for name, ops in (counter_cases() if market is None else order_cases(market)):
            w = setup(im, index, market)
            inputs.append("reset")
            for op in ops:
                if market is None:
                    inputs.append(" ".join(map(str, op)))
                    result = counter(w, index, op)
                    stats[op[0]] += 1
                else:
                    who, side, size, code, bid = op
                    inputs.append(f"order {v.r.USERS[who][-1]} {code} {market} {side} {size} {bid}")
                    result = submit(w, market, index, op)
                    stats["spot" if market else "perp"] += 1
                outputs.append(result)
            stats["instructions"] += w.steps
            hit |= w.seen
    require({a[index] for a in (PERP, SPOT, ADD, REMOVE_P, REMOVE_S)} <= hit, "missing entries")
    if index == 0:
        require({0x23ee9ca, 0x23eea45, 0x23f3a7a, 0x23f3af1, 0x23fcc8d, 0x23fccca,
                 0x23f6808, 0x23f68f6, 0x23f6bb8, 0x23f6ca6} <= hit, "link or map cases")
    print(hex(ADD[index]), dict(stats), len(outputs), "states", digest(encode(outputs)), flush=True)
    return inputs, outputs


def controls(im):
    cases = list(counter_cases())
    mutations = [
        (0x23fcbf1, None, 0),  # selected owner branch
        (0x23f6746, None, 0),  # zero count during perp removal
        (0x23f6b03, None, 0),  # spot removal code
        (0x23ee916, 0, 1), (0x23f39cf, 1, 1),  # inline priority selection
        (0x23ee974, 0, 1), (0x23f3a2a, 1, 1),  # successor vs fallback
    ]
    for at, market, case in mutations:
        name, ops = (cases if market is None else list(order_cases(market)))[case]
        baselines = []
        for patch in ({}, v.inverted(im, at)):
            w = setup(im, 0, market, patch)
            status = "unchanged"
            for j, op in enumerate(ops):
                try:
                    value = counter(w, 0, op) if market is None else submit(w, market, 0, op)
                except (x.Halt, AssertionError) as e:
                    if not patch:
                        raise
                    status = f"stopped {type(e).__name__}"
                    break
                if not patch:
                    baselines.append(value)
                elif value != baselines[j]:
                    status = "different"
                    break
            require(at in w.seen, f"{at:#x} untested branch")
        require(status != "unchanged", f"{at:#x} mutation survived")
        print("inverted", hex(at), name, "op", j+1, status)


def compile_model(source, output):
    subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "-C", "opt-level=3",
                    "-C", "overflow-checks=yes", str(source), "-o", str(output)], check=True)


def rust_controls(inputs, expected):
    """Mutate temporary source copies. Report the first differing state per error."""
    src = (HERE/"model.rs").read_text()
    src = src.replace('../../../src/', str(HERE.parents[2]/'src') + "/")
    bad = SCRATCH/"mutant.rs"
    exe = SCRATCH/"mutant"
    for name, find, repl in (
        ("truncated-code", "if code == 10", "if code as u8 == 10"),
        ("primary-wrap", "saturating_add(1)", "wrapping_add(1)"),
        ("retain-zero", "if n == 0", "if false"),
        ("pending-tag", "insert((tag, key))", "insert((tag ^ 1, key))"),
        ("equal-priority-lifo", "m.bid >= order.bid", "m.bid > order.bid || order.bid == 0"),
        ("maker-first", "if maker.side == 0", "if true"),
    ):
        require(find in src, "failed to create model control")
        bad.write_text(src.replace(find, repl, 1))
        compile_model(bad, exe)
        observed = subprocess.check_output([exe], input=encode(inputs)).decode().splitlines()
        require(len(observed) == len(expected) and observed != expected, name)
        index = next(i+1 for i, (a, b) in enumerate(zip(expected, observed)) if a != b)
        print("Rust control", name, "first difference", index, digest(encode(observed)))


def retain(inputs, states):
    # Preserve the raw observed state lines once, alongside uncompressed inputs.
    if "--write" in sys.argv:
        (HERE/"input.txt").write_bytes(encode(inputs))
        (HERE/"states.txt").write_bytes(encode(states))
    require((HERE/"input.txt").read_bytes() == encode(inputs), "input drift")
    require((HERE/"states.txt").read_bytes() == encode(states),
            "target state drift")


def main():
    im = image()
    SCRATCH.mkdir(exist_ok=True, parents=True)
    print(HERE.name, SHA, sys.version.split()[0])
    model = SCRATCH / "model"
    compile_model(HERE/"model.rs", model)
    inputs, target = collect(im, 0)
    rust = subprocess.check_output([model], input=encode(inputs)).decode().splitlines()
    for name, lines in [("input", inputs), ("large", target), ("rust", rust)]:
        (SCRATCH / (name+".txt")).write_bytes(encode(lines))
    print("input", digest(encode(inputs)), "Rust", digest(encode(rust)))
    for i, (a, b) in enumerate(zip(target, rust, strict=True)):
        if a != b:
            raise ValueError(f"state {i+1} ELF {a[:220]} vs Rust {b[:220]}")
    for index in (1, 2):
        other, lines = collect(im, index)
        (SCRATCH / f"small{index}.txt").write_bytes(encode(lines))
        require(inputs == other and target == lines, "counter or engine mismatch")
    controls(im)
    rust_controls(inputs, target)
    retain(inputs, target)


if __name__ == "__main__":
    main()

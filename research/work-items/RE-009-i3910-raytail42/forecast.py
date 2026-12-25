"""Re-derive candidate operand values from the exterior graph and compiler roles."""

import argparse
from collections import Counter
from pathlib import Path

from witness import Exterior, encode, one, require, roles, sha

LAUNCH = 0x2B7F5B0
SECOND = 0x54423C0


def width(x, sequence):
    return [x.table(k)[0] for k in sequence]


def descend(x, item, index):
    return x.table(x.methods(item)[index])[3]


def launch(x):
    lo, hi = x.methods(LAUNCH), x.methods(SECOND)
    require(len(lo) == len(hi) == 45, "unique descriptor LEAs in launchers")
    require(len(set(lo + hi)) == 90 and width(x, lo) == width(x, hi), "parallel receiver widths")
    require(x.table(lo[0])[3:] == x.table(hi[0])[3:] == (0x3D2A000, 0x3D29F50), "Locus")
    require(x.table(lo[24])[3] == 0x2A1AC50 and x.table(lo[24])[0] == 9944, "EVM aggregate")
    return lo, hi


def project(x, upper, empty):
    # Match the three by-value projection and the map independently of their registers.
    primary = x.run([6976, 888, 944, 1, 24, 24, 24, 32, 32, 32, 16])
    parallel = x.methods(upper)
    require(width(x, parallel) == width(x, primary), "11 first uses in the 15-field visitor")
    require([bool(x.table(p)[2]) for p in primary] ==
            [True, True, True, False, True, True, True, True, False, True, False], "EVM drops")
    require(x.table(primary[0])[3] == 0x282BD80, "projected receiver")
    require(x.table(primary[1])[3:] == x.table(parallel[1])[3:] == (0x4305850, 0x4305840),
            "shared cache implementation")
    for i in (2, 3, 8):
        require(x.table(primary[i])[3:] == x.table(parallel[i])[3:], "shared EVM leaf")
    copy, create, visit, map_create, map_visit = x.targets(x.table(parallel[0])[3])
    require(x.n(create) == 77 and x.n(visit) == 274, "two-slot constructor and Option")
    # Four local candidates have the same instructions, only one uses the same GOT pair.
    options = [a for a in x.mates(visit) if a < LAUNCH and x.targets(a) == x.targets(visit)]
    option = one(options, "shared projection imports")
    starts = x.starts
    before = starts.index(option)
    constructors = []
    while before and x.n(starts[before - 1]) == x.n(create):
        before -= 1
        k = starts[before]
        if x.flat(k) == x.flat(create) and x.targets(k) == x.targets(create):
            constructors.append(k)
    require(len(constructors) >= 2, "alternative two-slot constructors")
    fresh = one((k for k in constructors if not empty.get(k) and not x.pointers.get(k)),
                "constructor with erased sole user")
    # The eighth unique field is another map. Its own constructor is shared with
    # the projection's map in the upper tree. Follow that table on the lower side.
    require(x.table(parallel[7])[4] == map_create, "map creation witness")
    low_create = x.table(primary[7])[4]
    require(x.flat(low_create) == x.flat(map_create), "constructor shape")
    low_visit = one(x.mates(map_visit), "three-slot map")
    require(low_create < low_visit and low_visit - low_create <= 256, "local methods")
    return primary, [copy, fresh, option, low_create, low_visit], constructors


def nested_time(x, lo, hi):
    # Both wrappers hash a key and then this record. Their map instructions and
    # all exterior operands apart from the two record descriptors are identical.
    a, b = [x.table(side[39])[3] for side in (lo, hi)]
    tl, th = [one(x.methods(k), "time record") for k in (a, b)]
    require(x.flat(a) == x.flat(b) and x.targets(a) == [tl if p == th else p for p in x.targets(b)],
            "external time-map pair")
    require(width(x, [tl, th]) == [40, 40] and x.table(tl)[3] == 0x262F520, "time and list width")
    leaf, time, alloc, create, clean, visit, capacity, resume = x.targets(x.table(th)[3])
    # The timestamp constructor builds its writer inline. In the held function
    # only that build moved from a call into the caller.
    stamp = one((q for q in lo if x.table(q)[0] == 12 and x.table(q)[1] == 4), "time descriptor")
    make, detect, low, high, buffer, copy, error, release, unwind = x.targets(x.table(stamp)[4])
    require(make == alloc and high == low + 16 and resume == unwind, "writer and map linkage")
    require(x.rel[leaf] in x.e.fdes and x.targets(x.table(stamp)[3]) == [time] and x.rel[time] in x.e.fdes, "timestamp writer")
    require(any(v[0] == 24 and v[3:] == (visit, create) for v in x.vt.values()), "list pair")
    return [alloc, detect, low, high, buffer, copy, time, alloc, create, clean, visit,
            error, capacity, resume, release, resume]


def locus(x):
    # Rust capture declarations reuse three leaf types already emitted in
    # Spot, Fees, Meta, and Meta's large nested object. Follow those methods.
    fresh = x.run([128, 24, 1520, 400, 72, 1, 32, 336, 256, 72, 32, 1, 64])
    spot, fees = (x.methods(x.table(fresh[k])[3]) for k in (2, 3))
    meta = x.methods(x.table(spot[0])[3])
    child = x.methods(x.table(one((k for k in meta if x.table(k)[0] == 472), "large child"))[3])
    flag, word = child[3:5]
    require(flag == meta[4] == fees[-1] and width(x, [flag, word]) == [1, 8], "reused flags")
    repeated = one(set(spot) & set(fees), "Spot and Fees shared table")
    require(x.table(repeated)[0] == 24 and x.table(repeated)[2], "owned 24-byte receiver")
    require(width(x, x.methods(x.table(repeated)[3])) == [20, 8], "key and value widths")
    require(len(set(fresh + [flag, word, repeated])) == 16, "capture alias")
    # N changes from 59 to 16. Pick the non-inlined two-pointer callback from
    # the second launcher. Its unique call passes N in EDX.
    producer = x.call_at(SECOND, 4599)
    previous = next(i for i in x.frame(SECOND) if i.address + i.size == SECOND + 4599)
    require(previous.mnemonic == "mov" and previous.op_str == "edx, 0x3b", "launch register")
    require(x.call_at(producer, 33) == x.call_at(LAUNCH, 4540), "Rayon worker accessor")
    return fresh[:6] + [flag] + fresh[6:8] + [repeated] + fresh[8:12] + [word, fresh[12], producer]


def pair(x, lo, hi, headers):
    # Walk ordered descriptor uses in both trees. The upper twins are
    # different code, with direct child calls instead of two vtable LEAs.
    nodes = []
    for root in (LAUNCH, SECOND):
        a = root
        for pos in (15, 1, 1, 1):
            a = descend(x, a, pos)
        nodes.append(x.methods(a))
    left, right = nodes
    require(width(x, left) == width(x, right) == [20, 40, 8, 12, 8, 8], "paired receiver")
    require(x.table(left[5])[3] == 0x2600AE0, "excluded sibling")
    low_new = x.table(left[5])[4]
    high_new = x.table(right[5])[4]
    require(x.n(low_new) == x.n(high_new) == 77, "sibling constructor")
    low_group, high_group = [[a for a in x.starts[x.starts.index(s)+1:x.starts.index(s)+3]]
                             for s in (low_new, high_new)]
    require(low_group == [0x2600AE0, 0x2600B50] and high_group[1] == x.table(right[5])[3], "pair")
    require(all(x.n(a) == 164 for a in high_group), "direct siblings")
    qword, empty = left[2], []
    require(x.table(qword)[3:] == x.table(right[2])[3:], "shared scalar sibling")
    for a in high_group:
        ctor, scalar, zero, no_data = x.targets(a)
        require(x.table(qword)[3:] == (x.rel[scalar], x.rel[ctor]), "scalar first")
        empty.append((x.body(no_data), x.targets(zero)))
    require(empty[0] == empty[1], "zero-size method semantics")
    alternatives = [v for v in x.vt if 0 < left[1] - v < 256 and x.table(v)[:3] == (0, 1, 0)]
    for v in alternatives:
        visit, init = x.table(v)[3:]
        require((x.body(visit), x.targets(init)) == empty[0], "zero-size pair")
    require(len(alternatives) == 2 and x.table(alternatives[0]) == x.table(alternatives[1]),
            "unresolved equal descriptors")
    two = {x.targets(a)[-1] for a in headers}
    require(all(x.n(a) == 101 and len(x.methods(a)) == 2 for a in headers), "two singleton fields")
    return [qword, None, one(two, "two-group handler")], sorted(alternatives)


def folded(x, time):
    # The visitor immediately before the stream builds three singletons.
    # It emits two new descriptors and reuses a guard. Its next two tables
    # have the nontrivial 32-byte and simple 16-byte layouts of the stream.
    sister = x.starts[x.starts.index(0x364D040)-1]
    ref = x.methods(sister)
    require(width(x, ref) == [32, 8, 16] and ref[1] == ref[0] + 40, "stream sibling")
    stream = [ref[1]+40, ref[1]+80, ref[2]]
    require(width(x, stream) == [32, 16, 16], "stream widths")
    require([bool(x.table(k)[2]) for k in stream] == [True, False, False], "stream drops")
    require(x.n(x.table(stream[1])[3]) == 118 and x.n(x.table(stream[2])[3]) == 177,
            "option and guard")
    group = x.targets(sister)[-1]
    require(x.n(sister) == 141 and group == x.targets(0x262F7D0)[-1]
            and group == x.targets(0x3714480)[-1], "three-group callers")
    # The 22-field model uses twelve distinct tables. Seven are a sole
    # ordered series in the ELF. Match repeated types to exterior callers.
    run = x.run([8, 8, 48, 88, 16, 24, 32])
    require([bool(x.table(k)[2]) for k in run] == [False, False, True, True, False, False, True],
            "22-field ownership")
    require(x.methods(0x37BA370)[0] == run[0] == x.methods(0x37BAAB0)[0], "new word first")
    require(run[5] == x.methods(0x37169C0)[0], "repeated 24-byte payload")
    ten = x.methods(0x3715CD0)
    require(width(x, ten) == [12, 8, 8, 64, 32, 8, 16], "ten-field sibling")
    require(x.targets(0x3715CD0)[-2:] == [time[9], time[-1]], "drop and resume")
    # The following four choices are *diagnostics* only. Field width is
    # insufficient to distinguish their data types. Do not count a lucky hit.
    byte = ten[1]-40
    word = byte-5*40
    floating = ten[0]+40
    tagged = byte-40
    diagnostics = [byte, word, floating, tagged]
    require(width(x, diagnostics) == [1, 8, 8, 8], "diagnostic candidate widths")
    wide = [None, None, *run[:3], None, run[3], ref[2], *run[4:6], None,
            run[6], time[9], time[-1]]
    return stream + [group], wide, diagnostics


def leaf(x):
    # Identical slice handling in six external input specializations.
    seeds = [0x141BED0, 0x4303B90, 0x43CE3F0, 0x4507070, 0x459C980, 0x459CA50]
    require({x.n(a) for a in seeds} == {35} and len({x.flat(a) for a in seeds}) == 1,
            "byte writer peers")
    writer = one({x.call_at(a, 23) for a in seeds}, "byte writer")
    # Two independent callers install the same cache at the same offset.
    cold = set()
    for a, offset in ((0x232DFF0, 1749), (0x5B57860, 368)):
        ins = x.frame(a)
        at = one((i for i, op in enumerate(ins) if op.address == a + offset), "cache site")
        require([(op.mnemonic, op.op_str) for op in ins[at-2:at]] ==
                [("lea", "rdi, [rbx + 0x300]"), ("mov", "rsi, rbx")], "cache location")
        cold.add(x.call_at(a, offset))
    initialize = one(cold, "cache initializer")
    require(x.n(initialize) == 71 and x.uses(initialize)[-1][1] == "call", "Once wrapper")
    tails = {tuple(x.targets(a)) for a in (0x1419620, 0x141B530, 0x141B650)}
    tail = one(tails, "buffered write and cleanup")
    require(len(tail) == 8 and tail[4] == tail[5] and tail[-1] in x.rel, "cleanup pair")
    # Packed time emits two data writes with distinct exceptional exits.
    packed = x.targets(0x141B1E0)
    require(packed == list(tail[:5]) * 2 + [tail[5], tail[-1], *tail[5:]], "double write")
    return [writer], [initialize, *tail]


def predict(fill):
    x = Exterior(fill)
    lo, hi = launch(x)
    time = nested_time(x, lo, hi)
    outer, projection, constructors = project(x, x.table(hi[24])[3], x.outside_calls(set(x.by_size[77])))
    require(time[5] == projection[0], "memcpy slot")
    capture = locus(x)
    stream, wide, guesses = folded(x, time)
    heads = (0x364D130, 0x364D1A0, 0x37140A0, 0x3F7A840, 0x4305D40)
    twins, ambiguous = pair(x, lo, hi, heads)
    writer, cached = leaf(x)
    link = {0x141B610: writer, 0x2600B50: twins, 0x262F520: time,
            0x282BD80: projection, 0x2A1AC50: outer, 0x364D040: stream,
            0x37146B0: wide, 0x3D2A000: capture, 0x4305850: cached}
    x.tables.update(capture[:-1])
    inputs = roles()
    require(set(link) == set(inputs), "nine functions")
    rows = []
    for a, values in link.items():
        fs = inputs[a]["operands"]
        require(len(fs) == len(values), f"field count {a:#x}")
        for (offset, kind), v in zip(fs, values):
            if v is None:
                alt = ambiguous if a == 0x2600B50 else [guesses.pop(0)]
            else:
                alt = []
                require(kind != 9 or v in x.rel or v == projection[0], "GOT import")
                require(kind != 4 or v in x.e.fdes or v == time[-1], "direct call")
            rows.append(dict(root=hex(a), offset=offset, kind=kind, destination=hex(v) if v else None,
                             diagnostic=list(map(hex, alt))))
    require(len(rows) == 80 and not guesses, "proposal count")
    return dict(rows=rows, constructors=list(map(hex, constructors)), witnesses=x.transcript())


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    b = encode(predict(0))
    require(b == encode(predict(204)), "fill-dependent forecast")
    with args.output.open("xb") as fp:
        fp.write(b)
    print(sha(b), args.output.name)

#!/usr/bin/env python3
"""Re-derive Exchange.perp_dexs from the #115 map arm and both named writers."""

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "typed", HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py"
)
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
H, a, d, s, pair, pairs, u, T = v.H, v.a, v.d, v.s, v.pair, v.pairs, v.u, v.T
X, require = v.X, v.require
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EMPTY, ZERO, ONE, THREE, MAX, TRUE = map(H, ("90", "00", "01", "03", "cfffffffffffffffff", "c3"))
F32, NEG_ZERO, QUARTER, TINY = map(H, ("ca3fc00000", "ca80000000", "cb3fd0000000000000", "cb0000000000000001"))
NAN = H("cb7ff0000000000001")
NO_TWAP = H("93909090")
ENTRY = (0x2FD8868, 0x2F43040)
MEMCPY = 0x64DF508
ROW = 0x535EF10
CHILDREN = {
    # call VA: (writer, offset from PerpDex, field key, key load)
    0x535EFC4: (0x52F6B40, 0, "books", 0x535EF91),
    0x535F007: (0x5B00700, 0x18, "funding_tracker", 0x535EFDF),
    0x535F044: (0x5A0D240, 0x188, "twap_tracker", 0x535F01D),
    0x535F085: (0x4DAA240, 0x1E0, "perp_to_annotation", 0x535F05B),
}
READ_PATH = (
    ENTRY,
    (0x2F432C8, 0x38A7EE0),
    (0x38A7F9E, 0x3072F70),
    (0x3073AE8, 0x2F4F410),
    (0x2F4F698, 0x38A45D0),
    (0x38A4696, 0x31F1170),
    (0x3073FFE, 0x3231AF0),
    (0x30745FD, 0x3135B00),
    (0x3074DD9, 0x31539A0),
    (0x3153B83, 0x37ADE80),
    (0x37ADF92, 0x326C560),
    (0x326CD3C, 0x3081350),
)
FS_OPS = (
    (0x46FC3E5, 0x46FC3F2, 0x46FC3F7, 0x46FC401),
    (0x4705F23, 0x4705F30, 0x4705F35, 0x4705F3F),
    (0x46FE964, 0x46FE970, 0x46FE975),
    (0x470C801, 0x470C80D, 0x470C811, 0x470C81A),
)


def record(**fields):
    return d([(s(k), x) for k, x in fields.items()])


def book(halfs=H("9291909190"), oids=EMPTY, cloids=H("9190"), slab=H("93900000"),
         asset=ONE, users=EMPTY, last=H("02"), total=THREE):
    return a([a([halfs, oids, cloids, slab, asset, users, last, total])])


def populated_book():
    # Exercise both halves, each priority representation, two client-id
    # directions, occupied and vacant entries, and two kinds of trigger.
    priority = H("920507")
    level = a([ZERO, ONE, pair(priority, ONE), a([a([T, priority])]), ONE, H("920205")])
    halfs = a([a([pair(H("0a"), level)]), a([pair(THREE, record(s=H("920201")))])])
    oids = pairs([(H("0a"), ZERO), (ONE, H("02"))])
    cloid = H("c410") + THREE * 16
    cloids = a([pair(u(4), a([pair(H("0a"), cloid), pair(cloid, H("0a"))]))])
    core = record(
        t=H("cc99"), S=THREE, r=TRUE, R=a([a([ONE, THREE]), H("07"), H("08")]),
        d=s("S"), c=cloid, b=a([u(5), H("10"), a([a([u(6), H("11")])])]), s=s("B"), l=H("0a")
    )
    occupied = record(o=record(p=ZERO, n=ONE, i=TRUE, r=H("02"), O=THREE, P=H("04"),
                               u=u(4), t=s("Gtc"), c=core, o=H("0a")))
    slab = a([a([occupied, record(v=THREE)]), ONE, ONE])
    short = record(s=s("B"), l=H("0a"))
    trigger = a([short, a([TRUE, H("08"), s("tp")])])
    trail = a([H("04"), H("05"), short, record(Pct=H("0d"))])
    users = pair(u(4), record(b=a([THREE, ZERO]), r=a([H("0a")]),
                              U=pairs([(ONE, record(t=trail)), (THREE, record(s=trigger))])))
    return book(halfs, oids, cloids, slab, users=users)


def funding(premiums=EMPTY, overrides=EMPTY, clamp=ZERO, amount=ZERO, perps=EMPTY,
            flag=H("c2"), multiplier=EMPTY, interest=EMPTY, clamps=EMPTY):
    return a([premiums, overrides, clamp, amount, perps, flag, multiplier, interest, clamps])


def dex(books=EMPTY, rates=funding(), twap=NO_TWAP, annotations=None):
    return a([books, rates, twap] + ([] if annotations is None else [annotations]))


def examples():
    wide = H("cd0100")
    rates = funding(
        pairs([(THREE, a([F32, NEG_ZERO, QUARTER])), (ONE, EMPTY), (wide, a([TINY]))]),
        pairs([(THREE, H("cd1234")), (ONE, ZERO)]),
        NEG_ZERO, H("ceffffffff"), a([THREE, ONE, wide]), TRUE,
        pairs([(THREE, F32), (ONE, NEG_ZERO), (wide, QUARTER)]), pair(ONE, TINY), pair(wide, F32),
    )
    notes = pairs([
        (THREE, a([T, s("Dex"), s("description"), s("name"), a([s("one"), s("two")])])),
        (ONE, H("80")),
        (wide, a([s("1970-01-01T00:00:00"), s(""), s(""), v.NIL, EMPTY])),
    ])
    yield "populated", a([dex(populated_book(), rates, v.twap_input(), notes)]), TRUE
    extreme = funding(overrides=pair(MAX, MAX), clamp=NAN, amount=MAX, perps=a([MAX, MAX]),
                      multiplier=pair(MAX, TINY))
    sparse = pairs([(MAX, record(n=s(""))), (ZERO, record(c=s("µ")))])
    yield "alternate", a([
        dex(book(asset=MAX, last=MAX, total=MAX), extreme, annotations=EMPTY),
        dex(annotations=sparse),
    ]), a([TRUE])


def reader_for(im):
    v.trackers._psllq(im)
    v.THREAD_OPS += FS_OPS
    v.thread_state(im)
    v.emulate.READERS.update({1: ENTRY[1], 2: 0x2F72BA0})
    reader = v.maps.Reader(im)
    require(reader.syms[MEMCPY] == "memcpy", "memcpy relocation")
    libc = v.emulate.base.LIBC
    addr = 0x7600002000 + 16 * list(libc).index("memcpy")

    # 0x38a7f4b loads memcpy into r12 before the first indirect call.
    # Use exactly the same modeled import as a call via the GOT.
    class Machine(reader._machine):
        def __init__(m, *args, **kw):
            super().__init__(*args, **kw)
            m.memory.statics[MEMCPY] = addr
            m.slots[addr] = libc["memcpy"]

    reader._machine = Machine
    return reader


def target_sites(im):
    def at(va, size):
        off = im.offset(va)
        return im.blob[off:off + size]

    def describe(pc, raw, label):
        lo, hi = im.fde(pc)
        return f"{pc:#x}\t{lo:#x}\t{hi:#x}\t{raw.hex()}\t{label}"

    v.check_fields(im)
    require(X.SHA256 == DIGEST and v.EXCHANGE[1]["key"] == "perp_dexs", "target")
    jump = at(0x655824, 4)
    require(0x655820 + int.from_bytes(jump, "little", signed=True) == 0x2FD8839, "arm")
    rows = ["va\tfde_start\tfde_end\tbytes\tobservation",
            f"0x655824\t-\t-\t{jump.hex()}\ttable 0x655820 + displacement = 0x2fd8839"]
    calls = [*READ_PATH, (0x5480DA2, 0x52FA060), (0x5481D52, 0x52FA060), (0x52FA189, ROW)]
    for call, (target, _, key, load) in CHILDREN.items():
        calls.append((call, target))
        address = X.decode(at, load)
        size = X.decode(at, address.next)
        require(address.op == "lea" and address.a == ("r", X.RSI), "key argument")
        require(size.op == "mov" and size.a == ("r", X.RDX) and size.b == ("i", len(key)), "key length")
        va = address.b[4]
        require(at(va, len(key)) == key.encode(), "key bytes")
        rows.append(describe(load, at(load, size.next - load), f"{key} at {va:#x}"))
    for pc, target in calls:
        instruction = X.decode(at, pc)
        require(instruction.op == "call" and instruction.target == target, hex(pc))
        im.exact_fde(target)
        rows.append(describe(pc, at(pc, 5), f"call {target:#x}"))
    for pc, raw, desc in [
        (0x2FD8858, "488dbc24380b0000", "result at rsp+0xb38"),
        (0x2FD886D, "0fb68424380b00003c09", "result tag compared to 9"),
        (0x2FD887D, "488d9424400b0000", "payload at rsp+0xb40"),
        (0x2FD88A0, "0f29842400020000", "first 16 bytes to rsp+0x200"),
        (0x2FD88AC, "4889842410020000", "last 8 bytes to rsp+0x210"),
        (0x38A7F4B, "4c8b25b675c302", "load GOT memcpy into r12"),
        (0x38A7F63, "48c1e709", "row index << 9"),
        (0x38A7F6C, "ba00020000", "copy 0x200 bytes"),
        (0x52FA0AB, "48c1e509", "writer row count << 9"),
        (0x535EF31, "4c8baef80100004983fd01ba0400000083da00", "3 or 4 fields from +0x1f8"),
        (0x535EFC1, "4d89f8", "books at +0"),
        (0x535EFFD, "498d7718", "funding_tracker at +0x18"),
        (0x535F037, "498db788010000", "twap_tracker at +0x188"),
        (0x535F075, "4981c7e0010000", "perp_to_annotation at +0x1e0"),
    ]:
        require(at(pc, len(H(raw))) == H(raw), desc)
        rows.append(describe(pc, H(raw), desc))
    return rows


def read(reader, raw, slot=1):
    # The upstream one-entry harness puts the key and value at +0x2000,
    # with the access object at +0x3000.
    require(len(raw) + len(s(v.EXCHANGE[slot]["key"])) <= 0x1000, "input size")
    result = v.read(reader, "exchange", slot, raw)
    if slot == 1:
        require(result.arm == 0x2FD8839 and ENTRY in result.calls, "perp_dexs arm")
    require(result.m.heap.next < X.HEAP_BASE + 0x170000, "heap copy limit")
    return result


def material(r, slot):
    require(r.status == "accepted" and not r.left, f"expected full read, got {r.status}, {r.left} left")
    if slot == 18:
        return v.memory_value(18, r)
    mem = r.m.memory
    stored = mem.bytes_at(r.frame + {1: 0x200, 2: 0x220}[slot], 24)
    require(mem.read(r.frame + 0xB38, 1) == 9, "vector tag")
    require(stored == mem.bytes_at(r.frame + 0xB40, 24), "vector move")
    cap, ptr, n = struct.unpack("<3Q", stored)
    stride = {1: 512, 2: 288}[slot]
    require(n <= cap and (not n or r.m.heap.size[ptr] == stride * cap), "vector allocation")
    return stored


def emit(reader, r, slot=1):
    key = ("exchange", slot)
    data = material(r, slot)
    output = []
    for layout in ("compact", "expanded"):
        trace, seen = [], []
        # Record the actual subcalls and the receiver pointers while leaving
        # every selected field instruction and every return value intact.
        machine = X.Machine

        class Observed(machine):
            def step(m, instruction):
                if instruction.va == 0x52FA189 or instruction.va in CHILDREN:
                    arg = X.R8 if instruction.va == 0x535EFC4 else X.RSI
                    seen.append((instruction.va, m.regs[arg]))
                return super().step(instruction)

        X.Machine = Observed
        try:
            frame = v.write_frame(reader, {key: data}, r.m.memory, layout, trace)
        finally:
            X.Machine = machine
        item, = (x for x in trace if (x["scope"], x["index"]) == key)
        lo, hi = item["begin"], item["end"]
        name = s(v.EXCHANGE[slot]["key"])
        require(frame[lo - len(name):lo] == name and lo < hi, "value boundary")
        if slot == 1:
            require(item["target"] == "0x52fa060", "vector writer")
            off = v.offset(reader.im, v.EXCHANGE[slot], layout)
            require(off == {"compact": 0x3AC0, "expanded": 0x4630}[layout], "layout")
            _, ptr, n = struct.unpack("<3Q", data)
            expected = []
            for index in range(n):
                dex_ptr = ptr + index * 512
                expected.append((0x52FA189, dex_ptr))
                for pc, (_, offset, _, _) in CHILDREN.items():
                    if offset != 0x1E0 or r.m.memory.read(dex_ptr + 0x1F8, 8):
                        expected.append((pc, dex_ptr + offset))
            require(seen == expected, f"nested writer trace {seen} != {expected}")
        output.append(frame[lo:hi])
    require(output[0] == output[1], "compact/expanded mismatch")
    return output[0]


def book_cases(reader):
    # Start from the recovered named representation. Change only the
    # indicated value so the same bad leaf is reachable in the Rust codec.
    level = a([a([pair(ONE, record(s=H("920201")))]), a([EMPTY])])
    source = emit(reader, read(reader, book(halfs=level), 2), 2)
    signed_min = H("d38000000000000000")
    signed_max = H("cf7fffffffffffffff")
    high_bit = H("cf8000000000000000")
    domains = [
        ("levels", H("9192"), ONE, [ZERO, H("ff"), signed_min, signed_max, high_bit, MAX]),
        ("last_trade_px", b"", H("02"), [v.NIL, ZERO, H("ff"), high_bit, MAX]),
        ("asset", b"", ONE, [ZERO, H("ff"), high_bit, MAX]),
        ("total_sz", b"", THREE, [ZERO, H("ff"), high_bit, MAX]),
    ]
    rows = ["field\tvalue\tstatus\tperp_left\tspot_left\terror_tag\tnamed_books"]
    for field, prefix, old, variants in domains:
        start = s(field) + prefix
        require(source.count(start + old) == 1, "unique book mutation")
        for value in variants:
            raw = source.replace(start + old, start + value)
            perp = read(reader, a([dex(books=raw)]))
            spot = read(reader, raw, 2)
            if spot.status == "accepted":
                require(emit(reader, spot, 2) == raw, "canonical spot book")
                nested = emit(reader, perp)
                require(s("books") + raw + s("funding_tracker") in nested, "canonical perp book")
                code = "-"
            else:
                require(rejected(spot) and rejected(perp), "paired book refusal")
                # The positional perp record still has two children to read.
                require(perp.left == spot.left + len(funding()) + len(NO_TWAP), "book consumption")
                require(perp.error[0] == spot.error[0], "book error tag")
                code = perp.error[0]
            rows.append("\t".join(map(str, [field, value.hex(), spot.status, perp.left, spot.left, code, raw.hex()])))
    print("paired book boundary outcomes", len(rows) - 1)
    return rows


def twap_cases():
    # Restrict every comparison to real values shared by these two arms.
    # Field names here refer to the named writer output.
    base = dict(asset=ONE, price=ONE, trigger=ONE, size=ONE, duration=F32,
                notional=ONE, executed=ONE, side=s("A"))
    zero_max_negative = [ZERO, MAX, H("ff")]
    for name, variants in [
        ("asset", zero_max_negative),
        ("price", [v.NIL, *zero_max_negative]),
        ("trigger", zero_max_negative),
        ("size", zero_max_negative),
        ("duration", [ZERO, NEG_ZERO, TINY, H("caff800000"), H("cabf800000"), NAN]),
        ("notional", zero_max_negative),
        ("executed", zero_max_negative),
        ("side", [s("B"), s("C")]),
    ]:
        for value in variants:
            x = {**base, name: value}
            schedule = a([H("c2"), H("c2"), x["asset"], x["side"], x["size"], x["duration"], x["price"]])
            active = a([u(1), schedule, H("02"), T, x["executed"], x["notional"], THREE])
            waiting = a([u(2), a([TRUE, x["trigger"]]), schedule, H("04")])
            yield name, value, a([EMPTY, pair(u(1), pair(ONE, active)), pair(u(2), pair(THREE, waiting))])


def compare_children(reader, populated):
    for slot, name, raw, following in [
        (2, "books", populated_book(), "funding_tracker"),
        (18, "twap_tracker", v.twap_input(), "perp_to_annotation"),
    ]:
        other = emit(reader, read(reader, raw, slot), slot)
        require(s(name) + other + s(following) in populated, "shared " + name)
        print("shared", slot, name, len(other), hashlib.sha256(other).hexdigest())
    rows = ["field\tvalue\tstatus\tleft\terror_tag\traw_tracker"]
    for name, value, raw in twap_cases():
        observations = []
        for slot, data in [(1, a([dex(twap=raw)])), (18, raw)]:
            r = read(reader, data, slot)
            if r.status == "accepted":
                require(not r.left, "tracker consumption")
            else:
                require(r.status == "returned" and r.error is not None, "tracker refusal")
            observations.append((r.status, r.left, r.error[0] if r.error else "-"))
        require(observations[0] == observations[1], "tracker disagreement")
        rows.append("\t".join(map(str, [name, value.hex(), *observations[0], raw.hex()])))
    print("paired TWAP boundary outcomes", len(rows) - 1)
    return rows


def more_examples():
    yield "empty", EMPTY
    yield "minimal", a([dex()])
    # All combinations of omitted/default annotation members. An empty
    # display name is present. The absence sentinel for this field is nil.
    defaults = [s("1970-01-01T00:00:00"), s(""), s(""), v.NIL, EMPTY]
    present = [T, s("c"), s("d"), s(""), a([s("k")])]
    rows = []
    for mask in reversed(range(32)):
        members = [present[i] if mask >> i & 1 else defaults[i] for i in range(5)]
        rows.append(a([bytes([mask]), a(members)]))
    yield "annotations", a([dex(annotations=H("dc0020") + b"".join(rows))])
    # Include distinct orders in each of the insertion-ordered tables.
    keys = [MAX, H("ce00010000"), H("cc80"), ZERO]
    numbers = [NAN, H("cbfff0000000000000"), H("cbfff8000000000100"), TINY]
    ordered = [pairs(list(zip(keys[i:] + keys[:i], numbers))) for i in range(3)]
    rates = funding(premiums=pair(MAX, a(numbers)), overrides=pairs(list(zip(keys, keys[::-1]))),
                    perps=a(keys), multiplier=ordered[0], interest=ordered[1], clamps=ordered[2])
    yield "ordered", a([dex(rates=rates)])


def changes(base):
    def replace(key, value, new):
        original = s(key) + value
        require(base.count(original) == 1, "unique mutation " + key)
        return base.replace(original, s(key) + new)

    def set_note(data):
        return H("9184") + base[2:] + s("perp_to_annotation") + data

    # Starting from a *named* materialized value keeps each invalid child
    # reachable by both the native arm and the strict Rust decoder.
    yield "bad-field", TRUE, "refused"
    yield "bad-dex", a([TRUE]), "refused"
    yield "bad-book", replace("books", EMPTY, a([TRUE])), "refused"
    yield "missing-rates", base.replace(s("default_clamp"), s("default_clamP")), "refused"
    yield "bad-formula", replace("use_binance_formula", H("c2"), ZERO), "refused"
    yield "bad-twap", replace("running_heap", EMPTY, TRUE), "refused"
    yield "negative-amount", replace("default_impact_usd", ZERO, H("ff")), "refused"
    yield "negative-key", replace("hl_only_perps", EMPTY, a([H("ff")])), "refused"
    yield "bad-premium", replace("asset_to_premiums", EMPTY, pair(ONE, a([TRUE]))), "refused"
    yield "duplicate-premiums", replace("asset_to_premiums", EMPTY, pairs([(ONE, EMPTY)] * 2)), "refused"
    for key in ("override_impact_usd", "perp_to_funding_multiplier",
                "perp_to_funding_interest_rate", "perp_to_funding_clamp"):
        item = ONE if key == "override_impact_usd" else TINY
        yield "duplicate-" + key, replace(key, EMPTY, pairs([(ONE, item)] * 2)), "refused"
    yield "duplicate-note-key", set_note(pairs([(ONE, H("80"))] * 2)), "refused"
    yield "duplicate-note-field", set_note(pair(ONE, d([(s("c"), s("x"))] * 2))), "refused"
    yield "invalid-utf8", set_note(pair(ONE, record(c=H("a1ff")))), "refused"
    yield "bad-keywords", set_note(pair(ONE, record(k=a([TRUE])))), "refused"
    yield "truncated", base[:-1], "refused"
    yield "array16", H("dc0001") + base[1:], "normalized"
    yield "wide-integer", replace("default_impact_usd", ZERO, H("cc00")), "normalized"
    yield "negative-zero-f32", replace("default_clamp", H("cb") + ZERO * 8, NEG_ZERO), "normalized"
    yield "explicit-empty-notes", set_note(EMPTY), "normalized"
    yield "explicit-defaults", set_note(pair(ONE, record(c=s(""), d=s(""), n=v.NIL, k=EMPTY))), "normalized"
    yield "duplicate-set", replace("hl_only_perps", EMPTY, a([THREE, ONE, ONE])), "normalized"
    yield "reversed-premiums", replace("asset_to_premiums", EMPTY, pairs([(THREE, EMPTY), (ONE, EMPTY)])), "normalized"


def rejected(r):
    return r.status == "returned" and r.result_tag == 2 and r.error is not None


def replay(reader, raw, check_calls=False):
    first = read(reader, raw)
    if check_calls:
        require(set(READ_PATH) <= set(first.calls), "populated reader path")
    output = emit(reader, first)
    again = read(reader, output)
    require(emit(reader, again) == output, "reread disagrees with named writers")
    return output


def controls(reader, base):
    rows = ["case\tclass\tleft\terror_tag\tinput\tencoded"]
    refused = normalized = 0
    for name, raw, kind in changes(base):
        result = read(reader, raw)
        if kind == "refused":
            require(rejected(result), f"{name}: expected refusal, got {result.status}")
            code, encoded = result.error[0], "-"
            refused += 1
        else:
            output = emit(reader, result)
            require(output != raw, "normalization control: " + name)
            require(emit(reader, read(reader, output)) == output, "control readback: " + name)
            code, encoded = "-", output.hex()
            normalized += 1
        rows.append("\t".join(map(str, [name, kind, result.left, code, raw.hex(), encoded])))
    print("controls", refused, "refused", normalized, "normalized")
    return rows


def tsv(rows):
    return ("\n".join(rows) + "\n").encode()


def main():
    image = X.load_image()
    files = {"sites.tsv": tsv(target_sites(image))}
    print("RE-009 #3923 node #115", DIGEST)
    reader = reader_for(image)
    rows = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    for name, raw, bad in examples():
        output = replay(reader, raw, name == "populated")
        require(rejected(read(reader, bad)), "wrong type " + name)
        files[name + "-1.rmp"] = output
        rows.append("\t".join([name, "exchange", "1", "perp_dexs", raw.hex(), output.hex(), bad.hex()]))
        print(name, len(raw), "->", len(output), hashlib.sha256(output).hexdigest())
    files["replay.tsv"] = tsv(rows)
    files["books.tsv"] = tsv(book_cases(reader))
    files["twap.tsv"] = tsv(compare_children(reader, files["populated-1.rmp"]))
    rows = ["fixture\tinput\tencoded"]
    for name, raw in more_examples():
        output = replay(reader, raw)
        rows.append("\t".join([name, raw.hex(), output.hex()]))
        print(name, len(raw), "->", len(output), hashlib.sha256(output).hexdigest())
        if name == "minimal":
            files["controls.tsv"] = tsv(controls(reader, output))
    files["boundary.tsv"] = tsv(rows)
    for name, raw in files.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, "changed output: " + name)
    print("slot 1 reader and both named writers agree on all six examples after reread")


if __name__ == "__main__":
    main()

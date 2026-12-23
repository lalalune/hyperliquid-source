#!/usr/bin/env python3
"""Re-derive how #115 reads four tracker fields of an Exchange state map.

Static: the target is only read and interpreted (tools/x86_115.py through the
address-maps packet's verify.py), never executed.

1. Authenticate the target, the four field arms of jump table 0x655820, each
   arm's reader call, the inner field names and the error templates.
2. Interpret map reader 0x2fd7260 on {name: value} for every field and every
   value of values(). An accepted value must write exactly the field's frame
   slots and consume the whole value; rows, vectors and sets are read back from
   the memory the reader built, and map rows must be strictly ordered by key.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_trackers.rs reads the same file.
4. Six controls must each be caught.

One instruction form is added to the harness: psllq xmm, imm8 (66 0f 73 /6) at
PSLLQ, which the shared interpreter refuses.
"""
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "maps_verify", HERE.parent / "RE-012-i11358-state-file-address-maps" / "verify.py")
maps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(maps)
small, emulate, gas, guards, x86_115 = maps.small, maps.emulate, maps.gas, maps.guards, maps.x86_115
H, s, fixmap, fixarr, bin20, TIME, SCALARS = maps.H, maps.s, maps.fixmap, maps.fixarr, maps.bin20, maps.TIME, maps.SCALARS

READERS = {22: 0x3090750, 35: 0x33C1930, 36: 0x3302C50, 52: 0x3154B50}
# index: (name, arm, reader call)
FIELDS = {
    22: ("hyperliquidity", 0x2FD90A2, 0x2FD90C5),
    35: ("multi_sig_tracker", 0x2FD7D0A, 0x2FD7D2D),
    36: ("reserve_accumulators", 0x2FD7D86, 0x2FD7DAC),
    52: ("oh", 0x2FD9674, 0x2FD9699),
}
# index: (result slot, slot the arm copies it to, row bytes)
SLOTS = {22: (0x940, 0x440, 40), 35: (0x980, 0x240, 56), 36: (0x9A0, 0x3C0, 80), 52: (0xA60, 0x400, 40)}
NAMES = {
    (0x79495C, 25): "user_to_multi_sig_signers", (0x79491E, 15): "authorizedUsers", (0x79492D, 9): "threshold",
    (0x45A090, 4): "spot", (0x794E14, 9): "order_ntl", (0x794E1D, 6): "max_px", (0x794E23, 3): "ema",
    (0x7949FB, 3): "num", (0x7949FE, 5): "denom", (0x794A03, 14): "decay_duration",
    (0x794A11, 9): "n_samples", (0x451250, 16): "last_sample_time",
    (0x79447A, 13): "spot_to_range", (0x794487, 25): "ensure_order_bucket_guard",
    (0x459B60, 8): "order_sz", (0x793EEF, 6): "points", (0x7932E6, 1): "o", (0x7939DC, 1): "p",
    (0x793F80, 11): "last_bucket", (0x793F8B, 13): "bucket_millis", (0x459FB8, 4): "pxs2", (0x7936ED, 1): "u", (0x793BF0, 1): "d",
}
ALIASES = {0x4515E0: "last_update_time", 0x4595E0: "daily_px"}
PSLLQ = 0x374CBE6
WORD = (1 << 64) - 1

emulate.READERS.update(READERS)
small.FIELDS = FIELDS
small.NAMES.update(NAMES)
small.TEMPLATES.update({at: name.encode() for (at, _), name in NAMES.items()})
small.TEMPLATES.update({at: name.encode() for at, name in ALIASES.items()})
EXTRA = [H(v) for v in gas.INTS]
CUSTOM = [H(t) for t in """d000 d0ff 9100 91ff 920501 9205c1 930501c0 91cf0000000000000005 9190 91a161 d3fffffffffffffffe 91d000
91d005 d005 cfffffffffffffffff 9205 91""".split()]


def _psllq(image):
    raw = bytes(image.blob[image.offset(PSLLQ):image.offset(PSLLQ) + 5])
    if raw != H("660f73f038"):
        raise SystemExit("psllq bytes")

    def hook(m, _row):
        x = m.xmm[0]
        m.xmm[0] = ((x & WORD) << 0x38 & WORD) | ((x >> 64) << 0x38 & WORD) << 64
        return PSLLQ + 5
    emulate.base.PC_HOOKS[PSLLQ] = hook


def h(values):
    return [v.hex() for v in values]


def entries(key, odd_keys, v):
    """A map keyed by key(i): marker forms, orders, repeated and refused keys, and pairs."""
    a = [key(i) for i in range(1, 64)]

    def as_map(keys):
        return (bytes([0x80 | len(keys)]) if len(keys) < 16 else H("de%04x" % len(keys))) + b"".join(k + v for k in keys)

    def as_seq(keys):
        return (bytes([0x90 | len(keys)]) if len(keys) < 16 else H("dc%04x" % len(keys))) + b"".join(b"\x92" + k + v for k in keys)
    orders = [a[:1], a[:2], a[:2][::-1], [a[2], a[0], a[1]], a[:21], a[:25][::-1], [a[i * 5 % 61] for i in range(61)],
              [a[0], a[0]], [a[1], a[0], a[1]], a[:30] + [a[4]]]
    out = [f(o) for o in orders for f in (as_map, as_seq)]
    out += [f([k]) for k in odd_keys for f in (as_map, as_seq)]
    one = a[0] + v
    out += [H(t) for t in ("80", "90", "de0000", "df00000000", "dc0000", "dd00000000", "c400", "c40101", "c4020506", "a0", "a161",
                           "a2fffe", "d40100", "c7", "c1", "c0", "05", "81", "91", "92", "9190", "91c0", "9180", "91c400",
                           "91c40101", "91a161", "91c1", "9192", "de", "dc00", "")]
    out += [H("de0001") + one, H("dc000192") + one, H("9191") + a[0], H("9193") + one + H("00"), H("9193") + one + H("c1"),
            H("9193") + one, H("82") + one, H("81") + a[0], H("81") + one[:-1], H("83") + one + one + a[1],
            H("83") + one + one + H("c0"), H("92") + a[0] + v]
    return out


def vectors(v):
    """A sequence of v."""
    return [fixarr([v] * n) for n in (0, 1, 2, 5, 15)] + [H("dc0010") + v * 16, H("dd00000002") + v * 2, H("92") + v] + [
        H(t) for t in ("c0", "05", "c2", "80", "8105c0", "a161", "a2fffe", "c400", "c40105", "d40100", "c1", "dc00", "dd000000",
                       "c4", "91", "")] + [fixarr([v, x]) for x in SCALARS[::4]]


def values():
    a = bin20(1)
    # 35: struct MultiSigTracker { user_to_multi_sig_signers: map of MultiSigSigners { authorizedUsers, threshold } }
    signers = [fixarr([bin20(5), bin20(4)]), H("02")]
    inner = [fixmap([(a, v)]) for v in small.struct_values(
        ("authorizedUsers", "threshold"), signers, [h(small.set_values()[::3] + vectors(a) + SCALARS), h(SCALARS + EXTRA)])]
    inner += entries(bin20, small.address_values()[::6], fixarr([fixarr([bin20(5)]), H("01")]))
    f35 = [fixarr([v]) for v in inner] + small.struct_values(
        ("user_to_multi_sig_signers",), [fixmap([(a, fixarr(signers))])], [h(SCALARS)]) + SCALARS
    # 36: map from an integer to struct ReserveAccumulator { spot, order_ntl, max_px, ema: DeterministicEma }
    ema = [H("07"), H("cb3fe0000000000000"), H("cb40ac200000000000"), TIME, H("09")]
    rows = [H("0a"), H("0b"), H("ca3fc00000"), fixarr(ema)]
    accumulators = small.struct_values(("spot", "order_ntl", "max_px", "ema"), rows,
                                       [h(SCALARS + EXTRA), h(SCALARS + EXTRA + CUSTOM), h(SCALARS + EXTRA) + guards.NUMS, h(SCALARS)])
    accumulators += [fixarr(rows[:3] + [v]) for v in small.struct_values(
        ("num", "denom", "decay_duration", "last_sample_time", "n_samples"), ema,
        [h(SCALARS) + guards.NUMS, h(SCALARS), h(SCALARS) + guards.NUMS, h(maps.times_values() + SCALARS), h(SCALARS + EXTRA)])]
    f36 = [H("8105") + v for v in accumulators] + entries(lambda i: H("ce%08x" % (i * i)), SCALARS, fixarr(rows))
    # 52: list of [time, struct OracleSnapshot { pxs2: list of three { u, p, d } }]
    entry = [TIME, H("0a"), H("0b")]
    prices = small.struct_values(("u", "p", "d"), entry, [h(maps.times_values() + SCALARS), h(SCALARS + CUSTOM), h(SCALARS + CUSTOM)])
    full = [s("u"), s("p"), s("d")]
    prices += [fixmap(list(zip(names, entry))) for names in (
        [s("last_update_time"), s("px"), s("daily_px")], [s("last_update_time"), s("p"), s("d")], [s("U"), s("p"), s("d")])]
    prices += [fixmap(list(zip(full, entry)) + [(s(n), v)]) for n, v in (("last_update_time", TIME), ("px", H("0c")), ("daily_px", H("0c")))]
    prices += [fixmap(list(zip([H("00"), H("01"), H("02")], entry)))]
    e = fixarr(entry)
    other = fixarr([H("b3") + b"2024-01-02T03:04:06", H("9105"), H("9206c0")])

    def snapshot(elements):
        return fixarr([TIME, fixarr([elements])])
    f52 = [fixarr([snapshot(fixarr([fixarr([v, e, e])]))]) for v in prices]
    f52 += [fixarr([snapshot(fixarr([v]))]) for v in vectors(e) + [fixarr([e] * 4), fixarr([e, other, e]), fixarr([e, e, other]), H("c403050607")]]
    f52 += [fixarr([snapshot(v)]) for v in vectors(fixarr([e, other, e]))]
    f52 += [fixarr([fixarr([TIME, v])]) for v in small.struct_values(("pxs2",), [fixarr([fixarr([e, e, e])])], [h(SCALARS)])]
    f52 += [fixarr([fixarr([v, fixarr([fixarr([])])])]) for v in maps.times_values() + SCALARS]
    f52 += vectors(snapshot(fixarr([]))) + [fixarr([H("93") + snapshot(fixarr([]))[1:] + H("c0")]), fixarr([fixarr([TIME])]),
                                            fixarr([H("90")]), fixarr([H("c400")]), fixarr([H("c40105")]), fixarr([H("80")])]
    # 22: struct Hyperliquidity { spot_to_range: map from an integer to an optional
    #     Range { order_sz, points: list of { o, p } }, ensure_order_bucket_guard }
    guard, point = fixarr([H("05"), H("06")]), fixarr([H("01"), H("02")])
    span = [H("0b"), fixarr([point, fixarr([H("c0"), H("03")])])]

    def book(v):
        return fixarr([fixmap([(H("07"), v)]), guard])
    f22 = [book(v) for v in small.struct_values(("order_sz", "points"), span, [h(SCALARS + EXTRA + CUSTOM), h(vectors(point) + SCALARS)])]
    f22 += [book(fixarr([H("0b"), fixarr([v])])) for v in small.struct_values(
        ("o", "p"), [H("01"), H("02")], [h(SCALARS + EXTRA), h(SCALARS + CUSTOM)])]
    f22 += [fixarr([v, guard]) for v in entries(lambda i: H("ce%08x" % (i * i)), SCALARS[::2], fixarr(span)) + [
        fixmap([(H("07"), H("c0")), (H("06"), fixarr(span))])]]
    f22 += small.struct_values(("spot_to_range", "ensure_order_bucket_guard"), [fixmap([(H("07"), fixarr(span))]), guard],
                               [h(SCALARS), h(SCALARS + [H("920500"), H("81a0c0"), H("9105"), H("c4020506")])])
    out = {22: f22 + SCALARS, 35: f35, 36: f36, 52: f52}
    return {i: list(dict.fromkeys(small.scalars.VALUES + [v.hex() or "-" for v in out[i]])) for i in out}


small.VALUES = VALUES = values()
if max(len(v) for index in VALUES for v in VALUES[index]) >= 2 * 0xF00:
    raise SystemExit("value longer than the harness input buffer")


def time(row, at):
    return "%08x:%d:%d" % struct.unpack_from("<III", row, at)


def words(row):
    return struct.unpack("<%dQ" % (len(row) // 8), row)


def vector(memory, header, stride):
    """(capacity, pointer, length) of a Vec."""
    capacity, pointer, size = header
    if size > capacity:
        raise AssertionError("vector capacity")
    return [memory.bytes_at(pointer + stride * i, stride) for i in range(size)]


def row_code(index, memory, row):
    w = words(row)
    if index == 35:
        members = small.tree(memory, w[3], w[4], w[5])
        return "%s=%d/%s" % (row[:20].hex(), w[6], "+".join(m.hex() for m in members) or "-")
    if index == 36:
        # ema { num, denom, decay_duration, n_samples, last_sample_time }, spot, order_ntl, max_px
        at = time(row, 40) if struct.unpack_from("<I", row, 40)[0] else "none"
        return "%d=%d/%d/%016x/%016x/%016x/%016x/%s/%d" % (w[0], w[7], w[8], w[9], w[1], w[2], w[3], at, w[4])
    if index == 52:
        records = []
        for record in vector(memory, w[2:5], 96):
            records.append("+".join("%s/%d/%d" % (time(record, at + 16), *struct.unpack_from("<QQ", record, at)) for at in (0, 32, 64)))
        return "%s=%s" % (time(row, 0), "|".join(records) or "-")
    if w[1] == 1 << 63:
        return "%d=none" % w[0]
    points = []
    for point in vector(memory, w[1:4], 24):
        tag, o, p = words(point)
        if tag & 0xFFFFFFFF > 1:
            raise AssertionError("tag %#x" % tag)
        points.append("%s/%d" % (o if tag & 1 else "none", p))
    return "%d=%d/%s" % (w[0], w[4], "+".join(points) or "-")


def accepted(index, res):
    result, stored, stride = SLOTS[index]
    memory, frame = res.m.memory, res.frame
    writes = {k for k in res.writes if k not in small.TEMPS}
    if index == 22:
        if writes != {0x440, 0x448, 0x458, 0x468, 0x940, 0x950}:
            raise AssertionError("writes %s" % sorted(hex(k) for k in writes))
    elif writes != {result, result + 16, stored, stored + 16}:
        raise AssertionError("writes %s" % sorted(hex(k) for k in writes))
    elif memory.bytes_at(frame + result, 32) != memory.bytes_at(frame + stored, 32):
        raise AssertionError("the arm's copy differs")
    capacity, pointer, head, length = (memory.read(frame + stored + 8 * i, 8) for i in range(4))
    if length > capacity or length and head >= capacity:
        raise AssertionError("ring %d %d %d" % (capacity, head, length))
    rows = [memory.bytes_at(pointer + stride * ((head + i) % capacity), stride) for i in range(length)]
    if index != 52:
        keys = [r[:20] if index == 35 else words(r)[0] for r in rows]
        if any(a >= b for a, b in zip(keys, keys[1:])):
            raise AssertionError("order")
    out = "%s:%d:%s" % ("list" if index == 52 else "map", length, ",".join(row_code(index, memory, r) for r in rows))
    if index == 22:
        out += ";bg:%d:%d" % (memory.read(frame + 0x468, 8), memory.read(frame + 0x460, 8))
    return out


small.accepted, small.error = accepted, maps.error
derive, render = small.derive, small.render


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != small.SHA256:
        raise SystemExit("target digest mismatch")
    image = x86_115.Image(blob)
    _psllq(image)
    small.check_static(image)
    reader = maps.Reader(image)
    rows = derive(reader, fields=FIELDS)
    text = render(rows)
    path = HERE / "records.tsv"
    if "--write" in sys.argv:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("records.tsv differs from the derived rows")
    for index in FIELDS:
        by = {}
        for row in rows:
            if row[0] == index:
                by[row[4].split(":")[0]] = by.get(row[4].split(":")[0], 0) + 1
        print("field %2d %-22s %s" % (index, FIELDS[index][0], " ".join("%s=%d" % kv for kv in sorted(by.items()))))
    caught = 0

    def control(label, only="", **kw):
        """Rerun every sixth value of one field (or those holding `only`) with a change; it must differ from the records."""
        nonlocal caught
        index = kw["fields"][0]
        expected = [r for r in rows if r[0] == index and s(only).hex()[2:] in r[2]][::1 if only else 6]
        small.VALUES = {index: [r[2] for r in expected]}
        try:
            hit = derive(reader, **kw) != expected
        except (AssertionError, x86_115.Halt):
            hit = True
        small.VALUES = VALUES
        caught += hit
        print("control %s:" % label, "caught" if hit else "MISSED")
    for addr, byte in ((0x2FD96C6, 0x01), (0x30917AF, 0xB8), (0x31708D1, 0x74)):
        if blob[image.offset(addr)] != byte:
            raise SystemExit("control byte %#x" % addr)
    control("1 (0x2fd96c4 field 52 Err test cmp $1 -> $2)", patches={0x2FD96C6: 0x02}, fields=[52])
    control("2 (key reserve_accumulatorS)", fields=[36], rename="reserve_accumulatorS")
    control("3 (0x30917ae default bucket_millis $3000 -> $3001)", patches={0x30917AF: 0xB9}, fields=[22])
    control("4 (0x31708d1 alias daily_px test je -> jne)", only="daily_px", patches={0x31708D1: 0x75}, fields=[52])
    for n, old, new in ((5, "=11/1/2+none/3;", "=11/1/3+none/2;"), (6, "/10/11+", "/11/10+")):
        flipped = text.replace(old, new, 1)
        hit = flipped != text and flipped != render(rows)
        caught += hit
        print("control %d (records row, %s -> %s):" % (n, old, new), "caught" if hit else "MISSED")
    if caught != 6:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d controls=6/6 OK" % (len(rows), len(FIELDS)))


if __name__ == "__main__":
    main()

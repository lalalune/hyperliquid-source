#!/usr/bin/env python3
"""Re-derive how #115 reads Exchange field 58 `msc` of a state file.

Static: the target is only read and interpreted (tools/x86_115.py through the
votes packet's verify.py), never executed.

1. Authenticate the target, entry 58 of jump table 0x655820, its call of the
   reader 0x31050e0, the inner field names and the error templates.
2. Interpret map reader 0x2fd7260 on {"msc": value} for every value of
   values(). An accepted value must write exactly the field's frame slots;
   bytes it leaves unread are counted in the row (+left:N). The rows of the
   ring maps, the vectors and the address set are read back from the memory the
   reader built; keys must be strictly ordered.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_misc.rs reads the same file.
4. Six controls must each be caught.

RE-004-i3908-exchange-misc-decoder-115 interprets the reader 0x31050e0 alone on
167 vectors; this packet goes through the map reader and varies one element at
a time.
"""
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "votes_verify", HERE.parent / "RE-012-i11358-state-file-votes" / "verify.py")
votes = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = votes  # its worker processes look the module up by name
_spec.loader.exec_module(votes)
accounts, trackers, maps, small, emulate, gas, guards, x86_115 = (
    votes.accounts, votes.trackers, votes.maps, votes.small, votes.emulate, votes.gas, votes.guards, votes.x86_115)
H, s, fixmap, fixarr, bin20, TIME, SCALARS = maps.H, maps.s, maps.fixmap, maps.fixarr, maps.bin20, maps.TIME, maps.SCALARS
EXTRA, CUSTOM, h, many, ordered, ring, words = (
    votes.EXTRA, votes.CUSTOM, votes.h, votes.many, votes.ordered, votes.ring, votes.words)

INDEX = 58
READER = 0x31050E0
FIELDS = {INDEX: ("msc", 0x2FD8149, 0x2FD8164)}
START = 0x3D88
# the frame slots the arm writes itself (it copies the rest with memcpy)
WRITES = {0x3D88, 0x3D90, 0x3DA0, 0x720, 0x730}
NAMES = {
    (0x459E64, 4): "mtpt", (0x459E8C, 4): "time", (0x7942BC, 3): "uta", (0x7942BF, 3): "mou", (0x7942C2, 3): "sgd", (0x7942C5, 3): "sog",
    (0x7942C8, 3): "tde", (0x7942CB, 3): "tce", (0x7942CE, 3): "pmc", (0x7942D1, 3): "sre", (0x7942D4, 3): "vpv", (0x7942D7, 3): "aci",
    (0x79485B, 7): "version",
}
STRUCT = ("uta", "mou", "sgd", "sog", "tde", "tce", "i", "mtpt", "pmc", "sre", "vpv", "aci")

votes.FIELDS = votes.small.FIELDS = FIELDS
emulate.READERS.update({INDEX: READER})
small.NAMES.update(NAMES)
small.TEMPLATES.update({at: name.encode() for (at, _), name in NAMES.items()})


def values():
    a, b, c = bin20(1), bin20(2), bin20(3)
    none, empty = H("c0"), H("90")
    times, ints, addresses = h(maps.times_values() + SCALARS), h(SCALARS + EXTRA + CUSTOM), small.address_values()
    base = [empty, fixarr([fixarr([empty] * 3), H("00")]), none, H("920506"), H("c3"), H("c2"), none, H("07"), TIME, empty, empty, H("08")]

    def pairs(key, odd, v):
        return votes.accounts_pairs(key, odd, v)
    held = votes.variant_values(("technical", "treasury"), ["c0", "00", "90"])
    account = small.struct_values(("x", "y"), [H("05"), H("00")], [ints, held])
    # a tuple is not read from a map, so every second (map) form is refused
    uta = [fixarr([fixarr([a, v])]) for v in account] + pairs(bin20, addresses[::2], H("9205a87472656173757279"))
    prices = [fixarr([fixarr([H("05"), v])]) for v in [H(v) for v in gas.INTS] + CUSTOM] + votes.vectors(H("920506")) + [
        fixarr([v]) for v in [fixarr([v, H("06")]) for v in SCALARS + EXTRA] + [
            H("9105"), H("93050607"), H("c4020506"), H("c40105"), empty, none, H("810506")]] + [H("9392050692040792050c")]
    updates = [fixarr([v, empty, empty]) for v in prices] + [fixarr([empty, v, empty]) for v in prices[::9]] + [fixarr([empty, empty, v]) for v in prices[::9]] + [
        fixarr([empty] * n) for n in (0, 1, 2, 4)] + [H("c403010203"), H("c400"), H("80"), fixmap([(H("00"), empty), (H("01"), empty), (H("02"), empty)]), none, H("05"), s("abc"), H("93c0c0c0")]
    oracle = small.struct_values(("u", "l"), [fixarr([empty] * 3), H("00")], [h(updates), votes.variant_values(("Oracle", "ReferenceOracle"), ["c0", "00", "90"])])
    guard = small.struct_values(("last_bucket", "bucket_millis"), [H("05"), H("06")], [ints, ints])
    pair = [none] + [fixarr([v, H("c3")]) for v in SCALARS + EXTRA] + [fixarr([H("05"), v]) for v in SCALARS] + [
        H(v) for v in "90 9105 9305c3c0 c400 c4020501 c40105 80 8105c3 9205 92 c1".split()]
    reports = small.struct_values(("version", "time"), [c, TIME], [h(addresses), times])
    versions = [fixarr([fixarr([a, v])]) for v in reports] + pairs(bin20, SCALARS[::4], fixarr([c, TIME]))
    users = votes.vectors(a) + [fixarr([v]) for v in addresses] + [fixarr(v) for v in ([b, a], [a, a], [c, a, b, a])] + [
        H("dc001e") + b"".join(bin20(i * 7 % 25) for i in range(30))]
    elements = [h(uta), h(oracle), guards.NUMS + ["c0"], h(guard), h(SCALARS), h(SCALARS), h(pair), ints, times, h(users), h(versions), ints]
    out = small.struct_values(STRUCT, base, elements)
    out += [fixarr(base[:n]) for n in range(13)] + [fixmap([(s(k), v) for k, v in list(zip(STRUCT, base))[:n]]) for n in range(13)]
    big = [fixarr([bin20(i * 7 % 101), fixarr([H("%02x" % i), H("01")])]) for i in range(70)]
    out += [fixarr([H("dc%04x" % n) + b"".join(big[:n])] + base[1:]) for n in (16, 63, 64, 65, 70)]
    return {INDEX: [v for v in dict.fromkeys(small.scalars.VALUES + [v.hex() or "-" for v in SCALARS + out]) if len(v) < 2 * 0xE80]}


small.VALUES = VALUES = values()


def held_rows(memory, at):
    """The rows of `uta`: a ring of at most 64 rows, or a BTreeMap."""
    first, node, height, length = words(memory.bytes_at(at, 32))
    if first != 1 << 63:
        if length > 64:
            raise AssertionError("ring of %d" % length)
        return [(r[:20], words(r[24:32])[0], r[32]) for r in ring(memory, at, 40)]
    out = []

    def visit(node, height):
        n = memory.read(node + 406, 2)
        for i in range(n + 1):
            if height:
                visit(memory.read(node + 408 + 8 * i, 8), height - 1)
            if i < n:
                out.append((memory.bytes_at(node + 184 + 20 * i, 20), memory.read(node + 16 * i, 8), memory.read(node + 16 * i + 8, 1)))
    visit(node, height)
    if len(out) != length:
        raise AssertionError("tree length")
    return out


def misc(memory, at):
    row = memory.bytes_at(at, 0xF8)
    w = words(row)
    clock = lambda raw: "%08x:%d:%d" % struct.unpack("<III", raw)
    held = ["%s=%d/%d" % (k.hex(), n, votes.flag(kind)) for k, n, kind in ordered(held_rows(memory, at + 0x60), lambda r: r[0])]
    prices = "|".join(many("%d/%d" % tuple(words(r)) for r in trackers.vector(memory, w[2 + 3 * i:5 + 3 * i], 16)) for i in range(3))
    reports = ["%s=%s/%s" % (r[:20].hex(), r[33:53].hex() if votes.flag(r[32]) else "none", clock(r[20:32]))
               for r in ordered(ring(memory, at + 0x80, 56), lambda r: r[:20])]
    if row[0xA8] > 2:
        raise AssertionError("pair tag")
    return "misc:%s;%s/%d;%s;%d/%d;%d;%d;%s;%d;%s;%s;%s;%d" % (
        many(held), prices, votes.flag(row[0x58]), "%016x" % w[1] if votes.flag(w[0]) else "none", w[0xB8 // 8], w[0xB0 // 8],
        votes.flag(row[0xF4]), votes.flag(row[0xF5]), "none" if row[0xA8] == 2 else "%d/%d" % (w[0xA0 // 8], row[0xA8]), w[0xC8 // 8], clock(row[0xE8:0xF4]),
        many(u.hex() for u in small.tree(memory, *w[0xD0 // 8:0xE8 // 8])), many(reports), w[0xC0 // 8])


def accepted(index, res):
    writes = {k for k in res.writes if k not in small.TEMPS}
    if writes != WRITES:
        raise AssertionError("writes %s" % sorted(hex(k) for k in writes))
    return misc(res.m.memory, res.frame + START)


small.accepted = accepted


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != small.SHA256:
        raise SystemExit("target digest mismatch")
    image = x86_115.Image(blob)
    trackers._psllq(image)
    for pc in dict.fromkeys(accounts.PSLLQ + votes.PSLLQ):
        accounts._psllq(image, pc)
    for pc in dict.fromkeys(accounts.FS + votes.FS):
        accounts._fs(image, pc)
    for pc in votes.MOVHLPS:
        votes._movhlps(image, pc)
    small.check_static(image)
    reader = accounts.Reader(image)
    rows = votes.derive_all(reader)
    records = small.render(rows)
    path = HERE / "records.tsv"
    if "--write" in sys.argv:
        path.write_text(records)
    elif path.read_text() != records:
        raise SystemExit("records.tsv differs from the derived rows")
    by = {}
    for row in rows:
        by[row[4].split(":")[0]] = by.get(row[4].split(":")[0], 0) + 1
    print("field %d msc %s" % (INDEX, " ".join("%s=%d" % kv for kv in sorted(by.items()))))
    caught = 0

    def control(label, only="", **kw):
        """Rerun every 19th value (or those holding `only`) with a change; it must differ from the records."""
        nonlocal caught
        expected = [r for r in rows if only in r[2]][::1 if only else 19]
        small.VALUES = {INDEX: [r[2] for r in expected]}
        try:
            hit = small.derive(reader, fields=[INDEX], **kw) != expected
        except (AssertionError, x86_115.Halt):
            hit = True
        small.VALUES = VALUES
        caught += hit
        print("control %s:" % label, "caught" if hit else "MISSED")
    for addr, byte in ((0x2FD8193, 0x02), (0x3106BD6, 0xE8), (0x46F3D98, 0x99)):
        if blob[image.offset(addr)] != byte:
            raise SystemExit("control byte %#x" % addr)
    control("1 (0x2fd8190 Err test cmp $2 -> $3)", patches={0x2FD8193: 0x03})
    control("2 (key msC)", rename="msC")
    control("3 (0x3106bd5 default mtpt 1000 -> 1001)", only="9290929390909000", patches={0x3106BD6: 0xE9})
    control("4 (0x46f3d97 setns -> sets in the Duration helper)", only="d3ffffffffffffffff", patches={0x46F3D98: 0x98})
    for n, old, new in ((5, "=127/0;", "=127/1;"), (6, ";10512000/3000;", ";10512001/3000;")):
        flipped = records.replace(old, new, 1)
        hit = flipped != records and flipped != small.render(rows)
        caught += hit
        print("control %d (records row, %s -> %s):" % (n, old, new), "caught" if hit else "MISSED")
    if caught != 6:
        raise SystemExit("a control was missed")
    print("rows=%d fields=1 controls=6/6 OK" % len(rows))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Re-derive how #115 reads the five address-keyed map fields of an Exchange state map.

Static: the target is only read and interpreted (tools/x86_115.py through the
small-records packet's emulate.py), never executed.

1. Authenticate the target, the five field arms of jump table 0x655820, each
   arm's reader call, the inner field and variant names and the error templates.
2. Interpret map reader 0x2fd7260 on {name: value} for every field and every
   value of values(). An accepted value must write exactly the field's frame
   slots and consume the whole value; the map is read back from the ring
   (capacity, pointer, head, length) the reader built and must be strictly
   ordered by address.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_maps.rs reads the same file.
4. Five controls must each be caught.

Beyond the small-records harness, the GOT slot 0x64dfb50 of memcmp is filled
in, because the sorts load it into a register before calling it, and the date
parse error constructor 0x30464c0 is recorded like the other ones.
"""
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SMALL = HERE.parent / "RE-012-i11358-state-file-small-records"
_spec = importlib.util.spec_from_file_location("small_verify", SMALL / "verify.py")
small = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(small)
emulate, gas, guards, scalars, times = small.emulate, small.gas, small.guards, small.scalars, small.times
x86_115 = small.x86_115

SHA256 = small.SHA256
READERS = {19: 0x330D750, 21: 0x336FF60, 34: 0x3366C00, 40: 0x3352840, 49: 0x31E03E0}
# index: (name, arm, reader call)
FIELDS = {
    19: ("user_to_display_name", 0x2FD91DB, 0x2FD9201),
    21: ("user_to_scheduled_cancel", 0x2FD8B4D, 0x2FD8B73),
    34: ("user_to_evm_state", 0x2FD7E68, 0x2FD7E8E),
    40: ("staking_link_tracker", 0x2FD8362, 0x2FD8385),
    49: ("user_to_evm_to_l1_wei_remaining", 0x2FD8289, 0x2FD82AF),
}
# index: (result slot, slot the arm copies it to, row bytes, value offset)
SLOTS = {19: (0x920, 0x1A0, 48, 24), 21: (0x680, 0x1C0, 48, 24), 34: (0x6C0, 0x1E0, 56, 24),
         40: (0x9E0, 0x260, 41, 20), 49: (0xA40, 0x3E0, 32, 24)}
NAMES = {(0x793679, 1): "t", (0x7932E7, 1): "n", (0x79485A, 1): "g", (0x7932E5, 1): "b", (0x793E68, 1): "T",
         (0x79501F, 21): "user_to_staking_link2", (0x796662, 12): "staking_user", (0x796656, 12): "trading_user"}
VARIANTS = ((0x7DA1D7, "Requested"), (0x7DA1E0, "TradingUser"), (0x7DA1EB, "StakingUser"))
VARIANT_TABLE = 0x6491E68
MEMCMP_GOT = 0x64DFB50
PARSE_ERROR = 0x30464C0     # Error::custom(chrono ParseError), kind in sil (times packet)
H, s, fixmap, fixarr, bin20, ADDR = small.H, small.s, small.fixmap, small.fixarr, small.bin20, small.ADDR
TIME = s("2024-01-02T03:04:05.678")

emulate.READERS.update(READERS)
small.READERS = emulate.READERS
small.FIELDS = FIELDS
small.NAMES.update(NAMES)
small.TEMPLATES.update({at: name.encode() for (at, _), name in NAMES.items()})
small.TEMPLATES.update({at: name.encode() for at, name in VARIANTS})
small.TEMPLATES.update({0x79DCE8: b"duplicate key"})


class Reader(emulate.Reader):
    def __init__(self, image):
        super().__init__(image)
        inner = self._machine

        class Machine(inner):
            def __init__(m, *a, **k):
                super().__init__(*a, **k)
                libc = emulate.base.LIBC
                target = 0x7600002000 + 16 * list(libc).index("memcmp")
                m.memory.statics[MEMCMP_GOT] = target
                m.slots[target] = libc["memcmp"]
                parse = m.calls[PARSE_ERROR]

                def parse_error(m):
                    at, kind = m.regs[x86_115.RDI], m.regs[x86_115.RSI] & 0xFF
                    parse(m)
                    m.memory.write(at + 8, 8, 0)
                    m.memory.write(at + 16, 8, 1)
                    m.memory.write(at + 24, 8, emulate.ERROR_MARK + len(m.errors))
                    m.errors.append({"kind": kind})
                m.calls[PARSE_ERROR] = parse_error
        self._machine = Machine


_unexpected = scalars.unexpected
scalars.unexpected = lambda args: "unit_variant" if args[0] == 0x0D else _unexpected(args)


def pair(k, v):
    return fixarr([k, v])


def times_values():
    return [s(t) for t in ("2024-01-02T03:04:05.678", "2024-01-02T03:04:05", "1970-01-01T00:00:00", "2024-02-30T00:00:00",
                           "2024-01-02t03:04:05", "", "2024-01-02", "2024-01-02T03:04:05x", "2024-01-02T23:59:60",
                           "0000-01-01T00:00:00", "-1-01-01T00:00:00", "é", "2024-13-01T00:00:00")]


SCALARS = [H(t) for t in """00 7f ccff cdffff ceffffffff cfffffffffffffffff cf8000000000000000 d000 d07f d080 ff e0 d3ffffffffffffffff
c0 c1 c2 c3 ca3f800000 cb3ff0000000000000 cb7ff8000000000000 a0 a161 a2fffe c400 c40101 c4026162 90 9105 91c0 920506 80 8105c0
81c0c0 d40100 d5000102 c70100 c70000 cc cd01 ca00 d9 d905 dc dc00 de df000000 d4 c4 c402""".split()]


def value_encodings(index):
    if index == 19:
        return SCALARS + [s(t) for t in ("name", "é", "€uro", "a" * 40, "\n\\\"", "\x00")] + [
            H(t) for t in ("d90161", "da00026162", "db0000000161", "c50003616263", "c6000000026162", "c402c3a9", "c402c328",
                           "a2c328", "a3e282ac", "a2e282", "a361", "c40361", "d903ff6161", "b4" + "ff" * 20)]
    if index == 49:
        return SCALARS + [H(v) for v in gas.INTS]
    if index == 21:
        t, n = ("t", "n"), [TIME, H("05")]
        return SCALARS + small.struct_values(t, n, [[v.hex() for v in times_values() + SCALARS],
                                                    [v.hex() for v in SCALARS] + gas.INTS[::3]])
    if index == 34:
        base = [H("01"), H("02"), H("c3"), TIME]
        ints = [v.hex() for v in SCALARS]
        return SCALARS + small.struct_values(("g", "t", "b", "T"), base,
                                             [ints, ints, ints, [v.hex() for v in times_values() + SCALARS]])
    # StakingLink: variant identifier, one-entry map, struct variant with one address
    names = ("Requested", "TradingUser", "StakingUser")
    a = bin20(9)
    out = list(SCALARS)
    ids = [s(n) for n in names] + [H("0%d" % i) for i in range(5)] + [
        b"\xc4" + bytes([len(n)]) + n.encode() for n in names] + [
        s(t) for t in ("requested", "Request", "TradingUsex", "stakingUser", "")] + [
        H(t) for t in ("cc02", "cf0000000000000001", "d001", "ff", "c0", "c2", "ca3f800000", "90", "80", "c1", "d40100",
                       "a2fffe", "c402fffe", "a5", "c4")]
    for i in ids:
        out += [i, fixmap([(i, fixarr([a]))]), pair(i, a)]
    for i, field in enumerate(("staking_user", "staking_user", "trading_user")):
        other = "trading_user" if field == "staking_user" else "staking_user"
        for payload in small.struct_values((field,), [a], [[v.hex() for v in small.address_values()[::7] + SCALARS]]) + [
                fixmap([(s(other), a)]), fixmap([(s(other), a), (s(field), bin20(8))])] + SCALARS:
            out.append(fixmap([(H("0%d" % i), payload)]))
    v = fixmap([(H("01"), fixarr([a]))])
    out += [H("82") + v[1:] + v[1:], H("de0001") + v[1:], H("df00000001") + v[1:], H("de0000"), H("df00000002") + v[1:], v[:1]]
    return out


def containers(index):
    """The map itself: marker forms, orders, repeated keys, pairs and keys."""
    v = {19: s("ab"), 21: fixarr([H("c0"), H("05")]), 34: fixarr([H("01"), H("02"), H("c3")]),
         40: fixmap([(H("02"), fixarr([bin20(7)]))]), 49: H("05")}[index]
    a = [bin20(i) for i in range(1, 64)]

    def as_map(keys):
        body = b"".join(k + v for k in keys)
        return (bytes([0x80 | len(keys)]) if len(keys) < 16 else H("de%04x" % len(keys))) + body

    def as_seq(keys):
        body = b"".join(b"\x92" + k + v for k in keys)
        return (bytes([0x90 | len(keys)]) if len(keys) < 16 else H("dc%04x" % len(keys))) + body
    orders = [a[:1], a[:2], a[:2][::-1], [a[2], a[0], a[1]], a[:20], a[:25][::-1], [a[i * 7 % 31] for i in range(31)],
              [a[i * 5 % 61] for i in range(61)], [a[0], a[0]], [a[1], a[0], a[1]], a[:30] + [a[4]], [s(ADDR), b"\xc4\x14" + b"\xab" * 20],
              [s(ADDR), s(ADDR[2:].upper())], [s("0x" + " " * 40), b"\xc4\x14" + bytes(20)]]
    out = [f(o) for o in orders for f in (as_map, as_seq)]
    # ext keys whose type byte is negative: the type is read before the body
    out += [as_map([H(k)]) for k in ("d4ff00", "d48000", "d47f00", "c714ff" + "01" * 20, "c71480", "c71400", "d8ff" + "01" * 16)]
    out += [as_map([k]) for k in small.address_values()[::3]] + [as_seq([k]) for k in small.address_values()[::5]]
    one = a[0] + v
    out += [H(t) for t in ("80", "90", "de0000", "df00000000", "dc0000", "dd00000000", "c400", "c500", "c50000", "c40101",
                           "c4020506", "a0", "a161", "a2fffe", "d40100", "d400", "c7", "c1", "81", "91", "82", "92", "9190",
                           "91c0", "9180", "9105", "91c400", "91c40101", "91c4020102", "91a161", "91a2fffe", "91d40100",
                           "91c1", "9192", "de", "de00", "dc", "dc00", "8105", "81c0c0", "")]
    out += [H("de0001") + one, H("df00000001") + one, H("dc000192") + one, H("91dc0002") + one, H("91dd00000002") + one,
            H("9191") + a[0], H("9193") + one + H("00"), H("9193") + one + H("c1"), H("9193") + one, H("9292") + one,
            H("82") + one, H("82") + one + a[1], H("81") + a[0], H("81") + a[0][:-1], H("81") + one[:-1],
            # a repeated address, then an entry that fails
            H("83") + one + one + a[1], H("83") + one + one + H("c0"), H("93") + (H("92") + one) * 2 + H("c0"),
            H("8192") + one, H("92") + a[0] + v, H("91") + a[0]]
    return out


def whole(index, value):
    return fixmap([(bin20(1), value)])


def values():
    out = {}
    for index in FIELDS:
        if index == 40:
            name = s("user_to_staking_link2")
            inner = [fixmap([(bin20(1), v)]) for v in value_encodings(index)] + containers(index)
            rows = [fixarr([v]) for v in inner] + [fixmap([(name, v)]) for v in containers(index)[:12]]
            rows += small.struct_values(("user_to_staking_link2",), [fixmap([(bin20(1), fixmap([(H("00"), fixarr([bin20(2)]))]))])],
                                        [[v.hex() for v in SCALARS]])
            rows += SCALARS
        else:
            rows = [whole(index, v) for v in value_encodings(index)] + containers(index)
        out[index] = list(dict.fromkeys(scalars.VALUES + [v.hex() or "-" for v in rows]))
    return out


small.VALUES = VALUES = values()


def value_code(index, memory, row):
    word = [struct.unpack_from("<Q", row, 8 * i)[0] for i in range(len(row) // 8)]

    def time(at):
        return "%08x:%d:%d" % struct.unpack_from("<III", row, at)
    if index == 19:
        capacity, pointer, size = word
        text = memory.bytes_at(pointer, size) if size else b""
        text.decode()
        if capacity < size:
            raise AssertionError("string capacity")
        return text.hex() or "-"
    if index == 21:
        return "%s/%d" % (time(8) if struct.unpack_from("<I", row, 8)[0] else "none", word[0])
    if index == 34:
        if row[28] > 1:
            raise AssertionError("flag %d" % row[28])
        return "%d/%d/%d/%s" % (word[0], word[1], row[28], time(16))
    if index == 40:
        if row[0] > 2:
            raise AssertionError("variant %d" % row[0])
        return "%s/%s" % (("requested", "trading_user", "staking_user")[row[0]], row[1:21].hex())
    return str(word[0])


def accepted(index, res):
    result, stored, stride, offset = SLOTS[index]
    memory, frame = res.m.memory, res.frame
    written = {k for k in res.writes if k not in small.TEMPS}
    if written - {result, result + 16, stored, stored + 16}:
        raise AssertionError("writes %s" % sorted(hex(k) for k in written))
    if memory.bytes_at(frame + result, 32) != memory.bytes_at(frame + stored, 32):
        raise AssertionError("the arm's copy differs")
    capacity, pointer, head, length = (memory.read(frame + result + 8 * i, 8) for i in range(4))
    if length > capacity or length and head >= capacity:
        raise AssertionError("ring %d %d %d" % (capacity, head, length))
    out, last = [], b""
    for i in range(length):
        row = memory.bytes_at(pointer + stride * ((head + i) % capacity), stride)
        if row[:20] <= last:
            raise AssertionError("order")
        last = row[:20]
        out.append(last.hex() + "=" + value_code(index, memory, row[offset:]))
    return "map:%d:%s" % (length, ",".join(out))


_error = small.error


def error(res):
    if res.record and "kind" in res.record:
        return "parse:" + times.KINDS[res.record["kind"]][0]
    return _error(res)


small.accepted, small.error = accepted, error
derive, render = small.derive, small.render


def check_static(image):
    small.check_static(image)
    relative = image.relative()
    for i, (at, name) in enumerate(VARIANTS):
        slot = VARIANT_TABLE + 16 * i
        size = struct.unpack_from("<Q", image.blob, image.offset(slot + 8))[0]
        if relative.get(slot) != at or size != len(name):
            raise AssertionError("variant %s" % name)


# Outcomes of three fields of the small-records packet that its records.tsv does not cover
EARLIER = {
    ("pvs", "92a2fffe05"): "utf8:0:1", ("pvs", "92d9"): "eof_data", ("pvs", "92d905"): "eof_data:simple",
    ("pvs", "92de"): "eof_data", ("pvs", "92c40101"): "invalid_type:bytes",
    ("initial_usdc_evm_system_balance", "a2fffe"): "utf8:0:1", ("initial_usdc_evm_system_balance", "d9"): "eof_data",
    ("pmi", "d4ff00"): "invalid_value:signed:-1", ("pmi", "d40100"): "invalid_type:bytes",
}


def check_earlier(reader):
    for (name, value), want in EARLIER.items():
        res = reader.run(name, H(value))
        if res.status != "returned" or error(res) != want:
            raise AssertionError("%s %s" % (name, value))


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != SHA256:
        raise SystemExit("target digest mismatch")
    image = x86_115.Image(blob)
    check_static(image)
    reader = Reader(image)
    check_earlier(reader)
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
        print("field %2d %-32s %s" % (index, FIELDS[index][0], " ".join("%s=%d" % kv for kv in sorted(by.items()))))
    caught = 0

    def control(label, **kw):
        nonlocal caught
        index = kw["fields"][0]
        try:
            hit = derive(reader, **kw) != [r for r in rows if r[0] == index]
        except (AssertionError, x86_115.Halt):
            hit = True
        caught += hit
        print("control %s:" % label, "caught" if hit else "MISSED")
    for addr, byte in ((0x2FD7EBB, 0x01), (0x3CBF866, 0x75), (0x3352DA8, 0x15)):
        if blob[image.offset(addr)] != byte:
            raise SystemExit("control byte %#x" % addr)
    control("1 (0x2fd7eb9 field 34 Err test cmp $1 -> $2)", patches={0x2FD7EBB: 0x02}, fields=[34])
    control("2 (key user_to_display_namE)", fields=[19], rename="user_to_display_namE")
    control("3 (0x3cbf866 equal-address test jne -> jmp, field 34)", patches={0x3CBF866: 0xEB}, fields=[34])
    control("4 (0x3352da0 user_to_staking_link2 length $21 -> $20)", patches={0x3352DA8: 0x14}, fields=[40])
    flipped = text.replace("=staking_user/", "=trading_user/", 1)
    hit = flipped != text and flipped != render(rows)
    caught += hit
    print("control 5 (records row, another StakingLink variant):", "caught" if hit else "MISSED")
    if caught != 5:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d controls=5/5 OK" % (len(rows), len(FIELDS)))


if __name__ == "__main__":
    main()

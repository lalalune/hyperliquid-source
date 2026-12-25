#!/usr/bin/env python3
"""Re-derive how #115 reads seven record and address fields of an Exchange state map.

Static: the target is only read and interpreted (tools/x86_115.py through
emulate.py), never executed.

1. Authenticate the target, the seven field arms of jump table 0x655820, each
   arm's reader call, the inner field names and the error templates.
2. Interpret map reader 0x2fd7260 on {name: value} for every field and every
   value of values(). Each run must dispatch to the field's arm and call its
   reader; an accepted value must write exactly the field's frame slots and
   consume the whole value. The two address sets are read back by walking the
   B-tree the reader built.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_records.rs reads the same file.
4. Five controls must each be caught.
"""
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


emulate = _load("small_emulate", HERE / "emulate.py")
sys.path.insert(0, str(HERE.parent / "RE-012-i11358-state-file-gas-auctions"))
gas = _load("gas_verify", HERE.parent / "RE-012-i11358-state-file-gas-auctions" / "verify.py")
guards, scalars, times = gas.guards, gas.scalars, gas.times

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x655820
READERS = emulate.READERS
# index: (name, arm, reader call)
FIELDS = {
    7: ("allowed_liquidators", 0x2FD87A8, 0x2FD87D0),
    27: ("pvs", 0x2FD7E05, 0x2FD7E21),
    42: ("default_hip3_limits", 0x2FD9331, 0x2FD934D),
    44: ("disabled_precompiles", 0x2FD7F68, 0x2FD7F84),
    47: ("initial_usdc_evm_system_balance", 0x2FD7C11, 0x2FD7C37),
    51: ("hil", 0x2FD9749, 0x2FD9765),
    54: ("pmi", 0x2FD959E, 0x2FD95B7),
}
LIMITS = ("total_oi_cap2", "oi_sz_cap_per_perp", "max_transfer_ntl2",
          "max_under_initial_margin_transfer_ntl2", "daily_px_range", "max_n_users_with_positions")
HIL = ("m", "half_life", "max_slippage", "max_n_depositors")
NAMES = {(0x45A030, 4): "mptc", (0x7957F6, 3): "ptc", (0x7931D5, 1): "m", (0x794080, 9): "half_life",
         (0x794089, 12): "max_slippage", (0x4549B0, 16): "max_n_depositors"}
_at = 0x7931E4
for _n in LIMITS:
    NAMES[(_at, len(_n))] = _n
    _at += len(_n)
TEMPLATES = dict(gas.TEMPLATES)
TEMPLATES.update({at: name.encode() for (at, _), name in NAMES.items()})
TEMPLATES.update({
    0x4365BE: b"\x11unknown variant `\xc0\x0c`, expected \xc0\x00",
    0x7DB4CD: b"UsdcNtl",
    0x7957F9: b"struct ParentVaultState with 2 elements",
    0x793262: b"struct Hip3Limits with 6 elements",
    0x794095: b"struct Hip3BackstopLiquidatorParams with 4 elements",
})
TEMPS = set(range(0xB38, 0xB80)) | set(range(0x1F40, 0x1F70))
H, s, fixmap, fixarr = bytes.fromhex, guards.s, guards.fixmap, guards.fixarr
ADDR = "0x" + "ab" * 20
O20 = "01" * 20


def bin20(c):
    return b"\xc4\x14" + bytes([c]) * 20


def address_values():
    out = [s(t) for t in (
        ADDR, ADDR[2:], ADDR[2:].upper(), "0X" + ADDR[2:], "0x" + ADDR[2:].upper(), "0x12", "0x123", "0", "",
        "0x", "x", ADDR[:-1], ADDR + "a", ADDR + "ab", "0x" + ADDR, "0x0x" + ADDR[2:-2], ADDR[:-1] + "g",
        "zz" + ADDR[2:-2], "g" * 40, ADDR[:20] + "é" + ADDR[22:], ADDR[:20] + "\n" + ADDR[21:],
        ADDR[:20] + "'" + ADDR[21:], ADDR[:20] + '"' + ADDR[21:], ADDR[:20] + "\\" + ADDR[21:],
        ADDR[:20] + "\x7f" + ADDR[21:], ADDR[:20] + "ÿ" + ADDR[22:], "é" * 20, "é" * 10,
        " " + ADDR[2:41], "0x" + " " * 40, ADDR[2:12] + " \t\r\n" + ADDR[2:28], "\ta b" + "12" * 18, "1 2" * 13 + "3",
        "0x" + "12" * 10 + " " * 20, "12" * 19 + "\x0b0", "12" * 19 + "\x0c0", "12" * 19 + " g", "12" * 19 + "\t",
        "0x " + "12" * 20, "0123456789abcdefABCDEF" + "0" * 18, "a" * 39, "a" * 41, "€" * 14)]
    out += [H(t) for t in (
        "d92a" + ADDR[:-1].encode().hex() + "ff", "a2fffe", "b4" + "ff" * 20, "b3" + "ff" * 19, "b4" + "61" * 20, "d92a3078", "da0002", "a5", "d9", "d9ff",
        "da002a" + ADDR.encode().hex(), "db0000002a" + ADDR.encode().hex(),
        "c414" + O20, "c50014" + O20, "c600000014" + O20, "c413" + O20[2:], "c415" + O20 + "01", "c400", "c40105",
        "c4", "c600", "c402", "c414" + O20[2:],
        "90", "9101", "93010203", "91c0", "9101", "dc0014" + O20, "dd00000014" + O20, "dc0013" + O20[2:],
        "dc0014" + "ccff" * 20, "dc0014" + O20[2:] + "cd0100", "dc0014" + O20[2:] + "ff",
        "dc0014" + O20[2:] + "d001", "dc0014" + O20[2:] + "d10100", "dc0014" + O20[2:] + "d1ff00",
        "dc0014" + O20[2:] + "c0", "dc0014" + O20[2:] + "90", "dc0014" + O20[2:] + "c1",
        "dc0014" + O20[2:] + "ca3f800000", "dc0014" + "01" * 10, "dc0014", "dc", "dc00", "dc001402c0", "dc00050102",
        "dc0014" + O20[2:] + "cd01",
        # longer arrays: the 21st element, then the rest
        "dc0015" + O20 + "01", "dc0015" + O20 + "c0", "dc0015" + O20 + "c1", "dc0015" + O20 + "90",
        "dc0015" + O20 + "a161", "dc0015" + O20 + "cd0100", "dc0016" + O20 + "0101", "dc0019" + O20 + "0101010101",
        "dc0019" + O20 + "c101010101", "dc0016" + O20 + "c001", "dc0015" + O20,
        "c0", "05", "ff", "ca3f800000", "cb3ff0000000000000", "c2", "c3", "80", "81c0c0", "81", "c1", "cd01",
        "d40100", "d40001", "d5000102", "d8" + "00" + "01" * 16, "d400", "d4", "c7", "c714", "c71400",
        "c714" + "00" + O20, "c71400" + O20[2:], "c8001400" + O20, "c90000001400" + O20, "c70100", "c70000")]
    return out


def set_values():
    out = [fixarr([a]) for a in address_values()]
    out += [H(t) for t in ("90", "c0", "05", "ff", "c2", "ca3f800000", "80", "8105c0", "a0", "a161", "a2fffe", "c400",
                           "c40105", "c4020506", "c414" + O20, "d40100", "c1", "dc0000", "dd00000000", "dc", "dc00",
                           "dc0001", "91", "c4", "c5", "a5", "")]
    a = [bin20(i) for i in range(64)]

    def many(items):
        return b"\xdc" + struct.pack(">H", len(items)) + b"".join(items)
    out += [fixarr([a[3], a[1], a[2], a[1]]), fixarr([s(ADDR), b"\xc4\x14" + b"\xab" * 20]),
            fixarr([a[1], a[2]])[:-1], fixarr([a[1], H("c0")]), fixarr([a[1], H("c1")]), fixarr([a[1]] * 15),
            fixarr([bin20(9 - i % 9) for i in range(15)]), many(a[:11]), many(a[:12]), many(a[:12][::-1]),
            many(a[:30][::-1]), many([a[i * 7 % 31] for i in range(31)]), many([a[i * 5 % 64] for i in range(64)]),
            many([bin20(200 + i % 40) for i in range(60)]), many([a[0], a[63]])]
    return out


def struct_values(names, base, elements):
    """A struct value: one element varied at a time as array and map, then its key and length forms."""
    keys, n = [s(k) for k in names], len(names)
    out = []

    def both(el):
        out.append(fixarr(el))
        out.append(fixmap(list(zip(keys, el))))
    for i, encodings in enumerate(elements):
        for e in encodings:
            both(base[:i] + [H(e)] + base[i + 1:])
    full = list(zip(keys, base))
    for i in range(n):
        out.append(fixmap(full[:i] + full[i + 1:]))
        out.append(fixmap(full + [full[i]]))
        out.append(fixmap([full[i]]))
        out.append(fixmap([(bytes([i]), base[i])] + full[:i] + full[i + 1:]))
        out.append(fixmap([(s(names[i][:-1] + "_"), base[i])] + full[:i] + full[i + 1:]))
        out.append(fixmap([(b"\xc4" + bytes([len(names[i])]) + names[i].encode(), base[i])] + full[:i] + full[i + 1:]))
        out.append(fixarr(base[:i]))
        out.append(bytes([0x90 | n]) + b"".join(base[:i]))
    for k in ("cc01", "cd0001", "cf0000000000000001", "d000", "ff", "ca00000000", "c0", "c2", "90", "80", "c1", "d40100",
              "a0", "10", "a2fffe"):
        out.append(fixmap([(H(k), base[min(1, n - 1)])] + full))
    for skipped in ("c0", "92c0c0", "c1", "d40100", "a3616263", "9f"):
        out.append(fixmap([(s("x"), H(skipped))] + full))
    pairs = b"".join(k + v for k, v in full)
    seq = b"".join(base)
    out += [fixmap(full[::-1]), H("de00%02x" % n) + pairs, H("df000000%02x" % n) + pairs, fixmap([]),
            fixarr(base + [H("00")]), fixarr(base + [H("c1")]), fixarr(base + [H("00"), H("00")]),
            H("dc00%02x" % n) + seq, H("dd000000%02x" % n) + seq,
            bytes([0xC4, n]) + bytes(range(1, n + 1)), bytes([0xC4, n]) + bytes(n),
            bytes([0xC4, n + 1]) + bytes([1]) * (n + 1), bytes([0xC4, n - 1]) + bytes([1]) * (n - 1),
            H("c400"), bytes([0xC4, n]), s("abc"), H("d40100"), H("c70100"), H("a2fffe"),
            bytes([0x80 | n]) + keys[0], bytes([0x80 | n]) + keys[0][:-1], H("dc00"), H("de00"), fixarr([H("c1")])]
    return out


FLOATS = guards.NUMS
VARIANTS = """a165 a178 a164 a161 a145 a26565 a0 00 01 02 03 7f cc01 cf0000000000000001 cf0000000000000009 d001 ff c0
c2 c3 c40165 c40178 c4016a c400 c40101 90 91a165 ca3f800000 a2fffe c402fffe a1ff a2c3a9 c1 d40100 80 81a165c0 81a178c0
81a164c0 81a16505 81a165a0 81a165c1 81a165c2 81a165cc05 81a171c0 8101c0 8103c0 81c0c0 81c1c0 81c40178c0 8181 82a165c0
de0001a165c0 df00000001a178c0 de0000 df00000002 d9 d905 81""".split()


def values():
    def h(items):
        return [v.hex() for v in items]
    usdc = struct_values(("mptc", "ptc"), [H("64"), H("cd1234")], [gas.INTS, gas.INTS])
    limits = struct_values(LIMITS, [H("0%d" % i) for i in range(1, 7)],
                           [gas.INTS if i in (0, 4, 5) else gas.INTS[::3] for i in range(6)])
    hil = struct_values(HIL, [H("a178"), H("07"), H("cb3fe0000000000000"), H("cd03e9")],
                        [VARIANTS, FLOATS, FLOATS, gas.INTS])
    out = {7: h(set_values()), 27: h(usdc), 42: h(limits), 44: h(set_values()), 47: list(gas.INTS), 51: h(hil),
           54: h(address_values())}
    for index in out:
        seen = dict.fromkeys(scalars.VALUES + [v or "-" for v in out[index]])
        out[index] = list(seen)
    return out


VALUES = values()


def name_at(ptr, size):
    name = NAMES.get((ptr, size))
    if name is None:
        raise AssertionError("field name %#x/%d" % (ptr, size))
    return name


def tree(memory, node, height, length):
    """The members of a BTreeSet<[u8; 20]> in order; checks parents, edges, counts and order."""
    out = []

    def visit(node, height, parent, edge):
        if memory.read(node, 8) != parent or parent and memory.read(node + 0xE4, 2) != edge:
            raise AssertionError("node parent")
        n = memory.read(node + 0xE6, 2)
        if not 1 <= n <= 11:
            raise AssertionError("node length %d" % n)
        for i in range(n + 1):
            if height:
                visit(memory.read(node + 0xE8 + 8 * i, 8), height - 1, node, i)
            if i < n:
                out.append(memory.bytes_at(node + 8 + 20 * i, 20))
    if length:
        visit(node, height, 0, 0)
    if len(out) != length or out != sorted(set(out)):
        raise AssertionError("tree length or order")
    return out


def error(res):
    tag, raw = res.error
    if tag == 7:
        valid = struct.unpack_from("<Q", raw, 8)[0]
        return "utf8:%d:%s" % (valid, raw[17] if raw[16] else "none")
    if tag == 1 and struct.unpack_from("<Q", raw, 8)[0] == times.SIMPLE_EOF:
        return "eof_data:simple"
    if tag == 2:
        # rmp Marker: category byte, then the data of a fix marker (undefined for the others)
        fix = {0x00: 0x7F, 0x80: 0x0F, 0x90: 0x0F, 0xA0: 0x1F, 0xE0: 0xFF}.get(raw[1])
        return "marker:%02x" % (raw[1] if fix is None else raw[1] | raw[2] & fix)
    if tag != 6:
        return guards.plain(res)
    if res.text is not None:
        return "custom:" + res.text
    record = res.record
    if "text" in record:
        return "custom:" + record["text"]
    if "i64" in record:
        return ("wei_i64:%d" if record["target"] == emulate.gas.WEI_ERROR else "ntl_i64:%d") % record["i64"]
    template, args = record["template"], record["args"]
    if template in (0x4325C4, 0x43351A):
        what = "missing_field" if template == 0x4325C4 else "duplicate_field"
        return "%s:%s" % (what, name_at(*struct.unpack_from("<QQ", args, 0)))
    if template == 0x4365BE:
        return "unknown_variant"
    if template == 0x44F07A:
        return "invalid_type:" + scalars.unexpected(args) if args[0] != 6 else "invalid_type:bytes"
    if template == 0x446A6B:
        return "invalid_value:" + scalars.unexpected(args)
    if template == 0x44A7FF:
        return "invalid_length:%d" % struct.unpack_from("<Q", args, 0)[0]
    raise AssertionError("template %#x" % template)


def accepted(index, res):
    w = {k: v for k, v in res.writes.items() if k not in TEMPS}
    memory = res.m.memory

    def frame(at, n):
        return memory.bytes_at(res.frame + at, n)

    def u64(at):
        return memory.read(res.frame + at, 8)

    def expect(slots):
        if set(w) != slots:
            raise AssertionError("writes %s" % sorted(hex(k) for k in w))
    if index in (7, 44):
        at = 0x778 if index == 7 else 0x4D8
        expect({0xC8, 0x770, at, at + 16} if index == 7 else {0x4D0, at, at + 16})
        if w[0xC8 if index == 7 else 0x4D0] != (8, 1):
            raise AssertionError("presence")
        members = tree(memory, u64(at), u64(at + 8), u64(at + 16))
        return "set:%d:%s" % (len(members), ",".join(m.hex() for m in members))
    if index == 27:
        expect({0x2C8, 0x4A0, 0x4A8})
        return "pvs:%d:%d" % (u64(0x4A8), u64(0x4A0))
    if index == 42:
        expect({0x158, 0x768, 0x2BD0, 0x2BE0})
        if not u64(0x158):
            raise AssertionError("daily_px_range stored as 0")
        return "lim:%d:%d:%d:%d:%d:%d" % (struct.unpack("<4Q", frame(0x2BD0, 32)) + (u64(0x158), u64(0x768)))
    if index == 47:
        expect({0x68, 0x98})
        return "wei:%d" % u64(0x68)
    if index == 51:
        expect({0xBB, 0x118, 0x178, 0x17B, 0x288, 0x490, 0x760})
        tag, mode = u64(0x118), frame(0xBB, 1)[0]
        if tag not in (0, 1) or mode > 2:
            raise AssertionError("tag %d mode %d" % (tag, mode))
        return "hil:%s:%s:%016x:%d" % ("exd"[mode], "%016x" % u64(0x760) if tag else "none", u64(0x288), u64(0x490))
    expect({0xBC, 0x840, 0x850})
    flag = memory.read(res.frame + 0xBC, 4)
    if flag not in (0, 1):
        raise AssertionError("flag %d" % flag)
    return "addr:" + (frame(0x840, 20).hex() if flag else "none")


def outcome(index, value, res):
    name, arm, call = FIELDS[index]
    if value:
        if res.arm != arm:
            raise AssertionError("%s dispatched to %s" % (name, res.arm and hex(res.arm)))
        if (call, READERS[index]) not in res.calls:
            raise AssertionError("%s did not call its reader" % name)
    if res.status == "accepted":
        # the field-44 address reader ignores the error of a 21st array element, also when that
        # element was only read in part: the map reader then goes on inside the value
        if res.left and index != 44:
            raise AssertionError("%s left %d bytes" % (name, res.left))
        return "ok", accepted(index, res) + ("+left:%d" % res.left if res.left else "")
    if res.status != "returned":
        if value:
            raise AssertionError(res.status)
        return "err", guards.plain(res)
    return "err", error(res)


def derive(reader, patches=None, fields=FIELDS, rename=None):
    rows = []
    for index in fields:
        name = FIELDS[index][0]
        for value in VALUES[index]:
            data = b"" if value == "-" else H(value)
            res = reader.run(rename or name, data, patches=patches)
            try:
                rows.append((index, name, value) + outcome(index, data, res))
            except AssertionError as e:
                raise AssertionError("field %d value %s: %s" % (index, value, e)) from e
    return rows


def escape(text):
    return "".join(c if 32 <= ord(c) < 127 else "\\u{%x}" % ord(c) for c in text)


def render(rows):
    return "index\tfield\tvalue\tresult\tdetail\n" + "".join(
        "\t".join(escape(str(c)) for c in row) + "\n" for row in rows)


def check_static(image):
    blob = image.blob

    def at(addr, n):
        return bytes(blob[image.offset(addr):image.offset(addr) + n])

    def rel32(addr):
        return addr + 4 + struct.unpack_from("<i", blob, image.offset(addr))[0]
    for index, (name, arm, call) in FIELDS.items():
        if TABLE + struct.unpack_from("<i", blob, image.offset(TABLE + 4 * index))[0] != arm:
            raise AssertionError("table entry %d" % index)
        if at(call, 1) != b"\xe8" or rel32(call + 1) != READERS[index]:
            raise AssertionError("arm %d call" % index)
    for addr, text in TEMPLATES.items():
        if at(addr, len(text)) != text:
            raise AssertionError("template %#x" % addr)


def check_str_records(reader):
    """The earlier guard and gas auction records also refuse a str that is not UTF-8 as such."""
    for name in ("funding_distribute_guard", "register_token_gas_auction", "funding_err_dur_guard"):
        res = reader.run(name, H("a2fffe"))
        tag, raw = res.error
        if tag != 7 or struct.unpack_from("<Q", raw, 8)[0] != 0 or raw[16:18] != b"\x01\x01":
            raise AssertionError("%s a2fffe: %s" % (name, res.error))


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != SHA256:
        raise SystemExit("target digest mismatch")
    image = x86_115.Image(blob)
    check_static(image)
    reader = emulate.Reader(image)
    check_str_records(reader)
    rows = derive(reader)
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
        except AssertionError:
            hit = True
        caught += hit
        print("control %s:" % label, "caught" if hit else "MISSED")
    control("1 (0x2fd97c3 field 51 Err test cmp $2 -> $1)", patches={0x2FD97C3: 0x01}, fields=[51])
    control("2 (key default_hip3_limitS)", fields=[42], rename="default_hip3_limitS")
    control("3 (0x30b6df3 half_life key tail 'e' -> 'f')", patches={0x30B6DF3: 0x66}, fields=[51])
    control("4 (0x444ce71 variant 'x' test jne -> je)", patches={0x444CE71: 0x74}, fields=[51])
    flipped = text.replace("\tlim:1:2:3:4:5:6\n", "\tlim:1:2:3:4:6:5\n", 1)
    hit = flipped != text and flipped != render(rows)
    caught += hit
    print("control 5 (records row, two limits swapped):", "caught" if hit else "MISSED")
    if caught != 5:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d controls=5/5 OK" % (len(rows), len(FIELDS)))


if __name__ == "__main__":
    main()

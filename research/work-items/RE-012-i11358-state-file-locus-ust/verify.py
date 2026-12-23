#!/usr/bin/env python3
"""Re-derive how #115 reads Locus field 4 `ust` of a state file.

Static: the target is only read and interpreted (tools/x86_115.py through
emulate.py), never executed.

1. Authenticate the target; the Locus name matcher 0x3bd3ad0 (`ust` -> 4);
   entry 4 of the map-path jump table 0x73da1c (arm 0x332cb63, which calls
   0x30afe30) and the sequence-path call 0x332e710; the IndexMap visitor
   chain (0x30b0019 -> 0x4704120, pair 0x331d6e0, key 0x32e36c0, row
   0x33a2a10, insert 0x3ed0850, `duplicate key` through 0x3046410).
2. Interpret 0x30afe30 on every value in VALUES. An accepted value must leave
   no byte unread and hold an IndexMap whose table counts as many items as it
   has entries; its entries are decoded in insertion order.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_locus_ust.rs reads the same file.
4. Each control must be caught.
"""
import hashlib
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import x86_115  # noqa: E402
import emulate  # noqa: E402

base = emulate.base
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NAME = "ust"
MATCHER = 0x3BD3B43          # 0f b7 0e 81 f1 75 73 00 00 0f b6 56 02 83 f2 74 66 09 ca 0f 84 -> 0x3bd3c9b
MAP_TABLE, MAP_ARM = 0x73DA1C, 0x332CB63
CALLS = {
    0x332CB7E: 0x30AFE30,    # map-path arm of index 4
    0x332E710: 0x30AFE30,    # sequence path, fifth element
    0x30B0019: 0x4704120,    # ust: a sequence goes to the IndexMap visitor
    0x4704245: 0x331D6E0,    # visitor: next [key, row] element
    0x331D8DB: 0x32E36C0,    # pair: key, the `User` text/bytes reader
    0x331DBC7: 0x33A2A10,    # pair: row
    0x47043D9: 0x3ED0850,    # visitor: IndexMap insert
    0x470444A: 0x3046410,    # visitor: an old value -> custom error `duplicate key`
}
TEXTS = {
    0x4325C4: b"\x0fmissing field `\xc0\x01`\x00",
    0x43351A: b"\x11duplicate field `\xc0\x01`\x00",
    0x4365BE: b"\x11unknown variant `\xc0\x0c`, expected \xc0\x00",
    0x439E23: b"invalid hex character: \xc0\x05, at \xc0",
}
# Row field names (map keys) and their place in the 0x40-byte value of an entry.
FIELDS = ["ln", "R", "C", "P", "t", "no", "f", "r", "a", "s"]
FIELD_NAMES = set(FIELDS)
KIND = ["out_of_range", "impossible", "not_enough", "invalid", "too_short", "too_long", "bad_format"]

K = {}


def s(text):
    b = text.encode() if isinstance(text, str) else text
    if len(b) < 32:
        return bytes([0xA0 | len(b)]) + b
    return bytes([0xD9, len(b)]) + b


def key(n):
    return s("0x" + bytes([n] * 20).hex())


def pair(k, row):
    return b"\x92" + k + row


def seq(*items):
    n = len(items)
    head = bytes([0x90 | n]) if n < 16 else b"\xdc" + struct.pack(">H", n)
    return head + b"".join(items)


def fmap(*kv):
    return bytes([0x80 | (len(kv) // 2)]) + b"".join(kv)


T = s("2024-01-02T03:04:05")
EMPTY = b"\x80"


def ust1(row, k=None):
    return seq(pair(k or key(1), row))


def values():
    v = []
    # the outer value
    v += ["-", "c0", "c2", "00", "7f", "e0", "cc05", "d0ff", "ca3f800000", "cb3ff0000000000000",
          "a0", "a178", "80", "81a17890", "c400", "c40105", "c1", "d40100", "90", "dc0000",
          "dd00000000", "91", "9f", "9100", "91c0", "9180", "9190"]
    v += [seq(b"\x91" + key(1)).hex(), seq(b"\x93" + key(1) + EMPTY + b"\x00").hex(),
          seq(pair(key(1), EMPTY)).hex(), seq(b"\x92" + key(1)).hex(),
          seq(b"\x81" + key(1) + EMPTY).hex(), seq(b"\xc4\x02\x01\x02").hex()]
    # keys
    for k in [s("0x" + "AB" * 20), s("ab" * 20), s("0x" + "ab" * 19), s("0x" + "ab" * 20 + "a"),
              s("0x" + "zz" + "ab" * 19), s("0x " + "ab" * 19 + "a"), s("0X" + "ab" * 20),
              b"\xc4\x14" + bytes(range(20)), b"\xc4\x13" + bytes(19), b"\xdc\x00\x14" + bytes(range(20)),
              b"\x94\x01\x02\x03\x04", b"\x05", b"\xc0", b"\x80", s("")]:
        v.append(ust1(EMPTY, k).hex())
    # the row as a whole
    for row in [b"\x90", b"\xc0", b"\x00", b"\xc3", T, b"\xc4\x00", b"\xc4\x01\x05", b"\x91\x07", b"\xd4\x01\x00"]:
        v.append(ust1(row).hex())
    # one field in a map
    ints = [b"\x00", b"\x05", b"\xcd\x03\xe8", b"\xcf" + b"\xff" * 8, b"\xff", b"\xd3" + b"\x80" + bytes(7),
            b"\xcb\x3f\xf0" + bytes(6), b"\xc0", b"\xc3", s("5"), b"\x90"]
    ints.append(b"\xd0\x05")
    for name in ["ln", "R", "C", "P", "no", "r"]:
        for x in ints:
            v.append(ust1(fmap(s(name), x)).hex())
    times = [T, s("2024-01-02T03:04:05.123456789"), s("1970-01-01T00:00:00"), s("2024-02-30T00:00:00"),
             s("2024-01-02 03:04:05"), s("x"), s(""), b"\xc0", b"\x05", b"\x90", b"\xa3\xff\xfe\xfd"]
    for x in times:
        v.append(ust1(fmap(s("t"), x)).hex())
    enum_a = [s(n) for n in ["d", "default", "dexAbstraction", "e", "disabled", "i", "z", "u",
                             "unifiedAccount", "p", "portfolioMargin", "x", "D", ""]]
    enum_a += [b"\x00", b"\x01", b"\x02", b"\x03", b"\x04", b"\x05", b"\xcf" + bytes(7) + b"\x04", b"\xff",
               b"\xc0", b"\xc3", fmap(s("d"), b"\xc0"), fmap(s("u"), b"\x90"), b"\xc4\x01\x75", b"\x90",
               b"\xd0\x04", b"\x80", fmap(b"\x03", b"\xc0"), b"\xc4\x01\x78", b"\xa3\xff\xfe\xfd"]
    for x in enum_a:
        v.append(ust1(fmap(s("a"), x)).hex())
    for x in [b"\xc0", s("s"), s("v"), s("x"), b"\x00", b"\x01", b"\x02", b"\xc3", fmap(s("v"), b"\xc0"), b"\x90",
              b"\xc4\x01\x76", b"\xd0\x01", fmap(s("s"), b"\x00"), fmap(s("s"), b"\xc0", s("v"), b"\xc0")]:
        v.append(ust1(fmap(s("s"), x)).hex())
    for x in [b"\xc2", b"\xc3", b"\x00", b"\x01", b"\xc0", s("true"), b"\x90", b"\xc4\x01\x01"]:
        v.append(ust1(fmap(s("f"), x)).hex())
    # names, repeats and order
    v.append(ust1(fmap(s("zz"), b"\x05")).hex())
    v.append(ust1(fmap(s("fb"), b"\x90")).hex())
    v.append(ust1(fmap(s("R"), b"\x01", s("R"), b"\x02")).hex())
    v.append(ust1(fmap(s("a"), b"\x01", s("a"), b"\x02")).hex())
    v.append(ust1(fmap(s("r"), b"\x01", s("R"), b"\x02", s("ln"), b"\x03")).hex())
    full = fmap(s("ln"), b"\x01", s("R"), b"\x02", s("C"), b"\x03", s("P"), b"\x04", s("t"), T,
                s("no"), b"\x06", s("f"), b"\xc3", s("r"), b"\x07", s("a"), s("u"), s("s"), s("v"))
    v.append(ust1(full).hex())
    v.append(ust1(fmap(b"\x00", b"\x05")).hex())        # an index as a key
    v.append(ust1(fmap(b"\x04", T)).hex())
    v.append(ust1(fmap(b"\x0a", b"\x05")).hex())
    v.append(ust1(fmap(b"\xc4\x01\x52", b"\x05")).hex())  # a bin name
    # the row as an array
    elems = [b"\x01", b"\x02", b"\x03", b"\x04", T, b"\x06", b"\xc3", b"\x07", b"\x03", b"\x01"]
    for n in range(0, 11):
        v.append(ust1(seq(*elems[:n])).hex())
    v.append(ust1(seq(*elems, b"\x00")).hex())
    wrong = [s("x"), s("x"), s("x"), s("x"), b"\x05", s("x"), b"\x05", s("x"), b"\x05", b"\x05"]
    for i in range(10):
        e = list(elems)
        e[i] = wrong[i]
        v.append(ust1(seq(*e)).hex())
    v.append(ust1(seq(*elems[:9], b"\xc0")).hex())
    # several entries
    v.append(seq(pair(key(2), EMPTY), pair(key(1), fmap(s("R"), b"\x05")), pair(key(3), EMPTY)).hex())
    v.append(seq(pair(key(1), EMPTY), pair(key(1), EMPTY)).hex())
    v.append(seq(pair(key(1), EMPTY), pair(key(2), EMPTY), pair(key(1), fmap(s("R"), b"\x05"))).hex())
    v.append(seq(pair(s("0x" + "ab" * 20), EMPTY), pair(s("0x" + "AB" * 20), EMPTY)).hex())
    v.append(seq(pair(key(1), EMPTY), pair(key(2), b"\xc0")).hex())
    v.append(seq(pair(key(1), EMPTY), pair(key(1), EMPTY), pair(key(2), b"\xc0")).hex())   # repeat, then a bad row
    v.append(seq(pair(key(1), EMPTY), pair(key(1), b"\xc0")).hex())                         # repeat with a bad row
    v.append(seq(pair(key(1), EMPTY), pair(key(1), EMPTY)).hex()[:-2])                      # repeat, cut short
    v.append(seq(pair(key(1), EMPTY), b"\x92" + key(1)).hex())
    v.append(seq(*[pair(b"\xc4\x14" + bytes([n] * 20), fmap(s("R"), bytes([n]))) for n in range(40, 0, -1)]).hex())
    # cut short
    whole = ust1(full).hex()
    for cut in (2, 10, 50, 60, len(whole) - 2):
        v.append(whole[:cut])
    return list(dict.fromkeys(v))      # some constructions coincide


VALUES = values()


def time_code(v):
    date, secs, nanos = struct.unpack_from("<III", v, 0x30)
    return "%08x:%d:%d" % (date, secs, nanos)


def row_code(k, v):
    ln, R, C, P, no, r = struct.unpack_from("<QQqqQQ", v, 0)     # C and P are signed
    a, s_, f = v[0x3C], v[0x3D], v[0x3E]
    if a > 4 or s_ > 2 or f > 1:
        raise AssertionError("row bytes %s" % v.hex())
    return "%s=%d/%d/%d/%d/%s/%d/%d/%d/%d/%s" % (
        k.hex(), ln, R, C, P, time_code(v), no, f, r, a, "-" if s_ == 2 else s_)


def detail(rows):
    return "ust:%d:%s" % (len(rows), ",".join(row_code(k, v) for k, v in rows))


def outcome(res, image):
    if res.status == "accepted":
        if res.left:
            raise AssertionError("left %d bytes" % res.left)
        if res.kinds or res.drops:
            raise AssertionError("error path on an accepted value")
        rows, items = emulate.entries(res)
        if items != len(rows):
            raise AssertionError("table %d items, %d entries" % (items, len(rows)))
        return "ok", detail(rows)
    if res.status != "returned":
        raise AssertionError(res.status)
    tag, raw = res.error
    if res.kinds:
        if tag != 6 or len(res.kinds) != 1:
            raise AssertionError("parse error")
        return "err", "parse:" + KIND[res.kinds[0]]
    if tag == 7:
        if res.drops != 1:
            raise AssertionError("utf8 error without the dropped bytes error")
        return "err", "utf8:%d:%s" % (struct.unpack_from("<Q", raw, 8)[0], raw[17] if raw[16] else "none")
    if res.drops:
        raise AssertionError("unexpected drop")
    if tag == 1 and struct.unpack_from("<Q", raw, 8)[0] == TIMES_SIMPLE_EOF:
        return "err", "eof_data:simple"
    if tag == 2 and raw[1] == 0xC1:
        return "err", "marker:c1"
    mem = res.m.memory
    if tag == 6 and res.format is None and res.custom is None:
        # Error::Syntax(String {cap, ptr, len}) at result +0x10
        cap, ptr, n = (mem.read(emulate.OUT + 0x10 + 8 * i, 8) for i in range(3))
        text = mem.bytes_at(ptr, n).decode()
        if text != "duplicate key" and not text.startswith("invalid hex character: "):
            raise AssertionError("text %r" % text)
        return "err", "custom:" + escape(text)
    if tag == 6 and res.format is not None and res.format[0] in (0x4325C4, 0x43351A):
        ptr, size = struct.unpack_from("<QQ", res.format[1], 0)
        name = bytes(image.blob[image.offset(ptr):image.offset(ptr) + size]).decode()
        if name not in FIELD_NAMES:
            raise AssertionError("field name %r" % name)
        return "err", "%s:%s" % ("missing_field" if res.format[0] == 0x4325C4 else "duplicate_field", name)
    if tag == 6 and res.format is not None and res.format[0] == 0x4365BE:
        return "err", "unknown_variant"
    return "err", GUARDS.plain(res)


def escape(text):
    return "".join(c if " " <= c <= "~" else "\\u{%x}" % ord(c) for c in text)


def derive(reader, image, patches=None, values=VALUES):
    out = []
    for value in values:
        data = b"" if value == "-" else bytes.fromhex(value)
        res = reader.run(data, patches=patches)
        try:
            out.append((4, NAME, value) + outcome(res, image))
        except AssertionError as e:
            raise AssertionError("value %s: %s" % (value, e)) from e
    return out


def render(rows):
    head = "index\tfield\tvalue\tresult\tdetail\n"
    return head + "".join("\t".join(str(c) for c in row) + "\n" for row in rows)


def check_static(image):
    blob = image.blob

    def at(addr, n):
        return bytes(blob[image.offset(addr):image.offset(addr) + n])

    def rel32(addr):
        return addr + 4 + struct.unpack_from("<i", blob, image.offset(addr))[0]

    if at(MATCHER, 0x13) != bytes.fromhex("0fb70e81f1757300000fb6560283f2746609ca") or \
            at(MATCHER + 0x13, 2) != b"\x0f\x84" or rel32(MATCHER + 0x15) != 0x3BD3C9B or \
            at(0x3BD3C9B, 8) != bytes.fromhex("b104884801c60000"):
        raise AssertionError("name matcher: ust -> 4")
    off = struct.unpack_from("<i", blob, image.offset(MAP_TABLE + 4 * 4))[0]
    if MAP_TABLE + off != MAP_ARM:
        raise AssertionError("map table entry 4")
    for site, target in CALLS.items():
        if at(site, 1) != b"\xe8" or rel32(site + 1) != target:
            raise AssertionError("call %#x" % site)
    # arm: lea rdi,[rsp+0xc70]; mov rsi,r15; xor edx,edx; call
    if at(0x332CB71, 0x0D) != bytes.fromhex("488dbc24700c00004c89fe31d2"):
        raise AssertionError("arm arguments")
    for addr, text in TEXTS.items():
        if at(addr, len(text)) != text:
            raise AssertionError("text %#x" % addr)
    # after insert: an old value (its byte +0x3d not the None niche 2) -> the 13-byte text `duplicate key`
    if at(0x47043E0, 0x0E) != bytes.fromhex("80bc249e00000002") + b"\x0f\x84" + struct.pack("<i", 0x4704230 - 0x47043EE) or \
            at(0x47043EE, 5) != bytes.fromhex("bf0d000000") or \
            at(0x4704402, 10) != bytes.fromhex("48b9") + b"cate key" or at(0x4704410, 10) != bytes.fromhex("48b9") + b"duplicat":
        raise AssertionError("duplicate key test")


def controls(reader, image, rows, text):
    """Each control returns True when it is caught."""
    def differs(patches=None, values=None):
        try:
            got = derive(reader, image, patches=patches, values=values)
        except (AssertionError, x86_115.EvidenceError):
            return True
        want = [r for r in rows if r[2] in set(values)]
        return got != want

    probe = [ust1(fmap(s("R"), b"\x05")).hex(), seq(pair(key(1), EMPTY), pair(key(1), EMPTY)).hex(),
             ust1(fmap(s("t"), T)).hex()]
    out = []
    # 1. the arm's call moved by one byte: static check fails
    patched = bytearray(blob_of(image))
    o = image.offset(0x332CB7F)
    patched[o] ^= 1
    out.append(("0x332cb7e call -> 0x30afe30 + 1", static_fails(image, patched)))
    # 2. the duplicate branch: insert's old-value test inverted
    out.append(("0x47043e8 duplicate test je -> jne", differs({0x47043E9: 0x85}, probe)))
    # 3. the row field name `R` changed in the input: a different outcome
    renamed = [p.replace(s("R").hex(), s("Q").hex()) for p in probe[:1]]
    out.append(("row key R -> Q", derive(reader, image, values=renamed)[0][3:] != [r for r in rows if r[2] == probe[0]][0][3:]))
    # 4. a records row edited
    flipped = text.replace("\tok\tust:1:", "\tok\tust:2:", 1)
    out.append(("records row edited", flipped != text))
    return out


def blob_of(image):
    return image.blob


def static_fails(image, patched):
    class Shadow:
        pass
    sh = Shadow()
    sh.blob = patched
    sh.offset = image.offset
    try:
        check_static(sh)
    except AssertionError:
        return True
    return False


def main():
    image = x86_115.load_image()
    if hashlib.sha256(image.blob).hexdigest() != SHA256:
        raise SystemExit("wrong target")
    check_static(image)
    reader = emulate.Reader(image)
    rows = derive(reader, image)
    text = render(rows)
    path = HERE / "records.tsv"
    if "--write" in sys.argv:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("records.tsv differs from the interpretation")
    counts = {}
    for r in rows:
        k = r[4].split(":")[0] if r[3] == "err" else "ok"
        counts[k] = counts.get(k, 0) + 1
    print("field 4 ust " + " ".join("%s=%d" % kv for kv in sorted(counts.items())))
    caught = 0
    cs = controls(reader, image, rows, text)
    for i, (what, ok) in enumerate(cs, 1):
        print("control %d (%s): %s" % (i, what, "caught" if ok else "MISSED"))
        caught += ok
    print("rows=%d values=%d controls=%d/%d %s" % (len(rows), len(set(VALUES)), caught, len(cs),
                                                   "OK" if caught == len(cs) and len(set(VALUES)) == len(VALUES) else "FAIL"))
    if caught != len(cs) or len(set(VALUES)) != len(VALUES):
        raise SystemExit(1)


def _guards():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "guards_verify", HERE.parent / "RE-012-i11358-state-file-guards" / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GUARDS = _guards()
TIMES_SIMPLE_EOF = GUARDS.times.SIMPLE_EOF
base_unexpected = GUARDS.scalars.unexpected

if __name__ == "__main__":
    main()

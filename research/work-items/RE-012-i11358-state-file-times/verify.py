#!/usr/bin/env python3
"""Re-derive how #115 reads the three Time fields of an Exchange state map.

Static: the target is only read and interpreted (tools/x86_115.py through
emulate.py), never executed.

1. Authenticate the target, the three field arms of jump table 0x655820, the
   newtype name `Time` they pass, the format items' literal texts, and the
   chrono ParseError messages that 0x30464c0 selects per kind through jump
   table 0x660144.
2. Interpret map reader 0x2fd7260 on {name: value} for fields 15, 16 and 45
   and every value in VALUES (MessagePack encodings, including str values
   built from TEXTS). Each run must dispatch to the field's arm and call the
   Time reader 0x2f6fa30; an accepted value must write exactly the field's
   two frame slots and consume the whole value.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_times.rs reads the same file.
4. Four controls must each be caught.
"""
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import x86_115  # noqa: E402
import emulate  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "scalars_verify", HERE.parent / "RE-012-i11358-state-file-scalars" / "verify.py")
scalars = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scalars)

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x655820
TIME_READER = 0x2F6FA30
NAME_TIME = 0x459F78
SCRATCH = range(0xB38, 0xB60)
SIMPLE_EOF = 0x2500000003   # io::Error repr: tag 3 (Simple), ErrorKind 0x25 (UnexpectedEof)
# index: (name, arm, date dword slot (also the presence test), seconds|nanoseconds qword slot)
FIELDS = {
    15: ("last_hlp_cancel_time", 0x2FD86A0, 0xC4, 0x4C0),
    16: ("post_only_until_time", 0x2FD7F0B, 0xC0, 0x4B8),
    45: ("lvt", 0x2FD9045, 0xEC, 0x280),
}
# chrono ParseErrorKind as 0x30464c0 numbers it: jump table 0x660144 entry -> (length, text)
KINDS = {
    0: ("out_of_range", 0x30464FC, 0x46C67D, b"input is out of range"),
    1: ("impossible", 0x3046538, 0x46C692, b"no possible date and time matching input"),
    2: ("not_enough", 0x304651A, 0x46C6BA, b"input is not enough for unique date and time"),
    3: ("invalid", 0x3046529, 0x46C6E6, b"input contains invalid characters"),
    4: ("too_short", 0x304650B, 0x46C707, b"premature end of input"),
    5: ("too_long", 0x3046547, 0x46C71D, b"trailing input"),
    6: ("bad_format", 0x3046556, 0x457E60, b"bad or unsupported format string"),
}
KIND_TABLE = 0x660144
# chrono NaiveDateTime FromStr items at 0x6405668 (18 x 24 bytes); Literal items hold a
# relocated text pointer at +8 and its length at +0x10.
ITEMS, ITEM_COUNT = 0x6405668, 18
LITERALS = {2: b"-", 5: b"-", 8: b"T", 11: b":", 14: b":"}

TEXTS = [
    # accepted forms
    "2024-01-02T03:04:05", "2024-01-02T03:04:05.678", "2024-01-02T03:04:05.123456789",
    "2024-01-02T03:04:05.1234567891", "2024-01-02T03:04:05.000000000000000000009",
    " 2024-01-02T03:04:05", "2024-01-02T03:04:05 ", "\t2024-01-02T03:04:05\n",
    "2024 - 01 - 02 T 03 : 04 : 05", "2024-1-2T3:4:5", "0-1-1T0:0:0", "+12345-01-01T00:00:00",
    "-0001-12-31T23:59:59", "+0-01-01T00:00:00", "-0-01-01T00:00:00",
    "+262142-12-31T23:59:59.999999999", "-262143-01-01T00:00:00", "2024-02-29T12:00:00",
    "2000-02-29T00:00:00", "2024-12-31T23:59:60", "2024-12-31T23:59:60.999999999",
    "2024-12-31T00:00:60", "1970-01-01T00:00:00", "9999-12-31T23:59:59", "0001-01-01T00:00:00",
    "2024-01-02T03:04:05.5", "2024-01-02　T03:04:05", "2024-01-02T03:04:05 ",
    "+00002024-01-02T03:04:05", "2024-01-01T23:59:60.1234567891", "2024-1-1T1:1:1.1",
    # refused forms
    "", " ", "x", "2024", "2024-01-01", "2024-01-01T", "2024-01-01T00:00", "2024-01-01T00:00:",
    "2024-01-01T00:00:00.", "2024-01-01T00:00:00.x", "2024-01-01T00:00:00Z",
    "2024-01-01T00:00:00+00:00", "2024-01-01T00:00:00 .5", "2024-01-01T00:00:00.5Z",
    "2024-01-01t00:00:00", "2024-01-01 00:00:00", "2024/01/01T00:00:00", "12024-01-01T00:00:00",
    "2024-001-01T00:00:00", "2024-13-01T00:00", "2024-13-01T00:00:00", "2024-00-01T00:00:00",
    "2024-01-00T00:00:00", "2024-01-32T00:00:00", "2023-02-29T00:00:00", "1900-02-29T00:00:00",
    "2024-04-31T00:00:00", "2024-01-01T24:00:00", "2024-01-01T00:60:00", "2024-01-01T00:00:61",
    "2024-01-01T00:00:99", "2024-01-01T24:00", "+262143-01-01T00:00:00", "-262144-12-31T23:59:59",
    "+2147483648-01-01T00:00:00", "+99999999999999999999-01-01T00:00:00",
    "-99999999999999999999-01-01T00:00:00", "+-2024-01-01T00:00:00", "+ 2024-01-01T00:00:00",
    "+", "-", "２０２４-01-01T00:00:00", "2024-01-01T00:00:00.-1",
    "2024--01-01T00:00:00", "2024-01-01T00:00:00\u0000", "002024-01-01T00:00:00",
    "2024-01-01T00:00:00.١", "2024-01-01T0:0:0:0", "€",
    # truncated after a value: is its range checked while scanning or only at the end?
    "+2147483648", "+262143", "2024-02-30",
]


def text_str(text):
    """A MessagePack str holding `text` (fixstr or str8)."""
    b = text.encode()
    return ((bytes([0xA0 | len(b)]) if len(b) < 32 else bytes([0xD9, len(b)])) + b).hex()


# Framing: str8/16/32 around a valid text, cut-short str, invalid and cut UTF-8, bin with valid text,
# cut-short length fields of bin, container and ext markers.
FRAMING = """d913323032342d30312d30325430333a30343a3035
da0013323032342d30312d30325430333a30343a3035
db00000013323032342d30312d30325430333a30343a3035
d900 da0000 db00000000 a5 a43230 d90532303234 da0005 db0000000532 a2fffe a33230ff a2e282
a5323032e282 c413323032342d30312d30325430333a30343a3035 c40a32303234
d9 da00 db000000 c4 c500 c6000000 c50000 c600000000 de0000 df00000000 dd00000000 d50100
de dc dd00 df00 c7 c8 c9 c800 c90000 d4 c70101 c701 9f 8f""".split()
VALUES = scalars.VALUES + FRAMING + [text_str(t) for t in TEXTS]


def outcome(index, value, res):
    name, arm, date_slot, time_slot = FIELDS[index]
    if value and res.arm != arm:
        raise AssertionError("%s dispatched to %s" % (name, res.arm and hex(res.arm)))
    helper = "-"
    if res.helpers:
        helper = "%#x" % res.helpers[0][0]
        if res.helpers[0][0] != TIME_READER:
            raise AssertionError("%s called %s" % (name, helper))
    if res.status == "accepted":
        if res.left:
            raise AssertionError("%s %s left %d bytes" % (name, value.hex(), res.left))
        writes = {k: v for k, v in res.writes.items() if k not in SCRATCH}
        if set(writes) != {date_slot, time_slot} or writes[date_slot][0] != 4 or writes[time_slot][0] != 8:
            raise AssertionError("%s writes %s" % (name, writes))
        word = writes[time_slot][1]
        return helper, "ok", "time:%08x:%d:%d" % (writes[date_slot][1], word & 0xFFFFFFFF, word >> 32)
    if res.status not in ("rejected", "returned"):
        raise AssertionError("%s %s: %s" % (name, value.hex(), res.status))
    tag, raw = res.error
    if tag == 7:
        if res.drops != 1:
            raise AssertionError("utf8 error without the dropped bytes error")
        valid = struct.unpack_from("<Q", raw, 8)[0]
        has_len, length = raw[16], raw[17]
        return helper, "err", "utf8:%d:%s" % (valid, length if has_len else "none")
    if res.drops:
        raise AssertionError("unexpected error drop")
    if tag == 6 and res.kinds:
        if len(res.kinds) != 1 or res.kinds[0] not in KINDS or res.custom is not None:
            raise AssertionError("parse error kinds %s" % res.kinds)
        return helper, "err", "parse:" + KINDS[res.kinds[0]][0]
    if res.kinds:
        raise AssertionError("parse error not returned")
    return plain_error(helper, res)


def plain_error(helper, res):
    tag, raw = res.error
    if tag in (0, 1):
        payload = struct.unpack_from("<Q", raw, 8)[0]
        if tag == 1 and payload == SIMPLE_EOF:
            # io::Error::from(ErrorKind::UnexpectedEof) (Simple repr, 0x2f6ff79): str/bin length past the end
            return helper, "err", "eof_data:simple"
        if payload not in scalars.EOF_STATICS:
            raise AssertionError("io error payload")
        return helper, "err", "eof_marker" if tag == 0 else "eof_data"
    if tag == 2:
        return helper, "err", "marker:%02x" % scalars.marker(raw[1], raw[2])
    if tag == 6 and res.custom is None and res.format is not None:
        template, args, _ = res.format
        if template == 0x44F07A:
            return helper, "err", "invalid_type:" + scalars.unexpected(args)
        raise AssertionError("template %#x" % template)
    raise AssertionError("error tag %d" % tag)


def derive(reader, patches=None, fields=FIELDS, values=VALUES, rename=None):
    rows = []
    for index in fields:
        name = FIELDS[index][0]
        for value in values:
            data = b"" if value == "-" else bytes.fromhex(value)
            res = reader.run(rename or name, data, patches=patches)
            rows.append((index, name, value) + outcome(index, data, res))
    return rows


def render(rows):
    head = "index\tfield\tvalue\thelper\tresult\tdetail\n"
    return head + "".join("\t".join(str(c) for c in row) + "\n" for row in rows)


def check_static(image):
    rel = image.relative()
    blob = image.blob

    def at(addr, n):
        return bytes(blob[image.offset(addr):image.offset(addr) + n])

    for index, (name, arm, date_slot, time_slot) in FIELDS.items():
        off = struct.unpack_from("<i", blob, image.offset(TABLE + 4 * index))[0]
        if TABLE + off != arm:
            raise AssertionError("table entry %d" % index)
        # arm: cmpl $0, date_slot(%rsp); ...; lea NAME_TIME, %rdx; lea 0xb38(%rsp), %rdi; mov $4, %ecx; mov %r13, %rsi; call TIME_READER
        if at(arm, 3) != b"\x83\xbc\x24" or struct.unpack_from("<I", blob, image.offset(arm + 3))[0] != date_slot:
            raise AssertionError("arm %#x presence test" % arm)
        lea = arm + 14
        if at(lea, 3) != b"\x48\x8d\x15" or lea + 7 + struct.unpack_from("<i", blob, image.offset(lea + 3))[0] != NAME_TIME:
            raise AssertionError("arm %#x name" % arm)
        call = arm + 37
        if at(call, 1) != b"\xe8" or call + 5 + struct.unpack_from("<i", blob, image.offset(call + 1))[0] != TIME_READER:
            raise AssertionError("arm %#x call" % arm)
    if at(NAME_TIME, 4) != b"Time":
        raise AssertionError("newtype name")
    for i in range(ITEM_COUNT):
        item = ITEMS + 24 * i
        if i in LITERALS:
            ptr, size = rel.get(item + 8), struct.unpack_from("<Q", blob, image.offset(item + 16))[0]
            if ptr is None or size != len(LITERALS[i]) or at(ptr, size) != LITERALS[i]:
                raise AssertionError("format item %d" % i)
    for kind, (_, entry, text, message) in KINDS.items():
        off = struct.unpack_from("<i", blob, image.offset(KIND_TABLE + 4 * kind))[0]
        if KIND_TABLE + off != entry or at(text, len(message)) != message:
            raise AssertionError("parse error kind %d" % kind)
        # mov $len, %r14d; lea text(%rip), %r15
        if at(entry, 2) != b"\x41\xbe" or struct.unpack_from("<I", blob, image.offset(entry + 2))[0] != len(message):
            raise AssertionError("parse error kind %d length" % kind)


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != SHA256:
        raise SystemExit("target digest mismatch")
    image = x86_115.Image(blob)
    check_static(image)
    reader = emulate.Reader(image)
    rows = derive(reader)
    text = render(rows)
    path = HERE / "records.tsv"
    if "--write" in sys.argv:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("records.tsv differs from the derived rows")
    by = {}
    for row in rows:
        key = row[5].split(":")[0] + (":" + row[5].split(":")[1] if row[5].startswith("parse") else "")
        by[(row[0], key)] = by.get((row[0], key), 0) + 1
    for index in FIELDS:
        print("field %2d %-22s %s" % (index, FIELDS[index][0],
              " ".join("%s=%d" % (k, n) for (i, k), n in sorted(by.items()) if i == index)))

    caught = 0

    def differs(new, old):
        return len(new) != len(old) or any(a != b for a, b in zip(new, old))
    old = [r for r in rows if r[0] == 15]
    try:
        hit = differs(derive(reader, patches={0x2FD86D3: 0x08}, fields=[15]), old)   # arm Ok tag 9 -> 8
    except AssertionError:
        hit = True
    caught += hit
    print("control 1 (0x2fd86d2 Ok tag 9->8):", "caught" if hit else "MISSED")
    try:
        hit = differs(derive(reader, fields=[16], rename="post_only_until_timE"), [r for r in rows if r[0] == 16])
    except AssertionError:
        hit = True
    caught += hit
    print("control 2 (key post_only_until_timE):", "caught" if hit else "MISSED")
    old = [r for r in rows if r[0] == 45]
    try:
        hit = differs(derive(reader, patches=CONTROL_PATCH, fields=[45]), old)
    except AssertionError:
        hit = True
    caught += hit
    print("control 3 (%s):" % CONTROL_NAME, "caught" if hit else "MISSED")
    flipped = text.replace("\tok\ttime:00fd0026:11045:0\n", "\tok\ttime:00fd0026:11046:0\n", 1)
    hit = flipped != text and flipped != render(rows)
    caught += hit
    print("control 4 (records row seconds 11045 -> 11046):", "caught" if hit else "MISSED")
    if caught != 4:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d values=%d texts=%d controls=4/4 OK" % (len(rows), len(FIELDS), len(VALUES), len(TEXTS)))


# 0x1620caa: `jne 0x16215a8` after bcmp of a Literal item in chrono's parse loop 0x1620be0 -> six nops
# (a literal that differs is then accepted)
CONTROL_PATCH = {0x1620CAA + i: 0x90 for i in range(6)}
CONTROL_NAME = "0x1620caa literal mismatch branch -> nop"

if __name__ == "__main__":
    main()

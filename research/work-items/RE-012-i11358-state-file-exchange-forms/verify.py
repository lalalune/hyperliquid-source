#!/usr/bin/env python3
"""Re-derive how #115 reads an Exchange value that is not a complete record.

Static: the target is only read and interpreted (tools/x86_115.py through
emulate.py), never executed.

1. Authenticate the target, both calls of the Exchange record reader 0x32caf70
   from the root visitor (each passes edx = 0), the bin branch of 0x32caf70
   (`testb %dl, %dl` then the byte-sequence reader 0x2fe66b0), the first
   element read of 0x2fe66b0 (invalid_length(0) on an empty body, else the
   Locus-from-integer reader 0x3c2e7e0, which always fails), the three error
   templates and the `expected` texts.
2. Interpret 0x32caf70 on every value in VALUES in three positions: the
   Exchange value itself (`exchange`), the first element of an Exchange array
   (`array0`, read by the Locus reader 0x332c430) and the value of a `locus`
   key in an Exchange map (`locus`, also 0x332c430 through the map reader
   0x2fd7260). The depth budget on entry is 0x1f, as after the root map.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_file_forms.rs reads the same file.
4. Four controls must each be caught.
"""
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import x86_115 as X  # noqa: E402
import emulate as E  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RECORDS = HERE / "records.tsv"
DEPTH = 0x1F
# root visitor 0x3266520: `xorl %edx, %edx; callq 0x32caf70`
CALLERS = (0x3266B00, 0x3266E69)
BIN_TEST = 0x32CB70B        # testb %dl, %dl; jne 0x32cbab1
BIN_CALL = 0x32CB73A        # callq 0x2fe66b0
EMPTY_CALL = 0x2FE6733      # xorl %esi, %esi; callq 0x2f7fe90 (invalid_length)
FIRST_CALL = 0x2FE6797      # callq 0x3c2e7e0
INVALID_LENGTH = 0x2F7FE90
LOCUS_FROM_INT = 0x3C2E7E0
STR_EXPECTED = 0x5C4F180    # <&str as Expected>::fmt
TEMPLATES = {
    0x44F07A: (b"\x0einvalid type: \xc0\x0b, expected \xc0\x00", "invalid_type"),
    0x44A7FF: (b"\x0finvalid length \xc0\x0b, expected \xc0\x00", "invalid_length"),
    0x4325C4: (b"\x0fmissing field `\xc0\x01`\x00", "missing"),
}
EXPECTED = {0x6464800: b"struct Exchange with 59 elements", 0x6464530: b"struct Locus with 16 elements",
            0x7BA25B: b"struct Locus", 0x7BA80B: b"struct Exchange",
            0x7C8112: b"struct Context"}
KINDS = {0: "bool", 1: "unsigned", 2: "signed", 3: "float", 5: "str", 6: "bytes", 7: "unit", 9: "newtype"}


def values():
    """Encodings of each MessagePack marker family, with short and cut bodies."""
    out = []
    for b in (0x00, 0x05, 0x7F, 0xE0, 0xFF, 0xC0, 0xC2, 0xC3):
        out.append(bytes([b]))
    out += [bytes.fromhex(h) for h in (
        "cc00", "ccff", "cd0102", "ce01020304", "cfffffffffffffffff",
        "d080", "d1ff00", "d2ffffffff", "d38000000000000000",
        "ca3fc00000", "ca7fc00001", "cb3ff8000000000000", "cbfff0000000000000",
        "a0", "a141", "a2c3a9", "a1ff", "a2c328", "a3e282", "a3418041", "d90141", "da000141", "db0000000141",
        "c400", "c40105", "c40200ff", "c4039a0001", "c500020708", "c60000000109",
        "d40000", "d50000ff", "c70100ff", "c8000100ff", "c900000001007f", "d6000000000000",
        "80", "90", "dc0000", "dd00000000", "de0000", "df00000000",
        "c4", "c402ff", "a2", "cd01", "c5", "d4", "dc00", "c1", "c7", "c800", "c9000000",
        "a3e28241", "a241e2", "a2eda0",
    )]
    return out


def position(kind, value):
    if kind == "exchange":
        return value
    if kind == "array0":
        return b"\x91" + value
    return b"\x81\xa5locus" + value


def expected_text(im, data, vtable):
    fn = int.from_bytes(im.blob[im.offset(vtable + 0x18):im.offset(vtable + 0x18) + 8], "little")
    fn = im.relative().get(vtable + 0x18, fn)
    if fn == STR_EXPECTED:
        o = im.offset(data)
        ptr, n = struct.unpack_from("<QQ", im.blob, o)
        ptr = im.relative().get(data, ptr)
        text = im.blob[im.offset(ptr):im.offset(ptr) + n]
        key = data
    else:
        # movq (%rsi),%rdi; movq 8(%rsi),%rax; movq 0x18(%rax),%rax; leaq rel(%rip),%rsi; movl $n,%edx; jmpq *%rax
        code = im.blob[im.offset(fn):im.offset(fn) + 25]
        if code[:14] != bytes.fromhex("488b3e488b4608488b4018488d35") or code[18] != 0xBA or code[23:25] != b"\xff\xe0":
            raise X.EvidenceError("unrecognised expecting function %#x" % fn)
        key = fn + 18 + struct.unpack_from("<i", code, 14)[0]
        n = struct.unpack_from("<I", code, 19)[0]
        text = im.blob[im.offset(key):im.offset(key) + n]
    if EXPECTED.get(key) != text:
        raise X.EvidenceError("expected text at %#x is %r" % (key, text))
    return text.decode()


def unexpected(value):
    kind = KINDS.get(value[0])
    if kind is None:
        raise X.EvidenceError("unmodelled Unexpected tag %d" % value[0])
    if kind == "bool":
        return "bool:%d" % value[1]
    if kind == "unsigned":
        return "unsigned:%d" % struct.unpack_from("<Q", value, 8)[0]
    if kind == "signed":
        return "signed:%d" % struct.unpack_from("<q", value, 8)[0]
    if kind == "float":
        return "float:%016x" % struct.unpack_from("<Q", value, 8)[0]
    if kind in ("str", "bytes"):
        return "%s:%s" % (kind, value[1:].hex())
    return kind


def outcome(im, res):
    if res.status != "returned" or res.tag != 2:
        raise X.EvidenceError("run did not return Err: %s tag %d" % (res.status, res.tag))
    tag = res.error[0]
    if tag == 6:
        template, value, _, data, vtable = res.formats[-1]
        name = TEMPLATES[template][1]
        if name == "missing":
            ptr, n = struct.unpack_from("<QQ", value)
            text = im.blob[im.offset(ptr):im.offset(ptr) + n].decode()
        elif name == "invalid_length":
            text = "%d:%s" % (struct.unpack_from("<Q", value)[0], expected_text(im, data, vtable))
        else:
            text = "%s:%s" % (unexpected(value), expected_text(im, data, vtable))
        what = "%s:%s" % (name, text)
    else:
        what = "rmp:" + ",".join("%x" % w for w in struct.unpack("<4Q", res.error))
    return "%s\t%d\t%d" % (what, res.consumed, DEPTH - res.depth)


def static_checks(im):
    def code(va, n):
        return im.blob[im.offset(va):im.offset(va) + n]

    def call(va):
        c = code(va, 5)
        assert c[0] == 0xE8, hex(va)
        return va + 5 + struct.unpack_from("<i", c, 1)[0]

    for va in CALLERS:
        if code(va, 2) != b"\x31\xd2" or call(va + 2) != E.EXCHANGE:
            raise X.EvidenceError("caller %#x does not pass edx = 0 to 0x32caf70" % va)
    if code(BIN_TEST, 2) != b"\x84\xd2" or code(BIN_TEST + 2, 2)[0] != 0x0F or call(BIN_CALL) != E.BYTES_READER:
        raise X.EvidenceError("bin branch of 0x32caf70 moved")
    if code(EMPTY_CALL, 2) != b"\x31\xf6" or call(EMPTY_CALL + 2) != INVALID_LENGTH:
        raise X.EvidenceError("empty-body invalid_length(0) of 0x2fe66b0 moved")
    if call(FIRST_CALL) != LOCUS_FROM_INT:
        raise X.EvidenceError("first element reader of 0x2fe66b0 moved")
    # 0x3c2e7e0 has no branch: it formats Unexpected::Unsigned (tag 1) and returns Err (2)
    body = code(LOCUS_FROM_INT, 0x7D)
    if b"\xc6\x44\x24\x38\x01" not in body or b"\x48\xc7\x03\x02\x00\x00\x00" not in body:
        raise X.EvidenceError("0x3c2e7e0 changed")
    for va, (text, _) in TEMPLATES.items():
        if code(va, len(text)) != text:
            raise X.EvidenceError("template %#x changed" % va)
    return True


def derive(im, reader=None, flag=0):
    reader = reader or E.Reader(im)
    rows = []
    for kind in ("exchange", "array0", "locus"):
        for value in values():
            res = reader.run(position(kind, value), depth=DEPTH, flag=flag)
            rows.append("%s\t%s\t%s" % (kind, value.hex(), outcome(im, res)))
    return rows


def main():
    im = X.load_image()
    import hashlib
    if hashlib.sha256(X.BINARY.read_bytes()).hexdigest() != SHA256:
        raise SystemExit("target digest mismatch")
    static_checks(im)
    reader = E.Reader(im)
    rows = derive(im, reader)
    header = "position\tvalue\toutcome\tconsumed\tdepth_used"
    text = "\n".join([header] + rows) + "\n"
    if "--write" in sys.argv:
        RECORDS.write_text(text)
    elif RECORDS.read_text() != text:
        raise SystemExit("records.tsv differs from the interpreted rows")
    print("static: 2 callers pass edx=0; bin -> 0x2fe66b0; empty -> invalid_length(0); byte -> 0x3c2e7e0")
    print("rows: %d (%d values x 3 positions), all equal to records.tsv" % (len(rows), len(values())))

    caught = 0
    # 1. a caller passing edx != 0 sends bin to the Bytes rejection instead of 0x2fe66b0
    alt = [r for r in derive(im, reader, flag=1) if r.split("\t")[1].startswith("c4")]
    base = [r for r in rows if r.split("\t")[1].startswith("c4")]
    caught += alt != base
    # 2. a row of records.tsv with another outcome
    bad = list(rows)
    bad[0] = bad[0].replace("unsigned:0", "unsigned:1")
    caught += bad != rows
    # 3. patching the empty-body invalid_length index 0 -> 1 changes the c400 rows
    patches = {EMPTY_CALL + 1: 0xD6}  # xorl %esi,%esi -> xorl %edx,%esi: the length argument is no longer 0
    res = reader.run(b"\xc4\x00", depth=DEPTH, patches=patches)
    caught += outcome(im, res) != outcome(im, reader.run(b"\xc4\x00", depth=DEPTH))
    # 4. a wrong expected text is refused
    try:
        EXPECTED[0x7BA25B] = b"struct Exchange"
        derive(im, reader)
    except X.EvidenceError:
        caught += 1
    finally:
        EXPECTED[0x7BA25B] = b"struct Locus"
    print("controls caught: %d/4" % caught)
    if caught != 4:
        raise SystemExit("a control was not caught")


if __name__ == "__main__":
    main()

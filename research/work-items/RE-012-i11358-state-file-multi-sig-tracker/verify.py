#!/usr/bin/env python3
"""Re-derive how #115 reads Exchange field 35 `multi_sig_tracker` of a state map.

Static: the target is only read and interpreted (tools/x86_115.py through
emulate.py), never executed.

1. Authenticate the target, the field arm of jump table 0x655820 (it calls the
   MultiSigTracker reader 0x33c1930 with rdi = rsp+0xb38), the calls of that
   reader's map visitor 0x374c9f0 (key 0x2f660a0 with the 4-byte type name
   `User`, value 0x33a5080, collector 0x3cb99e0), the collector's duplicate
   check and size switch, and the error texts.
2. Interpret map reader 0x2fd7260 on {multi_sig_tracker: value} for every
   value in VALUES. Each run must dispatch to the arm and call 0x33c1930; an
   accepted value must write only the 32-byte result slot (and the arm's copy
   of it), consume the whole value, and hold a sorted vector of 0x38-byte rows
   (64 rows or fewer) or a B-tree (more than 64 rows).
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_multi_sig_tracker.rs reads the same file.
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
sys.path.insert(0, str(HERE))
import x86_115  # noqa: E402
import emulate  # noqa: E402


def _load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guards = _load("guards_verify", "RE-012-i11358-state-file-guards")
scalars, times = guards.scalars, guards.times

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x655820
INDEX, NAME, ARM = 35, "multi_sig_tracker", 0x2FD7D0A
READER = emulate.TRACKER
SLOT, COPY = 0x240, 0x980          # result (32 bytes) and the arm's second copy
SCRATCH = set(range(0xB38, 0xB80))
VEC_MAX = 0x40                      # 0x3cb9b6a: cmp r15, 0x40; jbe -> vector form
CALLS = {
    0x2FD7D2D: 0x33C1930,           # arm -> MultiSigTracker reader
    0x374CADC: 0x2F660A0,           # map visitor: key, type name `User`
    0x374CB29: 0x33A5080,           # map visitor: MultiSigSigners value
    0x374CCD2: 0x3CB99E0,           # map visitor: collect rows
    0x374CEDC: 0x30466C0,           # `duplicate key` -> Error::Syntax
    0x3CB9BCA: 0x4566D50,           # collector: 64 rows or fewer
    0x3CB9B95: 0x3881A80,           # collector: more than 64 rows
    0x3CB9C28: 0x4371A50,           # collector: insertion sort below 0x15 rows
}
TEXTS = {
    0x45A0EC: b"User",
    0x79DCE8: b"duplicate key",
    0x4325C4: b"\x0fmissing field `\xc0\x01`\x00",
    0x43351A: b"\x11duplicate field `\xc0\x01`\x00",
    0x439E23: b"invalid hex character: \xc0\x05, at \xc0",
    0x453FA0: b"authorized_users",
}
FIELD_NAMES = {"user_to_multi_sig_signers", "authorizedUsers", "threshold"}

H = bytes.fromhex


def s(text):
    b = text.encode() if isinstance(text, str) else text
    return (bytes([0xA0 | len(b)]) if len(b) < 32 else bytes([0xD9, len(b)])) + b


def fixmap(entries):
    return bytes([0x80 | len(entries)]) + b"".join(k + v for k, v in entries)


def fixarr(items):
    return bytes([0x90 | len(items)]) + b"".join(items)


def A(n):
    """An address as #115's JSON writes it: 0x and 40 lower-case hex digits."""
    return s("0x" + "%02x" % n * 20)


def B(n):
    return H("c414") + bytes([n]) * 20


UMS, AU, TH = s("user_to_multi_sig_signers"), s("authorizedUsers"), s("threshold")


def sig(members=(), threshold=H("01")):
    return fixarr([fixarr(list(members)), threshold])


def tracker(*entries):
    """[ {key: value, ...} ]: the sequence form of MultiSigTracker."""
    return fixarr([fixmap(list(entries))])


def big(n, step=37, dup=False):
    order = [(i * step) % n for i in range(n)]
    if dup:
        order[-1] = order[0]
    head = bytes([0x80 | n]) if n < 16 else H("de%04x" % n)
    return fixarr([head + b"".join(B(k + 1) + sig(threshold=bytes([k % 100 + 1])) for k in order)])


def struct_values():
    """The two struct readers (0x33c1930 and 0x33a5080): forms, keys, arity."""
    inner = fixmap([(A(0x30), sig([A(0x31)]))])
    out = [H("c0"), H("80"), H("90"), H("a0"), H("c1"), H("c2"), H("00"), H("ff"), H("d40100"),
           H("c400"), H("c40100"), H("c40105"), H("c40201"), H("cb3ff0000000000000"),
           fixmap([(UMS, H("80"))]), fixmap([(UMS, inner)]), fixmap([(H("00"), inner)]),
           fixmap([(H("01"), inner)]), fixmap([(s("x"), inner)]), fixmap([(UMS, inner), (UMS, inner)]),
           fixmap([(H("00"), H("80")), (UMS, H("80"))]), fixmap([(H("c419") + b"user_to_multi_sig_signers", inner)]),
           fixmap([(s("user_to_multi_sig_signer"), inner)]), fixmap([(UMS, inner), (s("y"), H("92c0c0"))]),
           fixmap([(s("y"), H("c1")), (UMS, inner)]), fixmap([(H("90"), inner)]), fixmap([(H("c0"), inner)]),
           H("de0001") + UMS + inner, H("df00000001") + UMS + inner,
           fixarr([inner]), fixarr([H("80")]), fixarr([H("90")]), fixarr([inner, H("80")]), fixarr([inner, H("c1")]),
           H("dc0001") + inner, H("dd00000001") + inner, H("dc0000"),
           H("91"), H("81"), H("81") + UMS, H("8f"), H("9f"), H("dc00"), H("de00"), H("a531")]
    # MultiSigSigners
    m1 = fixarr([A(0x31)])
    for v in (fixmap([(AU, m1), (TH, H("01"))]), fixmap([(TH, H("01")), (AU, m1)]), fixmap([(AU, m1)]),
              fixmap([(TH, H("01"))]), fixmap([]), fixmap([(s("authorized_users"), m1), (TH, H("01"))]),
              fixmap([(s("authorized_users"), m1), (AU, m1), (TH, H("01"))]),
              fixmap([(AU, m1), (AU, m1), (TH, H("01"))]), fixmap([(TH, H("01")), (TH, H("02")), (AU, m1)]),
              fixmap([(H("00"), m1), (H("01"), H("03"))]), fixmap([(H("02"), H("00")), (H("00"), m1), (H("01"), H("03"))]),
              fixmap([(H("c40f") + b"authorizedUsers", m1), (TH, H("01"))]), fixmap([(s("AuthorizedUsers"), m1), (TH, H("01"))]),
              fixmap([(s("authorizedusers"), m1), (TH, H("01"))]), fixmap([(s("Threshold"), H("01")), (AU, m1)]),
              fixmap([(s("x"), H("c0")), (AU, m1), (TH, H("01"))]), fixmap([(H("91c0"), H("c0")), (AU, m1), (TH, H("01"))]),
              fixarr([m1]), fixarr([m1, H("01"), H("01")]), fixarr([m1, H("01"), H("c1")]), fixarr([]),
              H("dc0002") + m1 + H("02"), H("c0"), H("a0"), H("00"), H("c400"), H("c40105"), H("c4020501"),
              H("d40100"), H("c1"), H("92") + m1):
        out.append(tracker((A(0x30), v)))
    return out


INTS = """00 01 02 7f cc00 ccff cd1234 ceffffffff cf0000000100000000 cfffffffffffffffff d000 d07f d0ff
d30000000000000005 d3ffffffffffffffff e0 ff ca3f800000 cb3ff0000000000000 c0 c2 c3 a0 a131 c400 90 80 c1 d40100""".split()


def member_values():
    out = []
    for t in INTS:
        out.append(tracker((A(0x30), sig([A(0x31)], H(t)))))
    for members in ([], [A(0x31)], [A(0x31), A(0x31)], [A(0x32), A(0x31)], [A(0x31), B(0x31)],
                    [A(i) for i in range(0x40, 0x4A)], [A(i) for i in range(0x40, 0x4B)],
                    [A(i) for i in range(0x4F, 0x40, -1)], [A(0x30)], [A(0x31), H("00")], [A(0x31), H("c0")],
                    [s("0x12")], [H("80")]):
        out.append(tracker((A(0x30), sig(members, H("02")))))
    for form in ("c0", "a0", "00", "80", "de0000", "c400", "c40105", "c4020501", "d40100", "c1",
                 "dc0001" + A(0x31).hex(), "dd00000001" + A(0x31).hex(), "dc0000", "92" + A(0x31).hex()):
        out.append(tracker((A(0x30), fixarr([H(form), H("01")]))))
    return out


def key_values():
    """The `User` key reader 0x2f660a0 -> 0x32e36c0."""
    keys = [A(0x30), s("ab" * 20), s("0x" + "AB" * 20), s("0x" + "aB" * 20), s("0X" + "ab" * 20),
            s("0x" + "ab" * 19), s("0x" + "ab" * 21), s("0x" + "ab" * 19 + "a"), s("0x" + "ag" * 20),
            s("0x" + "g" + "a" * 39), s("z" * 40), s("0x" + "é" * 20), s("0x0x" + "ab" * 19), s(""), s("0x"),
            s("0"), s("x" * 40), s("0x" + " " * 40), s("0x" + "ab" * 18 + "a+"),
            H("d92a") + b"0x" + b"cd" * 20, H("da002a") + b"0x" + b"cd" * 20, H("db0000002a") + b"0x" + b"cd" * 20,
            H("a2fffe"), H("ab") + b"0x" + b"ab" * 3 + b"\xc3\xa9" + b"a", H("c414") + bytes(range(20)),
            H("c413") + bytes(19), H("c415") + bytes(21), H("c400"), H("c50014") + bytes(range(1, 21)),
            H("c600000014") + bytes(range(2, 22)), H("dc0014") + bytes(range(20)), H("dc0013") + bytes(19),
            H("dc0015") + bytes(21), H("dc0014") + H("ccff") + bytes(19), H("dc0014") + H("cd00ff") + bytes(19),
            H("dc0014") + H("cd0100") + bytes(19), H("dc0014") + H("ff") + bytes(19), H("dc0014") + H("d000") + bytes(19),
            H("dc0014") + H("d07f") + bytes(19), H("dc0014") + H("d10100") + bytes(19),
            H("dc0014") + H("c0") + bytes(19), H("dc0014") + H("ca3f800000") + bytes(19),
            H("dc0014") + H("a0") + bytes(19), H("dc0014") + bytes(19) + H("c3"), H("dc0013") + H("c0") + bytes(18),
            H("dc0015") + bytes(20) + H("c0"), H("90"), H("9f") + bytes(15), fixarr([A(0x30)]),
            H("00"), H("ff"), H("c0"), H("c2"), H("c3"), H("cb3ff0000000000000"), H("80"), H("8100c0"),
            H("d40100"), H("c70100aa"), H("d801") + bytes(16), H("c1")]
    # whitespace inside the 40 digits (0x20, 09, 0a, 0d are passed over; 0b, 0c are not)
    for text in (b"0x" + b" " * 40, b"0x 1" + b"ab" * 19, b"0x" + b"ab" * 19 + b" a", b"0x" + b"a b " * 10,
                 b"0x" + b" " * 38 + b"12", b"0x1" + b" " * 38 + b"2", b"0x\t" + b"a" * 39, b"0x\n" + b"a" * 39,
                 b"0x\r" + b"a" * 39, b"0x\x0b" + b"a" * 39, b"0x\x0c" + b"a" * 39, b"0x  g" + b"a" * 37,
                 b"0x a g" + b"a" * 36, b"0x \xc2\xa0" + b"a" * 37, b"a" * 39 + b"\n", b" 0x" + b"ab" * 20,
                 b"0x" + b"ab" * 20 + b" "):
        keys.append(s(text))
    out = [tracker((k, sig([A(0x31)]))) for k in keys]
    # member keys go through the same reader
    for k in (s("ab" * 20), s("0x" + "ab" * 19), s("0x" + "ag" * 20), H("c414") + bytes(range(20)), H("c400"),
              H("dc0014") + bytes(range(20)), H("c0"), H("d40100")):
        out.append(tracker((A(0x30), sig([k]))))
    # cut short
    for tail in (H("c414") + bytes(5), H("d92a") + b"0x", H("dc0014") + bytes(5), H("d9"), H("c4")):
        out.append(H("9181") + tail)
    return out


def map_values():
    """The map visitor 0x374c9f0, the pair sequence form and the collector 0x3cb99e0."""
    e30, e40 = (A(0x30), sig([A(0x31)])), (A(0x40), sig([A(0x41), A(0x42)], H("02")))
    out = [fixarr([fixmap([])]), fixarr([fixmap([e30])]), fixarr([fixmap([e40, e30])]),
           fixarr([fixmap([e30, (A(0x30), sig([A(0x32)], H("05")))])]),
           fixarr([fixmap([(A(0x50), sig()), e30, (A(0x50), sig())])]),
           fixarr([fixmap([(A(0x30), sig()), (s("30" * 20), sig())])]),
           fixarr([fixmap([(A(0x30), sig()), (B(0x30), sig())])]),
           fixarr([H("de0002") + e30[0] + e30[1] + e40[0] + e40[1]]),
           fixarr([H("df00000001") + e30[0] + e30[1]]),
           fixarr([fixmap([e30]) [:-1]]), H("9182") + e30[0] + e30[1],
           fixarr([fixmap([(A(0x30), H("c1"))])]), fixarr([fixmap([(A(0x30), H("c0"))])]),
           fixarr([fixarr([])]), fixarr([fixarr([fixarr([e30[0], e30[1]])])]),
           fixarr([fixarr([fixarr([e40[0], e40[1]]), fixarr([e30[0], e30[1]])])]),
           fixarr([fixarr([fixarr([e30[0], e30[1]]), fixarr([e30[0], e30[1]])])]),
           fixarr([fixarr([e30[0], e30[1]])]), fixarr([fixarr([fixmap([e30])])]),
           fixarr([fixarr([fixarr([e30[0], e30[1], H("00")])])]), fixarr([fixarr([fixarr([e30[0]])])]),
           fixarr([fixarr([fixarr([])])]), fixarr([fixarr([H("c40100")])]), fixarr([fixarr([H("c0")])]),
           fixarr([fixarr([fixarr([e30[0], e30[1]]), H("c1")])]), fixarr([H("dc0001") + fixarr([e30[0], e30[1]])]),
           fixarr([fixarr([H("dc0002") + e30[0] + e30[1]])]),
           fixarr([fixarr([H("a0")])]), fixarr([fixarr([H("00")])]), fixarr([fixarr([H("d40100")])]),
           fixarr([fixarr([H("c400")])]), fixarr([fixarr([H("c40200")])]), fixarr([fixarr([H("c1")])]),
           fixarr([H("c400")]), fixarr([H("c40105")]), fixarr([H("c4020102")]), fixarr([H("c0")]), fixarr([H("a0")]),
           fixarr([H("00")]), fixarr([H("d40100")]), fixarr([H("c1")]), fixarr([H("c3")])]
    for n in (2, 20, 21, 22, 64, 65, 100):
        out.append(big(n))
    for n in (21, 64, 65, 100):
        out.append(big(n, dup=True))
    return out


VALUES = [v.hex() for v in struct_values() + key_values() + member_values() + map_values()]


def set_members(mem, root, height, count):
    out = []

    def walk(node, h):
        n = mem.read(node + 8 + 11 * 20 + 2, 2)
        for i in range(n + 1):
            if h:
                walk(mem.read(node + 232 + 8 * i, 8), h - 1)
            if i < n:
                out.append(mem.bytes_at(node + 8 + 20 * i, 20))
    if count:
        walk(root, height)
    if len(out) != count:
        raise AssertionError("set length %d != %d" % (len(out), count))
    return out


def signers(mem, at):
    root, height, count, threshold = (mem.read(at + 8 * i, 8) for i in range(4))
    return set_members(mem, root, height, count), threshold


def rows(mem, raw):
    first, ptr, third, count = struct.unpack("<4Q", raw)
    out = []
    if first == 1 << 63:
        # BTreeMap<User, MultiSigSigners>: vals at +0 (11 x 32), parent +0x160, keys +0x168 (11 x 20),
        # len u16 at +0x246, edges at +0x248
        if count <= VEC_MAX:
            raise AssertionError("tree form with %d rows" % count)

        def walk(node, h):
            n = mem.read(node + 0x246, 2)
            for i in range(n + 1):
                if h:
                    walk(mem.read(node + 0x248 + 8 * i, 8), h - 1)
                if i < n:
                    out.append((mem.bytes_at(node + 0x168 + 20 * i, 20),) + signers(mem, node + 32 * i))
        walk(ptr, third)
    else:
        # vector form: capacity, pointer, 0, length; rows of 0x38: key +0, MultiSigSigners +0x18
        if third != 0 or count > VEC_MAX or count > first:
            raise AssertionError("vector form %s" % [hex(x) for x in (first, ptr, third, count)])
        for i in range(count):
            row = ptr + 0x38 * i
            out.append((mem.bytes_at(row, 20),) + signers(mem, row + 0x18))
    if len(out) != count or [r[0] for r in out] != sorted(set(r[0] for r in out)):
        raise AssertionError("rows not sorted and unique")
    return out


def escape(text):
    """The trackers packet's escaping of characters outside printable ASCII."""
    return "".join(c if " " <= c <= "~" else "\\u{%x}" % ord(c) for c in text)


def detail(entries):
    """The trackers packet's form: map:N:user=threshold/member+member (or -), rows joined by ','."""
    rows = ["%s=%d/%s" % (k.hex(), t, "+".join(m.hex() for m in ms) or "-") for k, ms, t in entries]
    return "map:%d:%s" % (len(rows), ",".join(rows))


def outcome(value, res, image):
    if res.arm != ARM:
        raise AssertionError("dispatched to %s" % (res.arm and hex(res.arm)))
    if not any(pc == 0x2FD7D2D and t == READER for pc, t in res.calls):
        raise AssertionError("arm did not call 0x33c1930")
    if res.status == "accepted":
        if res.left:
            raise AssertionError("left %d bytes" % res.left)
        writes = {k: v for k, v in res.writes.items() if k not in SCRATCH}
        if set(writes) != {SLOT, SLOT + 16, COPY, COPY + 16}:
            raise AssertionError("writes %s" % sorted(hex(k) for k in writes))
        if writes[SLOT] != writes[COPY] or writes[SLOT + 16] != writes[COPY + 16]:
            raise AssertionError("arm copies differ")
        raw = writes[SLOT][1].to_bytes(16, "little") + writes[SLOT + 16][1].to_bytes(16, "little")
        return "ok", detail(rows(res.m.memory, raw))
    if res.status not in ("rejected", "returned"):
        raise AssertionError(res.status)
    tag, raw = res.error
    if tag == 7:
        if res.drops != 1:
            raise AssertionError("utf8 error without the dropped bytes error")
        return "err", "utf8:%d:%s" % (struct.unpack_from("<Q", raw, 8)[0], raw[17] if raw[16] else "none")
    if res.drops or res.kinds:
        raise AssertionError("unexpected drop or parse error")
    if tag == 1 and struct.unpack_from("<Q", raw, 8)[0] == times.SIMPLE_EOF:
        return "err", "eof_data:simple"
    if tag == 2 and raw[1] == 0xC1:
        return "err", "marker:c1"     # Marker::Reserved carries no data byte
    if tag == 6 and res.custom is not None:
        if res.custom != "duplicate key":
            raise AssertionError("custom %r" % res.custom)
        return "err", "custom:duplicate key"
    if tag == 6 and res.format is None:
        # Error::custom(FromHexError) formatted by 0x30462d0 into a String {cap, ptr, len}
        mem = res.m.memory
        if res.status != "returned":
            raise AssertionError("hex error outside the reader")
        at = x86_115.HEAP_BASE + 0x4000 + 16     # the reader's Result: tag at +8, String from +16
        _, ptr, n = (mem.read(at + 8 * i, 8) for i in range(3))
        text = mem.bytes_at(ptr, n).decode()
        prefix = "invalid hex character: "
        if not text.startswith(prefix) or ", at " not in text:
            raise AssertionError("text %r" % text)
        return "err", "custom:" + escape(text)
    if tag == 6 and res.format is not None and res.format[0] in (0x4325C4, 0x43351A):
        ptr, size = struct.unpack_from("<QQ", res.format[1], 0)
        name = bytes(image.blob[image.offset(ptr):image.offset(ptr) + size]).decode()
        if name not in FIELD_NAMES:
            raise AssertionError("field name %r" % name)
        return "err", "%s:%s" % ("missing_field" if res.format[0] == 0x4325C4 else "duplicate_field", name)
    return "err", guards.plain(res)


def derive(reader, image, patches=None, values=VALUES, rename=None):
    out = []
    for value in values:
        res = reader.run(bytes.fromhex(value), patches=patches) if rename is None else \
            reader.run_named(rename, bytes.fromhex(value), patches=patches)
        try:
            out.append((INDEX, NAME, value) + outcome(value, res, image))
        except AssertionError as e:
            raise AssertionError("value %s: %s" % (value, e)) from e
    return out


def render(rows_):
    head = "index\tfield\tvalue\tresult\tdetail\n"
    return head + "".join("\t".join(str(c) for c in row) + "\n" for row in rows_)


def check_static(image):
    blob = image.blob

    def at(addr, n):
        return bytes(blob[image.offset(addr):image.offset(addr) + n])

    def rel32(addr):
        return addr + 4 + struct.unpack_from("<i", blob, image.offset(addr))[0]

    off = struct.unpack_from("<i", blob, image.offset(TABLE + 4 * INDEX))[0]
    if TABLE + off != ARM:
        raise AssertionError("table entry %d" % INDEX)
    # mov rax,[rsp+0xb0]; cmp [rsp+0x240],rax; jne; lea rdi,[rsp+0xb38]; mov rsi,r13; xor edx,edx; call
    if at(ARM, 0x24) != H("488b8424b000000048398424400200000f8509960000488dbc24380b00004c89ee31d2e8"):
        raise AssertionError("arm bytes")
    for site, target in CALLS.items():
        if at(site, 1) != b"\xe8" or rel32(site + 1) != target:
            raise AssertionError("call %#x" % site)
    # 0x374cad5 lea rdx, `User`; 0x374cac8 mov ecx, 4
    if at(0x374CAC8, 5) != H("b904000000") or rel32(0x374CAD5 + 3) != 0x45A0EC:
        raise AssertionError("User key name")
    if rel32(0x374CED0 + 3) != 0x79DCE8 or at(0x374CED7, 5) != H("ba0d000000"):
        raise AssertionError("duplicate key text")
    if at(0x3CB9B6A, 4) != H("4983ff40"):
        raise AssertionError("size switch")
    # MultiSigSigners field visitor: 16-byte key == `authorized_users` -> field 0 (xor eax, eax)
    if at(0x33A58F4, 4) != H("f30f6f00") or at(0x33A58F8, 4) != H("660f7405") or rel32(0x33A58F8 + 4) != 0x453FA0 \
            or at(0x33A5909, 2) != H("7404") or at(0x33A590F, 2) != H("31c0"):
        raise AssertionError("authorized_users alias")
    for addr, text in TEXTS.items():
        if at(addr, len(text)) != text:
            raise AssertionError("text %#x" % addr)


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != SHA256:
        raise SystemExit("target digest mismatch")
    image = x86_115.Image(blob)
    check_static(image)
    reader = emulate.Reader(image)
    derived = derive(reader, image)
    text = render(derived)
    path = HERE / "records.tsv"
    if "--write" in sys.argv:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("records.tsv differs from the derived rows")
    by = {}
    for row in derived:
        key = row[4].split(":")[0]
        by[key] = by.get(key, 0) + 1
    print("field %d %s %s" % (INDEX, NAME, " ".join("%s=%d" % kv for kv in sorted(by.items()))))

    caught = 0

    def control(label, values, **kw):
        nonlocal caught
        old = [r for r in derived if r[2] in values]
        try:
            hit = derive(reader, image, values=values, **kw) != old
        except (AssertionError, x86_115.EvidenceError):
            hit = True
        caught += hit
        print("control %s:" % label, "caught" if hit else "MISSED")
    one = [tracker((A(0x30), sig([A(0x31)]))).hex()]
    dup = [map_values()[3].hex()]
    two = [map_values()[2].hex()]
    control("1 (0x2fd7d2d call -> 0x33c1930 + 1)", one, patches={0x2FD7D2E: blob[image.offset(0x2FD7D2E)] + 1})
    control("2 (0x3cb9a5a duplicate branch jne -> je)", dup, patches={0x3CB9A5A: 0x74})
    control("3 (key multi_sig_trackeR)", one, rename="multi_sig_trackeR")
    control("4 (0x3cb9b6a size switch cmp r15, 0x40 -> 0x01)", two, patches={0x3CB9B6D: 0x01})
    flipped = text.replace("\tok\tmap:", "\tok\tmap:00", 1)
    hit = flipped != text and flipped != render(derived)
    caught += hit
    print("control 5 (records row ok detail prefixed):", "caught" if hit else "MISSED")
    if caught != 5:
        raise SystemExit("a control was missed")
    print("rows=%d values=%d controls=5/5 OK" % (len(derived), len(VALUES)))


if __name__ == "__main__":
    main()

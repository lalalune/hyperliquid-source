#!/usr/bin/env python3
"""Re-derive how #115 reads the seven guard fields of an Exchange state map.

Static: the target is only read and interpreted (tools/x86_115.py through
emulate.py), never executed.

1. Authenticate the target, the seven field arms of jump table 0x655820 (six
   call the BucketGuard reader 0x2f413a0 with the newtype name `BucketGuard`,
   field 11 calls the ErrDurGuard reader 0x32a9920), the inner field names
   their key matchers compare (0x2fac1c0 and the ErrDurGuard names), and the
   error templates.
2. Interpret map reader 0x2fd7260 on {name: value} for every field and every
   value in VALUES. Each run must dispatch to the field's arm and call its
   reader; an accepted value must write exactly the field's frame slots and
   consume the whole value.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_guards.rs reads the same file.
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


def _load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


scalars = _load("scalars_verify", "RE-012-i11358-state-file-scalars")
times = _load("times_verify", "RE-012-i11358-state-file-times")

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x655820
BUCKET_READER = 0x2F413A0
ERR_DUR_READER = 0x32A9920
NAME_BUCKET_GUARD = 0x7D9EB4
SCRATCH = range(0xB38, 0xB60)
# index: (name, arm, bucket_millis qword slot (also the presence test), last_bucket qword slot)
BUCKET_FIELDS = {
    4: ("funding_distribute_guard", 0x2FD8308, 0x70, 0xD8),
    5: ("funding_update_guard", 0x2FD8AED, 0x120, 0xF0),
    14: ("cancel_aggressive_orders_at_open_interest_cap_guard", 0x2FD7FFC, 0x110, 0x4C8),
    20: ("book_empty_user_states_pruning_guard", 0x2FD8A8D, 0x108, 0x4B0),
    33: ("begin_block_logic_guard", 0x2FD805C, 0x100, 0x498),
    43: ("hip3_stale_mark_px_guard", 0x2FD7AC9, 0xF8, 0x488),
}
# field 11: presence flag rsp+0x58 (set to 1), the 32-byte ErrDurGuard at rsp+0x2b80 (copied
# through rsp+0x1f40, a temporary of the arm)
ERR_DUR = (11, "funding_err_dur_guard", 0x2FD820D, 0x58, 0x2B80, range(0x1F40, 0x1F60))
FIELDS = dict(BUCKET_FIELDS)
FIELDS[11] = ERR_DUR[1:3] + (None, None)
FIELDS = dict(sorted(FIELDS.items()))
TEMPLATES = dict(scalars.TEMPLATES)
TEMPLATES.update({
    0x4325C4: b"\x0fmissing field `\xc0\x01`\x00",
    0x43351A: b"\x11duplicate field `\xc0\x01`\x00",
    NAME_BUCKET_GUARD: b"BucketGuard",
    0x793F80: b"last_bucketbucket_millis",
    0x794301: b"err_durationfirst_err_timelast_err_time",
})
ERR_DUR_CALLS = {0x32A9AB1: 0x46F3CB0, 0x32AA0C1: 0x46F3CB0, 0x32A9F8C: 0x2F6FA30, 0x32AA7FE: 0x2F6FA30}
INNER_NAMES = {(0x793F80, 11): "last_bucket", (0x793F8B, 13): "bucket_millis",
               (0x794301, 12): "err_duration", (0x79430D, 14): "first_err_time",
               (0x79431B, 13): "last_err_time"}


def s(text):
    b = text.encode()
    return (bytes([0xA0 | len(b)]) if len(b) < 32 else bytes([0xD9, len(b)])) + b


def fixmap(entries):
    return bytes([0x80 | len(entries)]) + b"".join(k + v for k, v in entries)


def fixarr(items):
    return bytes([0x90 | len(items)]) + b"".join(items)


H = bytes.fromhex
LB, BM = s("last_bucket"), s("bucket_millis")
ED, FT, LT = s("err_duration"), s("first_err_time"), s("last_err_time")
FIVE, THOUSAND = H("05"), H("cd03e8")
# element encodings for one integer slot (complete values only: each is followed by more data)
INTS = """00 01 7f cc00 ccff cd0000 cdffff ce00000000 ceffffffff cf0000000000000000 cf0000000100000000
cfffffffffffffffff d000 d07f d0ff d17fff d1ffff d27fffffff d2ffffffff d37fffffffffffffff
d3ffffffffffffffff e0 ff ca3f800000 cb3ff0000000000000 c0 c2 c3 a0 a131 c400 90 9101 80 c1 d40100""".split()
TIME_TEXT = s("2024-01-02T03:04:05.5")
# element encodings for one Time slot of ErrDurGuard
TIMES = [TIME_TEXT.hex(), s("2024-12-31T23:59:60.999999999").hex(), s("+262142-12-31T23:59:59").hex(),
         s("2024-13-01T00:00:00").hex(), s("2023-02-29T00:00:00").hex(), s("2024-01-01").hex(),
         s("2024-01-01T00:00:00Z").hex(), s("x").hex(), "a2fffe", "c40131", "c0", "00", "ff", "c3",
         "ca3f800000", "90", "80", "c1", "d40100"]
NUMS = """00 7f cfffffffffffffffff d3ffffffffffffffff ff ca3fc00000 cabf800000 ca7fa00001
cb3ff8000000000000 cb8000000000000000 cbbff0000000000000 cb7ff0000000000000 cbfff0000000000000
cb7ff8000000000001 c0 c2 a0 c400 90 80 c1 d40100""".split()


def bucket_values():
    out = []
    for e in INTS:
        e = H(e)
        out += [fixarr([e, THOUSAND]), fixarr([FIVE, e]),
                fixmap([(LB, e), (BM, THOUSAND)]), fixmap([(LB, FIVE), (BM, e)])]
    # keys: index forms, unknown names (value skipped), str/bin framings, other key types
    keys = """00 01 02 cc00 cc01 cd0001 ce00000001 cf0000000000000001 d000 d001 ff d0ff
ca00000000 c2 c0 90 80 c1 d40100 a0""".split()
    for k in keys:
        out.append(fixmap([(H(k), FIVE), (BM, THOUSAND)]))
    for k in (s("last_buckeT"), s("Last_bucket"), s("bucket_milli"), s("bucket_millis_"),
              H("d90b") + b"last_bucket", H("da000b") + b"last_bucket", H("db0000000b") + b"last_bucket",
              H("c40b") + b"last_bucket", H("c5000b") + b"last_bucket", H("c60000000b") + b"last_bucket",
              H("a2fffe"), H("ab") + b"last_buck\xc3\xa9"):
        out.append(fixmap([(k, FIVE), (BM, THOUSAND)]))
    for skipped in ("c0", "92c0c0", "81a0c0", "c1", "d40100", "c70200aa", "cb3ff0000000000000", "a3616263"):
        out.append(fixmap([(s("x"), H(skipped)), (LB, FIVE), (BM, THOUSAND)]))
    out += [
        fixmap([]), fixmap([(LB, FIVE)]), fixmap([(BM, THOUSAND)]), fixmap([(BM, THOUSAND), (LB, FIVE)]),
        fixmap([(LB, FIVE), (LB, H("06")), (BM, THOUSAND)]), fixmap([(LB, FIVE), (BM, THOUSAND), (BM, H("01"))]),
        fixmap([(LB, FIVE), (BM, THOUSAND), (s("x"), H("c0"))]),
        H("de0002") + LB + FIVE + BM + THOUSAND, H("df00000002") + LB + FIVE + BM + THOUSAND,
        fixarr([]), fixarr([FIVE]), fixarr([FIVE, THOUSAND]), fixarr([FIVE, THOUSAND, H("00")]),
        fixarr([FIVE, THOUSAND, H("c1")]), H("dc0002") + FIVE + THOUSAND, H("dd00000002") + FIVE + THOUSAND,
        H("dc0000"), H("dc0001") + FIVE,
        # cut short
        H("82") + LB + FIVE, H("92") + FIVE, H("92"), H("82"), H("8f"), H("9f"), H("de00"), H("dc00"),
        H("82") + LB, H("82") + LB[:5], H("92") + FIVE + H("cd03"), H("82") + LB + FIVE + BM + H("cd03"),
        fixarr([FIVE, H("cf00000000")]),
        # bin: its bytes are read as a sequence of u8 elements
        H("c40105"), H("c4020501"), H("c4020500"), H("c402ff01"), H("c403050101"), H("c5000205ff"),
        H("c6000000020501"), H("c40205"), H("c402"), H("c5"), H("c600"),
        # longer arrays, cut-short scalars, other key and skipped-value forms
        fixarr([FIVE, THOUSAND, H("00"), H("00")]), H("dc0004") + FIVE + THOUSAND + H("c1c1"),
        H("a531"), H("d9"), H("d905"), H("c7"), H("c70501"), H("dd0000"), H("df000000"),
        fixmap([(H("9101"), FIVE), (BM, THOUSAND)]), fixmap([(H("8100c0"), FIVE), (BM, THOUSAND)]),
        H("82d9"), H("82d90b") + b"last_", H("82c5000b") + b"last",
        fixmap([(s("x"), H("a2fffe")), (LB, FIVE), (BM, THOUSAND)]),
        fixmap([(s("x"), H("9f")), (LB, FIVE), (BM, THOUSAND)]),
        fixmap([(H("c40178"), H("dc0002c0c0")), (LB, FIVE), (BM, THOUSAND)]),
    ]
    return [v.hex() for v in out]


def err_dur_values():
    out = []
    for e in NUMS:
        out.append(fixarr([H(e), H("c0"), H("c0")]))
    for t in TIMES:
        out += [fixarr([FIVE, H(t), H("c0")]), fixarr([FIVE, H("c0"), H(t)])]
    out.append(fixarr([FIVE, TIME_TEXT, TIME_TEXT]))
    for k in ("00", "01", "02", "03", "cc02", "ff"):
        out.append(fixmap([(H(k), FIVE)]))
    out += [
        fixmap([(ED, FIVE), (FT, TIME_TEXT), (LT, TIME_TEXT)]),
        fixmap([(LT, TIME_TEXT), (FT, H("c0")), (ED, H("cb3ff8000000000000"))]),
        fixmap([(ED, FIVE)]), fixmap([(FT, TIME_TEXT), (LT, TIME_TEXT)]), fixmap([(ED, FIVE), (FT, TIME_TEXT)]),
        fixmap([(ED, FIVE), (LT, TIME_TEXT)]), fixmap([(ED, FIVE), (ED, FIVE)]),
        fixmap([(ED, FIVE), (FT, H("c0")), (FT, H("c0"))]), fixmap([(ED, FIVE), (s("x"), H("c0"))]),
        fixmap([(H("00"), FIVE), (H("01"), TIME_TEXT), (H("02"), H("c0"))]),
        fixmap([(H("c40c") + b"err_duration", FIVE)]),
        fixarr([]), fixarr([FIVE]), fixarr([FIVE, H("c0")]), fixarr([FIVE, H("c0"), H("c0"), H("c0")]),
        H("dc0003") + FIVE + H("c0c0"), H("93") + FIVE + H("c0"), H("93") + FIVE, H("83") + ED + FIVE,
        H("93") + FIVE + H("c0") + TIME_TEXT[:5],
        H("c403050000"), H("c40305c0c0"), H("c4020500"), H("c40300c0c0"), H("c40400000000"),
    ]
    return [v.hex() for v in out]


VALUES = scalars.VALUES + bucket_values() + err_dur_values()


def name_at(ptr, size):
    name = INNER_NAMES.get((ptr, size))
    if name is None:
        raise AssertionError("inner field name %#x/%d" % (ptr, size))
    return name


def time_part(raw, at):
    date, secs, nanos = struct.unpack_from("<III", raw, at)
    return "none" if date == 0 else "%08x:%d:%d" % (date, secs, nanos)


def outcome(index, value, res):
    name, arm = FIELDS[index][:2]
    if value and res.arm != arm:
        raise AssertionError("%s dispatched to %s" % (name, res.arm and hex(res.arm)))
    reader = ERR_DUR_READER if index == 11 else BUCKET_READER
    called = [t for pc, t in res.calls if arm <= pc < arm + 0x30 and t == reader]
    helper = "%#x" % reader if called else "-"
    if value and not called:
        raise AssertionError("%s did not call its reader" % name)
    if res.status == "accepted":
        if res.left:
            raise AssertionError("%s %s left %d bytes" % (name, value.hex(), res.left))
        if index == 11:
            _, _, _, flag, slot, temp = ERR_DUR
            writes = {k: v for k, v in res.writes.items() if k not in SCRATCH and k not in temp}
            if set(writes) != {flag, slot, slot + 16} or writes[flag] != (8, 1):
                raise AssertionError("%s writes %s" % (name, writes))
            raw = writes[slot][1].to_bytes(16, "little") + writes[slot + 16][1].to_bytes(16, "little")
            return helper, "ok", "edg:%016x:%s:%s" % (struct.unpack_from("<Q", raw, 0)[0],
                                                      time_part(raw, 8), time_part(raw, 20))
        _, _, millis_slot, last_slot = BUCKET_FIELDS[index]
        writes = {k: v for k, v in res.writes.items() if k not in SCRATCH}
        if set(writes) != {millis_slot, last_slot} or {c for c, _ in writes.values()} != {8}:
            raise AssertionError("%s writes %s" % (name, writes))
        if writes[millis_slot][1] == 0:
            raise AssertionError("bucket_millis stored as 0")
        return helper, "ok", "bg:%d:%d" % (writes[last_slot][1], writes[millis_slot][1])
    if res.status not in ("rejected", "returned"):
        raise AssertionError("%s %s: %s" % (name, value.hex(), res.status))
    tag, raw = res.error
    if tag == 7:
        if res.drops != 1:
            raise AssertionError("utf8 error without the dropped bytes error")
        valid = struct.unpack_from("<Q", raw, 8)[0]
        return helper, "err", "utf8:%d:%s" % (valid, raw[17] if raw[16] else "none")
    if res.drops:
        raise AssertionError("unexpected error drop")
    if tag == 6 and res.kinds:
        if len(res.kinds) != 1 or res.custom is not None:
            raise AssertionError("parse error kinds %s" % res.kinds)
        return helper, "err", "parse:" + times.KINDS[res.kinds[0]][0]
    if res.kinds:
        raise AssertionError("parse error not returned")
    if tag == 6 and res.custom is None and res.format is not None:
        template, args, _ = res.format
        if template in (0x4325C4, 0x43351A):
            ptr, size = struct.unpack_from("<QQ", args, 0)
            what = "missing_field" if template == 0x4325C4 else "duplicate_field"
            return helper, "err", "%s:%s" % (what, name_at(ptr, size))
    if tag in (0, 1):
        payload = struct.unpack_from("<Q", raw, 8)[0]
        if tag == 1 and payload == times.SIMPLE_EOF:
            return helper, "err", "eof_data:simple"
    return helper, "err", plain(res)


def plain(res):
    """Errors with the codes of the scalars packet."""
    tag, raw = res.error
    if tag in (0, 1):
        if struct.unpack_from("<Q", raw, 8)[0] not in scalars.EOF_STATICS:
            raise AssertionError("io error payload")
        return "eof_marker" if tag == 0 else "eof_data"
    if tag == 2:
        return "marker:%02x" % scalars.marker(raw[1], raw[2])
    if tag == 4:
        return "length_mismatch:%d" % struct.unpack_from("<I", raw, 4)[0]
    if tag == 6 and res.custom is not None:
        return "custom:" + res.custom
    if tag == 6 and res.custom is None and res.format is not None:
        template, args, _ = res.format
        if template == 0x44F07A:
            return "invalid_type:" + scalars.unexpected(args)
        if template == 0x446A6B:
            return "invalid_value:" + scalars.unexpected(args)
        if template == 0x44A7FF:
            return "invalid_length:%d" % struct.unpack_from("<Q", args, 0)[0]
        raise AssertionError("template %#x" % template)
    raise AssertionError("error tag %d custom %r" % (tag, res.custom))


def derive(reader, patches=None, fields=FIELDS, values=VALUES, rename=None):
    rows = []
    for index in fields:
        name = FIELDS[index][0]
        for value in values:
            data = b"" if value == "-" else bytes.fromhex(value)
            res = reader.run(rename or name, data, patches=patches)
            try:
                rows.append((index, name, value) + outcome(index, data, res))
            except AssertionError as e:
                raise AssertionError("field %d value %s: %s" % (index, value, e)) from e
    return rows


def render(rows):
    head = "index\tfield\tvalue\thelper\tresult\tdetail\n"
    return head + "".join("\t".join(str(c) for c in row) + "\n" for row in rows)


def check_static(image):
    blob = image.blob

    def at(addr, n):
        return bytes(blob[image.offset(addr):image.offset(addr) + n])

    def rel32(addr):
        return addr + 4 + struct.unpack_from("<i", blob, image.offset(addr))[0]

    for index, (name, arm, *_) in FIELDS.items():
        off = struct.unpack_from("<i", blob, image.offset(TABLE + 4 * index))[0]
        if TABLE + off != arm:
            raise AssertionError("table entry %d" % index)
    for index, (name, arm, millis_slot, _) in BUCKET_FIELDS.items():
        # cmpq $0, millis_slot(%rsp); jne dup; lea BucketGuard(%rip), %rdx; lea 0xb38(%rsp), %rdi;
        # mov $0xb, %ecx; mov %r13, %rsi; call 0x2f413a0
        if millis_slot < 0x80:
            cmp = b"\x48\x83\x7c\x24" + bytes([millis_slot]) + b"\x00"
        else:
            cmp = b"\x48\x83\xbc\x24" + struct.pack("<I", millis_slot) + b"\x00"
        if at(arm, len(cmp)) != cmp or at(arm + len(cmp), 2) != b"\x0f\x85":
            raise AssertionError("arm %#x presence test" % arm)
        lea = arm + len(cmp) + 6
        if at(lea, 3) != b"\x48\x8d\x15" or rel32(lea + 3) != NAME_BUCKET_GUARD:
            raise AssertionError("arm %#x name" % arm)
        call = lea + 7 + 8 + 5 + 3
        if at(lea + 15, 5) != b"\xb9\x0b\x00\x00\x00" or at(call, 1) != b"\xe8" or rel32(call + 1) != BUCKET_READER:
            raise AssertionError("arm %#x call" % arm)
    arm = ERR_DUR[2]
    if at(arm + 0x19, 1) != b"\xe8" or rel32(arm + 0x1A) != ERR_DUR_READER:
        raise AssertionError("arm %#x call" % arm)
    # 0x32a9920 reads err_duration with the Duration helper and both times with the Time reader,
    # once on its map path and once on its sequence path
    for site, target in ERR_DUR_CALLS.items():
        if at(site, 1) != b"\xe8" or rel32(site + 1) != target:
            raise AssertionError("ErrDurGuard call %#x" % site)
    for addr, text in TEMPLATES.items():
        if at(addr, len(text)) != text:
            raise AssertionError("template %#x" % addr)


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
        path.write_text(text, encoding="utf-8")
    elif path.read_text(encoding="utf-8") != text:
        raise SystemExit("records.tsv differs from the derived rows")
    by = {}
    for row in rows:
        key = row[5].split(":")[0]
        by[(row[0], key)] = by.get((row[0], key), 0) + 1
    for index in FIELDS:
        print("field %2d %-52s %s" % (index, FIELDS[index][0],
              " ".join("%s=%d" % (k, n) for (i, k), n in sorted(by.items()) if i == index)))

    caught = 0

    def differs(new, old):
        return len(new) != len(old) or any(a != b for a, b in zip(new, old))

    def control(label, **kw):
        nonlocal caught
        index = kw["fields"][0]
        try:
            hit = differs(derive(reader, **kw), [r for r in rows if r[0] == index])
        except AssertionError:
            hit = True
        caught += hit
        print("control %s:" % label, "caught" if hit else "MISSED")
    control("1 (0x2fd8338 arm Ok tag 9->8, field 4)", patches={0x2FD8339: 0x08}, fields=[4])
    control("2 (key funding_update_guarD)", fields=[5], rename="funding_update_guarD")
    control("3 (0x2fac1cf name byte 'l'->'m': last_bucket unmatched, field 33)", patches={0x2FAC1D1: 0x6D}, fields=[33])
    control("4 (0x46f3d97 setns->sets in the Duration helper, field 11)", patches={0x46F3D98: 0x98}, fields=[11])
    flipped = text.replace("\tok\tbg:5:1000\n", "\tok\tbg:5:1001\n", 1)
    hit = flipped != text and flipped != render(rows)
    caught += hit
    print("control 5 (records row bg:5:1000 -> 5:1001):", "caught" if hit else "MISSED")
    if caught != 5:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d values=%d controls=5/5 OK" % (len(rows), len(FIELDS), len(VALUES)))


if __name__ == "__main__":
    main()

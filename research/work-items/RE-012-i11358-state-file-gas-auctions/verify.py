#!/usr/bin/env python3
"""Re-derive how #115 reads the three gas auction fields of an Exchange state map.

Static: the target is only read and interpreted (tools/x86_115.py through
emulate.py), never executed.

1. Authenticate the target, the three field arms of jump table 0x655820 (each
   takes nil as None itself and otherwise calls the GasAuction reader
   0x3083660 with rdi = rsp+0xb38), the six inner names its key matcher
   compares, the readers it calls per element on its sequence path, and the
   error templates (including `... for WeiPriv when visiting i64`).
2. Interpret map reader 0x2fd7260 on {name: value} for every field and every
   value in VALUES. Each run must dispatch to the field's arm; a non-nil value
   must call 0x3083660; an accepted value must write exactly the field's frame
   slots and consume the whole value.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_gas_auctions.rs reads the same file.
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


scalars = _load("scalars_verify", "RE-012-i11358-state-file-scalars")
times = _load("times_verify", "RE-012-i11358-state-file-times")
guards = _load("guards_verify", "RE-012-i11358-state-file-guards")

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x655820
READER = emulate.GAS_AUCTION
# index: (name, arm, presence/tag qword (3 = unset, 2 = None, 0/1 = Some with end_gas_wei None/Some),
#         end_gas_wei byte 0 dword, end_gas_wei bytes 1..7 dwords at +0/+3, bucket_millis,
#         {last_bucket, ratio} 16 bytes, {start_gas_wei, token} 16 bytes, min_gas)
FIELDS = {
    28: ("register_token_gas_auction", 0x2FD943E, 0x80, 0xE0, 0x160, 0x748, 0x2BA0, 0x1D70, 0x1D80),
    29: ("perp_deploy_gas_auction", 0x2FD9497, 0x128, 0xE4, 0x168, 0x750, 0x2BB0, 0x1D90, 0x1DA0),
    30: ("spot_pair_deploy_gas_auction", 0x2FD8F4D, 0x78, 0xE8, 0x170, 0x758, 0x2BC0, 0x1DB0, 0x1DC0),
}
# the arm's call of 0x3083660 (after its inline marker read)
CALLS = {28: 0x2FDA47C, 29: 0x2FDA5B2, 30: 0x2FDA2FA}
# temporaries the arms copy the result through
TEMPS = set(range(0xB38, 0xB80)) | set(range(0x1F40, 0x1F68)) | set(range(0x2EF0, 0x2F00)) \
    | set(range(0x3B10, 0x3B17)) | set(range(0x3E80, 0x3E87))
NAMES = {(0x793D4B, 12): "bucket_guard", (0x793D57, 13): "start_gas_wei", (0x793D64, 11): "end_gas_wei",
         (0x793D6F, 5): "token", (0x793D74, 37): "initial_gas_to_last_auction_gas_ratio",
         (0x793D99, 7): "min_gas"}
NAMES.update(guards.INNER_NAMES)
TEMPLATES = dict(guards.TEMPLATES)
TEMPLATES.update({
    emulate.WEI_TEMPLATE: b"\x0einvalid value \xc0\x1e for WeiPriv when visiting i64\x00",
    0x7CAB5E: b"Wei",
    0x793D4B: b"bucket_guardstart_gas_weiend_gas_weitokeninitial_gas_to_last_auction_gas_ratiomin_gas",
    0x793DA0: b"struct GasAuction",
})
# sequence path of 0x3083660: one reader per element, in field order
SEQ_CALLS = {0x308425E: 0x2F413A0, 0x3084297: 0x2F782F0, 0x30842BC: 0x45171F0, 0x30842E6: 0x421B1A0,
             0x3084313: 0x45A9070, 0x308434C: 0x2F782F0}
# map path: Wei newtype reads (start, end, min) and the BucketGuard read
MAP_CALLS = {0x30838A7: 0x2F413A0, 0x30839FF: 0x2F782F0, 0x3083A51: 0x2F782F0, 0x3084180: 0x2F782F0}


def s(text):
    return guards.s(text)


fixmap, fixarr, H = guards.fixmap, guards.fixarr, bytes.fromhex
KEYS = [s(n) for n in ("bucket_guard", "start_gas_wei", "end_gas_wei", "token",
                       "initial_gas_to_last_auction_gas_ratio", "min_gas")]
BG = fixarr([H("05"), H("cd03e8")])
BASE = [BG, H("64"), H("cd1234"), H("03"), H("0a"), H("14")]
# element encodings for an integer element (Wei, token, ratio)
INTS = """00 01 7f cc00 ccff cd0000 ceffffffff cf0000000100000000 cfffffffffffffffff d000 d07f d0ff
d17fff d3ffffffffffffffff d38000000000000000 e0 ff ca3f800000 cb3ff0000000000000 c0 c2 a0 a131 c400
90 9100 9105 91ff 91c0 920500 9205c1 93050505 80 c1 d40100""".split()
BGS = [fixarr([H("05"), H("00")]), fixarr([H("05")]), fixmap([(guards.LB, H("05"))]), H("00"), H("c0"),
       H("c40205e8"), H("c0"), H("90"), H("80"), H("a0"), H("c1"), H("d40100"),
       fixmap([(guards.LB, H("05")), (guards.BM, H("01"))]), fixarr([BG])]


def gas_values():
    out = []

    def both(elements):
        out.append(fixarr(elements))
        out.append(fixmap(list(zip(KEYS, elements))))

    for i in range(1, 6):
        for e in INTS:
            el = list(BASE)
            el[i] = H(e)
            both(el)
    for b in BGS:
        el = list(BASE)
        el[0] = b
        both(el)
    # map keys: index forms, unknown names (value skipped), other key types
    for k in """00 01 02 03 04 05 06 cc03 cd0005 ce00000002 cf0000000000000001 d000 ff ca00000000 c2 c0
90 80 c1 d40100 a0""".split():
        out.append(fixmap([(H(k), BASE[1])] + list(zip(KEYS[1:], BASE[1:])) + [(KEYS[0], BG)]))
    for k in (s("Token"), s("min_gaS"), s("end_gas"), s("bucket_guards"), H("c405") + b"token",
              H("d905") + b"token", H("da0005") + b"token", H("c5000d") + b"start_gas_wei", H("a2fffe")):
        out.append(fixmap([(k, BASE[3])] + list(zip(KEYS, BASE))))
    # each field absent from the map, each given twice, extra unknown entries
    for i in range(6):
        out.append(fixmap([kv for j, kv in enumerate(zip(KEYS, BASE)) if j != i]))
        out.append(fixmap(list(zip(KEYS, BASE)) + [(KEYS[i], BASE[i])]))
    for skipped in ("c0", "92c0c0", "c1", "d40100", "a3616263", "9f"):
        out.append(fixmap([(s("x"), H(skipped))] + list(zip(KEYS, BASE))))
    out += [
        fixmap([]), fixmap([(KEYS[2], H("c0"))]), fixmap(list(zip(KEYS, BASE))[::-1]),
        H("de0006") + b"".join(k + v for k, v in zip(KEYS, BASE)),
        H("df00000006") + b"".join(k + v for k, v in zip(KEYS, BASE)),
        # arrays of every length, longer arrays, wide array markers
        fixarr([]), fixarr(BASE[:1]), fixarr(BASE[:2]), fixarr(BASE[:3]), fixarr(BASE[:4]), fixarr(BASE[:5]),
        fixarr(BASE + [H("00")]), fixarr(BASE + [H("c1")]), fixarr(BASE + [H("00"), H("00")]),
        H("dc0006") + b"".join(BASE), H("dd00000006") + b"".join(BASE),
        # bin: its bytes as elements
        H("c40605e8000103ff"), H("c406"), H("c400"), H("c401c0"),
        # other value forms of the struct itself
        s("abc"), H("d40100"), H("c70100"),
        # cut short
        H("96"), H("86"), fixarr(BASE[:5])[:1] + b"".join(BASE[:5]), H("96") + BG + H("cd"),
        H("86") + KEYS[0] + BG + KEYS[1], H("86") + KEYS[0][:4], H("dc00"), H("de00"),
        H("96") + BG + H("64c0") + H("03") + H("0a"),
    ]
    return [v.hex() for v in out]


VALUES = scalars.VALUES + gas_values()


def name_at(ptr, size):
    name = NAMES.get((ptr, size))
    if name is None:
        raise AssertionError("field name %#x/%d" % (ptr, size))
    return name


def outcome(index, value, res):
    name, arm, tag_slot, end0, end1, millis, lr, st, mn = FIELDS[index]
    if value and res.arm != arm:
        raise AssertionError("%s dispatched to %s" % (name, res.arm and hex(res.arm)))
    called = any(pc == CALLS[index] and t == READER for pc, t in res.calls)
    helper = "%#x" % READER if called else "-"
    nil = value[:1] == b"\xc0"
    if value and not nil and not called:
        raise AssertionError("%s did not call 0x3083660" % name)
    if res.status == "accepted":
        if res.left:
            raise AssertionError("%s %s left %d bytes" % (name, value.hex(), res.left))
        writes = {k: v for k, v in res.writes.items() if k not in TEMPS}
        tag = writes.get(tag_slot)
        if nil:
            if called or tag != (8, 2):
                raise AssertionError("nil wrote %s" % (tag,))
            return helper, "ok", "ga:none"
        want = {tag_slot, millis, lr, st, mn}
        if tag is not None and tag[1] == 1:
            want |= {end0, end1, end1 + 3}
        if not want <= set(writes) <= want | {end0, end1, end1 + 3}:
            raise AssertionError("%s writes %s" % (name, sorted(hex(k) for k in writes)))
        if tag[1] not in (0, 1):
            raise AssertionError("tag %d" % tag[1])
        last, ratio = writes[lr][1] & (1 << 64) - 1, writes[lr][1] >> 64
        start, token = writes[st][1] & (1 << 64) - 1, writes[st][1] >> 64
        if tag[1]:
            hi = writes[end1][1].to_bytes(4, "little") + writes[end1 + 3][1].to_bytes(4, "little")[1:]
            end = str(int.from_bytes(bytes([writes[end0][1] & 0xFF]) + hi, "little"))
        else:
            end = "none"
        if writes[millis][1] == 0 or ratio == 0:
            raise AssertionError("non-zero field stored as 0")
        return helper, "ok", "ga:%d:%d:%d:%s:%d:%d:%d" % (
            last, writes[millis][1], start, end, token, ratio, writes[mn][1])
    if res.status not in ("rejected", "returned"):
        raise AssertionError("%s %s: %s" % (name, value.hex(), res.status))
    err, raw = res.error
    if res.wei:
        if len(res.wei) != 1 or err != 6:
            raise AssertionError("wei errors %s" % res.wei)
        return helper, "err", "wei_i64:%d" % res.wei[0]
    if res.drops or res.kinds:
        raise AssertionError("unexpected drop or parse error")
    if err == 1 and struct.unpack_from("<Q", raw, 8)[0] == times.SIMPLE_EOF:
        return helper, "err", "eof_data:simple"
    if err == 2 and raw[1] == 0xC1 and raw[2] in (0, 1, 0xA5):
        # Marker::Reserved: the Wei reader leaves data byte 0 (the scalars helpers 1 or poison)
        return helper, "err", "marker:c1"
    if err == 6 and res.custom is None and res.format is not None:
        template, args, _ = res.format
        if template in (0x4325C4, 0x43351A):
            ptr, size = struct.unpack_from("<QQ", args, 0)
            what = "missing_field" if template == 0x4325C4 else "duplicate_field"
            return helper, "err", "%s:%s" % (what, name_at(ptr, size))
    return helper, "err", guards.plain(res)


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

    for index, (name, arm, tag_slot, *_) in FIELDS.items():
        off = struct.unpack_from("<i", blob, image.offset(TABLE + 4 * index))[0]
        if TABLE + off != arm:
            raise AssertionError("table entry %d" % index)
        # cmpq $0x3, tag_slot(%rsp): the presence test (3 = not yet seen)
        if tag_slot < 0x80:
            cmp = b"\x48\x83\x7c\x24" + bytes([tag_slot]) + b"\x03"
        else:
            cmp = b"\x48\x83\xbc\x24" + struct.pack("<I", tag_slot) + b"\x03"
        if at(arm, len(cmp)) != cmp:
            raise AssertionError("arm %#x presence test" % arm)
        call = CALLS[index]
        # lea 0xb38(%rsp), %rdi; mov %r13, %rsi; xor %edx, %edx; call 0x3083660
        if at(call - 13, 14) != b"\x48\x8d\xbc\x24\x38\x0b\x00\x00\x4c\x89\xee\x31\xd2\xe8" \
                or rel32(call + 1) != READER:
            raise AssertionError("arm %d call" % index)
    if at(0x2FDA4BF, 4) != b"\x48\x83\xfa\x02":
        raise AssertionError("field 28 Err test")
    for site, target in list(SEQ_CALLS.items()) + list(MAP_CALLS.items()):
        if at(site, 1) != b"\xe8" or rel32(site + 1) != target:
            raise AssertionError("GasAuction call %#x" % site)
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
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("records.tsv differs from the derived rows")
    by = {}
    for row in rows:
        key = row[5].split(":")[0]
        by[(row[0], key)] = by.get((row[0], key), 0) + 1
    for index in FIELDS:
        print("field %2d %-30s %s" % (index, FIELDS[index][0],
              " ".join("%s=%d" % (k, n) for (i, k), n in sorted(by.items()) if i == index)))
    same = all([r[2:] for r in rows if r[0] == 28] == [r[2:] for r in rows if r[0] == i] for i in (29, 30))
    print("fields 28, 29, 30 give identical outcomes:", same)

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
    control("1 (0x2fda4c2 field 28 Err test cmp $2 -> $1)", patches={0x2FDA4C2: 0x01}, fields=[28])
    control("2 (key perp_deploy_gas_auctioN)", fields=[29], rename="perp_deploy_gas_auctioN")
    control("3 (0x3084084 min_gas matcher imm 'min_' -> 'oin_', field 30)", patches={0x3084084: 0x6F}, fields=[30])
    control("4 (0x3083a34 duplicate test of a Wei field je -> jne, field 28)",
            patches={0x3083A35: 0x85}, fields=[28])
    flipped = text.replace("\tok\tga:5:1000:100:4660:3:10:20\n", "\tok\tga:5:1000:100:4660:3:10:21\n", 1)
    hit = flipped != text and flipped != render(rows)
    caught += hit
    print("control 5 (records row min_gas 20 -> 21):", "caught" if hit else "MISSED")
    if caught != 5:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d values=%d controls=5/5 OK" % (len(rows), len(FIELDS), len(VALUES)))


if __name__ == "__main__":
    main()

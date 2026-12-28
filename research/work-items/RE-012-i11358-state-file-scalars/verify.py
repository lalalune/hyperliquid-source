#!/usr/bin/env python3
"""Re-derive how #115 reads twelve scalar Exchange fields of a MessagePack state file.

Static: the target is only read and interpreted (tools/x86_115.py through
emulate.py), never executed.

1. Authenticate the target, the field arms of jump table 0x655820, the GOT
   slots of the helpers they call and the error message templates.
2. Interpret map reader 0x2fd7260 on {name: value} for every field in FIELDS
   and every value in VALUES. Each run must dispatch to the field's arm; an
   accepted value must write exactly the field's frame slots and consume the
   whole value.
3. The derived rows must equal records.tsv (or --write regenerates it), and
   the Rust decoder test reads the same file.
4. Four controls must each be caught.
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

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x655820
# two copies of io::const_error!(UnexpectedEof, "failed to fill whole buffer")
EOF_STATICS = (0x64622F0, 0x63F8470)
SCRATCH = range(0xB38, 0xB60)   # helper result buffer

# index: (name, codec, optional, arm, flag slot, value slot); bool fields have one byte slot (2 = unset)
FIELDS = {
    12: ("max_order_distance_from_anchor", "number", False, 0x2FD83DE, 0x2C0, 0x138),
    13: ("scheduled_freeze_height", "unsigned", True, 0x2FD8BF4, 0x150, 0x290),
    17: ("post_only_until_height", "unsigned", False, 0x2FD897D, 0x2B8, 0x480),
    23: ("spot_disabled", "bool", False, 0x2FD93E7, None, 0xAF),
    24: ("prune_agent_idx", "unsigned", False, 0x2FD85C8, 0x2B0, 0x478),
    25: ("max_hlp_withdraw_fraction_per_day", "number", False, 0x2FD8570, 0x2A8, 0x130),
    26: ("hlp_start_of_day_account_value", "ntl", True, 0x2FD9547, 0x148, 0x298),
    37: ("partial_liquidation_cooldown", "duration", True, 0x2FD7B29, 0x140, 0x470),
    38: ("evm_enabled", "bool", False, 0x2FD94F0, None, 0xAE),
    46: ("hip3_no_cross", "bool", False, 0x2FD96F2, None, 0xB9),
    50: ("dex_abstraction_enabled", "bool", False, 0x2FD7A72, None, 0xBA),
    55: ("pmn", "unsigned", False, 0x2FD961C, 0x90, 0x2A0),
}
# helper each codec's arm calls with rdi = rsp+0xb38
HELPERS = {"number": {0x3423120}, "unsigned": {0x14B7AA0, 0x348E980}, "bool": {0x3482410},
           "ntl": {0x2F65340}, "duration": {0x46F3CB0}}
SLOTS = {0x64E2228: 0x3423120, 0x64DFEB0: 0x14B7AA0, 0x64E2580: 0x348E980, 0x64E2590: 0x3482410}
TEMPLATES = {
    0x44F07A: b"\x0einvalid type: \xc0\x0b, expected \xc0\x00",
    0x446A6B: b"\x0finvalid value: \xc0\x0b, expected \xc0\x00",
    0x44A7FF: b"\x0finvalid length \xc0\x0b, expected \xc0\x00",
    0x43D029: b"\x0einvalid value \xc0\x1e for NtlPriv when visiting i64\x00",
    0x452A10: b"invalid Duration",
    0x7DB4BB: b"Ntl",
}
VALUES = """- 00 01 7f e0 ff cc00 ccff cd0102 cdffff ce00010000 ceffffffff cf0000000100000000
cfffffffffffffffff d000 d07f d080 d0ff d17fff d18000 d27fffffff d2ffffffff d37fffffffffffffff
d38000000000000000 d3ffffffffffffffff ca3fc00000 cabfc00000 ca00000001 ca7f800000 ca7fa00001
cb3ff8000000000000 cb8000000000000000 cb0000000000000001 cb8000000000000001 cb7fefffffffffffff
cb7ff0000000000000 cbfff0000000000000 cb7ff8000000000001 c0 c2 c3 a0 a131 d90131 c400 c40131
90 9107 91ff 91c0 9190 920708 9207a131 9207c1 93070809 dc000107 80 81a100c0 c1 d40107 cb3ff0
cd01 ce0001 9207 92""".split()


def unexpected(raw):
    tag = raw[0]
    word = struct.unpack_from("<Q", raw, 8)[0]
    if tag == 0:
        return "bool:%s" % ("true" if raw[1] else "false")
    if tag == 1:
        return "unsigned:%d" % word
    if tag == 2:
        return "signed:%d" % (word - (1 << 64) if word >> 63 else word)
    if tag == 3:
        return "float:%016x" % word
    names = {5: "str", 6: "bytes", 7: "unit", 8: "option", 9: "newtype_struct", 10: "seq", 11: "map", 12: "enum"}
    if tag in names:
        return names[tag]
    raise AssertionError("unexpected Unexpected tag %d" % tag)


def marker(category, data):
    """rmp Marker as (category, low bits): fix families carry their count."""
    if category in (0x80, 0x90, 0xA0):
        return category | data
    if data not in (category & 0x1F, 0xA5):
        raise AssertionError("marker data %#x for %#x" % (data, category))
    return category


def outcome(index, value, res):
    name, codec, optional, arm, flag, slot = FIELDS[index]
    if value and res.arm != arm:
        raise AssertionError("%s dispatched to %s" % (name, res.arm and hex(res.arm)))
    helper = "-"
    if res.helpers:
        helper = "%#x" % res.helpers[0][0]
        if res.helpers[0][0] not in HELPERS[codec]:
            raise AssertionError("%s called %s" % (name, helper))
    if res.status == "accepted":
        if res.left:
            raise AssertionError("%s %s left %d bytes" % (name, value, res.left))
        writes = {k: v for k, v in res.writes.items() if k not in SCRATCH}
        if flag is None:
            if set(writes) != {slot} or writes[slot][1] not in (0, 1):
                raise AssertionError("%s writes %s" % (name, writes))
            return helper, "ok", "bool:%s" % ("true" if writes[slot][1] else "false")
        if writes.get(flag, (0, None))[1] == 0 and optional:
            if set(writes) - {flag, slot}:
                raise AssertionError("%s writes %s" % (name, writes))
            return helper, "ok", "none"
        if set(writes) != {flag, slot} or writes[flag][1] != 1:
            raise AssertionError("%s writes %s" % (name, writes))
        word = writes[slot][1]
        if codec in ("number", "duration"):
            return helper, "ok", "f64:%016x" % word
        return helper, "ok", "u64:%d" % word
    if res.status not in ("rejected", "returned"):
        raise AssertionError("%s %s: %s" % (name, value, res.status))
    tag, raw = res.error
    if tag in (0, 1):
        if struct.unpack_from("<Q", raw, 8)[0] not in EOF_STATICS:
            raise AssertionError("io error payload")
        return helper, "err", "eof_marker" if tag == 0 else "eof_data"
    if tag == 2:
        return helper, "err", "marker:%02x" % marker(raw[1], raw[2])
    if tag == 4:
        return helper, "err", "length_mismatch:%d" % struct.unpack_from("<I", raw, 4)[0]
    if tag == 6:
        if res.custom is not None:
            if res.custom.startswith("ntl_i64:"):
                return helper, "err", res.custom
            return helper, "err", "custom:" + res.custom
        template, args, _ = res.format
        if template == 0x44F07A:
            return helper, "err", "invalid_type:" + unexpected(args)
        if template == 0x446A6B:
            return helper, "err", "invalid_value:" + unexpected(args)
        if template == 0x44A7FF:
            return helper, "err", "invalid_length:%d" % struct.unpack_from("<Q", args, 0)[0]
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
    for index, (name, _, _, arm, _, _) in FIELDS.items():
        off = struct.unpack_from("<i", blob, image.offset(TABLE + 4 * index))[0]
        if TABLE + off != arm:
            raise AssertionError("table entry %d" % index)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise AssertionError("slot %#x" % slot)
    for addr, text in TEMPLATES.items():
        if bytes(blob[image.offset(addr):image.offset(addr) + len(text)]) != text:
            raise AssertionError("template %#x" % addr)
    for addr in EOF_STATICS:
        at = image.offset(addr)
        text, size = rel.get(addr), struct.unpack_from("<Q", blob, at + 8)[0]
        kind = struct.unpack_from("<Q", blob, at + 16)[0]
        if size != 27 or kind != 0x25 or bytes(blob[image.offset(text):image.offset(text) + size]) != b"failed to fill whole buffer":
            raise AssertionError("io error static %#x" % addr)
    # the two copies of the format-error constructor stubbed by emulate.py have equal FDE lengths
    a, b = emulate.FORMAT_ERRORS
    if image.fde_ends[a] - a != image.fde_ends[b] - b:
        raise AssertionError("format-error copies differ in length")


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
        by.setdefault((row[0], row[4]), 0)
        by[(row[0], row[4])] += 1
    for index in FIELDS:
        print("field %2d %-34s ok=%2d err=%2d" % (index, FIELDS[index][0], by.get((index, "ok"), 0), by.get((index, "err"), 0)))

    # Controls: each must change the derived rows.
    caught = 0
    def differs(new, old):
        return any(a != b for a, b in zip(new, old)) or len(new) != len(old)
    old = [r for r in rows if r[0] == 37]
    new = derive(reader, patches={0x46F3D98: 0x98}, fields=[37])          # setns -> sets in 0x46f3cb0
    caught += differs(new, old)
    print("control 1 (0x46f3d97 setns->sets):", "caught" if differs(new, old) else "MISSED")
    old = [r for r in rows if r[0] == 12]
    try:
        new = derive(reader, patches={0x34232B4: 0x08}, fields=[12])      # f64 Ok tag 9 -> 8
        hit = differs(new, old)
    except AssertionError:
        hit = True
    caught += hit
    print("control 2 (0x34232b2 Ok tag 9->8):", "caught" if hit else "MISSED")
    try:
        new = derive(reader, fields=[24], rename="prune_agent_idX")           # name not matched
        hit = differs(new, [r for r in rows if r[0] == 24])
    except AssertionError:
        hit = True
    caught += hit
    print("control 3 (key prune_agent_idX):", "caught" if hit else "MISSED")
    flipped = text.replace("\tok\tu64:127\n", "\tok\tu64:126\n", 1)
    hit = flipped != text and flipped != render(rows)
    caught += hit
    print("control 4 (records row u64:127 -> 126):", "caught" if hit else "MISSED")
    if caught != 4:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d values=%d controls=4/4 OK" % (len(rows), len(FIELDS), len(VALUES)))


if __name__ == "__main__":
    main()

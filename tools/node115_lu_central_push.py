#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-central-push.

Reads only: the node #115 binary, the packet exhibits, and MANIFEST.sha256.
Never executes the binary. Exit 0 when every check passes.
"""

import hashlib
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items",
                       "RE-001-node115-lu-central-push")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECT_SHA = ("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

EXHIBITS = [
    ("push", 0x63C0340, 0x63C03E8, 45),
    ("flag_large", 0x63BD687, 0x63BD6B3, 13),
    ("flag_small", 0x63612E6, 0x6361313, 13),
    ("fallback_gate", 0x6360610, 0x636063A, 13),
]

KEY_BYTES = {
    0x63C0340: "f30f1efa",
    0x63C0351: "b9e8000000",
    0x63C0362: "488bb6a80a0100",
    0x63C0369: "e872ecfeff",
    0x63C0372: "f6c410",
    0x63C0377: "4881650800f0ffff",
    0x63C0383: "4825ffff0ff0",
    0x63C0389: "480d0000800e",
    0x63C0397: "f048295308",
    0x63C039C: "48f7450000400000",
    0x63C03A4: "488d4b18",
    0x63C03A8: "488db338f30000",
    0x63C03B5: "480f44f1",
    0x63C03BC: "4c8b4620",
    0x63C03CA: "41ffe0",
    0x63C03D0: "488bb3a80a0100",
    0x63C03DD: "e85ee9feff",
    0x63BD682: "e8b92c0000",
    0x63612E1: "e85af00500",
    0x63BD6AE: "e85d2ffaff",
    0x636130E: "e8fdf2ffff",
    0x6360620: "488b86400f0100",
    0x6360684: "488d93c80e0100",
    0x63606B7: "4c8d86e8290000",
    0x63BD730: "e80b2c0000",
    0x6363AB6: "e885c80500",
    0x636156E: "e8cded0500",
    0x63615E2: "e859ed0500",
    0x63616A1: "e89aec0500",
    0x63627A9: "e892db0500",
    0x6364E28: "e813b50500",
    0x635FBC5: "488db5b0290000",
}

EXPECT_E8 = [0x63612E1, 0x636156E, 0x63615E2, 0x63616A1, 0x63627A9,
             0x6363AB6, 0x6364E28, 0x63BD682, 0x63BD730]
TARGET = 0x63C0340

# Prior packets' exhibit ranges (not FDE citations); must stay disjoint.
PRIOR_RANGES = [
    (0x635C6D0, 0x635C886),   # #203 dispatch
    (0x635CDF8, 0x635CE47),   # #203 full
    (0x635CCE8, 0x635CD7F),   # #203 page
    (0x63EAEF0, 0x63EAF7E),   # #204 small_lock
    (0x63EB9D0, 0x63EBA48),   # #204 large_gate
    (0x63BD640, 0x63BD687),   # #204 push_large (ours starts at its end)
    (0x63EC019, 0x63EC068),   # #204 large_tail
    (0x635DE30, 0x635DEC6),   # #202 fast-path exhibit
    (0x5A8E3C0, 0x5A8E493),   # #202 free (211B, reported size)
    (0x5A8C9F0, 0x5A8CA2C),   # #202 drop9f0 (60B, reported size)
    (0x5A8C110, 0x5A8C14C),   # #202 drop110 (60B, reported size)
]


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition



def _exact_tables():
    _exact_str(BINARY, "binary")
    _exact_list(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_list(EXPECT_E8, "expect e8")
    _exact_pinned(EXPECT_E8, "expect e8")
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_dict(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_str(PACKET, "packet")
    _exact_list(PRIOR_RANGES, "prior ranges")
    _exact_pinned(PRIOR_RANGES, "prior ranges")
    _exact_str(ROOT, "root")
    _exact_int(TARGET, "target", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print(f"verifier: FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def read_bytes(va, n):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "length", 1 << 128, -(1 << 128))
    _exact_tables()
    off = va - 0x1000
    with open(BINARY, "rb") as f:
        f.seek(off)
        data = f.read(n)
    if len(data) != n:
        fail(f"short read at {va:#x}")
    return data


def strict_count(start, end):
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", f"--start-address={hex(start)}",
         f"--stop-address={hex(end)}", BINARY],
        capture_output=True, text=True, check=True).stdout
    count = 0
    for line in out.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$", line)
        if not m:
            continue
        va = int(m.group(1), 16)
        if not (start <= va < end):
            continue
        mnem = m.group(3).strip()
        if mnem and not re.fullmatch(r"[0-9a-f ]+", mnem):
            count += 1
    return count


def text_section():
    _exact_tables()
    out = subprocess.run(["objdump", "-h", BINARY],
                         capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 6 and p[1] == ".text":
            return int(p[3], 16), int(p[5], 16), int(p[2], 16)
    fail("no .text section")


def main():
    _exact_tables()
    with open(BINARY, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    if digest != EXPECT_SHA:
        fail(f"binary SHA mismatch: {digest}")

    for name, start, end, expect_strict in EXHIBITS:
        with open(os.path.join(PACKET, f"{name}.hex")) as f:
            claimed = bytes.fromhex("".join(f.read().split()))
        if claimed != read_bytes(start, end - start):
            fail(f"{name}.hex does not regenerate from the binary")
        got = strict_count(start, end)
        if got != expect_strict:
            fail(f"{name} strict count {got} != {expect_strict}")

    for va, hexbytes in KEY_BYTES.items():
        want = bytes.fromhex(hexbytes)
        if read_bytes(va, len(want)) != want:
            fail(f"key bytes mismatch at {va:#x}")

    vma, off, size = text_section()
    with open(BINARY, "rb") as f:
        f.seek(off)
        data = f.read(size)
    e8, e9, lea = [], [], []
    i = 0
    while i < len(data) - 7:
        va = vma + i
        b = data[i]
        if b == 0xE8 and va + 5 + struct.unpack("<i", data[i + 1:i + 5])[0] == TARGET:
            e8.append(va)
        elif b == 0xE9 and va + 5 + struct.unpack("<i", data[i + 1:i + 5])[0] == TARGET:
            e9.append(va)
        if b == 0x48 and data[i + 1] == 0x8D and (data[i + 2] & 0xC7) == 0x05:
            if va + 7 + struct.unpack("<i", data[i + 3:i + 7])[0] == TARGET:
                lea.append(va)
        i += 1
    if e8 != EXPECT_E8:
        fail(f"E8 census mismatch: {[hex(x) for x in e8]}")
    if e9:
        fail(f"unexpected E9 sites: {[hex(x) for x in e9]}")
    if lea:
        fail(f"unexpected LEA sites: {[hex(x) for x in lea]}")

    out = subprocess.run(["readelf", "-r", BINARY],
                         capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        if "R_X86_64_RELATIVE" in line:
            p = line.split()
            if len(p) >= 3:
                try:
                    if int(p[2], 16) == TARGET:
                        fail(f"unexpected GOT RELATIVE addend at {p[0]}")
                except ValueError:
                    pass

    for name, start, end, _ in EXHIBITS:
        for ps, pe in PRIOR_RANGES:
            if start < pe and ps < end:
                fail(f"{name} range overlaps prior range {ps:#x}..{pe:#x}")

    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        entries = [ln.split() for ln in f.read().splitlines() if ln.strip()]
    if len(entries) != 13:
        fail(f"MANIFEST has {len(entries)} entries, expected 13")
    for digest, rel in entries:
        path = os.path.normpath(os.path.join(PACKET, rel))
        with open(path, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != digest:
                fail(f"MANIFEST hash mismatch for {rel}")

    print("verifier: all checks passed "
          f"({len(EXHIBITS)} excerpts, {len(KEY_BYTES)} key-byte sites, "
          f"census {len(e8)} E8 sites, MANIFEST 13/13)")


if __name__ == "__main__":
    main()

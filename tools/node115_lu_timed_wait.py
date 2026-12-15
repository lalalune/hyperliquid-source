#!/usr/bin/env python3
"""Verifier for the RE-001-node115-lu-timed-wait packet.

Checks the node #115 binary (never executes it) against the packet's
pinned records: target digest, timed-wait body hash, single ret, futex
numbers, xorshift shifts, division magic, deadline-add call, GOT census
inside the body, and the caller census (0 direct E8, 40 GOT sites).
Exits nonzero naming the failing check.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-timed-wait"
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
RECORDS = PACKET / "records.json"

TARGET_SIZE = 105896032
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY_LO, BODY_HI = 0x5BB2440, 0x5BB35ED
BODY_SHA = "4f25e4444597bae4621a1bbb55307355749ce1e2e970efdb90f4e47ed0de9f19"
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700
GOT_CLEANUP, GOT_CREATE, GOT_HELPER = 0x64EC150, 0x64EC158, 0x64EC160
GOT_CTOR, GOT_DEADLINE_ADD = 0x64EC170, 0x64EC178
GOT_SYSCALL, GOT_YIELD, GOT_SELF = 0x64E06B8, 0x64E1558, 0x64E0FF0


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
    _exact_int(BODY_HI, "body hi", 1 << 64, -(1 << 63))
    _exact_int(BODY_LO, "body lo", 1 << 64, -(1 << 63))
    _exact_str(BODY_SHA, "body sha")
    _exact_int(GOT_CLEANUP, "got cleanup", 1 << 64, -(1 << 63))
    _exact_int(GOT_CREATE, "got create", 1 << 64, -(1 << 63))
    _exact_int(GOT_CTOR, "got ctor", 1 << 64, -(1 << 63))
    _exact_int(GOT_DEADLINE_ADD, "got deadline add", 1 << 64, -(1 << 63))
    _exact_int(GOT_HELPER, "got helper", 1 << 64, -(1 << 63))
    _exact_int(GOT_SELF, "got self", 1 << 64, -(1 << 63))
    _exact_int(GOT_SYSCALL, "got syscall", 1 << 64, -(1 << 63))
    _exact_int(GOT_YIELD, "got yield", 1 << 64, -(1 << 63))
    _exact_path(NODE, "node")
    _exact_path(PACKET, "packet")
    _exact_path(RECORDS, "records")
    _exact_path(ROOT, "root")
    _exact_str(TARGET_SHA, "target sha")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFF, "text off", 1 << 64, -(1 << 63))
    _exact_int(TEXT_SIZE, "text size", 1 << 64, -(1 << 63))
    _exact_int(TEXT_VA, "text va", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print(f"FAIL: {msg}")
    sys.exit(1)


def main():
    _exact_tables()
    data = NODE.read_bytes()
    if len(data) != TARGET_SIZE:
        fail(f"node size {len(data)} != {TARGET_SIZE}")
    if hashlib.sha256(data).hexdigest() != TARGET_SHA:
        fail("node digest mismatch")
    records = json.loads(RECORDS.read_text())
    if records["bodies"]["timed_wait"]["bytes"] != BODY_HI - BODY_LO:
        fail("records body byte count mismatch (4525 expected)")
    if records["bodies"]["timed_wait"]["sha256"] != BODY_SHA:
        fail("records body sha mismatch")

    body = data[BODY_LO - 0x1000:BODY_HI - 0x1000]
    if len(body) != BODY_HI - BODY_LO:
        fail("body length mismatch")
    if hashlib.sha256(body).hexdigest() != BODY_SHA:
        fail("body hash mismatch")
    pinned = bytes.fromhex((PACKET / "fde2440.hex").read_text().strip())
    # Needle checks run on the pinned bytes first, so each corruption
    # control fails at its own check rather than at the equality check.
    def site(va):
        return va - BODY_LO
    needles = [
        (site(0x5BB2440), bytes.fromhex("55415741564155415453"), "body prologue"),
        (site(0x5BB2456), bytes.fromhex("48bb157c4a7fb979379e"), "golden-ratio constant load"),
        (site(0x5BB2490), bytes.fromhex("81fa00ca9a3b"), "deadline nanos cmp 10^9"),
        (site(0x5BB25BC), bytes.fromhex("bfca000000"), "first timed futex nr 202"),
        (site(0x5BB25C4), bytes.fromhex("ba80000000"), "futex wait op 0x80"),
        (site(0x5BB29A0), bytes.fromhex("bfca000000"), "first untimed futex nr 202"),
        (site(0x5BB2F14), bytes.fromhex("48c7c0f6ffffff"), "xadd -10 setup"),
        (site(0x5BB317B), bytes.fromhex("c1e60d"), "xorshift <<13"),
        (site(0x5BB3182), bytes.fromhex("c1ef11"), "xorshift >>17"),
        (site(0x5BB3189), bytes.fromhex("c1e105"), "xorshift <<5"),
        (site(0x5BB3192), bytes.fromhex("4869f183de1b43"), "division magic 0x431bde83"),
        (site(0x5BB3199), bytes.fromhex("48c1ee32"), "division shift 50"),
        (site(0x5BB319D), bytes.fromhex("69f640420f00"), "mod 10^6 multiply"),
        (site(0x5BB33E3), bytes.fromhex("bfca000000"), "wake futex nr 202"),
        (site(0x5BB33E8), bytes.fromhex("ba81000000"), "wake op 0x81"),
        (site(0x5BB3486), bytes.fromhex("c3"), "single ret"),
    ]
    for off, needle, name in needles:
        if pinned[off:off + len(needle)] != needle:
            fail(f"fde2440.hex missing {name} at body offset {hex(off)}")
    if pinned != body:
        fail("fde2440.hex != binary body")
    if body[0x1046] != 0xC3:
        fail("ret misplaced (expected c3 at body offset 0x1046)")

    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    # GOT census inside the body: exact slot matches only.
    counts = {}
    for i in range(BODY_LO - TEXT_VA, BODY_HI - TEXT_VA - 6):
        if text[i] == 0xFF and text[i + 1] == 0x15:
            disp = struct.unpack_from("<i", text, i + 2)[0]
            slot = TEXT_VA + i + 6 + disp
            counts[slot] = counts.get(slot, 0) + 1
    want = {GOT_CLEANUP: 10, GOT_CREATE: 3, GOT_HELPER: 3, GOT_CTOR: 2,
            GOT_DEADLINE_ADD: 1, GOT_SYSCALL: 3, GOT_YIELD: 2}
    for slot, n in want.items():
        if counts.get(slot, 0) != n:
            fail(f"GOT {hex(slot)} sites != {n} (got {counts.get(slot, 0)})")
    # Caller census for the body itself: 0 direct E8, 40 GOT-self sites.
    e8_self = 0
    got_self = 0
    for i in range(len(text) - 6):
        b = text[i]
        if b == 0xE8:
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if TEXT_VA + i + 5 + rel == BODY_LO:
                e8_self += 1
        elif b == 0xFF and text[i + 1] == 0x15:
            disp = struct.unpack_from("<i", text, i + 2)[0]
            if TEXT_VA + i + 6 + disp == GOT_SELF:
                got_self += 1
    if e8_self != 0:
        fail(f"direct E8 callers != 0 (got {e8_self})")
    if got_self != 40:
        fail(f"GOT caller sites != 40 (got {got_self})")
    print(f"Verified node #115 lu timed-wait packet: body 0x5bb2440..0x5bb35ed "
          f"(4525B, single ret), 5 futex sites, xorshift 13/17/5 mod 10^6, "
          f"0 direct callers, 40 GOT caller sites")


if __name__ == "__main__":
    main()

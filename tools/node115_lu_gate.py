#!/usr/bin/env python3
"""Static verifier for the node #115 lu gate packet
(RE-001-node115-lu-gate). Byte reads only; the node binary is
never executed.
"""

import hashlib
import os
import re
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(REPO, "research", "work-items", "RE-001-node115-lu-gate")
NODE = os.path.join(REPO, "artifacts", "node", "115", "hl-node")

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
FDE_START, FDE_END = 0x63B85F0, 0x63B8820
RET_SITE = 0x63B8709

EXHIBITS = {
    "gt_entry": (0x63B85F0, 0x63B8661, 113, 26),
    "gt_main": (0x63B8667, 0x63B869D, 54, 10),
    "gt_post": (0x63B869D, 0x63B86E6, 73, 12),
    "gt_setup": (0x63B8728, 0x63B874F, 39, 9),
    "gt_drain": (0x63B8790, 0x63B87E3, 83, 15),
    "gt_fail": (0x63B8800, 0x63B881B, 27, 6),
}

# (site, expected target) for direct E8 calls.
CALLS = [
    (0x63B868C, 0x636B370),  # allocator, main path
    (0x63B86BC, 0x63BA600),  # consume, main path
    (0x63B873E, 0x63C2130),  # resolver, setup path
    (0x63B8763, 0x636B370),  # allocator, setup path
    (0x63B8790, 0x636B370),  # allocator, drain path
    (0x63B87B9, 0x63BA600),  # consume, drain path
    (0x63B87F8, 0x63C2450),  # release, setup path
]

EXPECTED_E8 = ["0x63b8bdc", "0x63b8ec2"]

STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")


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
    _exact_list(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_dict(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_list(EXPECTED_E8, "expected e8")
    _exact_pinned(EXPECTED_E8, "expected e8")
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_str(NODE, "node")
    _exact_str(PACKET, "packet")
    _exact_str(REPO, "repo")
    _exact_int(RET_SITE, "ret site", 1 << 64, -(1 << 63))
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")
    _exact_str(TARGET_SHA, "target sha")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print("FAIL:", msg)
    sys.exit(1)


def main():
    _exact_tables()
    with open(NODE, "rb") as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA:
        fail("binary sha mismatch")
    if len(data) != TARGET_SIZE:
        fail("binary size mismatch")
    print("binary sha ok (%d bytes)" % TARGET_SIZE)
    off = lambda va: va - 0x1000

    total_bytes = 0
    total_strict = 0
    for name, (start, end, nbytes, nstrict) in sorted(EXHIBITS.items()):
        with open(os.path.join(PACKET, name + ".hex")) as f:
            raw = bytes.fromhex("".join(f.read().split()))
        if len(raw) != nbytes or raw != data[off(start):off(start) + nbytes]:
            fail("exhibit bytes mismatch: " + name)
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            lines = [line for line in f.read().splitlines() if line.strip()]
        strict = sum(1 for line in lines if STRICT_RE.match(line))
        if strict != nstrict:
            fail("strict count mismatch: %s (%d != %d)" % (name, strict, nstrict))
        total_bytes += nbytes
        total_strict += strict
    print("exhibits ok: %d excerpts, %d bytes, %d strict"
          % (len(EXHIBITS), total_bytes, total_strict))

    # FDE bounds: endbr64 at entry, single ret, next function endbr64.
    if data[off(FDE_START):off(FDE_START) + 4] != bytes.fromhex("f30f1efa"):
        fail("entry is not endbr64")
    if FDE_END - FDE_START != 560:
        fail("FDE size mismatch")
    if data[off(RET_SITE)] != 0xC3:
        fail("ret site is not 0xc3")
    if data[off(FDE_END):off(FDE_END) + 4] != bytes.fromhex("f30f1efa"):
        fail("next function is not endbr64")

    # Key bytes: flag stores, cursor arithmetic, drain zeroing.
    if data[off(0x63B865C):off(0x63B865C) + 5] != bytes.fromhex("41c6042400"):
        fail("flag-clear store mismatch")
    if data[off(0x63B8800):off(0x63B8800) + 5] != bytes.fromhex("41c6042401"):
        fail("flag-set store mismatch")
    if data[off(0x63B86C4):off(0x63B86C4) + 11] != bytes.fromhex("488183e000000000002000"):
        fail("cursor advance mismatch")
    if data[off(0x63B86CF):off(0x63B86CF) + 11] != bytes.fromhex("4881abe800000000002000"):
        fail("remaining retreat mismatch")
    if data[off(0x63B87C1):off(0x63B87C1) + 11] != bytes.fromhex("48c783e000000000000000"):
        fail("drain cursor zero mismatch")
    if data[off(0x63B87CC):off(0x63B87CC) + 11] != bytes.fromhex("48c783e800000000000000"):
        fail("drain remaining zero mismatch")
    print("key bytes ok: endbr64, flag stores, cursor arithmetic, drain zeroing, ret")

    for site, target in CALLS:
        if data[off(site)] != 0xE8:
            fail("call opcode mismatch at %#x" % site)
        rel = struct.unpack_from("<i", data, off(site) + 1)[0]
        if site + 5 + rel != target:
            fail("call target mismatch at %#x" % site)
    print("key calls ok: %d rel32s" % len(CALLS))

    # Full .text census for direct references to the gate.
    text = subprocess.run(
        ["readelf", "-SW", NODE], capture_output=True, text=True,
        check=True).stdout
    m = re.search(r"\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", text)
    text_va, text_off, text_size = (int(m.group(i), 16) for i in (1, 2, 3))
    e8, e9, lea = [], [], []
    i = text_off
    end = text_off + text_size
    while i < end - 7:
        b = data[i]
        if b in (0xE8, 0xE9):
            rel = struct.unpack("<i", data[i + 1:i + 5])[0]
            va = text_va + (i - text_off) + 5 + rel
            if va == FDE_START:
                (e8 if b == 0xE8 else e9).append("0x%x" % (text_va + (i - text_off)))
        if data[i] in (0x48, 0x4C) and data[i + 1] == 0x8D and (data[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack("<i", data[i + 3:i + 7])[0]
            va = text_va + (i - text_off) + 7 + disp
            if va == FDE_START:
                lea.append("0x%x" % (text_va + (i - text_off)))
        i += 1
    if e8 != EXPECTED_E8 or e9 or lea:
        fail("census mismatch: E8=%s E9=%s LEA=%s" % (e8, e9, lea))
    rela = subprocess.run(
        ["readelf", "-rW", NODE], capture_output=True, text=True,
        check=True).stdout
    dyn_size = None
    for line in rela.splitlines():
        pass
    sec = subprocess.run(
        ["readelf", "-SW", NODE], capture_output=True, text=True,
        check=True).stdout
    dm = re.search(r"\.rela\.dyn\s+RELA\s+[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)", sec)
    dyn_entries = int(dm.group(1), 16) // 24
    if dyn_entries != 60723:
        fail("rela.dyn entry count mismatch: %d" % dyn_entries)
    if "00000000063b85f0" in rela:
        fail("rela.dyn addend hit for gate")
    print("census ok: gate 2 E8, 0 E9, 0 LEA, 0 GOT, 60723 rela entries")

    # Branch targets inside the FDE; single ret.
    out = subprocess.run(
        ["objdump", "-d", "--start-address=%s" % hex(FDE_START),
         "--stop-address=%s" % hex(FDE_END), NODE],
        capture_output=True, text=True, check=True).stdout
    rets = 0
    for line in out.splitlines():
        mm = re.match(r"\s*([0-9a-f]+):\t[0-9a-f ]+\t(\S+)\s*(.*)", line)
        if not mm:
            continue
        mn, ops = mm.group(2), mm.group(3)
        if mn == "ret":
            rets += 1
        if mn.startswith("j"):
            tm = re.search(r"\b([0-9a-f]{6,})\b", ops)
            if tm and not (FDE_START <= int(tm.group(1), 16) < FDE_END):
                fail("branch target outside FDE: " + line.strip())
    if rets != 1:
        fail("ret count mismatch: %d" % rets)
    print("FDE bounds ok: gate 560B, single ret, all branch targets internal")

    # Neighbour disjointness: exhibits strictly inside the FDE.
    for name, (start, end, _b, _s) in EXHIBITS.items():
        if not (FDE_START <= start < end <= FDE_END):
            fail("exhibit outside FDE: " + name)
    print("disjoint ok: exhibits inside FDE, no neighbour overlap")

    # MANIFEST coverage.
    manifest = os.path.join(PACKET, "MANIFEST.sha256")
    with open(manifest) as f:
        entries = [line.split() for line in f.read().splitlines() if line.strip()]
    checked = 0
    for digest, path in entries:
        full = os.path.normpath(os.path.join(PACKET, path))
        with open(full, "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        if actual != digest:
            fail("MANIFEST mismatch: " + path)
        checked += 1
    if checked != 17:
        fail("MANIFEST entry count mismatch: %d" % checked)
    print("MANIFEST ok: 17/17 entries")
    print("verifier: all checks passed (%d excerpts, %d bytes, %d strict, "
          "census 2 E8 sites, MANIFEST 17 entries)"
          % (len(EXHIBITS), total_bytes, total_strict))


if __name__ == "__main__":
    main()

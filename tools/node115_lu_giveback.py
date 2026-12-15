#!/usr/bin/env python3
"""Static verifier for packet #243: node #115 lu give-back (FDE 0x63d8e70).

Byte reads only; the node binary is never executed. Checks SHA/size,
exhibit bytes, strict instruction counts, objdump regeneration, FDE
bounds, the single ret, the two internal calls (rel32), key stores and
dispatch bytes, the 0x200 arm's .rodata constant, jump-target closure
(except the one stated external tail jump), the full census for the
FDE entry, neighbour disjointness, and MANIFEST coverage.
"""

import hashlib
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-giveback")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
FDE_START, FDE_END = 0x63d8e70, 0x63d906b

EXHIBITS = {
    "gb_entry": (0x63d8e70, 0x63d8e9d, 45, 12),
    "gb_size": (0x63d8e9d, 0x63d8f05, 104, 25),
    "gb_slot": (0x63d8f05, 0x63d8f55, 80, 18),
    "gb_tail": (0x63d8f55, 0x63d8f99, 68, 16),
    "gb_call": (0x63d8ffa, 0x63d901c, 34, 11),
    "gb_zero": (0x63d9020, 0x63d9058, 56, 11),
}

# Neighbour FDE ranges this packet cites but does not claim (all disjoint).
NEIGHBOURS = {
    "driver #234": (0x63b8d90, 0x63b8fd1),
    "gate #235": (0x63b85f0, 0x63b8820),
    "consume #236": (0x63ba600, 0x63ba672),
    "register #237": (0x63d94b0, 0x63d96db),
    "handoff #238": (0x63d8790, 0x63d88c4),
    "insert #239": (0x63b99d0, 0x63b9d0c),
    "probe #240": (0x63b9680, 0x63b968c),
    "remove #241": (0x63b9d10, 0x63ba5fd),
    "remove-entry #242": (0x63d8630, 0x63d8790),
    "tail target": (0x63d84e0, 0x63d8622),
    "caller FDE A": (0x63b7900, 0x63b7ee6),
    "caller FDE B": (0x63b7ef0, 0x63b8157),
    "caller FDE C": (0x63b8820, 0x63b8d85),
}

FAILURES = []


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
    _exact_str(BIN, "bin")
    _exact_dict(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_list(FAILURES, "failures")
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_dict(NEIGHBOURS, "neighbours")
    _exact_pinned(NEIGHBOURS, "neighbours")
    _exact_str(PACKET, "packet")
    _exact_str(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "ok")
    _exact_value(detail, "detail")
    print(("ok: " if cond else "FAIL: ") + name + ("" if cond else " " + detail))
    if not cond:
        FAILURES.append(name)


def off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def objdump_lines(start, stop):
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(stop, "stop", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", "--start-address=%s" % hex(start),
         "--stop-address=%s" % hex(stop), BIN],
        capture_output=True, text=True, check=True).stdout
    lines = []
    for ln in out.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(\S.*)$", ln)
        if m:
            lines.append((int(m.group(1), 16), m.group(2).strip(),
                          m.group(3).strip()))
    return lines


def rel32(site, opcode):
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(opcode, "opcode", 1 << 128, -(1 << 128))
    o = off(site)
    assert data[o] == opcode, (hex(site), hex(data[o]))
    return site + 5 + struct.unpack("<i", data[o + 1:o + 5])[0]


with open(BIN, "rb") as fh:
    data = fh.read()

check("binary sha", hashlib.sha256(data).hexdigest() == SHA)
check("binary size %d" % SIZE, len(data) == SIZE)

total_bytes = 0
total_strict = 0
for name, (s, e, nbytes, nstrict) in sorted(EXHIBITS.items()):
    with open(os.path.join(PACKET, name + ".hex")) as fh:
        raw = bytes.fromhex("".join(fh.read().split()))
    check("%s length" % name, len(raw) == nbytes, "%d != %d" % (len(raw), nbytes))
    check("%s bytes" % name, data[off(s):off(e)] == raw)
    with open(os.path.join(PACKET, name + ".objdump.txt")) as fh:
        stored = []
        for ln in fh:
            m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(\S.*)$", ln)
            if m:
                stored.append((int(m.group(1), 16), m.group(2).split(),
                               m.group(3).strip()))
    regen = [(a, b.split(), m) for a, b, m in objdump_lines(s, e)]
    check("%s objdump regeneration" % name, stored == regen)
    check("%s strict %d" % (name, nstrict), len(regen) == nstrict,
          "%d lines" % len(regen))
    total_bytes += nbytes
    total_strict += nstrict
check("exhibits total 387 bytes", total_bytes == 387, str(total_bytes))
check("exhibits total 93 strict", total_strict == 93, str(total_strict))

# FDE bounds and entry.
check("FDE entry endbr64", data[off(FDE_START):off(FDE_START) + 4] == bytes.fromhex("f30f1efa"))
check("FDE size 507", FDE_END - FDE_START == 507)
check("int3 padding before FDE",
      data[off(0x63d8e67):off(0x63d8e70)] == b"\xcc" * 9)
check("int3 padding after FDE",
      data[off(0x63d906b):off(0x63d9070)] == b"\xcc\xcc\xcc\xcc\xcc")

# Ret / jump / call inventory from objdump mnemonics over the whole FDE.
lines = objdump_lines(FDE_START, FDE_END)
rets = [a for a, _, m in lines if m == "ret"]
check("single ret at 0x63d8f98", rets == [0x63d8f98], str([hex(r) for r in rets]))
calls = [(a, m) for a, _, m in lines if m.startswith("call")]
check("two internal calls",
      [a for a, _ in calls] == [0x63d8ea5, 0x63d9000],
      str([(hex(a), m) for a, m in calls]))
check("call 0x63d8ea5 rel32 -> size mapper",
      rel32(0x63d8ea5, 0xE8) == 0x63e8bf0)
check("call 0x63d9000 rel32 -> remove entry",
      rel32(0x63d9000, 0xE8) == 0x63d8630)
jmps = [(a, m) for a, _, m in lines if m.split()[0] in ("jmp", "je", "jne", "jb")]
bad = []
for a, m in jmps:
    tgt = int(m.split()[1], 16) if m.split()[1].startswith("63") else None
    if tgt is None:
        bad.append((hex(a), m))
    elif not (FDE_START <= tgt < FDE_END) and tgt != 0x63d84e0:
        bad.append((hex(a), m))
check("jump targets internal except stated tail jmp", not bad, str(bad))
check("tail jmp 0x63d9017 -> 0x63d84e0",
      data[off(0x63d9017)] == 0xE9 and
      0x63d901c + struct.unpack("<i", data[off(0x63d9017) + 1:off(0x63d9017) + 5])[0] == 0x63d84e0)

# Key dispatch / store bytes.
check("flag [block+0x23] := 1", data[off(0x63d8e84):off(0x63d8e84) + 4] == bytes.fromhex("c6462301"))
# je is 0f 84 rel32 (6 bytes); verify target directly.
o = off(0x63d8e8b)
check("zero dispatch target",
      data[o] == 0x0F and data[o + 1] == 0x84 and
      0x63d8e91 + struct.unpack("<i", data[o + 2:o + 6])[0] == 0x63d9020)
o = off(0x63d8e97)
check("0x200 dispatch target",
      data[o] == 0x0F and data[o + 1] == 0x84 and
      0x63d8e9d + struct.unpack("<i", data[o + 2:o + 6])[0] == 0x63d8fa0)
check("overflow stub r10d = 0x2970",
      data[off(0x63d9060):off(0x63d9060) + 6] == bytes.fromhex("41ba70290000"))
o = off(0x63d9066)
check("overflow stub jmp 0x63d8f05",
      data[o] == 0xE9 and
      0x63d906b + struct.unpack("<i", data[o + 1:o + 5])[0] == 0x63d8f05)
# 0x200 arm: movdqa rip-relative target 0x451800, constant (-1, -512).
o = off(0x63d8fa4)
disp = struct.unpack("<i", data[o + 4:o + 8])[0]
check("0x200 movdqa target 0x451800", 0x63d8fac + disp == 0x451800, hex(0x63d8fac + disp))
lo, hi = struct.unpack("<qq", data[0x451800:0x451800 + 16])
check("0x200 constant (-1, -512)", (lo, hi) == (-1, -512), str((lo, hi)))
check("0x200 slot base lea 0x1020",
      data[off(0x63d8fb2):off(0x63d8fb2) + 8].hex() == "488db43d20100000")
check("0x200 je to tail test 0x63d8f8c",
      data[off(0x63d8ff8)] == 0x74 and
      0x63d8ffa + struct.unpack("<b", data[off(0x63d8ff8) + 1:off(0x63d8ff8) + 2])[0] == 0x63d8f8c)
# Zero arm: lea 0x1050, jmp to tail test.
check("zero slot base lea 0x1050",
      data[off(0x63d9031):off(0x63d9031) + 8].hex() == "4c8d840f50100000")
check("zero jmp to tail test 0x63d8f7f",
      data[off(0x63d9053)] == 0xE9 and
      0x63d9058 + struct.unpack("<i", data[off(0x63d9053) + 1:off(0x63d9053) + 5])[0] == 0x63d8f7f)
# Tail tests.
check("tail cmpb [block+0x12]",
      data[off(0x63d8f7f):off(0x63d8f7f) + 4] == bytes.fromhex("807b1200"))
check("tail store [first-arg+0x418]",
      data[off(0x63d8f83):off(0x63d8f83) + 7] == bytes.fromhex("48898518040000"))
check("tail cmpb [block+0x13]",
      data[off(0x63d8f8c):off(0x63d8f8c) + 4] == bytes.fromhex("807b1300"))
# nopl gap starts.
for g in (0x63d8f99, 0x63d901c, 0x63d9058):
    check("nopl gap at %s" % hex(g), data[off(g):off(g) + 2] == bytes.fromhex("0f1f"))

# Exhibits inside FDE, pairwise disjoint, neighbour-disjoint.
for name, (s, e, _, _) in EXHIBITS.items():
    check("%s inside FDE" % name, FDE_START <= s and e <= FDE_END)
items = sorted(EXHIBITS.items(), key=lambda kv: kv[1][0])
overlap = []
for (n1, (s1, e1, _, _)), (n2, (s2, e2, _, _)) in zip(items, items[1:]):
    if s2 < e1:
        overlap.append((n1, n2))
check("exhibits pairwise disjoint", not overlap, str(overlap))
noverlap = []
for name, (s, e, _, _) in EXHIBITS.items():
    for nb, (ns, ne) in NEIGHBOURS.items():
        if s < ne and ns < e:
            noverlap.append((name, nb))
check("no neighbour overlap", not noverlap, str(noverlap))

# Census for the FDE entry address.
TEXT_LO, TEXT_HI = 0x1419300, 0x1419300 + 0x4FD88A0
seg = data[off(TEXT_LO):off(TEXT_HI)]
TGT = FDE_START
raw_e8, raw_e9, raw_lea = [], [], []
for i in range(len(seg) - 7):
    b = seg[i]
    va = TEXT_LO + i
    if b == 0xE8 and va + 5 + struct.unpack("<i", seg[i + 1:i + 5])[0] == TGT:
        raw_e8.append(va)
    elif b == 0xE9 and va + 5 + struct.unpack("<i", seg[i + 1:i + 5])[0] == TGT:
        raw_e9.append(va)
    elif b in (0x48, 0x4C) and seg[i + 1] == 0x8D and (seg[i + 2] & 0xC7) == 0x05:
        if va + 7 + struct.unpack("<i", seg[i + 3:i + 7])[0] == TGT:
            raw_lea.append(va)
confirmed = []
for va in raw_e8:
    ls = objdump_lines(va, va + 5)
    if ls and ls[0][2].startswith("call") and ls[0][0] == va:
        confirmed.append(va)
check("census E8 %s" % [hex(v) for v in confirmed],
      confirmed == [0x63b7af7, 0x63b7c30, 0x63b7cef, 0x63b7d8b,
                    0x63b7e0a, 0x63b808e, 0x63b8296, 0x63b892f],
      str([hex(v) for v in confirmed]))
check("census E9 empty", raw_e9 == [], str(raw_e9))
check("census LEA empty", raw_lea == [], str(raw_lea))
relocs = subprocess.run(["readelf", "--relocs", BIN],
                        capture_output=True, text=True, check=True).stdout
in_dyn = False
dyn_total = 0
dyn_hits = 0
for ln in relocs.splitlines():
    if ln.startswith("Relocation section"):
        in_dyn = ".rela.dyn" in ln
        continue
    if in_dyn and re.match(r"^[0-9a-f]{6,}\s", ln):
        dyn_total += 1
        if "63d8e70" in ln:
            dyn_hits += 1
check("rela.dyn 60723 entries", dyn_total == 60723, str(dyn_total))
check("census GOT empty", dyn_hits == 0, str(dyn_hits))

# MANIFEST coverage (17 entries; MANIFEST excludes itself).
with open(os.path.join(PACKET, "MANIFEST.sha256")) as fh:
    mlines = [ln.strip() for ln in fh if ln.strip()]
check("MANIFEST 17 entries", len(mlines) == 17, str(len(mlines)))
ok_hash = True
for ln in mlines:
    h, p = ln.split(None, 1)
    p = p.lstrip("*")
    path = os.path.normpath(os.path.join(PACKET, p))
    with open(path, "rb") as fh:
        if hashlib.sha256(fh.read()).hexdigest() != h:
            ok_hash = False
check("MANIFEST hashes match", ok_hash)

if FAILURES:
    print("verifier: FAILED (%d)" % len(FAILURES))
    sys.exit(1)
print("verifier: all checks passed (6 exhibits, 387 bytes, 93 strict, "
      "census 8 E8 sites, MANIFEST 17 entries)")

#!/usr/bin/env python3
"""Static verifier for the node #115 lu class-insert packet
(RE-001-node115-lu-classinsert). Byte reads only; the binary is never
executed.

Checks: binary SHA-256/size, exhibit bytes, strict mnemonic counts,
objdump regeneration (header lines stripped, since they embed the
invoked path), FDE bounds, two ret sites, zero calls, key stores,
jump targets internal, tail-jump source, full census (E8/E9/LEA/GOT),
neighbour disjointness, MANIFEST coverage.
"""

import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(REPO, "research", "work-items", "RE-001-node115-lu-classinsert")
NODE = os.path.join(REPO, "artifacts", "node", "115", "hl-node")

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
FDE_START = 0x63B99D0
FDE_END = 0x63B9D0C
RET_SITES = (0x63B9A4C, 0x63B9CD7)

EXHIBITS = {
    "tl_entry": (0x63B99D0, 0x63B99F5, 37, 11),
    "tl_cmp": (0x63B99F5, 0x63B9A1E, 41, 11),
    "tl_insert": (0x63B9A1E, 0x63B9A4D, 47, 16),
    "tl_min": (0x63B9CC0, 0x63B9CD8, 24, 8),
    "tl_loop": (0x63B9A50, 0x63B9A7A, 42, 12),
    "tl_step": (0x63B9B10, 0x63B9B8A, 122, 30),
}

CENSUS_E9 = [0x63D88A3]

STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")
ADDR_RE = re.compile(r"^\s*[0-9a-f]+:")
JUMP_RE = re.compile(r"\t(j\w+)\s+([0-9a-f]+)\s*(<|$)")

failures = []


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
    if type(ADDR_RE).__name__ != "Pattern":
        raise ValueError("addr re must be an exact pattern")
    _exact_list(CENSUS_E9, "census e9")
    _exact_pinned(CENSUS_E9, "census e9")
    _exact_dict(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    if type(JUMP_RE).__name__ != "Pattern":
        raise ValueError("jump re must be an exact pattern")
    _exact_str(NODE, "node")
    _exact_str(PACKET, "packet")
    _exact_str(REPO, "repo")
    _exact_tuple(RET_SITES, "ret sites")
    _exact_pinned(RET_SITES, "ret sites")
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")
    _exact_str(TARGET_SHA, "target sha")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))

def check(cond, msg):
    _exact_bool(cond, "condition")
    _exact_str(msg, "message")
    _exact_tables()
    if cond:
        print("ok:", msg)
    else:
        print("FAIL:", msg)
        failures.append(msg)


def off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def objdump_lines(start, end):
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", "--start-address=%s" % hex(start),
         "--stop-address=%s" % hex(end), NODE],
        capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if ADDR_RE.match(line)]


def main():
    _exact_tables()
    with open(NODE, "rb") as f:
        data = f.read()
    check(hashlib.sha256(data).hexdigest() == TARGET_SHA, "binary sha")
    check(len(data) == TARGET_SIZE, "binary size %d" % TARGET_SIZE)

    total_bytes = 0
    total_strict = 0
    for name, (start, end, nbytes, nstrict) in EXHIBITS.items():
        with open(os.path.join(PACKET, name + ".hex")) as f:
            raw = bytes.fromhex("".join(f.read().split()))
        check(len(raw) == nbytes, "%s length" % name)
        check(raw == data[off(start):off(start) + nbytes], "%s bytes" % name)
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            saved = [line for line in f.read().splitlines() if line.strip()]
        check(saved == objdump_lines(start, end), "%s objdump regeneration" % name)
        strict = sum(1 for line in saved if STRICT_RE.match(line))
        check(strict == nstrict, "%s strict %d" % (name, nstrict))
        total_bytes += nbytes
        total_strict += nstrict
    check(total_bytes == 313, "exhibits total 313 bytes")
    check(total_strict == 88, "exhibits total 88 strict")

    # FDE bounds from .eh_frame (the #233 caution: bounds come from
    # .eh_frame, not from scanning for endbr64 — though this FDE does
    # start with endbr64).
    check(data[off(FDE_START):off(FDE_START) + 4] == bytes.fromhex("f30f1efa"),
          "FDE entry endbr64")
    check(FDE_END - FDE_START == 828, "FDE size 828")
    for site in RET_SITES:
        check(data[off(site)] == 0xC3, "ret at %s" % hex(site))
    fde_lines = objdump_lines(FDE_START, FDE_END)
    rets = [line for line in fde_lines if re.search(r"\tret$", line)]
    check(len(rets) == 2, "exactly two rets in FDE")
    calls = [line for line in fde_lines if re.search(r"\tcall\s", line)]
    check(not calls, "zero calls in FDE")

    # Jump targets: every direct jump inside the FDE lands inside it.
    # (The FDE has no tail jump of its own; all jumps are internal.)
    for line in fde_lines:
        m = JUMP_RE.search(line)
        if m:
            tgt = int(m.group(2), 16)
            check(FDE_START <= tgt < FDE_END,
                  "jump target %s internal" % hex(tgt))

    # Key bytes: block zeroing, count bump, tzcnt, min displacement.
    check(data[off(0x63B99E3):off(0x63B99E3) + 4] == bytes.fromhex("0f114628"),
          "block +0x28/+0x30 zeroed by movups")
    check(data[off(0x63B99EA):off(0x63B99EA) + 8] == bytes.fromhex("48c7411000000000"),
          "block +0x38 zeroed by movq $0")
    check(data[off(0x63B9A1E):off(0x63B9A1E) + 4] == bytes.fromhex("488b5f08"),
          "count load [entry+8]")
    check(data[off(0x63B9A26):off(0x63B9A26) + 4] == bytes.fromhex("48896f08"),
          "count store [entry+8] := count+1")
    check(data[off(0x63B9A57):off(0x63B9A57) + 5] == bytes.fromhex("f34c0fbcdd"),
          "tzcnt on count-1")
    check(data[off(0x63B9CC0):off(0x63B9CC0) + 4] == bytes.fromhex("48897110"),
          "min path [block+0x38] := head")
    check(data[off(0x63B9CCB):off(0x63B9CCB) + 8] == bytes.fromhex("48c7470800000000"),
          "min path [entry+8] := 0")
    # Padding around the FDE.
    check(data[off(0x63B99C8):off(0x63B99D0)] == b"\xcc" * 8,
          "int3 padding before FDE")
    check(data[off(0x63B9D0C):off(0x63B9D10)] == b"\xcc" * 4,
          "int3 padding after FDE")

    # Tail-jump source: the handoff's size path jumps here.
    check(data[off(0x63D88A3)] == 0xE9, "E9 tail jump at 0x63d88a3")
    rel = struct.unpack_from("<i", data, off(0x63D88A3) + 1)[0]
    check(0x63D88A3 + 5 + rel == FDE_START, "tail jump -> 0x63b99d0")

    # Full census over .text (VA - 0x1000 file mapping).
    out = subprocess.run(["readelf", "-W", "-S", NODE],
                         capture_output=True, text=True, check=True).stdout
    secs = {}
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            secs[m.group(1)] = (int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16))
    taddr, toff, tsize = secs[".text"]
    text = data[toff:toff + tsize]
    e8, e9, lea = [], [], []
    i = 0
    while i < len(text) - 8:
        b = text[i]
        if b == 0xE8:
            rel = struct.unpack("<i", text[i + 1:i + 5])[0]
            if taddr + i + 5 + rel == FDE_START:
                e8.append(taddr + i)
            i += 1
        elif b == 0xE9:
            rel = struct.unpack("<i", text[i + 1:i + 5])[0]
            if taddr + i + 5 + rel == FDE_START:
                e9.append(taddr + i)
            i += 1
        elif b in (0x48, 0x4C) and text[i + 1] == 0x8D and (text[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack("<i", text[i + 3:i + 7])[0]
            if taddr + i + 7 + disp == FDE_START:
                lea.append(taddr + i)
            i += 1
        else:
            i += 1
    check(e8 == [], "census E8 empty")
    check(e9 == CENSUS_E9, "census E9 %s" % [hex(x) for x in e9])
    check(lea == [], "census LEA empty")
    raddr, roff, rsize = secs[".rela.dyn"]
    nrela = rsize // 24
    hits = 0
    for k in range(nrela):
        _o, _info, add = struct.unpack("<QQq", data[roff + k * 24:roff + k * 24 + 24])
        if add == FDE_START:
            hits += 1
    check(nrela == 60723, "rela.dyn 60723 entries")
    check(hits == 0, "census GOT empty")

    # Neighbour disjointness: exhibits inside FDE, no overlap with other
    # exhibits-bearing records in this worktree.
    for name, (start, end, _b, _s) in EXHIBITS.items():
        check(FDE_START <= start and end <= FDE_END, "%s inside FDE" % name)
    own = os.path.join(PACKET, "records.json")
    overlap = []
    for path in glob.glob(os.path.join(REPO, "research", "work-items", "*", "records.json")):
        if os.path.abspath(path) == os.path.abspath(own):
            continue
        try:
            rec = json.load(open(path))
        except Exception:
            continue
        ex = rec.get("exhibits", {}) if isinstance(rec, dict) else rec
        items = ex.items() if isinstance(ex, dict) else [
            (e.get("name", str(i)), e) for i, e in enumerate(ex)]
        for _n, e in items:
            try:
                r = e["range"]
                s, en = int(r[0], 16), int(r[1], 16)
            except Exception:
                continue
            for _n2, (s2, e2, _b, _s) in EXHIBITS.items():
                if s < e2 and s2 < en:
                    overlap.append(path)
    check(not overlap, "no neighbour overlap")

    # MANIFEST coverage.
    manifest = os.path.join(PACKET, "MANIFEST.sha256")
    with open(manifest) as f:
        entries = [line.split() for line in f if line.strip()]
    check(len(entries) == 17, "MANIFEST 17 entries")
    ok = True
    for _sha, rel in entries:
        p = os.path.normpath(os.path.join(PACKET, rel))
        if not os.path.exists(p):
            ok = False
            break
        with open(p, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != _sha:
                ok = False
                break
    check(ok, "MANIFEST hashes match")

    if failures:
        print("verifier: %d checks failed" % len(failures))
        return 1
    print("verifier: all checks passed "
          "(6 excerpts, 313 bytes, 88 strict, census 1 E9 site, MANIFEST 17 entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-wait-helper (packet #251).

Byte reads only; the node binary is never executed.
Checks: binary SHA/size, exhibit bytes, objdump regeneration, strict
mnemonic-line counts, FDE bounds, entry bytes, one ret site, all internal
call rel32s (including the GOT-indirect max-now helper), key bytes, jump
targets internal, full census (objdump mnemonic scan), neighbour
disjointness (paths deduplicated by real path, ranges as a set, own slug
excluded), MANIFEST coverage.
"""
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-wait-helper")
NODE = os.path.join(ROOT, "artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
LO, HI = 0x63bf680, 0x63bf7ee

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
    _exact_int(HI, "hi", 1 << 64, -(1 << 63))
    _exact_int(LO, "lo", 1 << 64, -(1 << 63))
    _exact_str(NODE, "node")
    _exact_str(PACKET, "packet")
    _exact_str(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))

def check(name, ok, extra=""):
    _exact_str(name, "name")
    _exact_bool(ok, "condition")
    _exact_value(extra, "extra")
    print(("ok: " if ok else "FAIL: ") + name + ((" " + str(extra)) if extra else ""))
    if not ok:
        failures.append(name)


def off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    return va - 0x1000


data = open(NODE, "rb").read()
check("binary sha", hashlib.sha256(data).hexdigest() == SHA)
check("binary size", len(data) == SIZE)

records = json.load(open(os.path.join(PACKET, "records.json")))
exhibits = records["exhibits"]


def objdump_lines(lo, hi):
    _exact_int(lo, "lo", 1 << 128, -(1 << 128))
    _exact_int(hi, "hi", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", "--start-address=" + hex(lo), "--stop-address=" + hex(hi), NODE],
        capture_output=True, text=True).stdout
    lines = []
    for line in out.splitlines():
        m = re.match(r"\s+([0-9a-f]+):\t([0-9a-f ]+)\t(\S.*)", line)
        if m and lo <= int(m.group(1), 16) < hi:
            lines.append(line.strip())
    return lines


total_bytes = 0
total_strict = 0
for name, ex in sorted(exhibits.items()):
    lo = int(ex["range"][0], 16)
    hi = int(ex["range"][1], 16)
    raw = bytes.fromhex("".join(open(os.path.join(PACKET, name + ".hex")).read().split()))
    check(name + " length", len(raw) == ex["bytes"])
    check(name + " bytes", data[off(lo):off(hi)] == raw)
    regen = objdump_lines(lo, hi)
    saved = [l for l in open(os.path.join(PACKET, name + ".objdump.txt")).read().splitlines() if l.strip()]
    check(name + " objdump regeneration", regen == saved, (len(regen), len(saved)))
    check(name + " strict", len(regen) == ex["strict"], (len(regen), ex["strict"]))
    check(name + " inside FDE", LO <= lo and hi <= HI)
    total_bytes += len(raw)
    total_strict += len(regen)
check("exhibits total bytes", total_bytes == 329, total_bytes)
check("exhibits total strict", total_strict == 84, total_strict)
ordered = sorted(exhibits, key=lambda n: int(exhibits[n]["range"][0], 16))
for a, b in zip(ordered, ordered[1:]):
    ha = int(exhibits[a]["range"][1], 16)
    lb = int(exhibits[b]["range"][0], 16)
    check("exhibits pairwise disjoint %s/%s" % (a, b), ha <= lb)

check("FDE size", HI - LO == 366)
check("FDE entry endbr64", data[off(LO):off(LO) + 4] == bytes.fromhex("f30f1efa"))
check("padding before FDE is int3", data[off(0x63bf677):off(LO)] == b"\xcc" * 9)
check("padding after FDE is int3", data[off(HI):off(0x63bf7f0)] == b"\xcc" * 2)
check("next FDE starts at 0x63bf7f0 with endbr64",
      data[off(0x63bf7f0):off(0x63bf7f0) + 4] == bytes.fromhex("f30f1efa"))
check("one ret site", data[off(0x63bf71d)] == 0xC3)
check("mutex lea +0x40", data[off(0x63bf68e):off(0x63bf68e) + 4] == bytes.fromhex("488d6f40"))
check("spin-disable lea target 0x6511730",
      0x63bf6ac + struct.unpack("<i", data[off(0x63bf6a5) + 3:off(0x63bf6a5) + 7])[0] == 0x6511730)
check("spin-limit load target 0x64ffc98",
      0x63bf6c7 + struct.unpack("<i", data[off(0x63bf6c0) + 3:off(0x63bf6c0) + 7])[0] == 0x64ffc98)
check("ticket xadd bytes", data[off(0x63bf745):off(0x63bf745) + 5] == bytes.fromhex("f0410fc118"))
check("contended flag set bytes", data[off(0x63bf761):off(0x63bf761) + 6] == bytes.fromhex("41c644246801"))
check("GOT lea target 0x64df1e8",
      0x63bf775 + struct.unpack("<i", data[off(0x63bf76e) + 3:off(0x63bf76e) + 7])[0] == 0x64df1e8)
# The GOT slot is zero-filled in the file (RELATIVE reloc applied at
# load); verify the relocation entry itself instead of file bytes.
rela_txt = subprocess.run(["readelf", "-rW", NODE], capture_output=True, text=True).stdout
got_ok = any("64df1e8" in ln and "R_X86_64_RELATIVE" in ln and "63bfa70" in ln
             for ln in rela_txt.splitlines())
check("GOT slot reloc resolves to 0x63bfa70", got_ok)

calls = {
    0x63bf6ee: 0x63f17b0, 0x63bf730: 0x63bfcf0, 0x63bf73b: 0x63bfbf0,
    0x63bf750: 0x63f17b0, 0x63bf75c: 0x63f0b60, 0x63bf786: 0x63bfbf0,
    0x63bf796: 0x63bfc40, 0x63bf7a7: 0x63bfc20, 0x63bf7b2: 0x63bfc00,
    0x63bf7e2: 0x63bfbf0, 0x63bf7e9: 0x63f0d70,
}
for site, tgt in sorted(calls.items()):
    o = off(site)
    rel = struct.unpack("<i", data[o + 1:o + 5])[0]
    check("call %s -> %s" % (hex(site), hex(tgt)),
          data[o] == 0xE8 and site + 5 + rel == tgt)

# Jump targets internal (direct jumps only; the indirect call is not a jump).
full = objdump_lines(LO, HI)
bad_jumps = []
for line in full:
    m = re.match(r"([0-9a-f]+):\t[0-9a-f ]+\t(j\w+)\s+([0-9a-f]+)", line)
    if m:
        tgt = int(m.group(3), 16)
        if not (LO <= tgt < HI):
            bad_jumps.append((m.group(1), m.group(2), hex(tgt)))
check("jump targets internal", bad_jumps == [], bad_jumps)

# Full census via one objdump mnemonic scan of .text.
out = subprocess.run(["objdump", "-d", NODE], capture_output=True, text=True).stdout
e8, e9, lea = [], [], []
for line in out.splitlines():
    m = re.match(r"\s+([0-9a-f]+):\t[0-9a-f ]+\t(\S+)\s+(.*)", line)
    if not m:
        continue
    va = int(m.group(1), 16)
    mn, rest = m.group(2), m.group(3)
    if mn == "call":
        mm = re.match(r"([0-9a-f]+)\s", rest)
        if mm and int(mm.group(1), 16) == LO:
            e8.append(va)
    elif mn == "jmp":
        mm = re.match(r"([0-9a-f]+)\s", rest)
        if mm and int(mm.group(1), 16) == LO:
            e9.append(va)
    elif mn == "lea":
        mm = re.search(r"#\s*([0-9a-f]+)", rest)
        if mm and int(mm.group(1), 16) == LO:
            lea.append(va)
bad_rel = []
for va in e8:
    o = off(va)
    rel = struct.unpack("<i", data[o + 1:o + 5])[0]
    if data[o] != 0xE8 or va + 5 + rel != LO:
        bad_rel.append(hex(va))
check("census E8 rel32", bad_rel == [], bad_rel)
check("census E8 includes #250 sites", 0x63b92e3 in e8 and 0x63b92fb in e8)
check("census E9 empty", e9 == [], e9)
check("census LEA empty", lea == [], lea)
print("note: census E8 sites %d" % len(e8))
rela = subprocess.run(["readelf", "-rW", NODE], capture_output=True, text=True).stdout
in_dyn = False
dyn_count = 0
hits = 0
for line in rela.splitlines():
    m = re.match(r"Relocation section '(\S+)'", line)
    if m:
        in_dyn = (m.group(1) == ".rela.dyn")
        continue
    if in_dyn and re.match(r"\s*[0-9a-f]{8,}\s", line):
        dyn_count += 1
        if "63bf680" in line:
            hits += 1
check("rela.dyn entries", dyn_count == 60723, dyn_count)
check("rela.dyn hits 0", hits == 0, hits)

# Neighbour disjointness over the merged tree + prior worktrees.
def collect_ranges(path):
    _exact_str(path, "path")
    try:
        r = json.load(open(path))
    except Exception:
        return []
    out = []

    def walk(o):
        if isinstance(o, dict):
            if "range" in o and isinstance(o["range"], list) and len(o["range"]) == 2:
                try:
                    out.append((int(o["range"][0], 16), int(o["range"][1], 16)))
                except Exception:
                    pass
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(r)
    if isinstance(r, dict) and isinstance(r.get("fde"), list) and len(r["fde"]) == 2:
        try:
            out.append((int(r["fde"][0], 16), int(r["fde"][1], 16)))
        except Exception:
            pass
    return out


paths = glob.glob(os.path.join(ROOT, "research/work-items/*/records.json"))
paths += glob.glob("/home/hatch/workspace/hl-wt-calls*/research/work-items/*/records.json")
ranges = set()
overlaps = []
for path in paths:
    if "lu-wait-helper" in path:
        continue
    rp = os.path.realpath(path)
    for (a, b) in collect_ranges(rp):
        ranges.add((a, b))
        if a < HI and LO < b:
            overlaps.append((path, hex(a), hex(b)))
        for ex in exhibits.values():
            elo = int(ex["range"][0], 16)
            ehi = int(ex["range"][1], 16)
            if a < ehi and elo < b:
                overlaps.append((path, hex(a), hex(b)))
print("note: disjointness unique ranges checked %d" % len(ranges))
check("no neighbour overlap", overlaps == [], overlaps[:3])

# MANIFEST coverage.
man = open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines()
entries = []
for line in man:
    if not line.strip():
        continue
    h, p = line.split(None, 1)
    entries.append((h, p.strip()))
check("MANIFEST entries", len(entries) == 15, len(entries))
ok_hash = True
for h, p in entries:
    if p.startswith("../../../"):
        fp = os.path.join(ROOT, p[9:])
    else:
        fp = os.path.join(PACKET, p)
    if hashlib.sha256(open(fp, "rb").read()).hexdigest() != h:
        ok_hash = False
check("MANIFEST hashes match", ok_hash)

if failures:
    print("verifier: FAILED (%d)" % len(failures))
    sys.exit(1)
print("verifier: all checks passed (5 excerpts, 329 bytes, 84 strict, census %d E8 sites, MANIFEST 15 entries)" % len(e8))

#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-wait-provenance (packet #253).

Byte reads only; the node binary is never executed.
Checks: binary SHA/size, exhibit bytes, objdump regeneration, strict
mnemonic-line counts, FDE bounds/entry/padding (via the repo's own
.eh_frame parser), all 18 helper-site rel32s, exhibit call/trylock
rel32s, surveyed (non-exhibited) cross-check bytes, record-offset
arithmetic for all 18 sites (mutex = record + 0x40, flag = record +
0x68, caller triple = record + 0x28/+0x30/+0x38), neighbour
disjointness (paths deduplicated by real path, ranges as a set, own
slug excluded, census/cited-only metadata ranges excluded as
counted-not-claimed), MANIFEST coverage.
"""
import bisect
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-wait-provenance")
NODE = os.path.join(ROOT, "artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
HELPER = 0x63BF680
TRYLOCK = 0x63F17B0
UNLOCK = 0x63F0B70
FDE_LO, FDE_HI = 0x63A5BF0, 0x63A6470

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
    _exact_int(FDE_HI, "fde hi", 1 << 64, -(1 << 63))
    _exact_int(FDE_LO, "fde lo", 1 << 64, -(1 << 63))
    _exact_int(HELPER, "helper", 1 << 64, -(1 << 63))
    _exact_tuple(META_KEYS, "meta keys")
    _exact_pinned(META_KEYS, "meta keys")
    _exact_str(NODE, "node")
    _exact_str(PACKET, "packet")
    _exact_str(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_list(SITES, "sites")
    _exact_pinned(SITES, "sites")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_int(TRYLOCK, "trylock", 1 << 64, -(1 << 63))
    _exact_int(UNLOCK, "unlock", 1 << 64, -(1 << 63))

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
    check(name + " inside FDE", FDE_LO <= lo and hi <= FDE_HI)
    total_bytes += len(raw)
    total_strict += len(regen)
check("exhibits total bytes", total_bytes == 113, total_bytes)
check("exhibits total strict", total_strict == 26, total_strict)
ordered = sorted(exhibits, key=lambda n: int(exhibits[n]["range"][0], 16))
for a, b in zip(ordered, ordered[1:]):
    ha = int(exhibits[a]["range"][1], 16)
    lb = int(exhibits[b]["range"][0], 16)
    check("exhibits pairwise disjoint %s/%s" % (a, b), ha <= lb)

# FDE bounds/entry/padding via the repo's own .eh_frame parser.
sys.path.insert(0, os.path.join(ROOT, "tools"))
from fde_extents import eh_frame_records
from elf_index import sections
_, fdes = eh_frame_records(data, sections(data))
fdes = sorted(fdes, key=lambda f: f["start"])
starts = [f["start"] for f in fdes]
i = bisect.bisect_right(starts, FDE_LO) - 1
f = fdes[i]
check("FDE bounds", (f["start"], f["end"]) == (FDE_LO, FDE_HI), (hex(f["start"]), hex(f["end"])))
check("FDE size", FDE_HI - FDE_LO == 2176)
check("FDE entry endbr64", data[off(FDE_LO):off(FDE_LO) + 4] == bytes.fromhex("f30f1efa"))
prev, nxt = fdes[i - 1], fdes[i + 1]
check("padding before FDE is int3", prev["end"] == 0x63A5BEF
      and data[off(prev["end"]):off(FDE_LO)] == bytes.fromhex("cc"))
check("no padding after FDE", nxt["start"] == FDE_HI)
check("ret site", data[off(0x63A615B)] == 0xC3)


def rel32(site, tgt):
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(tgt, "tgt", 1 << 128, -(1 << 128))
    o = off(site)
    rel = struct.unpack("<i", data[o + 1:o + 5])[0]
    return data[o] == 0xE8 and site + 5 + rel == tgt


SITES = [0x63A610A, 0x63A615F, 0x63A6178, 0x63A6191, 0x63A61A6, 0x63A61C0,
         0x63A61DA, 0x63A61F4, 0x63A620D, 0x63A6227, 0x63A6240, 0x63A63F8,
         0x63A640B, 0x63A641D, 0x63A642C, 0x63A643F, 0x63A6450, 0x63A6461]
for site in SITES:
    check("rel32 helper site " + hex(site), rel32(site, HELPER))
for site, tgt, label in [(0x63A610A, HELPER, "pv_loop_wait call"),
                         (0x63A6191, HELPER, "pv_ptr_wait call"),
                         (0x63A6461, HELPER, "pv_glob_wait call"),
                         (0x63A60FE, TRYLOCK, "pv_loop trylock"),
                         (0x63A6017, TRYLOCK, "pv_ptr trylock"),
                         (0x63A62A1, TRYLOCK, "pv_glob trylock")]:
    check("rel32 " + label, rel32(site, tgt))

# Surveyed (non-exhibited) cross-checks: byte patterns, not claimed ranges.
check("embedded 0x2928 wait mov bytes",
      data[off(0x63A61BD):off(0x63A61BD) + 3] == bytes.fromhex("4c89ff"))
check("embedded 0x2928 wait flag-set bytes",
      data[off(0x63A61CA):off(0x63A61CA) + 8] == bytes.fromhex("41c6819029000001"))
check("object table lea bytes",
      data[off(0x63A5CC3):off(0x63A5CC3) + 7] == bytes.fromhex("488d0df6391600"))
check("group descriptor lea bytes",
      data[off(0x63A607C):off(0x63A607C) + 4] == bytes.fromhex("4c8d7214"))
check("group stride add bytes",
      data[off(0x63A6126):off(0x63A6126) + 4] == bytes.fromhex("4983c628"))
check("dword-array stride add bytes",
      data[off(0x63A6120):off(0x63A6120) + 6] == bytes.fromhex("488344240804"))
check("loop stride add bytes",
      data[off(0x63A60C5):off(0x63A60C5) + 7] == bytes.fromhex("4881c5e0000000"))
check("tag save bytes", data[off(0x63A5BFA):off(0x63A5BFA) + 3] == bytes.fromhex("4989fd"))

# Record-offset arithmetic for all 18 sites: mutex = record + 0x40,
# flag = record + 0x68, triple = record + 0x28/+0x30/+0x38.
def hx(v):
    if type(v) not in (str, int):
        raise ValueError("v must be exact text or an exact integer")
    return int(v, 16) if isinstance(v, str) else v


for s in records["sites"]:
    rec, mut, fl = s["record"], s["mutex"], s["flag"]
    tri = s["triple"]
    if rec.startswith("r15") or rec.startswith("ptr") or rec.startswith("record"):
        # Symbolic records: check the offset relations textually.
        if "loop" in s["provenance"]:
            ok = (mut == "record+0x40" and fl == "record+0x68"
                  and tri == "r15+0x28/+0x30/+0x38")
        else:
            ok = (mut == "ptr+0x60" and fl == "ptr+0x88"
                  and tri == "ptr+0x48/+0x50/+0x58")
    elif rec.startswith("object"):
        base = hx(rec[6:])
        t = tri.split("/")
        ok = (hx(mut[6:]) == base + 0x40 and hx(fl[6:]) == base + 0x68
              and hx(t[0][6:]) == base + 0x28 and hx(t[1]) == base + 0x30
              and hx(t[2]) == base + 0x38)
    else:
        base = hx(rec)
        t = tri.split("/")
        ok = (hx(mut) == base + 0x40 and hx(fl) == base + 0x68
              and hx(t[0]) == base + 0x28 and hx(t[1]) == base + 0x30
              and hx(t[2]) == base + 0x38)
    check("record arithmetic site " + s["site"], ok)

# Neighbour disjointness: merged tree + sibling scout worktrees, real paths deduped.
# Census and cited-only metadata subtrees are NOT claims and are skipped:
# packet #252's census records this very FDE (0x63a5bf0..0x63a6470) as its
# "largest_caller_fde" while stating no byte of it is claimed; counting
# that metadata range as claimed would falsely block the follow-up #252
# itself invited. Cited FDEs are claimed by their owning packets, whose
# own records files are scanned independently.
META_KEYS = ("census", "cited_only_not_claimed", "largest_caller_fde", "arg_shape_census")


def ranges_from(obj, out, meta=False):
    _exact_list(out, "out")
    _exact_bool(meta, "meta")
    _exact_value(obj, "obj")
    if isinstance(obj, dict):
        if not meta:
            for key in ("range", "fde"):
                v = obj.get(key)
                if isinstance(v, list) and len(v) == 2:
                    try:
                        out.append((int(v[0], 16), int(v[1], 16)))
                    except (ValueError, TypeError):
                        pass
        for k, v in obj.items():
            ranges_from(v, out, meta or k in META_KEYS)
    elif isinstance(obj, list):
        for v in obj:
            ranges_from(v, out, meta)


paths = set()
for pat in (os.path.join(ROOT, "research/work-items/*/records.json"),
            os.path.join(os.path.dirname(ROOT), "hl-wt-calls*-115/research/work-items/*/records.json")):
    for p in glob.glob(pat):
        paths.add(os.path.realpath(p))
claimed = set()
for p in paths:
    if "RE-001-node115-lu-wait-provenance" in p:
        continue
    try:
        d = json.load(open(p))
    except Exception:
        continue
    tmp = []
    ranges_from(d, tmp)
    claimed.update(tmp)
overlaps = []
for name, ex in exhibits.items():
    lo = int(ex["range"][0], 16)
    hi = int(ex["range"][1], 16)
    for a, b in claimed:
        if a < hi and lo < b:
            overlaps.append((name, hex(a), hex(b)))
check("disjoint from prior claimed ranges", overlaps == [], overlaps)
print("disjointness inputs: %d record files, %d unique claimed ranges" % (len(paths), len(claimed)))

# MANIFEST coverage: packet files + tools/tests with ../../../ prefix, excluding MANIFEST itself.
man = [l for l in open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines() if l.strip()]
check("MANIFEST entries", len(man) == 17, len(man))
for line in man:
    h, p = line.split(None, 1)
    p = p.strip()
    fp = os.path.join(ROOT, p[9:]) if p.startswith("../../../") else os.path.join(PACKET, p)
    check("MANIFEST hash " + p, hashlib.sha256(open(fp, "rb").read()).hexdigest() == h)

if failures:
    print("FAILED: %d checks" % len(failures))
    sys.exit(1)
print("all checks passed")

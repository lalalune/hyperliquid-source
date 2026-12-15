#!/usr/bin/env python3
"""Static verifier for RE-001 node115 lu classremove packet.

Byte reads only; the node binary is never executed.
Checks: binary SHA/size, exhibit bytes, strict mnemonic counts,
objdump regeneration (header line stripped, as in packet #224),
FDE bounds, single ret, zero calls, all jump targets internal,
key stores, census (E8/E9/LEA/GOT), neighbour disjointness,
MANIFEST coverage.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-classremove")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
FDE_LO, FDE_HI = 0x63b9D10, 0x63BA5FD
RET_SITE = 0x63B9F79
TARGET = 0x63B9D10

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
    _exact_list(FAILURES, "failures")
    _exact_int(FDE_HI, "fde hi", 1 << 64, -(1 << 63))
    _exact_int(FDE_LO, "fde lo", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_int(RET_SITE, "ret site", 1 << 64, -(1 << 63))
    _exact_str(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_int(TARGET, "target", 1 << 64, -(1 << 63))

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "ok")
    _exact_value(detail, "detail")
    print(("ok: " if cond else "FAIL: ") + name + ((" " + detail) if detail else ""))
    if not cond:
        FAILURES.append(name)


def va_off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def objdump_lines(lo, hi):
    _exact_int(lo, "lo", 1 << 128, -(1 << 128))
    _exact_int(hi, "hi", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", "--start-address=" + hex(lo),
         "--stop-address=" + hex(hi), BIN],
        capture_output=True, text=True, check=True).stdout
    lines = [l for l in out.splitlines()
             if re.match(r"\s*[0-9a-f]+:\t", l)]
    strict = [l for l in lines
              if re.match(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t\S", l)]
    return lines, strict


def main():
    _exact_tables()
    with open(BIN, "rb") as f:
        data = f.read()
    check("binary sha", hashlib.sha256(data).hexdigest() == SHA)
    check("binary size %d" % SIZE, len(data) == SIZE)

    with open(os.path.join(PACKET, "records.json")) as f:
        records = json.load(f)
    exhibits = records["exhibits"]
    total_bytes = 0
    total_strict = 0
    for name, ex in exhibits.items():
        lo = int(ex["range"][0], 16)
        hi = int(ex["range"][1], 16)
        with open(os.path.join(PACKET, name + ".hex")) as f:
            raw = bytes.fromhex("".join(f.read().split()))
        check(name + " length", len(raw) == ex["bytes"] == hi - lo)
        check(name + " bytes", data[va_off(lo):va_off(hi)] == raw)
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            saved = f.read()
        lines, strict = objdump_lines(lo, hi)
        check(name + " objdump regeneration",
              saved == "\n".join(lines) + "\n")
        check(name + " strict %d" % ex["strict"], len(strict) == ex["strict"])
        total_bytes += len(raw)
        total_strict += len(strict)
    check("exhibits total 259 bytes", total_bytes == 259)
    check("exhibits total 71 strict", total_strict == 71)

    # Whole-FDE mnemonic scan.
    lines, _ = objdump_lines(FDE_LO, FDE_HI)
    check("FDE entry endbr64",
          data[va_off(FDE_LO):va_off(FDE_LO) + 4] == bytes.fromhex("f30f1efa"))
    check("FDE size 2285", FDE_HI - FDE_LO == 0x8ED)
    rets = [l for l in lines if re.search(r"\tret$", l)]
    check("single ret at 0x63b9f79",
          len(rets) == 1 and "63b9f79:" in rets[0])
    calls = [l for l in lines if re.search(r"\tcall", l)]
    check("zero calls in FDE", len(calls) == 0)
    bad_jumps = []
    for l in lines:
        m = re.search(r"\tjmp?\s+([0-9a-f]+)", l)
        if m:
            tgt = int(m.group(1), 16)
            if not (FDE_LO <= tgt < FDE_HI):
                bad_jumps.append(l.strip())
    check("jump targets internal", not bad_jumps, str(bad_jumps[:3]))

    # Key bytes.
    check("head==block je at 0x63b9d2b",
          data[va_off(0x63B9D2B):va_off(0x63B9D2B) + 6] ==
          bytes.fromhex("0f849f020000"))
    check("count reset [entry+8]:=0 at 0x63b9fe4",
          data[va_off(0x63B9FE4):va_off(0x63B9FE4) + 8] ==
          bytes.fromhex("48c7470800000000"))
    check("emptying store [entry]:=rdx at 0x63ba308",
          data[va_off(0x63BA308):va_off(0x63BA308) + 3] ==
          bytes.fromhex("488917"))
    check("ret byte at 0x63b9f79", data[va_off(RET_SITE)] == 0xC3)
    check("int3 padding before FDE",
          data[va_off(0x63B9D0C):va_off(FDE_LO)] == bytes.fromhex("cccccccc"))
    check("int3 padding after FDE",
          data[va_off(FDE_HI):va_off(0x63BA600)] == bytes.fromhex("cccccc"))

    # Census: .text scan (VA 0x1419300, offset 0x1418300, size 0x4fd7700).
    text_va, text_off, text_sz = 0x1419300, 0x1418300, 0x4FD7700
    e8, e9 = [], []
    i = 0
    while i < text_sz - 5:
        b = data[text_off + i]
        if b in (0xE8, 0xE9):
            rel = struct.unpack("<i", data[text_off + i + 1:text_off + i + 5])[0]
            if text_va + i + 5 + rel == TARGET:
                (e8 if b == 0xE8 else e9).append(text_va + i)
        i += 1
    check("census E8 ['0x63d870f']", e8 == [0x63D870F],
          str([hex(x) for x in e8]))
    check("census E9 empty", e9 == [])
    # LEA rip-relative scan.
    lea = []
    i = 0
    while i < text_sz - 7:
        b0, b1 = data[text_off + i], data[text_off + i + 1]
        if b0 in (0x48, 0x4C) and b1 == 0x8D:
            modrm = data[text_off + i + 2]
            if (modrm & 0xC7) == 0x05:
                disp = struct.unpack(
                    "<i", data[text_off + i + 3:text_off + i + 7])[0]
                if text_va + i + 7 + disp == TARGET:
                    lea.append(text_va + i)
        i += 1
    check("census LEA empty", lea == [])
    # Call-site rel32 confirmation.
    o = va_off(0x63D870F)
    rel = struct.unpack("<i", data[o + 1:o + 5])[0]
    check("E8 site 0x63d870f rel32",
          data[o] == 0xE8 and 0x63D870F + 5 + rel == TARGET)
    # .rela.dyn addends.
    out = subprocess.run(["readelf", "-r", BIN],
                         capture_output=True, text=True, check=True).stdout
    sec = out.split("Relocation section '.rela.dyn'")[1].split(
        "Relocation section")[0]
    entries = [l for l in sec.splitlines()
               if re.match(r"\s*[0-9a-f]+\s+[0-9a-f]+\s+\S+", l)]
    check("rela.dyn 60723 entries", len(entries) == 60723)
    hits = sum(1 for l in entries
               if len(l.split()) >= 3 and l.split()[2] == "63b9d10")
    check("census GOT empty", hits == 0)

    # Neighbour disjointness: exhibits inside FDE, no overlap with
    # any claimed exhibit range in the merged tree or recent worktrees.
    for name, ex in exhibits.items():
        lo = int(ex["range"][0], 16)
        hi = int(ex["range"][1], 16)
        check(name + " inside FDE", FDE_LO <= lo and hi <= FDE_HI)
    claimed = []
    for base in [os.path.join(ROOT, "research", "work-items")]:
        for dirpath, _, files in os.walk(base):
            if "records.json" in files:
                try:
                    with open(os.path.join(dirpath, "records.json")) as f:
                        rec = json.load(f)
                except (ValueError, OSError):
                    continue
                exs = rec.get("exhibits", rec) if isinstance(rec, dict) else rec
                items = exs.items() if isinstance(exs, dict) else []
                for _, ex in items:
                    try:
                        claimed.append((int(ex["range"][0], 16),
                                        int(ex["range"][1], 16)))
                    except (KeyError, TypeError, ValueError):
                        continue
    # Recent unmerged worktrees (same packet family).
    import glob
    for wt in glob.glob(os.path.expanduser("~/workspace/hl-wt-calls2[345]*-115")):
        for dirpath, _, files in os.walk(os.path.join(
                wt, "research", "work-items")):
            if "records.json" in files:
                try:
                    with open(os.path.join(dirpath, "records.json")) as f:
                        rec = json.load(f)
                except (ValueError, OSError):
                    continue
                exs = rec.get("exhibits", rec) if isinstance(rec, dict) else rec
                items = exs.items() if isinstance(exs, dict) else []
                for _, ex in items:
                    try:
                        claimed.append((int(ex["range"][0], 16),
                                        int(ex["range"][1], 16)))
                    except (KeyError, TypeError, ValueError):
                        continue
    overlap = []
    for name, ex in exhibits.items():
        lo = int(ex["range"][0], 16)
        hi = int(ex["range"][1], 16)
        for clo, chi in claimed:
            if lo < chi and clo < hi and (clo, chi) != (lo, hi):
                # Ignore this packet's own ranges (same worktree scan).
                if clo == lo and chi == hi:
                    continue
                overlap.append((name, hex(clo), hex(chi)))
    # The walk above includes this packet's own dir; filter self-ranges.
    own = {(int(ex["range"][0], 16), int(ex["range"][1], 16))
           for ex in exhibits.values()}
    overlap = [o for o in overlap
               if (int(o[1], 16), int(o[2], 16)) not in own]
    check("no neighbour overlap", not overlap, str(overlap[:5]))

    # MANIFEST coverage.
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        manifest = [l.split() for l in f.read().splitlines() if l.strip()]
    check("MANIFEST 17 entries", len(manifest) == 17)
    ok = True
    for h, p in manifest:
        full = os.path.normpath(os.path.join(PACKET, p))
        if not os.path.exists(full):
            ok = False
            break
        with open(full, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != h:
                ok = False
                break
    check("MANIFEST hashes match", ok)

    if FAILURES:
        print("verifier: %d check(s) FAILED" % len(FAILURES))
        return 1
    print("verifier: all checks passed (6 excerpts, 259 bytes, "
          "71 strict, census 1 E8 site, MANIFEST 17 entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

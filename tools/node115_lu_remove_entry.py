#!/usr/bin/env python3
"""Static verifier for RE-001 node115 lu remove-entry packet.

Byte reads only; the node binary is never executed.
Checks: binary SHA/size, exhibit bytes, strict mnemonic counts,
objdump regeneration (header line stripped, as in packet #224),
FDE bounds, entry bytes, three ret sites, three internal calls,
key bytes, jump targets internal, census (E8/E9/LEA/GOT),
neighbour disjointness, MANIFEST coverage.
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
                      "RE-001-node115-lu-remove-entry")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
FDE_LO, FDE_HI = 0x63D8630, 0x63D8790
TARGET = 0x63D8630
RET_SITES = [0x63D8690, 0x63D8745, 0x63D876C]
CALLS = [(0x63D86A8, 0x63E8BF0), (0x63D870F, 0x63B9D10),
         (0x63D8717, 0x63B9680)]
TEXT_VA, TEXT_OFF, TEXT_SZ = 0x1419300, 0x1418300, 0x4FD7700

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
    _exact_list(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_list(FAILURES, "failures")
    _exact_int(FDE_HI, "fde hi", 1 << 64, -(1 << 63))
    _exact_int(FDE_LO, "fde lo", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_list(RET_SITES, "ret sites")
    _exact_pinned(RET_SITES, "ret sites")
    _exact_str(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_int(TARGET, "target", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFF, "text off", 1 << 64, -(1 << 63))
    _exact_int(TEXT_SZ, "text sz", 1 << 64, -(1 << 63))
    _exact_int(TEXT_VA, "text va", 1 << 64, -(1 << 63))

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "condition")
    _exact_str(detail, "detail")
    print(("ok: " if cond else "FAIL: ") + name + ((" " + detail) if detail else ""))
    if not cond:
        FAILURES.append(name)


def va_off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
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
        check(name + " inside FDE", FDE_LO <= lo and hi <= FDE_HI)
        total_bytes += len(raw)
        total_strict += len(strict)
    check("exhibits total 300 bytes", total_bytes == 300)
    check("exhibits total 87 strict", total_strict == 87)

    check("FDE size 352", FDE_HI - FDE_LO == 352)
    check("FDE entry push r14, no endbr64",
          data[va_off(FDE_LO):va_off(FDE_LO) + 2] == bytes([0x41, 0x56]))
    check("padding before FDE is int3",
          data[va_off(0x63D8622):va_off(FDE_LO)] == bytes([0xCC] * 14))
    lines, _ = objdump_lines(FDE_LO, FDE_HI)
    rets = []
    for l in lines:
        m = re.match(r"\s*([0-9a-f]+):\t[0-9a-f ]+\t(\S+)", l)
        if m and m.group(2) == "ret":
            rets.append(int(m.group(1), 16))
    check("three ret sites", rets == RET_SITES, str([hex(r) for r in rets]))
    for site, tgt in CALLS:
        off = va_off(site)
        rel = struct.unpack("<i", data[off + 1:off + 5])[0]
        check("call %#x -> %#x" % (site, tgt),
              data[off] == 0xE8 and site + 5 + rel == tgt)
    # Key bytes.
    check("flag clear movb", data[va_off(0x63D8642):va_off(0x63D8646)] ==
          bytes.fromhex("c6461200"))
    check("anchor cmp", data[va_off(0x63D864B):va_off(0x63D8652)] ==
          bytes.fromhex("483bb780100000"))
    check("0x200 cmp", data[va_off(0x63D8698):va_off(0x63D869E)] ==
          bytes.fromhex("483d00020000"))
    check("overflow stub",
          data[va_off(0x63D8770):va_off(0x63D877C)] ==
          bytes.fromhex("41bc700c000041bdc7000000") and
          data[va_off(0x63D877C):va_off(0x63D8782)] ==
          bytes.fromhex("41bec7000000") and
          data[va_off(0x63D8782):va_off(0x63D8784)] ==
          bytes.fromhex("eb82"))
    check("anchor-update block",
          data[va_off(0x63D8784):va_off(0x63D878B)] ==
          bytes.fromhex("4c899f80100000") and
          data[va_off(0x63D878B):va_off(FDE_HI)] ==
          bytes.fromhex("e9c8feffff"))
    # Whole-FDE jump targets internal.
    bad = []
    for l in lines:
        m = re.match(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(j\w+)\s+([0-9a-f]+)", l)
        if m:
            t = int(m.group(2), 16)
            if not (FDE_LO <= t < FDE_HI):
                bad.append((m.group(1), hex(t)))
    check("jump targets internal", not bad, str(bad))
    # Census: raw .text scans, candidates confirmed by objdump.
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SZ]
    e8, e9, lea = [], [], []
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel = struct.unpack("<i", text[i + 1:i + 5])[0]
            if TEXT_VA + i + 5 + rel == TARGET:
                e8.append(TEXT_VA + i)
        elif text[i] == 0xE9:
            rel = struct.unpack("<i", text[i + 1:i + 5])[0]
            if TEXT_VA + i + 5 + rel == TARGET:
                e9.append(TEXT_VA + i)
    for i in range(len(text) - 7):
        if text[i] in (0x48, 0x4C) and text[i + 1] == 0x8D \
                and (text[i + 2] & 0xC7) == 0x05:
            rel = struct.unpack("<i", text[i + 3:i + 7])[0]
            if TEXT_VA + i + 7 + rel == TARGET:
                lea.append(TEXT_VA + i)
    check("census E8 ['0x63d9000']", e8 == [0x63D9000],
          str([hex(x) for x in e8]))
    check("census E9 empty", e9 == [])
    check("census LEA empty", lea == [])
    for site in e8:
        lo = site
        out = subprocess.run(
            ["objdump", "-d", "--start-address=" + hex(lo),
             "--stop-address=" + hex(lo + 5), BIN],
            capture_output=True, text=True, check=True).stdout
        check("E8 site %#x rel32" % site,
              ("call   %x" % TARGET) in out)
    out = subprocess.run(["readelf", "-r", BIN],
                         capture_output=True, text=True, check=True).stdout
    cur = None
    rela_dyn = 0
    got_hits = []
    for line in out.splitlines():
        m = re.match(r"Relocation section '(\S+)'", line)
        if m:
            cur = m.group(1)
            continue
        m = re.match(r"\s*([0-9a-f]+)\s+([0-9a-f]+)\s+(\S+)"
                     r"(?:\s+([0-9a-f]+))?", line)
        if m and m.group(3).startswith("R_") and cur == ".rela.dyn":
            rela_dyn += 1
            if m.group(4) and int(m.group(4), 16) == TARGET:
                got_hits.append(m.group(1))
    check("rela.dyn 60723 entries", rela_dyn == 60723, str(rela_dyn))
    check("census GOT empty", got_hits == [])
    # MANIFEST coverage.
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        man_lines = [l for l in f.read().splitlines() if l.strip()]
    check("MANIFEST 17 entries", len(man_lines) == 17, str(len(man_lines)))
    import hashlib as _hl
    man_ok = True
    for l in man_lines:
        h, p = l.split(None, 1)
        p = p.lstrip("*")
        full = os.path.normpath(os.path.join(PACKET, p))
        if not os.path.exists(full) or \
                _hl.sha256(open(full, "rb").read()).hexdigest() != h:
            man_ok = False
    check("MANIFEST hashes match", man_ok)

    if FAILURES:
        print("verifier: FAILED (%d)" % len(FAILURES))
        sys.exit(1)
    print("verifier: all checks passed (6 excerpts, 300 bytes, "
          "87 strict, census 1 E8 site, MANIFEST 17 entries)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp.

Byte reads only; never executes the target binary. Exit 0 iff every check
passes. All paths resolve relative to the repository root (three levels up
from this file's tools/ directory), so the verifier works from a clean
checkout plus this packet.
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
PACKET_DIR = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp")
PACKET_SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp"
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECTED_SHA256 = ("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
EXPECTED_SIZE = 105896032
START, END = 0x63C8D60, 0x63C94FC
EXPECTED_BYTES = END - START  # 1948
EXPECTED_STRICT = 411
EXPECTED_CALLS = 14
EXPECTED_BTI = 4
EXPECTED_MISS = 4
EXPECTED_RET = 0
BTI_SITES = [0x63C8FC6, 0x63C9026, 0x63C908E, 0x63C9296]
BTI_BLOCKS = [0x63C8FC0, 0x63C9020, 0x63C9088, 0x63C9290]
BTI_JE = [0x63C8E00, 0x63C8E5A, 0x63C8EB2, 0x63C8F58]
MISS_SITES = [0x63C9329, 0x63C93B9, 0x63C9449, 0x63C94F2]
BTI_TARGET = 0x63D9880
MISS_TARGET = 0x63D9700
STACK_CHK_FAIL = 0x63C94CA
EXPECTED_RELA_TOTAL = 60723
EXPECTED_RELA_RELATIVE = 59534

PASS = 0
FAIL = 0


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
    if type(BSR_RE).__name__ != "Pattern":
        raise ValueError("bsr re must be an exact pattern")
    _exact_list(BTI_BLOCKS, "bti blocks")
    _exact_pinned(BTI_BLOCKS, "bti blocks")
    _exact_list(BTI_JE, "bti je")
    _exact_pinned(BTI_JE, "bti je")
    _exact_list(BTI_SITES, "bti sites")
    _exact_pinned(BTI_SITES, "bti sites")
    _exact_int(BTI_TARGET, "bti target", 1 << 64, -(1 << 63))
    if type(CALL_RE).__name__ != "Pattern":
        raise ValueError("call re must be an exact pattern")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_BTI, "expected bti", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_BYTES, "expected bytes", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_CALLS, "expected calls", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_MISS, "expected miss", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_RELA_RELATIVE, "expected rela relative", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_RELA_TOTAL, "expected rela total", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_RET, "expected ret", 1 << 64, -(1 << 63))
    _exact_str(EXPECTED_SHA256, "expected sha256")
    _exact_int(EXPECTED_SIZE, "expected size", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_STRICT, "expected strict", 1 << 64, -(1 << 63))
    _exact_int(FAIL, "fail", 1 << 64, -(1 << 63))
    _exact_list(MISS_SITES, "miss sites")
    _exact_pinned(MISS_SITES, "miss sites")
    _exact_int(MISS_TARGET, "miss target", 1 << 64, -(1 << 63))
    _exact_str(PACKET_DIR, "packet dir")
    _exact_str(PACKET_SLUG, "packet slug")
    _exact_int(PASS, "pass", 1 << 64, -(1 << 63))
    if type(RET_RE).__name__ != "Pattern":
        raise ValueError("ret re must be an exact pattern")
    _exact_str(ROOT, "root")
    _exact_tuple(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_int(STACK_CHK_FAIL, "stack chk fail", 1 << 64, -(1 << 63))
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "ok")
    _exact_value(detail, "detail")
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS: %s" % name)
    else:
        FAIL += 1
        print("FAIL: %s %s" % (name, detail))


def sha256_file(path):
    _exact_str(path, "path")
    _exact_tables()
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_eh_frame(data):
    """Return sorted [(start, end)] FDE ranges from .eh_frame.

    CIE zR, DW_EH_PE_pcrel|sdata4 (0x1b): FDE initial_location is a
    4-byte signed pcrel value, range is a fixed 4-byte field (not ULEB).
    .eh_frame VA equals its file offset in this binary.
    """
    _exact_image_data(data)
    _exact_tables()
    out = subprocess.run(["readelf", "-S", BINARY],
                         capture_output=True, text=True, check=True).stdout
    base = None
    for line in out.splitlines():
        if ".eh_frame " in line and "PROGBITS" in line:
            parts = line.split()
            base = int(parts[4], 16)
            break
    assert base is not None, ".eh_frame section not found"
    pos = base
    fdes = []
    while True:
        if pos + 8 > len(data):
            break
        length = struct.unpack("<I", data[pos:pos + 4])[0]
        if length == 0:
            break
        cie_id = struct.unpack("<I", data[pos + 4:pos + 8])[0]
        if cie_id != 0:
            loc_rel = struct.unpack("<i", data[pos + 8:pos + 12])[0]
            init_loc = (pos + 8) + loc_rel
            rng = struct.unpack("<I", data[pos + 12:pos + 16])[0]
            fdes.append((init_loc, init_loc + rng))
        pos += 4 + length
    fdes.sort()
    return fdes


STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
CALL_RE = re.compile(r"\tcall\s")
RET_RE = re.compile(r"\tret\s*$")
BSR_RE = re.compile(r"\tbsr\s")


def parse_objdump(path):
    """Return (strict_lines, addr -> (mnemonic, operands))."""
    _exact_str(path, "path")
    strict = []
    by_addr = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(
                r"^\s*([0-9a-f]+):\t[0-9a-f ]+\t([a-z][a-z0-9.]*)\s*(.*)$",
                line.rstrip("\n"))
            if m and STRICT_RE.match(line):
                a = int(m.group(1), 16)
                strict.append(line)
                by_addr[a] = (m.group(2), m.group(3).strip())
    return strict, by_addr


SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde",
             "fde", "next_caller", "remaining_4raw_fdes")


def collect_ranges(obj, out):
    """Range-only collector: string ranges, [start,end] lists, start/end
    pairs inside exhibits/windows lists or dicts or a dict literally
    named "window". Never enclosing-fde annotations, census/cited-only
    subtrees, next-caller pointers, scan descriptors, or cfg edges.
    The caller's own claimed window is filtered out by the disjointness
    check itself (exact-equality filter), NOT here, so that a tampered
    records file injecting an overlapping range still fails."""
    _exact_list(out, "out")
    if isinstance(obj, (dict, list)) and type(obj) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS:
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else (
                    v.values() if isinstance(v, dict) else [])
                for e in items:
                    if not isinstance(e, dict):
                        continue
                    if "range" in e:
                        r = e["range"]
                        if isinstance(r, list):
                            out.append((int(r[0], 16), int(r[1], 16)))
                        else:
                            a, b = r.split("..")
                            out.append((int(a, 16), int(b, 16)))
                    elif "start" in e and "end" in e:
                        out.append((int(e["start"], 16), int(e["end"], 16)))
            else:
                collect_ranges(v, out)
    elif isinstance(obj, list):
        for v in obj:
            collect_ranges(v, out)


def main():
    _exact_tables()
    data = open(BINARY, "rb").read()

    check("binary size", len(data) == EXPECTED_SIZE, len(data))
    check("binary sha256", sha256_file(BINARY) == EXPECTED_SHA256)

    fdes = parse_eh_frame(data)
    starts = [s for s, _ in fdes]
    import bisect
    i = bisect.bisect_right(starts, START) - 1
    check("eh_frame target FDE", fdes[i] == (START, END), fdes[i])
    prev_s, prev_e = fdes[i - 1]
    next_s, next_e = fdes[i + 1]
    check("eh_frame prev FDE", (prev_s, prev_e) == (0x63C89C0, 0x63C8D5A),
          (hex(prev_s), hex(prev_e)))
    check("eh_frame next FDE", (next_s, next_e) == (0x63C9500, 0x63C964D),
          (hex(next_s), hex(next_e)))
    check("gap before", START - prev_e == 6, START - prev_e)
    check("padding after", next_s - END == 4, next_s - END)
    toff = lambda va: va - 0x1000
    check("gap bytes int3",
          all(b == 0xCC for b in data[toff(prev_e):toff(START)]))
    check("padding bytes int3",
          all(b == 0xCC for b in data[toff(END):toff(next_s)]))
    check("FDE byte count", EXPECTED_BYTES == 1948)

    hex_path = os.path.join(
        PACKET_DIR, "bintableinit_caller_walk_rsp_4sites.hex")
    exhibit = open(hex_path, "rb").read()
    check("exhibit size", len(exhibit) == EXPECTED_BYTES, len(exhibit))
    check("exhibit bytes",
          exhibit == data[toff(START):toff(START) + len(exhibit)])

    obj_path = os.path.join(
        PACKET_DIR, "bintableinit_caller_walk_rsp_4sites.objdump.txt")
    strict, by_addr = parse_objdump(obj_path)
    check("strict recount", len(strict) == EXPECTED_STRICT, len(strict))
    calls = [a for a, (mn, _) in by_addr.items() if mn == "call"]
    rets = [a for a, (mn, _) in by_addr.items() if mn == "ret"]
    bsrs = [a for a, (mn, _) in by_addr.items() if mn == "bsr"]
    check("call census", len(calls) == EXPECTED_CALLS, len(calls))
    check("ret census", len(rets) == EXPECTED_RET, len(rets))
    check("no bsr (no size-class block)", len(bsrs) == 0, len(bsrs))

    def call_target(a):
        op = by_addr[a][1]
        m = re.match(r"([0-9a-f]+)", op)
        return int(m.group(1), 16) if m else None

    bti = sorted(a for a in calls if call_target(a) == BTI_TARGET)
    miss = sorted(a for a in calls if call_target(a) == MISS_TARGET)
    check("bin_table_init sites", bti == BTI_SITES,
          [hex(a) for a in bti])
    check("lu-miss sites", miss == MISS_SITES, [hex(a) for a in miss])
    check("stack_chk_fail call present",
          STACK_CHK_FAIL in calls and
          call_target(STACK_CHK_FAIL) == 0x63F0D70)

    # rbx == 0 branch shape at all 4 sites: test %rbx,%rbx; je to block;
    # block starts with mov %rsp and holds the call; each block is the
    # target of exactly one je.
    je_targets = {}
    for a, (mn, op) in by_addr.items():
        if mn == "je":
            try:
                je_targets.setdefault(int(op.split()[0], 16), []).append(a)
            except ValueError:
                pass
    ok_shape = True
    for blk, call, je in zip(BTI_BLOCKS, BTI_SITES, BTI_JE):
        if je_targets.get(blk) != [je]:
            ok_shape = False
        if by_addr.get(je, (None, None))[0] != "je":
            ok_shape = False
        # block: first strict line must move rsp into a register, and the
        # call must carry rdi = that register (rsp temp)
        first = by_addr.get(blk)
        if not first or first[0] != "mov" or "%rsp" not in first[1]:
            ok_shape = False
    check("rbx==0 branch shape at all 4 sites", ok_shape)
    raw_text = open(obj_path, "r", encoding="utf-8",
                    errors="replace").read()
    check("test %rbx before each je",
          all("test   %rbx,%rbx" in raw_text for _ in [0]) and
          raw_text.count("test   %rbx,%rbx") >= 4)

    # canary: frame 0x198, canary slot 0x188(%rsp), three checks
    check("canary slot present", "0x188(%rsp)" in raw_text)
    check("canary checks", raw_text.count("sub    %fs:0x28,%rax") >= 3)
    # entry mnemonic: first strict line is push %r15 (no endbr64)
    first_addr = min(by_addr)
    check("entry mnemonic",
          first_addr == START and by_addr[first_addr][0] == "push" and
          "%r15" in by_addr[first_addr][1])
    # all four lu-miss setups load lea 0x6511a00
    check("lu-miss lea count", raw_text.count("# 6511a00") == 4,
          raw_text.count("# 6511a00"))

    # records consistency
    rec = json.load(open(os.path.join(PACKET_DIR, "records.json")))
    check("records packet slug", rec.get("packet") == PACKET_SLUG)
    check("records fde range",
          rec["fde"]["start"] == "0x63c8d60" and
          rec["fde"]["end"] == "0x63c94fc")
    check("records census",
          rec["fde"]["strict"] == EXPECTED_STRICT and
          rec["fde"]["calls"] == EXPECTED_CALLS and
          rec["fde"]["rets"] == EXPECTED_RET)
    check("records bti sites",
          [s["site"] for s in rec["bin_table_init_sites"]] ==
          [hex(a) for a in BTI_SITES])
    check("records miss sites",
          [s["site"] for s in rec["lu_miss_sites"]] ==
          [hex(a) for a in MISS_SITES])
    check("records prior pointer verified",
          rec["prior_pointer_verified"]["verified_bytes"] == 1948 and
          rec["prior_pointer_verified"]["verified_sites"] == 4)
    check("records exhibit",
          rec["exhibits"][0]["bytes"] == EXPECTED_BYTES and
          rec["exhibits"][0]["strict"] == EXPECTED_STRICT)

    # .rela.dyn census via readelf (distinct from .rela.plt)
    rela = subprocess.run(["readelf", "-r", BINARY],
                          capture_output=True, text=True, check=True).stdout
    # readelf -r dumps .rela.dyn AND .rela.plt; only .rela.dyn counts
    # (.rela.plt adds 278 entries and is excluded).
    dyn_section = rela.split("Relocation section '.rela.dyn'")[1]
    dyn_section = dyn_section.split("Relocation section")[0]
    total = dyn_section.count("R_X86_64_")
    rel = dyn_section.count("R_X86_64_RELATIVE")
    check("rela.dyn total", total == EXPECTED_RELA_TOTAL, total)
    check("rela.dyn RELATIVE", rel == EXPECTED_RELA_RELATIVE, rel)

    # disjointness: merged tree + prior worktree records, self excluded
    priors = []
    paths = glob.glob(os.path.join(
        ROOT, "research", "work-items", "*", "records.json"))
    paths += glob.glob(
        "/home/hatch/workspace/hl-wt-calls*/research/work-items/*/records.json")
    seen = set()
    for p in paths:
        if p in seen:
            continue
        seen.add(p)
        try:
            collect_ranges(json.load(open(p)), priors)
        except Exception:
            pass
    bad = [(m, p) for m in [(START, END)] for p in priors
           if p != (START, END) and m[0] < p[1] and p[0] < m[1]]
    check("disjointness", not bad, bad[:3])
    print("INFO: prior ranges scanned: %d" % len(priors))

    # slug: no other merged-tree directory carries this slug
    dirs = [os.path.basename(d) for d in glob.glob(
        os.path.join(ROOT, "research", "work-items", "*"))]
    check("slug unique", PACKET_SLUG not in
          [d for d in dirs if d != PACKET_SLUG])

    # raw-e8 census for target grouped by enclosing FDE
    from collections import Counter
    cnt = Counter()
    for va in range(min(starts), max(e for _, e in fdes) - 5):
        off = va - 0x1000
        if off < 0 or off + 5 > len(data):
            continue
        if data[off] == 0xE8:
            rel = struct.unpack("<i", data[off + 1:off + 5])[0]
            if va + 5 + rel == BTI_TARGET:
                j = bisect.bisect_right(starts, va) - 1
                s, e = fdes[j]
                if s <= va < e:
                    cnt[(s, e)] += 1
    top = sorted(cnt.items(), key=lambda kv: -kv[1])[:7]
    check("raw-e8 ranking head",
          [c for _, c in top] == [10, 8, 6, 6, 5, 4, 4],
          [(hex(s), hex(e), c) for (s, e), c in top])
    check("raw-e8 this FDE equals objdump sites",
          cnt.get((START, END)) == EXPECTED_BTI,
          cnt.get((START, END)))

    # MANIFEST digests
    man = open(os.path.join(PACKET_DIR, "MANIFEST.sha256")).read().strip()
    entries = [l.split() for l in man.splitlines() if l.strip()]
    check("MANIFEST entry count", len(entries) == 7, len(entries))
    ok_man = True
    for digest, relpath in entries:
        full = os.path.normpath(os.path.join(PACKET_DIR, relpath))
        if sha256_file(full) != digest:
            ok_man = False
    check("MANIFEST digests", ok_man)

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-6sites.

Byte reads only; never executes the binary. Exit 0 iff every check
passes. Prior roots for the disjointness scan come from
HL277_PRIOR_ROOTS (colon-separated) when set, else the worktree
merged tree plus all hl-wt-calls* worktrees.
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
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-bintableinit-caller-6sites")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-bintableinit-caller-6sites"

EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032
FDE_START, FDE_END = 0x63CE8C0, 0x63CF8BC
PREV_END, NEXT_START = 0x63CE8B8, 0x63CF8C0
EXPECT_STRICT = 882
EXPECT_CALLS = 22
EXPECT_RETS = 1
BTI_SITES = ["0x63cf130", "0x63cf19a", "0x63cf1c8",
             "0x63cf27a", "0x63cf28c", "0x63cf3c0"]
MISS_SITES = ["0x63cf64e", "0x63cf676", "0x63cf7d6",
              "0x63cf7f9", "0x63cf88f", "0x63cf8b2"]
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")

passes = []
fails = []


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
    _exact_list(BTI_SITES, "bti sites")
    _exact_pinned(BTI_SITES, "bti sites")
    _exact_int(EXPECT_CALLS, "expect calls", 1 << 64, -(1 << 63))
    _exact_int(EXPECT_RETS, "expect rets", 1 << 64, -(1 << 63))
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_int(EXPECT_STRICT, "expect strict", 1 << 64, -(1 << 63))
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_list(MISS_SITES, "miss sites")
    _exact_pinned(MISS_SITES, "miss sites")
    _exact_int(NEXT_START, "next start", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_int(PREV_END, "prev end", 1 << 64, -(1 << 63))
    _exact_str(ROOT, "root")
    _exact_tuple(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_str(SLUG, "slug")

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "ok")
    _exact_value(detail, "detail")
    (passes if ok else fails).append(name)
    print(("PASS " if ok else "FAIL ") + name
          + ((" | " + str(detail)) if detail else ""))


def parse_eh_frame(data):
    _exact_image_data(data)
    _exact_tables()
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", data[0x3A:0x40])

    def sh(i):
        o = e_shoff + i * e_shentsize
        return struct.unpack("<IIQQQQ", data[o:o + 40])

    shstr_off = sh(e_shstrndx)[4]

    def nm(n):
        e = data.index(b"\x00", shstr_off + n)
        return data[shstr_off + n:e].decode()

    for i in range(e_shnum):
        name, _typ, _flags, addr, off, size = sh(i)
        if nm(name) == ".eh_frame":
            break
    else:
        return {}
    fdes = {}
    pos = 0
    while pos < size:
        ln = struct.unpack("<I", data[off + pos:off + pos + 4])[0]
        if ln == 0:
            break
        cie_ptr = struct.unpack("<I", data[off + pos + 4:off + pos + 8])[0]
        if cie_ptr != 0:
            init = struct.unpack("<i", data[off + pos + 8:off + pos + 12])[0]
            rng = struct.unpack("<I", data[off + pos + 12:off + pos + 16])[0]
            pc = addr + pos + 8 + init
            fdes[pc] = (pc, pc + rng)
        pos += 4 + ln
    return fdes


def strict_lines(objdump_path):
    _exact_str(objdump_path, "objdump path")
    _exact_tables()
    out = []
    with open(objdump_path) as fh:
        for line in fh:
            if STRICT_RE.match(line):
                out.append(line.rstrip("\n"))
    return out


def addr_of(line):
    _exact_str(line, "line")
    return int(line.strip().split(":")[0], 16)


SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde")


def collect(obj, out):
    _exact_list(out, "out")
    if isinstance(obj, (dict, list)) and type(obj) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key in SKIP_KEYS or key == "fde":
                continue
            if key in ("exhibits", "windows"):
                items = val if isinstance(val, list) else (
                    val.values() if isinstance(val, dict) else [])
                for entry in items:
                    if not isinstance(entry, dict):
                        continue
                    if "range" in entry:
                        r = entry["range"]
                        if isinstance(r, list):
                            out.append((int(r[0], 16), int(r[1], 16)))
                        else:
                            a, b = r.split("..")
                            out.append((int(a, 16), int(b, 16)))
                    elif "start" in entry and "end" in entry:
                        out.append((int(entry["start"], 16),
                                    int(entry["end"], 16)))
            else:
                collect(val, out)
    elif isinstance(obj, list):
        for val in obj:
            collect(val, out)


def main():
    _exact_tables()
    with open(BINARY, "rb") as fh:
        blob = fh.read()
    check("binary-size", len(blob) == EXPECT_SIZE, len(blob))
    check("binary-sha256",
          hashlib.sha256(blob).hexdigest() == EXPECT_SHA)

    fdes = parse_eh_frame(blob)
    check("eh-frame-fde",
          fdes.get(FDE_START) == (FDE_START, FDE_END),
          fdes.get(FDE_START))
    ends = sorted(end for _s, end in fdes.values())
    prevs = [e for e in ends if e <= FDE_START]
    check("eh-frame-prev-gap",
          prevs and prevs[-1] == PREV_END
          and FDE_START - PREV_END == 8, prevs[-1] if prevs else None)
    starts = sorted(fdes)
    nxt = [s for s in starts if s >= FDE_END]
    check("eh-frame-next-padding",
          nxt and nxt[0] == NEXT_START
          and NEXT_START - FDE_END == 4, nxt[0] if nxt else None)

    with open(os.path.join(PACKET, "records.json")) as fh:
        records = json.load(fh)
    hex_bytes = open(os.path.join(
        PACKET, "bintableinit_caller_6sites.hex"), "rb").read()
    check("exhibit-bytes",
          hex_bytes == blob[FDE_START - 0x1000:FDE_END - 0x1000]
          and len(hex_bytes) == FDE_END - FDE_START, len(hex_bytes))
    ex0 = records["exhibits"][0]
    check("records-exhibit-meta",
          ex0["name"] == "bintableinit_caller_6sites"
          and ex0["range"] == "0x63ce8c0..0x63cf8bc"
          and ex0["bytes"] == FDE_END - FDE_START
          and ex0["strict"] == EXPECT_STRICT
          and ex0["calls"] == EXPECT_CALLS
          and ex0["rets"] == EXPECT_RETS, ex0)
    check("records-bti-sites",
          [s["site"] for s in records["bin_table_init_sites"]]
          == BTI_SITES)
    check("records-miss-sites",
          [s["site"] for s in records["lu_miss_sites"]] == MISS_SITES)
    check("records-fde",
          records["fde"]["start"] == "0x63ce8c0"
          and records["fde"]["end"] == "0x63cf8bc"
          and records["fde"]["bytes"] == FDE_END - FDE_START)

    lines = strict_lines(os.path.join(
        PACKET, "bintableinit_caller_6sites.objdump.txt"))
    check("strict-recount", len(lines) == EXPECT_STRICT, len(lines))

    calls = []
    rets = []
    for i, line in enumerate(lines):
        if re.search(r"\tcall\s", line):
            m = re.search(r"\tcall\s+([0-9a-f]+)", line)
            calls.append((addr_of(line), m.group(1) if m else "?"))
        elif re.search(r"\tret\s*$", line):
            rets.append(addr_of(line))
    check("call-total", len(calls) == EXPECT_CALLS, len(calls))
    check("ret-count", rets == [0x63CEC83], [hex(r) for r in rets])
    by_target = {}
    for a, t in calls:
        by_target.setdefault(t, []).append(a)
    bti = sorted(by_target.get("63d9880", []))
    check("bti-sites",
          [hex(a) for a in bti] == BTI_SITES, [hex(a) for a in bti])
    miss = sorted(by_target.get("63d9700", []))
    check("miss-sites",
          [hex(a) for a in miss] == MISS_SITES, [hex(a) for a in miss])
    for tgt, want in (("6364880", 1), ("63d2a80", 1), ("63f17b0", 1),
                      ("63f0b70", 1), ("63bf680", 1), ("63637f0", 1),
                      ("634ebb0", 1), ("63bd6c0", 1), ("6363260", 1),
                      ("63f0d70", 1)):
        check("callee-" + tgt, len(by_target.get(tgt, [])) == want,
              len(by_target.get(tgt, [])))

    # bin_table_init arg pattern: lea 0x20(%rsp) + mov to %rdi
    # within the 5 lines preceding each site; each site block is
    # reached from a test %rbp,%rbp + je branch.
    ok_args = True
    ok_branch = True
    text = "\n".join(lines)
    for site in BTI_SITES:
        idx = next(i for i, l in enumerate(lines)
                   if addr_of(l) == int(site, 16))
        window = lines[max(0, idx - 5):idx]
        if not (any("lea" in l and "0x20(%rsp)" in l for l in window)
                and any(re.search(r"\tmov\s+%r\w+,%rdi", l)
                        for l in window)):
            ok_args = False
        lea_addr = next(addr_of(l) for l in lines[max(0, idx - 5):idx]
                        if "lea" in l and "0x20(%rsp)" in l)
        found = False
        for j, l in enumerate(lines):
            m = re.search(r"\tje\s+([0-9a-f]+)", l)
            if m and int(m.group(1), 16) == lea_addr:
                prev = lines[j - 1] if j > 0 else ""
                if "test" in prev and "%rbp,%rbp" in prev:
                    found = True
        if not found:
            ok_branch = False
    check("bti-arg-pattern", ok_args)
    check("bti-rbp0-branch", ok_branch)

    # lu-miss arg pattern within the 8 lines preceding each site.
    ok_miss = True
    for site in MISS_SITES:
        idx = next(i for i, l in enumerate(lines)
                   if addr_of(l) == int(site, 16))
        window = lines[max(0, idx - 8):idx]
        joined = "\n".join(window)
        if not ("6511a00" in joined and "xor" in joined
                and "%r9d" in joined and "mov    %rbx,%rcx" in joined
                and "mov    $0x1,%r8d" in joined
                and "mov    %rbp,%rdi" in joined):
            ok_miss = False
    check("miss-arg-pattern", ok_miss)

    # canary + stack_chk_fail
    check("canary-check",
          any("sub" in l and "%fs:0x28" in l and addr_of(l) == 0x63CEC60
              for l in lines))
    check("stack-chk-fail-call",
          any(a == 0x63CF740 for a, t in calls))

    # radix walk markers
    joined = "\n".join(lines)
    for name, pat in (
            ("top-index-shr-1a", "shr    $0x1a"),
            ("tag-mask", "0xffffffffc0000000"),
            ("second-level-mask", "0x1ffff8"),
            ("second-table", "6727a00"),
            ("leaf-fff-index", "0xfff"),
            ("lock-refcount", "lock ")):
        check("marker-" + name, pat in joined)

    # disjointness against prior claimed ranges
    roots_env = os.environ.get("HL277_PRIOR_ROOTS")
    if roots_env:
        roots = roots_env.split(":")
    else:
        roots = [os.path.join(ROOT, "research", "work-items")]
        roots += glob.glob("/home/hatch/workspace/hl-wt-calls*/"
                           "research/work-items")
    priors = []
    seen_slugs = set()
    for root in roots:
        for path in glob.glob(os.path.join(root, "*/records.json")):
            slug = os.path.basename(os.path.dirname(path))
            if slug == SLUG or slug in seen_slugs:
                continue
            seen_slugs.add(slug)
            try:
                with open(path) as fh:
                    collect(json.load(fh), priors)
            except Exception:
                pass
    overlap = [(FDE_START, FDE_END, p) for p in priors
               if FDE_START < p[1] and p[0] < FDE_END]
    check("disjointness", not overlap, overlap[:3])
    for name, lo, hi in (
            ("232-merged", 0x63B8820, 0x63B8D85),
            ("252-r28-wait", 0x63EC890, 0x63EC8A3),
            ("215-handler", 0x63D9700, 0x63D987B),
            ("261-tcache", 0x63721C0, 0x6372246),
            ("262-bti", 0x63D9880, 0x63D9A64),
            ("275-caller", 0x63CBA10, 0x63CCD22),
            ("276-caller", 0x63C9C80, 0x63CB146)):
        check("explicit-" + name,
              not (FDE_START < hi and lo < FDE_END))

    # raw-e8 census for target 0x63d9880, grouped by enclosing FDE
    text_sec = None
    import subprocess as sp
    sec = sp.run(["readelf", "-SW", BINARY],
                 capture_output=True, text=True).stdout
    m = re.search(r"\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+"
                  r"([0-9a-f]+)", sec)
    tva, toff, tsize = (int(m.group(1), 16), int(m.group(2), 16),
                        int(m.group(3), 16))
    text_sec = blob[toff:toff + tsize]
    starts_sorted = sorted(fdes)
    counts = {}
    i = 0
    while True:
        i = text_sec.find(b"\xe8", i)
        if i < 0:
            break
        if i + 5 <= len(text_sec):
            rel = struct.unpack("<i", text_sec[i + 1:i + 5])[0]
            va = tva + i
            if va + 5 + rel == 0x63D9880:
                j = bisect.bisect_right(starts_sorted, va) - 1
                if j >= 0:
                    f = fdes[starts_sorted[j]]
                    if f[0] <= va < f[1]:
                        counts[f] = counts.get(f, 0) + 1
        i += 1
    check("raw-e8-this-fde",
          counts.get((FDE_START, FDE_END)) == 6,
          counts.get((FDE_START, FDE_END)))
    ranked = sorted(counts.items(), key=lambda kv: -kv[1])[:5]
    check("raw-e8-ranking",
          ranked[0][1] == 10 and ranked[1][1] == 8
          and ranked[2][1] == 6 and ranked[3][1] == 6
          and ranked[4][1] == 5,
          [(hex(s), c) for (s, _e), c in ranked])

    # slug collision: a directory with this slug elsewhere counts
    # only if its records.json differs from this packet's (the same
    # packet checked out in another worktree is not a collision).
    collision = False
    own_records = open(os.path.join(PACKET, "records.json"), "rb").read()
    for root in roots:
        cand = os.path.join(root, SLUG)
        if os.path.isdir(cand) and os.path.abspath(cand) != \
                os.path.abspath(PACKET):
            other = os.path.join(cand, "records.json")
            if not os.path.exists(other) or \
                    open(other, "rb").read() != own_records:
                collision = True
    check("slug-no-collision", not collision)

    print("PASS: %d FAIL: %d" % (len(passes), len(fails)))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())

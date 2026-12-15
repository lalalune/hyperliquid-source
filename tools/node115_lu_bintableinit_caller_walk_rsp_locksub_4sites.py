#!/usr/bin/env python3
"""Static verifier for packet #285 (packet dir RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub).

Byte reads only; never executes the target binary. Usage:
  python3 tools/node115_lu_bintableinit_caller_walk_rsp_locksub_4sites.py [--root <repo-root>]

Exit 0 when every check passes, non-zero otherwise. Each check prints
PASS or FAIL; a summary line prints the totals.
"""

import hashlib
import json
import os
import re
import struct
import sys
from collections import Counter

SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub"
WINDOW_START = 0x63D3080
WINDOW_END = 0x63D379C
WINDOW_BYTES = 1820
STRICT_EXPECTED = 379
CALLS_EXPECTED = 9
BTI_EXPECTED = 4
MISS_EXPECTED = 4
RET_EXPECTED = 0
BSR_EXPECTED = 0
BIN_TARGET = 0x63D9880
MISS_TARGET = 0x63D9700
BIN_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_SIZE = 105896032
RELA_DYN_TOTAL = 60723
RELA_DYN_RELATIVE = 59534
RELA_PLT_TOTAL = 278

BTI_SITES = [
    {"site": 0x63D31D6, "block": 0x63D31D0, "je": 0x63D30B9, "arg_reg": "r12"},
    {"site": 0x63D3236, "block": 0x63D3230, "je": 0x63D3113, "arg_reg": "r15"},
    {"site": 0x63D329E, "block": 0x63D3298, "je": 0x63D316B, "arg_reg": "r14"},
    {"site": 0x63D3526, "block": 0x63D3520, "je": 0x63D3314, "arg_reg": "r15"},
]
MISS_SITES = [0x63D35C1, 0x63D3659, 0x63D36E9, 0x63D3792]
RANKING = [
    (0x63CBA10, 0x63CCD22, 10),
    (0x63C9C80, 0x63CB146, 8),
    (0x63CE8C0, 0x63CF8BC, 6),
    (0x63D4BBE, 0x63D5428, 6),
    (0x63BD8C0, 0x63BE4CE, 5),
    (0x63CB150, 0x63CBA04, 4),
    (0x63C8D60, 0x63C94FC, 4),
    (0x636BD90, 0x636C49C, 4),
    (0x6350210, 0x6352F5E, 4),
    (0x6365660, 0x63673D9, 4),
    (0x63D3080, 0x63D379C, 4),
]
REMAINING_4RAW = [
    (0x63D5940, 0x63D605C),
    (0x63EC900, 0x63ED06D),
]

PASS = 0
FAIL = 0


# The missing private-worktree corpus is replaced by the pinned public snapshot.
import os as _prior_os
import sys as _prior_sys
_prior_sys.path.insert(0, _prior_os.path.dirname(__file__))
import node115_prior_corpus as prior_corpus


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
    _exact_str(BIN_SHA256, "bin sha256")
    _exact_int(BIN_SIZE, "bin size", 1 << 64, -(1 << 63))
    _exact_int(BIN_TARGET, "bin target", 1 << 64, -(1 << 63))
    _exact_int(BSR_EXPECTED, "bsr expected", 1 << 64, -(1 << 63))
    _exact_int(BTI_EXPECTED, "bti expected", 1 << 64, -(1 << 63))
    _exact_list(BTI_SITES, "bti sites")
    _exact_pinned(BTI_SITES, "bti sites")
    _exact_int(CALLS_EXPECTED, "calls expected", 1 << 64, -(1 << 63))
    _exact_int(FAIL, "fail", 1 << 64, -(1 << 63))
    _exact_int(MISS_EXPECTED, "miss expected", 1 << 64, -(1 << 63))
    _exact_list(MISS_SITES, "miss sites")
    _exact_pinned(MISS_SITES, "miss sites")
    _exact_int(MISS_TARGET, "miss target", 1 << 64, -(1 << 63))
    _exact_int(PASS, "pass", 1 << 64, -(1 << 63))
    _exact_list(RANKING, "ranking")
    _exact_pinned(RANKING, "ranking")
    _exact_int(RELA_DYN_RELATIVE, "rela dyn relative", 1 << 64, -(1 << 63))
    _exact_int(RELA_DYN_TOTAL, "rela dyn total", 1 << 64, -(1 << 63))
    _exact_int(RELA_PLT_TOTAL, "rela plt total", 1 << 64, -(1 << 63))
    _exact_list(REMAINING_4RAW, "remaining 4raw")
    _exact_pinned(REMAINING_4RAW, "remaining 4raw")
    _exact_int(RET_EXPECTED, "ret expected", 1 << 64, -(1 << 63))
    _exact_str(SLUG, "slug")
    _exact_int(STRICT_EXPECTED, "strict expected", 1 << 64, -(1 << 63))
    _exact_int(WINDOW_BYTES, "window bytes", 1 << 64, -(1 << 63))
    _exact_int(WINDOW_END, "window end", 1 << 64, -(1 << 63))
    _exact_int(WINDOW_START, "window start", 1 << 64, -(1 << 63))

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "ok")
    _exact_value(detail, "detail")
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS %s" % name)
    else:
        FAIL += 1
        print("FAIL %s %s" % (name, detail))


def parse_addr(line):
    _exact_str(line, "line")
    m = re.match(r"\s*([0-9a-f]+):", line)
    return int(m.group(1), 16) if m else None


def parse_elf_sections(data):
    _exact_image_data(data)
    _exact_tables()
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, _typ, _flags, addr, offset, size = struct.unpack_from("<IIQQQQ", data, off)
        secs.append((name, addr, offset, size))
    strtab_off = secs[e_shstrndx][2]
    named = {}
    for name_off, addr, offset, size in secs:
        end = data.index(b"\x00", strtab_off + name_off)
        named[data[strtab_off + name_off:end].decode()] = (addr, offset, size)
    return named


def parse_eh_fdes(data, eh):
    """Parse .eh_frame FDEs. Encoding is PC-relative sdata4 (CIE zPLR),
    fixed 4-byte range fields (not ULEB) -- verified against readelf."""
    _exact_image_data(data)
    _exact_tuple(eh, "eh section", 3)
    for _field in eh:
        _exact_int(_field, "eh section field", 1 << 128, -(1 << 128))
    eh_addr, eh_off, eh_size = eh
    ehdata = data[eh_off:eh_off + eh_size]
    fdes = []
    pos = 0
    while pos + 8 <= len(ehdata):
        length, cid = struct.unpack_from("<II", ehdata, pos)
        if length == 0:
            break
        if cid != 0:
            init, rng = struct.unpack_from("<iI", ehdata, pos + 8)
            field_va = eh_addr + (pos + 8)
            start = field_va + init
            fdes.append((start, start + rng))
        pos += 4 + length
    fdes.sort()
    return fdes


def collect_ranges(obj, out, skip_keys):
    _exact_list(out, "out")
    _exact_set(skip_keys, "skip keys")
    for _key in skip_keys:
        _exact_str(_key, "skip key")
    if isinstance(obj, (dict, list, str)) and type(obj) not in (dict, list, str):
        raise ValueError("record must be an exact dict, list or text")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in skip_keys:
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else list(v.values()) if isinstance(v, dict) else []
                for e in items:
                    if isinstance(e, dict):
                        if "range" in e:
                            r = e["range"]
                            if isinstance(r, list):
                                out.append(prior_corpus.parse_range(r))
                            else:
                                out.append(prior_corpus.parse_range(r))
                        elif "start" in e and "end" in e:
                            out.append(prior_corpus.parse_range([e["start"], e["end"]]))
            elif k == "window" and isinstance(v, dict):
                if "range" in v:
                    r = v["range"]
                    if isinstance(r, list):
                        out.append(prior_corpus.parse_range(r))
                    else:
                        out.append(prior_corpus.parse_range(r))
                elif "start" in v and "end" in v:
                    out.append(prior_corpus.parse_range([v["start"], v["end"]]))
            else:
                collect_ranges(v, out, skip_keys)
    elif isinstance(obj, list):
        for item in obj:
            collect_ranges(item, out, skip_keys)


def main(argv):
    _exact_argv(argv)
    _exact_tables()
    root = None
    if "--root" in argv:
        root = argv[argv.index("--root") + 1]
    if root is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    packet_dir = os.path.join(root, "research", "work-items", SLUG)
    bin_path = os.path.join(root, "artifacts", "node", "115", "hl-node")

    # 1. binary size + SHA-256
    with open(bin_path, "rb") as f:
        data = f.read()
    check("binary-size", len(data) == BIN_SIZE, "got %d" % len(data))
    check("binary-sha256", hashlib.sha256(data).hexdigest() == BIN_SHA256)

    # 2. .eh_frame bounds for the window
    secs = parse_elf_sections(data)
    fdes = parse_eh_fdes(data, secs[".eh_frame"])
    starts = [s for s, _ in fdes]
    import bisect
    j = bisect.bisect_right(starts, WINDOW_START) - 1
    check("eh-frame-window", j >= 0 and fdes[j] == (WINDOW_START, WINDOW_END),
          "got %s" % (fdes[j] if j >= 0 else None,))
    prev_end = fdes[j - 1][1] if j > 0 else None
    next_start = fdes[j + 1][0] if j + 1 < len(fdes) else None
    check("gap-before-15", prev_end == 0x63D3071, "prev end %s" % prev_end)
    check("next-fde", next_start == 0x63D37A0, "next start %s" % next_start)
    text_addr, text_off, _text_size = secs[".text"]
    gap = data[0x63D3071 - 0x1000:WINDOW_START - 0x1000]
    pad = data[WINDOW_END - 0x1000:0x63D37A0 - 0x1000]
    check("gap-15xcc", gap == b"\xcc" * 15, gap.hex())
    check("padding-4xcc", pad == b"\xcc" * 4, pad.hex())

    # 3. exhibit bytes
    hex_path = os.path.join(packet_dir, "bintableinit_caller_walk_rsp_locksub_4sites.hex")
    with open(hex_path, "rb") as f:
        exhibit = f.read()
    check("exhibit-length", len(exhibit) == WINDOW_BYTES, "got %d" % len(exhibit))
    check("exhibit-bytes", exhibit == data[WINDOW_START - 0x1000:WINDOW_END - 0x1000])

    # 4. objdump census
    obj_path = os.path.join(packet_dir, "bintableinit_caller_walk_rsp_locksub_4sites.objdump.txt")
    with open(obj_path, "r") as f:
        obj_lines = f.read().splitlines()
    strict_pat = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
    strict = [l for l in obj_lines if strict_pat.match(l)]
    check("strict-count", len(strict) == STRICT_EXPECTED, "got %d" % len(strict))
    calls = []
    for l in obj_lines:
        m = re.search(r"\tcall\s+([0-9a-f]+)", l)
        if m:
            calls.append((parse_addr(l), int(m.group(1), 16)))
    check("call-total", len(calls) == CALLS_EXPECTED, "got %d" % len(calls))
    bti = [a for a, t in calls if t == BIN_TARGET]
    miss = [a for a, t in calls if t == MISS_TARGET]
    check("bti-sites", bti == [s["site"] for s in BTI_SITES], [hex(x) for x in bti])
    check("miss-sites", miss == MISS_SITES, [hex(x) for x in miss])
    rets = [l for l in obj_lines if re.search(r"\tret\s*$", l)]
    check("ret-count", len(rets) == RET_EXPECTED, "got %d" % len(rets))
    bsr = [l for l in obj_lines if re.search(r"\tbsr\s", l)]
    check("bsr-count", len(bsr) == BSR_EXPECTED, "got %d" % len(bsr))

    # 5. site branch shapes: exactly one je per block; block is
    # mov %rsp,%rX ; mov %rX,%rdi ; call bin_table_init
    indexed = [(parse_addr(l), l) for l in obj_lines if parse_addr(l) is not None]
    for s in BTI_SITES:
        jes = [(a, l) for a, l in indexed
               if re.search(r"\tje\s+%x(?=\s)" % s["block"], l)]
        check("site-%x-one-je" % s["site"], len(jes) == 1, "%d jes" % len(jes))
        if jes:
            check("site-%x-je-source" % s["site"], jes[0][0] == s["je"],
                  "got %s" % hex(jes[0][0]))
        blk_lines = []
        for i, (a, l) in enumerate(indexed):
            if a == s["block"]:
                blk_lines = [ll for _, ll in indexed[i:i + 4]]
                break
        rsp_ok = any("mov    %%rsp,%%%s" % s["arg_reg"] in ll for ll in blk_lines)
        rdi_ok = any("mov    %%%s,%%rdi" % s["arg_reg"] in ll for ll in blk_lines)
        call_ok = any(re.search(r"\tcall\s+%x(?=\s)" % BIN_TARGET, ll) for ll in blk_lines)
        check("site-%x-plain-rsp-call" % s["site"], rsp_ok and rdi_ok and call_ok)

    # 6. canary + stack_chk_fail (3 checks, fs:0x28, canary 0x188(%rsp))
    check("canary-store", any("mov    %fs:0x28,%rax" in l and "0x188(%rsp)" in
          obj_lines[i + 2] for i, l in enumerate(obj_lines[:-2])
          if "mov    %fs:0x28,%rax" in l))
    check("stack-chk-fail-call", any(re.search(r"\tcall\s+63f0d70", l) for l in obj_lines))
    check("canary-checks-3", sum(1 for l in obj_lines if "sub    %fs:0x28,%rax" in l) == 3)

    # 7. lock sub present exactly once (walk B refcount decrement)
    locksubs = [l for l in obj_lines if "lock sub" in l]
    check("lock-sub-present-once", len(locksubs) == 1, "%d" % len(locksubs))
    if locksubs:
        check("lock-sub-address", parse_addr(locksubs[0]) == 0x63D315C,
              locksubs[0].strip())

    # 8. .rela.dyn / .rela.plt census (pure section parse; no readelf dependency)
    dyn_addr, dyn_off, dyn_size = secs[".rela.dyn"]
    plt_addr, plt_off, plt_size = secs[".rela.plt"]
    total = dyn_size // 24
    rel = 0
    for i in range(total):
        _off, info, _add = struct.unpack_from("<QQq", data, dyn_off + i * 24)
        if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
            rel += 1
    check("rela-dyn-total", total == RELA_DYN_TOTAL, "got %d" % total)
    check("rela-dyn-relative", rel == RELA_DYN_RELATIVE, "got %d" % rel)
    check("rela-plt-total", plt_size // 24 == RELA_PLT_TOTAL, "got %d" % (plt_size // 24))

    # 9. records consistency
    with open(os.path.join(packet_dir, "records.json"), "r") as f:
        rec = json.load(f)
    check("records-slug", rec.get("slug") == SLUG)
    check("records-window", rec["window"]["start"] == "0x63d3080" and
          rec["window"]["end"] == "0x63d379c")
    check("records-census", rec["window"]["bytes"] == WINDOW_BYTES and
          rec["window"]["strict"] == STRICT_EXPECTED and
          rec["window"]["calls"] == CALLS_EXPECTED and
          rec["window"]["bin_table_init_sites"] == BTI_EXPECTED and
          rec["window"]["lu_miss_sites"] == MISS_EXPECTED and
          rec["window"]["ret"] == RET_EXPECTED and
          rec["window"]["bsr"] == BSR_EXPECTED)
    check("records-sites", [s["site"] for s in rec["bin_table_init_sites"]] ==
          ["0x63d31d6", "0x63d3236", "0x63d329e", "0x63d3526"])
    check("records-miss-sites", [s["site"] for s in rec["lu_miss_sites"]] ==
          ["0x63d35c1", "0x63d3659", "0x63d36e9", "0x63d3792"])
    check("records-prior-pointer", rec["prior_pointer_verified"]["verified_bytes"] == 1820 and
          rec["prior_pointer_verified"]["verified_sites"] == 4)

    # 10. disjointness over merged tree + prior worktrees (self excluded by exact equality)
    skip = {"census", "cited", "survey", "callers", "largest_caller_fde",
            "next_caller", "prior_pointer_verified", "raw_e8_ranking",
            "other_remaining_4raw_fdes", "scan", "fde"}
    priors = []
    for rfile in prior_corpus.paths(root):
        with open(rfile, "r") as source:
            collect_ranges(json.load(source), priors, skip)
    overlap = [(m, p) for p in priors
               for m in [(WINDOW_START, WINDOW_END)]
               if m[0] < p[1] and p[0] < m[1] and p != (WINDOW_START, WINDOW_END)]
    check("disjointness", not overlap, "overlaps: %s" % overlap[:3])
    check("priors-scanned", prior_corpus.is_verified(root), "got %d" % len(priors))

    # 11. slug collision: exactly one dir of this name in the merged tree
    merged_dirs = [d for d in os.listdir(os.path.join(root, "research", "work-items"))
                   if d == SLUG]
    check("slug-unique", len(merged_dirs) == 1)

    # 12. raw-e8 census grouped by enclosing FDE (C-level find loop)
    tdata = data[text_off:text_off + secs[".text"][2]]
    tva = text_addr
    by_fde = Counter()
    idx = tdata.find(b"\xe8")
    while idx != -1 and idx + 5 <= len(tdata):
        rel = struct.unpack_from("<i", tdata, idx + 1)[0]
        va = tva + idx
        if va + 5 + rel == BIN_TARGET:
            j2 = bisect.bisect_right(starts, va) - 1
            if j2 >= 0 and fdes[j2][0] <= va < fdes[j2][1]:
                by_fde[fdes[j2]] += 1
        idx = tdata.find(b"\xe8", idx + 1)
    rank_ok = all(by_fde.get((s, e), 0) == c for s, e, c in RANKING)
    check("raw-e8-ranking", rank_ok,
          {"%x..%x" % (s, e): by_fde.get((s, e), 0) for s, e, _ in RANKING})
    four = sorted([f for f, c in by_fde.items() if c == 4])
    claimed_four = sorted([(s, e) for s, e, _ in RANKING if _ == 4])
    check("raw-e8-remaining", [f for f in four if f not in claimed_four] == REMAINING_4RAW,
          ["%x..%x" % f for f in four if f not in claimed_four])

    # 13. MANIFEST digests
    man_path = os.path.join(packet_dir, "MANIFEST.sha256")
    man_ok = True
    with open(man_path, "r") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            digest, path = line.split(None, 1)
            path = path.lstrip("* ")
            full = os.path.normpath(os.path.join(packet_dir, path))
            with open(full, "rb") as fh:
                actual = hashlib.sha256(fh.read()).hexdigest()
            if actual != digest:
                man_ok = False
                print("  MANIFEST mismatch: %s" % path)
    check("manifest-digests", man_ok)

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

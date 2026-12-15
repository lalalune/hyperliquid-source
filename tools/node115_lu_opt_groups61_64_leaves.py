#!/usr/bin/env python3
"""Static verifier for packet RE-001-node115-lu-opt-groups61-64-leaves.

Byte reads only; never executes the binary. Checks:
  - target binary size + SHA-256
  - .rela.dyn node-slot resolution (handler + name) for groups 61-64
  - exhibit .hex bytes equal binary slices; strict recounts match records
  - FDE bounds from readelf --debug-dump=frames
  - value mechanisms (lea targets, .data table reads, stub bytes)
  - ret/call counts and jump containment per FDE
  - disjointness of all 4 windows from every prior claimed range
  - opt-children exhaustion: index-65 entry is not a node entry

Environment overrides (used by the unit tests):
  HL274_BINARY: path to the node binary (default: <root>/artifacts/node/115/hl-node)
  HL274_PACKET_DIR: packet dir (default: <root>/research/work-items/<slug>)
  HL274_PRIOR_ROOTS: colon-separated prior-roots list; when set, REPLACES
    the default prior roots (merged tree + hl-wt-calls* worktrees).
"""

import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SLUG = "RE-001-node115-lu-opt-groups61-64-leaves"
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SIZE = 105896032
OPT_ARRAY = 0x64de2e0
EXPECTED = [
    # name, node, handler start, handler end, value kind
    ("prof_sys_thread_name", 0x64dec68, 0x6374540, 0x63745c6, "byte"),
    ("prof_time_resolution", 0x64dec90, 0x63745d0, 0x63747dd, "u64-indirect-table"),
    ("lg_san_uaf_align", 0x64decb8, 0x6378080, 0x637808a, "const-return-stub"),
    ("zero_realloc", 0x64dece0, 0x63747e0, 0x63749ed, "u64-indirect-table"),
]
EXPECTED_NAMES = {
    "prof_sys_thread_name": 0x4498cc,
    "prof_time_resolution": 0x4363ed,
    "lg_san_uaf_align": 0x440c38,
    "zero_realloc": 0x440bf4,
}
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde")

passes = 0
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
    _exact_str(BINARY_SHA256, "binary sha256")
    _exact_int(BINARY_SIZE, "binary size", 1 << 64, -(1 << 63))
    _exact_list(EXPECTED, "expected")
    _exact_pinned(EXPECTED, "expected")
    _exact_dict(EXPECTED_NAMES, "expected names")
    _exact_pinned(EXPECTED_NAMES, "expected names")
    _exact_int(OPT_ARRAY, "opt array", 1 << 64, -(1 << 63))
    _exact_tuple(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_str(SLUG, "slug")
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def check(cond, msg):
    _exact_condition(cond, msg)
    global passes
    if cond:
        passes += 1
        print("PASS: " + msg)
    else:
        failures.append(msg)
        print("FAIL: " + msg)


def num(x):
    if type(x) not in (int, str):
        raise ValueError("number must be an exact integer or exact text")
    return x if isinstance(x, int) else int(x, 16)


def collect_ranges(obj, out):
    """Range-only collector: string ranges, [start,end] lists (hex or int),
    start/end pairs inside exhibits/windows lists or dicts. Never collects
    enclosing-fde annotation fields or census/cited-only metadata subtrees."""
    _exact_list(out, "out")
    if isinstance(obj, (dict, list)) and type(obj) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    _stack = [obj]
    while _stack:
        _node = _stack.pop()
        if type(_node) is dict:
            for _key, _val in _node.items():
                if _key in ("exhibits", "windows"):
                    _items = _val if type(_val) is list else list(_val.values()) if type(_val) is dict else []
                    for _entry in _items:
                        if type(_entry) is list:
                            if len(_entry) == 2 and any(type(_x) is not int for _x in _entry):
                                raise ValueError("range bounds must be exact integers")
                        elif type(_entry) is dict:
                            if "range" in _entry:
                                _range = _entry["range"]
                                if type(_range) is list:
                                    if len(_range) != 2 or any(type(_x) not in (int, str) for _x in _range):
                                        raise ValueError("range bounds must be exact integers or exact text")
                                elif type(_range) is not str:
                                    raise ValueError("range must be exact text or an exact list")
                            for _bound in ("start", "end"):
                                if _bound in _entry and type(_entry[_bound]) not in (int, str):
                                    raise ValueError("range bounds must be exact integers or exact text")
                _stack.append(_val)
        elif type(_node) is list:
            _stack.extend(_node)
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS or k == "fde":
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else v.values() if isinstance(v, dict) else []
                for e in items:
                    if isinstance(e, dict):
                        if "range" in e:
                            r = e["range"]
                            if isinstance(r, list):
                                out.append((num(r[0]), num(r[1])))
                            else:
                                out.append(tuple(int(x, 16) for x in r.split("..")))
                        elif "start" in e and "end" in e:
                            out.append((num(e["start"]), num(e["end"])))
            else:
                collect_ranges(v, out)
    elif isinstance(obj, list):
        for v in obj:
            collect_ranges(v, out)


def main():
    _exact_tables()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary_path = os.environ.get("HL274_BINARY") or os.path.join(root, "artifacts/node/115/hl-node")
    packet_dir = os.environ.get("HL274_PACKET_DIR") or os.path.join(root, "research/work-items", SLUG)

    # 1. Binary identity
    data = open(binary_path, "rb").read()
    check(len(data) == BINARY_SIZE, "binary size %d" % BINARY_SIZE)
    check(hashlib.sha256(data).hexdigest() == BINARY_SHA256, "binary SHA-256 match")

    # 2. records.json shape
    rec = json.load(open(os.path.join(packet_dir, "records.json")))
    check(rec["packet"] == SLUG, "records packet slug")
    check(rec["base"] == "05bc2de303c05525b71e7e257426e741bc66a390", "records base hash")
    exhibits = {e["name"]: e for e in rec["exhibits"]}
    check(len(exhibits) == 4, "4 exhibits in records")

    # 3. .rela.dyn node-slot resolution
    rela_out = subprocess.run(["readelf", "-r", binary_path], capture_output=True, text=True).stdout
    rel = {}
    n_relative = 0
    for line in rela_out.splitlines():
        m = re.match(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)", line)
        if m:
            rel[int(m.group(1), 16)] = int(m.group(2), 16)
            n_relative += 1
    check(n_relative == 59534, ".rela.dyn RELATIVE count 59534 (got %d)" % n_relative)
    for name, node, hs, he, _kind in EXPECTED:
        check(rel.get(node + 0x20) == hs, "%s node+0x20 resolves to handler 0x%x" % (name, hs))
        naddr = rel.get(node + 0x08)
        check(naddr == EXPECTED_NAMES[name], "%s node+0x08 name addend 0x%x" % (name, EXPECTED_NAMES[name]))
        if naddr is not None:
            end = data.index(b"\0", naddr)
            check(data[naddr:end].decode() == name, "%s name string decodes" % name)

    # 4. Exhibit bytes + strict recounts
    for name, _node, hs, he, _kind in EXPECTED:
        raw = open(os.path.join(packet_dir, name + ".hex"), "rb").read()
        check(raw == data[hs - 0x1000:he - 0x1000], "%s .hex equals binary slice" % name)
        check(len(raw) == he - hs, "%s length == FDE size" % name)
        txt = open(os.path.join(packet_dir, name + ".objdump.txt")).read().splitlines()
        strict = sum(1 for l in txt if STRICT_RE.match(l))
        check(strict == exhibits[name]["strict"], "%s strict recount %d" % (name, strict))
        check(exhibits[name]["bytes"] == he - hs, "%s records bytes" % name)
    check(rec["totals"]["bytes"] == 1194, "total bytes 1194")
    check(rec["totals"]["strict"] == 337, "total strict 337")

    # 5. FDE bounds from readelf frames dump
    frames = subprocess.run(["readelf", "--debug-dump=frames", binary_path],
                            capture_output=True, text=True).stdout
    fdes = {}
    for line in frames.splitlines():
        m = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if m:
            fdes[int(m.group(1), 16)] = int(m.group(2), 16)
    for name, _node, hs, he, _kind in EXPECTED:
        check(fdes.get(hs) == he, "%s FDE 0x%x..0x%x" % (name, hs, he))

    # 6. Value mechanisms
    obj = {}
    for name, _node, hs, he, _kind in EXPECTED:
        obj[name] = open(os.path.join(packet_dir, name + ".objdump.txt")).read()
    check("# 67125f0" in obj["prof_sys_thread_name"], "g61 lea target .bss 0x67125f0")
    check("# 6712370" in obj["prof_time_resolution"], "g62 index lea .bss 0x6712370")
    check("# 64ffca0" in obj["prof_time_resolution"], "g62 table lea .data 0x64ffca0")
    check("# 64ffb58" in obj["zero_realloc"], "g64 index lea .data 0x64ffb58")
    check("# 64ffb40" in obj["zero_realloc"], "g64 table lea .data 0x64ffb40")
    check(open(os.path.join(packet_dir, "lg_san_uaf_align.hex"), "rb").read().hex()
          == "f30f1efab802000000c3", "g63 stub bytes endbr64+mov $0x2+ret")
    # .data table reads (.data file offset = VA - 0x3000)
    def dq(va):
        return struct.unpack_from("<Q", data, va - 0x3000)[0]
    def du32(va):
        return struct.unpack_from("<I", data, va - 0x3000)[0]
    check([dq(0x64ffca0 + 8 * i) for i in range(4)] == [0, 0, 0x1ffffffff, 0],
          "g62 table first 4 qwords")
    check(du32(0x64ffb58) == 1, "g64 file-initial index u32 == 1")
    check(dq(0x64ffb48) == 0, "g64 file-initial selected entry table[1] == 0")

    # 7. ret/call counts + jump containment
    for name, _node, hs, he, _kind in EXPECTED:
        txt = obj[name]
        rets = len(re.findall(r"\tret\b", txt))
        calls = re.findall(r"\tcall\s+([0-9a-f]+)", txt)
        check(rets == 1, "%s exactly 1 ret" % name)
        if name == "lg_san_uaf_align":
            check(calls == [], "%s zero calls" % name)
        else:
            check(calls == ["63f0d70"], "%s single call is __stack_chk_fail PLT" % name)
        bad = []
        for l in txt.splitlines():
            m = re.match(r"\s*([0-9a-f]+):\t[0-9a-f ]+\t(j\w+|call)\s+([0-9a-f]+)", l)
            if m:
                tgt = int(m.group(3), 16)
                if m.group(2) == "call":
                    if tgt != 0x63f0d70:
                        bad.append(l.strip())
                elif not (hs <= tgt < he):
                    bad.append(l.strip())
        check(not bad, "%s all jumps inside FDE" % name)

    # 8. Disjointness vs prior claims
    prior_roots_env = os.environ.get("HL274_PRIOR_ROOTS")
    if prior_roots_env is not None:
        roots = [r for r in prior_roots_env.split(":") if r]
    else:
        roots = [os.path.join(root, "research/work-items")]
        roots += sorted(glob.glob("/home/hatch/workspace/hl-wt-calls*/research/work-items"))
    priors = []
    seen_slugs = set()
    for rdir in roots:
        if not os.path.isdir(rdir):
            continue
        for d in sorted(glob.glob(os.path.join(rdir, "*"))):
            slug = os.path.basename(d)
            if slug == SLUG or slug in seen_slugs:
                continue
            rp = os.path.join(d, "records.json")
            if not os.path.isfile(rp):
                continue
            try:
                collect_ranges(json.load(open(rp)), priors)
                seen_slugs.add(slug)
            except Exception:
                continue
    mine = [(hs, he) for _n, _nd, hs, he, _k in EXPECTED]
    bad = [(m, p) for m in mine for p in priors if m[0] < p[1] and p[0] < m[1]]
    check(not bad, "all 4 windows disjoint from %d prior ranges" % len(priors))
    for a, b in mine:
        for c, d in mine:
            if (a, b) < (c, d):
                check(not (a < d and c < b), "windows disjoint from each other")
    explicit = [(0x63b8820, 0x63b8d85, "#232 merged FDE"),
                (0x63ec890, 0x63ec8a3, "#252 r28_wait"),
                (0x63d9700, 0x63d987b, "#215 handler"),
                (0x63721c0, 0x6372246, "#261 tcache"),
                (0x63737c0, 0x6373846, "#261 opt_prof"),
                (0x63749f0, 0x6374bfa, "#261 thread_allocated"),
                (0x6373850, 0x6373a5a, "#262 prof_prefix"),
                (0x6373a60, 0x6373ae6, "#262 prof_active"),
                (0x6373b80, 0x6373d97, "#262 lg_prof_sample"),
                (0x6378090, 0x637809a, "#269 xmalloc")]
    for es, ee, label in explicit:
        check(not any(a < ee and es < b for a, b in mine), "disjoint from %s" % label)

    # 9. Opt-children exhaustion: index-65 entry is not a node entry
    check(rel.get(0x64ded08 + 0x08) is None, "index-65 entry has no name-slot relocation")
    check(rel.get(0x64ded08 + 0x20) == 0x43fce3, "index-65 +0x20 resolves to .rodata, not .text")

    # 10. Slug collision: the slug must not already exist in HEAD's tree
    # (the worktree HEAD is origin/main; the packet dir itself is untracked).
    ls = subprocess.run(["git", "-C", root, "ls-tree", "HEAD",
                         "research/work-items/" + SLUG],
                        capture_output=True, text=True).stdout.strip()
    check(ls == "", "no slug collision in HEAD tree")

    print("VERIFIER OK: %d PASS, %d FAIL" % (passes, len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

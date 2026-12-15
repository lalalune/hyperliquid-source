#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-opt-leaves-bin-cleanup.

Byte reads only; never executes the node binary. Usage:
  python3 tools/node115_lu_opt_leaves_bin_cleanup.py [packet_dir] [binary]
Defaults: the packet dir under this repo and artifacts/node/115/hl-node.
Exit 0 only if every check passes; any failure is reported and the exit
code is 1 (failure propagation is `ok = ok and check(...)`, never the
`ok = fail(...) or ok` shape that packet #257 caught).
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
STRICT = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
SKIP_KEYS = {"census", "cited", "survey", "largest_caller_fde",
             "callers", "caller_fdes", "fde"}
EXPLICIT = [(0x63b8820, 0x63b8d85, "#232 merged FDE"),
            (0x63ec890, 0x63ec8a3, "#252 r28_wait"),
            (0x63d9700, 0x63d987b, "#215 handler FDE")]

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
    _exact_list(EXPLICIT, "explicit")
    _exact_pinned(EXPLICIT, "explicit")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_set(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    if type(STRICT).__name__ != "Pattern":
        raise ValueError("strict must be an exact pattern")

def fail(msg):
    _exact_str(msg, "message")
    failures.append(msg)
    print("FAIL:", msg)


def check(cond, msg):
    _exact_condition(cond, msg)
    if not cond:
        fail(msg)
    return cond


def va_to_off(data, va):
    """Program-header VA -> file offset; None if VA is outside file data."""
    _exact_image_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    e_phoff = struct.unpack("<Q", data[0x20:0x28])[0]
    e_phentsize = struct.unpack("<H", data[0x36:0x38])[0]
    e_phnum = struct.unpack("<H", data[0x38:0x3a])[0]
    for i in range(e_phnum):
        p = e_phoff + i * e_phentsize
        p_type, _flags, p_offset, p_vaddr, _p, p_filesz, _m, _a = \
            struct.unpack("<IIQQQQQQ", data[p:p + 56])
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            return p_offset + (va - p_vaddr)
    return None


def objdump_lines(binary, start, end):
    _exact_str(binary, "binary")
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", "--start-address=%#x" % start,
         "--stop-address=%#x" % end, binary],
        capture_output=True, text=True).stdout
    lines = out.splitlines()
    # Strip the 2 header lines: blank + path-embedding file-format line.
    if len(lines) >= 2 and lines[0] == "" and "file format" in lines[1]:
        lines = lines[2:]
    return lines


def strict_count(lines):
    _exact_list(lines, "lines")
    for _line in lines:
        _exact_str(_line, "line")
    return sum(1 for line in lines if STRICT.match(line))


def rip_target(insn_va, next_va, disp):
    _exact_int(insn_va, "insn va", 1 << 128, -(1 << 128))
    _exact_int(next_va, "next va", 1 << 128, -(1 << 128))
    _exact_int(disp, "disp", 1 << 128, -(1 << 128))
    return next_va + disp


def collect_ranges(node, out, in_exhibits=False):
    """Range-only collector (packets #253/#259/#260/#261/#262 method).

    Collects ONLY exhibited windows: string `range` fields, [start, end]
    lists, and start/end pairs inside `exhibits` lists or dicts, and
    `windows` lists or dicts. Never collects enclosing-`fde` annotation
    fields and never descends into census/cited-only metadata subtrees.
    """
    _exact_list(out, "out")
    if isinstance(node, (dict, list)) and type(node) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    _stack = [node]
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
    _exact_bool(in_exhibits, "in exhibits")
    if isinstance(node, dict):
        for key, val in node.items():
            if key in SKIP_KEYS:
                continue
            if key == "range" and isinstance(val, str):
                m = re.match(r"0x([0-9a-f]+)\.\.0x([0-9a-f]+)$", val)
                if m:
                    out.append((int(m.group(1), 16), int(m.group(2), 16)))
                continue
            if key in ("exhibits", "windows"):
                collect_ranges(val, out, in_exhibits=True)
                continue
            if in_exhibits and key in ("start", "end"):
                continue
            collect_ranges(val, out, in_exhibits)
    elif isinstance(node, list):
        if in_exhibits and len(node) == 2 and all(
                isinstance(x, int) for x in node):
            out.append((node[0], node[1]))
            return
        for item in node:
            if isinstance(item, dict) and in_exhibits and \
                    isinstance(item.get("start"), int) and \
                    isinstance(item.get("end"), int):
                out.append((item["start"], item["end"]))
                # Still walk the item for nested range fields, but the
                # start/end pair itself is already collected.
                for key, val in item.items():
                    if key not in ("start", "end"):
                        collect_ranges(val, out, in_exhibits)
            else:
                collect_ranges(item, out, in_exhibits)


def overlaps(a, b):
    _exact_tuple(a, "range", 2)
    _exact_tuple(b, "range", 2)
    for _bound in a + b:
        _exact_int(_bound, "range bound", 1 << 128, -(1 << 128))
    return a[0] < b[1] and b[0] < a[1]


def main():
    _exact_tables()
    ok = True
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    packet = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        repo, "research/work-items/RE-001-node115-lu-opt-leaves-bin-cleanup")
    binary = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
        repo, "artifacts/node/115/hl-node")
    data = open(binary, "rb").read()
    ok = check(len(data) == SIZE, "binary size %d != %d" % (len(data), SIZE)) and ok
    ok = check(hashlib.sha256(data).hexdigest() == SHA,
               "binary SHA-256 mismatch") and ok

    rec = json.load(open(os.path.join(packet, "records.json")))
    exhibits = rec["exhibits"]
    mine = []
    for ex in exhibits:
        s, e = ex["start"], ex["end"]
        mine.append((s, e))
        raw = open(os.path.join(packet, ex["hex"]), "rb").read()
        off = va_to_off(data, s)
        ok = check(off is not None, "%s: VA not in file" % ex["name"]) and ok
        if off is not None:
            ok = check(raw == data[off:off + (e - s)],
                       "%s: .hex bytes differ from binary slice" % ex["name"]) and ok
        ok = check(len(raw) == ex["size"] == e - s,
                   "%s: size mismatch" % ex["name"]) and ok
        stored = open(os.path.join(packet, ex["objdump"]), "r").read().splitlines()
        if len(stored) >= 2 and stored[0] == "" and "file format" in stored[1]:
            stored = stored[2:]
        regen = objdump_lines(binary, s, e)
        ok = check(stored == regen,
                   "%s: objdump regeneration differs" % ex["name"]) and ok
        n = strict_count(regen)
        ok = check(n == ex["strict_instructions"],
                   "%s: strict count %d != records %d"
                   % (ex["name"], n, ex["strict_instructions"])) and ok

    # Leaf entry/lea/return checks (shared layout, handler+0x22 lea).
    for leaf in rec["leaves"]:
        h = leaf["handler"]
        off = va_to_off(data, h)
        ok = check(data[off:off + 4] == bytes.fromhex("f30f1efa"),
                   "%s: entry is not endbr64" % leaf["leaf"]) and ok
        ok = check(data[off + 4:off + 8] == bytes.fromhex("4883ec18"),
                   "%s: entry is not sub $0x18,%%rsp" % leaf["leaf"]) and ok
        lea_off = off + 0x22
        ok = check(data[lea_off:lea_off + 3] == bytes.fromhex("488d05"),
                   "%s: lea opcode missing at +0x22" % leaf["leaf"]) and ok
        disp = struct.unpack_from("<i", data, lea_off + 3)[0]
        tgt = rip_target(h, h + 0x22 + 7, disp)
        ok = check(tgt == leaf["global_byte"],
                   "%s: lea target %#x != global %#x"
                   % (leaf["leaf"], tgt, leaf["global_byte"])) and ok
        if leaf["global_section"] == ".data":
            goff = va_to_off(data, leaf["global_byte"])
            ok = check(goff is not None and data[goff] == leaf["file_byte"],
                       "%s: .data file byte != %s"
                       % (leaf["leaf"], leaf["file_byte"])) and ok
        # .rela.dyn slot addend == handler (file slots are zero-filled).
        # .rela.dyn r_offset values are VAs; match the slot VA directly.
        rela = 0x6be8
        found = None
        for i in range(0x163cc8 // 24):
            roff, info, add = struct.unpack_from("<QQq", data, rela + i * 24)
            if (info & 0xffffffff) == 8 and roff == leaf["slot"]:
                found = add
        ok = check(found == h, "%s: .rela.dyn slot addend %#x != handler %#x"
                   % (leaf["leaf"], found if found is not None else -1, h)) and ok

    # bin_cleanup checks.
    c = rec["callees"]["bin_cleanup"]
    off = va_to_off(data, 0x63ec690)
    ok = check(data[off:off + 4] == bytes.fromhex("f30f1efa"),
               "bin_cleanup: entry is not endbr64") and ok
    ok = check(data[off + 0x12:off + 0x18] == bytes.fromhex("8b05a8c13300"),
               "bin_cleanup: count-global load bytes differ") and ok
    lines = objdump_lines(binary, 0x63ec690, 0x63ec797)
    text = "\n".join(lines)
    ok = check("cmp    $0x23,%ebp" in text or "cmp    $0x23,%ebx" in text or
               "$0x23" in text, "bin_cleanup: 36-split cmp missing") and ok
    ok = check("call   63f17b0" in text, "bin_cleanup: trylock call missing") and ok
    ok = check("call   63bf680" in text, "bin_cleanup: wait-helper call missing") and ok
    ok = check("lock add" in text, "bin_cleanup: lock-add path missing") and ok
    ok = check("movq   $0x0" in text, "bin_cleanup: slot-clear missing") and ok
    ok = check(any(l.strip().endswith("\tret") for l in lines),
               "bin_cleanup: ret missing") and ok

    # bin_setup_52f60 checks.
    lines = objdump_lines(binary, 0x6352f60, 0x6352fb6)
    text = "\n".join(lines)
    for tgt in ("6364420", "6364410", "6364400"):
        ok = check(("call   " + tgt) in text,
                   "52f60: getter call %s missing" % tgt) and ok
    ok = check("0x90(%r12)" in text, "52f60: +0x90 store missing") and ok
    ok = check("jmp    6360ed0" in text, "52f60: tail jmp missing") and ok

    # Head checks (entry bytes + key constants).
    off = va_to_off(data, 0x6352fc0)
    ok = check(data[off:off + 4] == bytes.fromhex("f30f1efa"),
               "52fc0 head: entry is not endbr64") and ok
    text = "\n".join(objdump_lines(binary, 0x6352fc0, 0x63530d5))
    ok = check("cmpl   $0x2" in text and "64ffb80" in text,
               "52fc0 head: >2 guard missing") and ok
    ok = check("call   63f17b0" in text, "52fc0 head: trylock call missing") and ok
    off = va_to_off(data, 0x63e91c0)
    ok = check(data[off] == 0x41,
               "e91c0 head: entry must NOT be endbr64 (starts with push)") and ok
    text = "\n".join(objdump_lines(binary, 0x63e91c0, 0x63e92cd))
    ok = check("call   63f0a90" in text, "e91c0 head: memset call missing") and ok
    ok = check("call   63eebd0" in text, "e91c0 head: 0x63eebd0 call missing") and ok
    ok = check("cmp    $0x23,%ebx" in text, "e91c0 head: 36-split cmp missing") and ok
    text = "\n".join(objdump_lines(binary, 0x6365150, 0x6365212))
    ok = check("cmp    $0x3800,%rdx" in text, "65150: 0x3800 threshold missing") and ok
    ok = check("cmp    $0x1000,%rdx" in text, "65150: 0x1000 threshold missing") and ok
    ok = check("67277c0" in text, "65150: class-table lea missing") and ok
    ok = check(any(l.strip().endswith("\tret") for l in
                   objdump_lines(binary, 0x6365150, 0x6365212)),
               "65150: fastpath ret missing") and ok

    # Totals.
    ok = check(rec["total_claimed_bytes"] == sum(e - s for s, e in mine),
               "total_claimed_bytes mismatch") and ok
    ok = check(rec["total_strict_instructions"] ==
               sum(ex["strict_instructions"] for ex in exhibits),
               "total_strict_instructions mismatch") and ok

    # Disjointness: my windows vs each other, explicit ranges, and all
    # prior claimed ranges from the merged tree + prior worktrees.
    for i in range(len(mine)):
        for j in range(i + 1, len(mine)):
            ok = check(not overlaps(mine[i], mine[j]),
                       "self-overlap %s vs %s" % (mine[i], mine[j])) and ok
    for s, e, label in EXPLICIT:
        for w in mine:
            ok = check(not overlaps(w, (s, e)),
                       "overlap with %s" % label) and ok
    prior = []
    roots = []
    wt_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # Merged tree: this worktree's research/work-items (excluding mine).
    roots.append(os.path.join(wt_root, "research/work-items"))
    # Prior worktrees: sibling hl-wt-calls*-115 dirs.
    parent = os.path.dirname(wt_root)
    for name in sorted(os.listdir(parent)):
        if name.startswith("hl-wt-calls") and name.endswith("-115"):
            p = os.path.join(parent, name, "research/work-items")
            if os.path.isdir(p):
                roots.append(p)
    seen_slugs = set()
    for root in roots:
        if not os.path.isdir(root):
            continue
        for slug in sorted(os.listdir(root)):
            if slug == "RE-001-node115-lu-opt-leaves-bin-cleanup":
                continue
            if slug in seen_slugs:
                continue
            seen_slugs.add(slug)
            rpath = os.path.join(root, slug, "records.json")
            if not os.path.isfile(rpath):
                continue
            try:
                other = json.load(open(rpath))
            except Exception:
                continue
            ranges = []
            collect_ranges(other, ranges)
            for r in ranges:
                prior.append((r, slug))
    for w in mine:
        for (s, e), slug in prior:
            if overlaps(w, (s, e)):
                ok = check(False, "overlap with %s range %#x..%#x" % (slug, s, e)) and ok
    print("prior claimed ranges collected: %d (from %d packet dirs)"
          % (len(prior), len(seen_slugs)))

    # MANIFEST check.
    man = os.path.join(packet, "MANIFEST.sha256")
    if os.path.isfile(man):
        for line in open(man):
            parts = line.split()
            if len(parts) != 2:
                continue
            digest, rel = parts
            if rel == "MANIFEST.sha256":
                continue
            full = os.path.normpath(os.path.join(packet, rel))
            if not os.path.isfile(full):
                ok = check(False, "MANIFEST entry missing: %s" % rel) and ok
                continue
            actual = hashlib.sha256(open(full, "rb").read()).hexdigest()
            ok = check(actual == digest, "MANIFEST mismatch: %s" % rel) and ok
    else:
        ok = check(False, "MANIFEST.sha256 missing") and ok

    if failures:
        print("VERIFIER FAILED: %d failure(s)" % len(failures))
        return 1
    print("VERIFIER OK: %d exhibits, %d bytes, %d strict instructions"
          % (len(exhibits), rec["total_claimed_bytes"],
             rec["total_strict_instructions"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

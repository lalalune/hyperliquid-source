#!/usr/bin/env python3
"""Static verifier for packet #267 (RE-001 node-115, opt children groups 21-25).

Byte reads only; the node binary is never executed. All paths resolve from
HL267_ROOT (or, by default, the repository root derived from this file's
location: tools/ -> parent.parent). HL267_BINARY overrides the binary path
(used by the temp-copy test). HL267_PRIOR_ROOTS (colon-separated) overrides
the prior-record roots used by the disjointness check.
"""
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SLUG = "RE-001-node115-lu-opt-groups21-25-leaves"
BASE = "05bc2de303c05525b71e7e257426e741bc66a390"
BIN_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_SIZE = 105896032

ROOT = os.environ.get("HL267_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET_DIR = os.path.join(ROOT, "research", "work-items", SLUG)
BINARY = os.environ.get("HL267_BINARY") or os.path.join(ROOT, "artifacts", "node", "115", "hl-node")

LEAVES = [
    # name, node, group, handler_start, handler_end, size_kind, size_bytes,
    # value_desc, file_value (None when runtime-unknown)
    ("oversize_threshold", 0x64DE628, 21, 0x6370F30, 0x6371147, "u64", 8,
     "qword at .data 0x64ffb70", 0x800000),
    ("mutex_max_spin", 0x64DE650, 22, 0x6370D10, 0x6370F27, "u64", 8,
     "qword at .data 0x64ffc98", 0x258),
    ("background_thread", 0x64DE678, 23, 0x6371150, 0x63711D6, "u8", 1,
     "byte at .bss 0x6711b30", None),
    ("max_background_threads", 0x64DE6A0, 24, 0x63711E0, 0x63713F7, "u64", 8,
     "qword at .data 0x64ffbc8", 0x1000),
    ("dirty_decay_ms", 0x64DE6C8, 25, 0x6371400, 0x6371617, "u64", 8,
     "qword at .data 0x64ffb78", 0x2710),
]

# (leaf, lea_target_hex, load_substring) checks for the value-load triple.
LOAD_CHECKS = {
    "oversize_threshold": [("lea", "64ffb70"), ("mov", "(%rdx),%rdi")],
    "mutex_max_spin": [("lea", "64ffc98"), ("mov", "(%rdx),%rdi")],
    "background_thread": [("lea", "6711b30"), ("movzbl", "(%rax),%esi")],
    "max_background_threads": [("lea", "64ffbc8"), ("mov", "(%rdx),%rdi")],
    "dirty_decay_ms": [("lea", "64ffb78"), ("mov", "(%rdx),%rdi")],
}

STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
ADDR_RE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(\S.*)$")

passes = []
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
    _exact_str(BASE, "base")
    _exact_str(BINARY, "binary")
    _exact_str(BIN_SHA256, "bin sha256")
    _exact_int(BIN_SIZE, "bin size", 1 << 64, -(1 << 63))
    _exact_list(LEAVES, "leaves")
    _exact_pinned(LEAVES, "leaves")
    _exact_dict(LOAD_CHECKS, "load checks")
    _exact_pinned(LOAD_CHECKS, "load checks")
    _exact_str(PACKET_DIR, "packet dir")
    _exact_str(ROOT, "root")
    _exact_tuple(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_str(SLUG, "slug")
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def ok(msg):
    _exact_str(msg, "message")
    passes.append(msg)


def fail(msg):
    _exact_str(msg, "message")
    failures.append(msg)


def run(cmd):
    if type(cmd) is not list or not cmd or any(type(_arg) is not str for _arg in cmd):
        raise ValueError("command must be an exact nonempty list of exact text")
    return subprocess.run(cmd, capture_output=True, text=True)


def objdump_lines(start, end):
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    r = run(["objdump", "-d", "--start-address=%s" % hex(start),
             "--stop-address=%s" % hex(end), BINARY])
    if r.returncode != 0:
        fail("objdump failed for %s..%s" % (hex(start), hex(end)))
        return []
    out = []
    for line in r.stdout.splitlines():
        m = ADDR_RE.match(line)
        if m:
            out.append((int(m.group(1), 16), m.group(3), line))
    return out


def strict_lines(start, end):
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    r = run(["objdump", "-d", "--start-address=%s" % hex(start),
             "--stop-address=%s" % hex(end), BINARY])
    if r.returncode != 0:
        return []
    return [l for l in r.stdout.splitlines() if STRICT_RE.match(l)]


def parse_sections():
    _exact_tables()
    r = run(["readelf", "-S", "--wide", BINARY])
    secs = {}
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0].startswith("["):
            try:
                secs[parts[1]] = (int(parts[3], 16), int(parts[4], 16), int(parts[5], 16))
            except ValueError:
                pass
    return secs


def parse_eh_frame(secs):
    _exact_dict(secs, "sections")
    for _sec_name, _sec in secs.items():
        _exact_str(_sec_name, "section name")
        _exact_tuple(_sec, "section", 3)
        for _sec_field in _sec:
            _exact_int(_sec_field, "section field", 1 << 128, -(1 << 128))
    addr, off, size = secs[".eh_frame"]
    data = open(BINARY, "rb").read()

    def u32(p):
        return struct.unpack_from("<I", data, p)[0]

    def sdata4(p):
        return struct.unpack_from("<i", data, p)[0]

    pos = off
    fdes = {}
    while pos < off + size:
        ln = u32(pos)
        if ln == 0:
            break
        cie_ptr = u32(pos + 4)
        if cie_ptr != 0:
            field_va = addr + (pos + 8 - off)
            init = sdata4(pos + 8) + field_va
            rng = u32(pos + 12)
            fdes[init] = rng
        pos += 4 + ln
    return fdes


def parse_rela_dyn():
    _exact_tables()
    r = run(["readelf", "-r", BINARY])
    rel = {}
    for line in r.stdout.splitlines():
        m = re.match(r"\s*([0-9a-f]+)\s+([0-9a-f]+)\s+R_X86_64_RELATIVE\s+([0-9a-f]+)", line)
        if m:
            rel[int(m.group(1), 16)] = int(m.group(3), 16)
    return rel


SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde", "fde")


def parse_range_value(v):
    """Return (start, end) ints from a range value, or None."""
    if isinstance(v, (str, list)) and type(v) not in (str, list):
        raise ValueError("range must be exact text or an exact list")
    if type(v) is list:
        for _range_item in v:
            if type(_range_item) not in (int, str):
                raise ValueError("range items must be exact integers or exact text")
    if isinstance(v, str) and ".." in v:
        a, b = v.split("..")
        return (int(a, 16), int(b, 16))
    if isinstance(v, list) and len(v) == 2:
        def num(x):
            return int(x, 16) if isinstance(x, str) else int(x)
        return (num(v[0]), num(v[1]))
    return None


def collect_ranges(obj, out):
    _exact_list(out, "out")
    if isinstance(obj, (dict, list)) and type(obj) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS:
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else (v.values() if isinstance(v, dict) else [])
                for e in items:
                    if not isinstance(e, dict):
                        continue
                    if "range" in e:
                        r = parse_range_value(e["range"])
                        if r:
                            out.append(r)
                    elif "start" in e and "end" in e:
                        s, en = e["start"], e["end"]
                        s = int(s, 16) if isinstance(s, str) else int(s)
                        en = int(en, 16) if isinstance(en, str) else int(en)
                        out.append((s, en))
            else:
                collect_ranges(v, out)
    elif isinstance(obj, list):
        for v in obj:
            collect_ranges(v, out)


def main():
    _exact_tables()
    data = open(BINARY, "rb").read()
    if len(data) != BIN_SIZE:
        fail("binary size %d != %d" % (len(data), BIN_SIZE))
    else:
        ok("binary size")
    if hashlib.sha256(data).hexdigest() != BIN_SHA256:
        fail("binary sha256 mismatch")
    else:
        ok("binary sha256")

    rec_path = os.path.join(PACKET_DIR, "records.json")
    try:
        rec = json.load(open(rec_path))
    except Exception as e:
        print("VERIFIER FAIL: cannot read records.json: %s" % e)
        return 1
    if rec.get("base") != BASE:
        fail("records base != %s" % BASE)
    else:
        ok("records base")
    if rec.get("packet") != SLUG:
        fail("records packet != %s" % SLUG)
    else:
        ok("records packet")

    exhibits = {}
    if isinstance(rec, dict):
        for e in rec.get("exhibits", []):
            exhibits[e["name"]] = e
    if len(exhibits) != 5:
        fail("expected 5 exhibits, got %d" % len(exhibits))
    else:
        ok("5 exhibits")

    secs = parse_sections()
    if ".text" not in secs or ".eh_frame" not in secs:
        fail("missing .text/.eh_frame sections")
        print("VERIFIER FAIL (%d failures)" % len(failures))
        for f in failures:
            print("FAIL: " + f)
        return 1
    fdes = parse_eh_frame(secs)
    if 0x6370480 not in fdes or fdes[0x6370480] != 525:
        fail("eh_frame sanity: packet #266 FDE 0x6370480 != 525B")
    else:
        ok("eh_frame sanity (#266 FDE)")
    if 0x636F9E0 not in fdes or fdes[0x636F9E0] != 535:
        fail("eh_frame sanity: packet #265 FDE 0x636f9e0 != 535B")
    else:
        ok("eh_frame sanity (#265 FDE)")
    rel = parse_rela_dyn()
    if len(rel) != 59534:
        fail("RELATIVE count %d != 59534" % len(rel))
    else:
        ok("RELATIVE count 59534")

    # .text E8 census (raw scan, exact rel32 targets).
    taddr, toff, tsize = secs[".text"]
    raw = data[toff:toff + tsize]
    e8targets = {}
    for i in range(len(raw) - 5):
        if raw[i] == 0xE8:
            tgt = taddr + i + 5 + struct.unpack_from("<i", raw, i + 1)[0]
            e8targets[tgt] = e8targets.get(tgt, 0) + 1

    total_bytes = 0
    total_strict = 0
    mine = []
    for (name, node, group, s, e, kind, nbytes, vdesc, fval) in LEAVES:
        ex = exhibits.get(name)
        if ex is None:
            fail("missing exhibit %s" % name)
            continue
        # records range values are computed, never hand-written: cross-check.
        if ex.get("start") != s or ex.get("end") != e:
            fail("%s records start/end != %s..%s" % (name, hex(s), hex(e)))
        else:
            ok("%s records range" % name)
        rng = parse_range_value(ex.get("range", ""))
        if rng != (s, e):
            fail("%s records range string != %s..%s" % (name, hex(s), hex(e)))
        else:
            ok("%s records range string" % name)
        if ex.get("size") != e - s:
            fail("%s records size != %d" % (name, e - s))
        else:
            ok("%s records size" % name)
        mine.append((s, e))
        total_bytes += e - s

        # exhibit bytes.
        raw_ex = open(os.path.join(PACKET_DIR, ex["hex"]), "rb").read()
        if raw_ex != data[s - 0x1000:e - 0x1000]:
            fail("%s .hex bytes differ from binary slice" % name)
        else:
            ok("%s .hex bytes" % name)

        # objdump regeneration (strip first 2 header lines: blank + path line).
        r = run(["objdump", "-d", "--start-address=%s" % hex(s),
                 "--stop-address=%s" % hex(e), BINARY])
        stored = open(os.path.join(PACKET_DIR, ex["objdump"]), "r").read().splitlines()[2:]
        if r.stdout.splitlines()[2:] != stored:
            fail("%s objdump regeneration differs" % name)
        else:
            ok("%s objdump regeneration" % name)

        # strict recount.
        sl = strict_lines(s, e)
        if len(sl) != ex.get("strict_instructions"):
            fail("%s strict %d != records %s" % (name, len(sl), ex.get("strict_instructions")))
        else:
            ok("%s strict recount" % name)
        total_strict += len(sl)

        # FDE bounds from .eh_frame.
        if fdes.get(s) != e - s:
            fail("%s eh_frame FDE size %s != %d" % (name, fdes.get(s), e - s))
        else:
            ok("%s eh_frame FDE" % name)

        # node resolution via .rela.dyn.
        name_va = rel.get(node + 0x08)
        handler = rel.get(node + 0x20)
        if handler != s:
            fail("%s node+0x20 addend %s != handler %s" % (name, hex(handler) if handler else None, hex(s)))
        else:
            ok("%s node handler slot" % name)
        if name_va is None:
            fail("%s node+0x08 missing" % name)
        else:
            # .rodata VA == file offset.
            end = data.index(b"\x00", name_va)
            leaf_name = data[name_va:end].decode()
            if leaf_name != name:
                fail("%s node name %r != %r" % (name, leaf_name, name))
            else:
                ok("%s node name" % name)

        # value-load triple.
        lines = objdump_lines(s, e)
        for (mn, sub) in LOAD_CHECKS[name]:
            found = any((mn in l.split("\t")[-1].split()[0] if "\t" in l else False) and sub in l
                        for _, _, l in lines)
            if not found:
                fail("%s missing load %s %s" % (name, mn, sub))
        if not any(f.startswith("%s missing load" % name) for f in failures):
            ok("%s load triple present" % name)

        # contract markers.
        if not any("0x20(%rsp)" in l and "%r9" in l for _, _, l in lines):
            fail("%s missing or-newp/newlen" % name)
        if not any(re.search(r"cmp\s+\$0x%x," % nbytes, l) for _, _, l in lines):
            fail("%s missing cmp $0x%x size" % (name, nbytes))
        if not any("mov" in l and "$0x16" in l for _, _, l in lines):
            fail("%s missing 0x16 return" % name)
        rets = [a for a, m, _ in lines if m == "ret"]
        if len(rets) != 1:
            fail("%s ret count %d != 1" % (name, len(rets)))
        # jump containment: every jmp/jcc target inside [s, e).
        bad_jumps = []
        calls = []
        for a, m, l in lines:
            parts = l.split("\t")[-1].split()
            if not parts:
                continue
            mn = parts[0]
            if mn == "call":
                tgt = re.findall(r"\b([0-9a-f]{7,})\b", parts[-1])
                if tgt:
                    calls.append(int(tgt[-1], 16))
            elif mn.startswith("j"):
                tgt = re.findall(r"\b([0-9a-f]{7,})\b", parts[-1])
                if tgt:
                    t = int(tgt[-1], 16)
                    if not (s <= t < e):
                        bad_jumps.append((hex(a), mn, hex(t)))
        if bad_jumps:
            fail("%s jumps outside FDE: %s" % (name, bad_jumps))
        else:
            ok("%s jump containment" % name)
        if any(c != 0x63F0D70 for c in calls):
            fail("%s non-stack-chk call: %s" % (name, [hex(c) for c in calls]))
        else:
            ok("%s calls only stack_chk_fail" % name)
        # direct E8 entries.
        if e8targets.get(s, 0) != 0:
            fail("%s direct E8 entries %d != 0" % (name, e8targets[s]))
        else:
            ok("%s 0 direct E8" % name)
        # .data file values where applicable.
        if name == "oversize_threshold":
            if struct.unpack_from("<Q", data, 0x64FFB70 - 0x3000)[0] != 0x800000:
                fail("oversize_threshold file qword != 0x800000")
            else:
                ok("oversize_threshold file qword 0x800000")
        if name == "mutex_max_spin":
            if struct.unpack_from("<Q", data, 0x64FFC98 - 0x3000)[0] != 0x258:
                fail("mutex_max_spin file qword != 0x258")
            else:
                ok("mutex_max_spin file qword 0x258")
        if name == "max_background_threads":
            if struct.unpack_from("<Q", data, 0x64FFBC8 - 0x3000)[0] != 0x1000:
                fail("max_background_threads file qword != 0x1000")
            else:
                ok("max_background_threads file qword 0x1000")
        if name == "dirty_decay_ms":
            if struct.unpack_from("<Q", data, 0x64FFB78 - 0x3000)[0] != 0x2710:
                fail("dirty_decay_ms file qword != 0x2710")
            else:
                ok("dirty_decay_ms file qword 0x2710")

    if total_bytes != rec.get("total_claimed_bytes"):
        fail("total bytes %d != records %s" % (total_bytes, rec.get("total_claimed_bytes")))
    else:
        ok("total bytes")
    if total_strict != rec.get("total_strict_instructions"):
        fail("total strict %d != records %s" % (total_strict, rec.get("total_strict_instructions")))
    else:
        ok("total strict")
    if rec.get("leaves_remaining_after") != 141:
        fail("leaves remaining %s != 141" % rec.get("leaves_remaining_after"))
    else:
        ok("leaves remaining 141")

    # disjointness.
    prior_roots = os.environ.get("HL267_PRIOR_ROOTS")
    if prior_roots:
        roots = prior_roots.split(":")
    else:
        roots = [os.path.join(ROOT, "research", "work-items")]
        roots += glob.glob(os.path.join(os.path.expanduser("~"), "workspace",
                                        "hl-wt-calls*", "research", "work-items"))
    priors = []
    ndirs = 0
    seen_dirs = set()
    for root in roots:
        for d in glob.glob(os.path.join(root, "*")):
            slug = os.path.basename(d)
            if slug == SLUG or slug in seen_dirs:
                continue
            rp = os.path.join(d, "records.json")
            if not os.path.isfile(rp):
                continue
            seen_dirs.add(slug)
            ndirs += 1
            try:
                collect_ranges(json.load(open(rp)), priors)
            except Exception:
                pass
    for (s, e) in mine:
        for (ps, pe) in priors:
            if s < pe and ps < e:
                fail("overlap: %s..%s overlaps prior %s..%s" % (hex(s), hex(e), hex(ps), hex(pe)))
    if not any(f.startswith("overlap") for f in failures):
        ok("disjoint from %d prior ranges (%d packet dirs)" % (len(priors), ndirs))
    for (s, e, lbl) in [(0x63B8820, 0x63B8D85, "#232 FDE"),
                        (0x63EC890, 0x63EC8A3, "#252 r28_wait"),
                        (0x63D9700, 0x63D987B, "#215 handler FDE")]:
        for (ms, me) in mine:
            if ms < e and s < me:
                fail("overlap with %s" % lbl)
    if not any(f.startswith("overlap with") for f in failures):
        ok("explicit overlap checks (#232, #252, #215)")

    # MANIFEST hashes.
    man_path = os.path.join(PACKET_DIR, "MANIFEST.sha256")
    try:
        man_lines = open(man_path).read().splitlines()
    except Exception as e:
        fail("cannot read MANIFEST: %s" % e)
        man_lines = []
    for line in man_lines:
        parts = line.split(None, 1)
        if len(parts) != 2:
            fail("bad MANIFEST line: %r" % line)
            continue
        want_hash, relpath = parts[0], parts[1].strip()
        fpath = os.path.normpath(os.path.join(PACKET_DIR, relpath))
        if not os.path.isfile(fpath):
            fail("MANIFEST missing file %s" % relpath)
            continue
        got = hashlib.sha256(open(fpath, "rb").read()).hexdigest()
        if got != want_hash:
            fail("MANIFEST hash mismatch %s" % relpath)
    if man_lines and not any(f.startswith("MANIFEST") for f in failures):
        ok("MANIFEST hashes (%d entries)" % len(man_lines))

    if failures:
        print("VERIFIER FAIL (%d PASS, %d FAIL)" % (len(passes), len(failures)))
        for f in failures:
            print("FAIL: " + f)
        return 1
    print("VERIFIER OK: %d PASS, 0 FAIL" % len(passes))
    return 0


if __name__ == "__main__":
    sys.exit(main())

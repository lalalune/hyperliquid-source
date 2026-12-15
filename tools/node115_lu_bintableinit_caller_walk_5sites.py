#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-5sites-walk.

Byte reads only. Never executes the target binary. Checks the target
binary identity, the .eh_frame bounds of FDE 0x63bd8c0..0x63be4ce,
the raw-byte exhibit, the objdump exhibit census (661 strict lines,
23 calls, 5 bin_table_init sites, 5 lu-miss sites, 1 ret), the
null-context branch shape at every bin_table_init site, records.json
consistency, the .rela.dyn census, disjointness against prior
packets, the slug collision check, and the raw-e8 census ranking.

Environment overrides (used by the unit tests):
  HL279_ROOT: worktree root (default: parent of this file's dir).
  HL279_PRIOR_ROOTS: colon-separated dirs holding prior records.json
    files (default: this worktree's research/work-items plus every
    ~/workspace/hl-wt-calls*/research/work-items directory).
"""

import bisect
import glob
import hashlib
import json
import os
import re
import struct
import sys
from collections import Counter

SLUG = "RE-001-node115-lu-bintableinit-caller-5sites-walk"
ROOT = os.environ.get("HL279_ROOT") or os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECTED_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105896032
FDE_START = 0x63BD8C0
FDE_END = 0x63BE4CE
BTI = 0x63D9880
LU_MISS = 0x63D9700
EXPECTED_STRICT = 661
EXPECTED_CALLS = 23
EXPECTED_SITES = [0x63BDBCD, 0x63BDEA5, 0x63BDF68, 0x63BE099, 0x63BE24A]
EXPECTED_BLOCKS = [0x63BDBC0, 0x63BDE98, 0x63BDF5C, 0x63BE08D, 0x63BE23E]
EXPECTED_JE = [0x63BD91C, 0x63BDAE2, 0x63BDCDA, 0x63BDDB3, 0x63BDC67]
EXPECTED_REJOINS = [0x63BD922, 0x63BDAE8, 0x63BDCE0, 0x63BDDB9, 0x63BDC6D]
EXPECTED_MISS = [0x63BE1EE, 0x63BE362, 0x63BE44E, 0x63BE487, 0x63BE4C0]
EXPECTED_MISS_REJOINS = [0x63BD959, 0x63BDB21, 0x63BDCA8, 0x63BDD16, 0x63BDCA8]
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
CALL_RE = re.compile(r"^\s*([0-9a-f]+):\t[0-9a-f ]+\tcall\s+([0-9a-f]+)")
RET_RE = re.compile(r"^\s*([0-9a-f]+):\t[0-9a-f ]+\tret\s*$")

FAILURES = []
PASSES = []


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
    _exact_int(BTI, "bti", 1 << 64, -(1 << 63))
    if type(CALL_RE).__name__ != "Pattern":
        raise ValueError("call re must be an exact pattern")
    _exact_list(EXPECTED_BLOCKS, "expected blocks")
    _exact_pinned(EXPECTED_BLOCKS, "expected blocks")
    _exact_int(EXPECTED_CALLS, "expected calls", 1 << 64, -(1 << 63))
    _exact_list(EXPECTED_JE, "expected je")
    _exact_pinned(EXPECTED_JE, "expected je")
    _exact_list(EXPECTED_MISS, "expected miss")
    _exact_pinned(EXPECTED_MISS, "expected miss")
    _exact_list(EXPECTED_MISS_REJOINS, "expected miss rejoins")
    _exact_pinned(EXPECTED_MISS_REJOINS, "expected miss rejoins")
    _exact_list(EXPECTED_REJOINS, "expected rejoins")
    _exact_pinned(EXPECTED_REJOINS, "expected rejoins")
    _exact_str(EXPECTED_SHA, "expected sha")
    _exact_list(EXPECTED_SITES, "expected sites")
    _exact_pinned(EXPECTED_SITES, "expected sites")
    _exact_int(EXPECTED_SIZE, "expected size", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_STRICT, "expected strict", 1 << 64, -(1 << 63))
    _exact_list(FAILURES, "failures")
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_dict(FSIZE, "fsize")
    _exact_pinned(FSIZE, "fsize")
    _exact_int(LU_MISS, "lu miss", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_list(PASSES, "passes")
    if type(RANGE_RE).__name__ != "Pattern":
        raise ValueError("range re must be an exact pattern")
    if type(RET_RE).__name__ != "Pattern":
        raise ValueError("ret re must be an exact pattern")
    _exact_str(ROOT, "root")
    _exact_set(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_str(SLUG, "slug")
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "ok")
    _exact_value(detail, "detail")
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + detail) if detail else ""))
    if ok:
        PASSES.append(name)
    else:
        FAILURES.append(name)


# ---------------------------------------------------------------- ELF parsing
def uleb(buf, p):
    _exact_image_data(buf)
    _exact_int(p, "offset", 1 << 128, -(1 << 128))
    r = 0
    s = 0
    while True:
        b = buf[p]
        p += 1
        r |= (b & 0x7F) << s
        if not (b & 0x80):
            break
        s += 7
    return r, p


def sleb(buf, p):
    _exact_image_data(buf)
    _exact_int(p, "offset", 1 << 128, -(1 << 128))
    r = 0
    s = 0
    while True:
        b = buf[p]
        p += 1
        r |= (b & 0x7F) << s
        s += 7
        if not (b & 0x80):
            if b & 0x40:
                r |= -(1 << s)
            break
    return r, p


FSIZE = {0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8, 0x00: 8}


def read_enc(buf, p, enc):
    _exact_image_data(buf)
    _exact_int(p, "offset", 1 << 128, -(1 << 128))
    _exact_int(enc, "encoding", 1 << 128, -(1 << 128))
    fmt = enc & 0x0F
    if fmt == 0x01:
        return uleb(buf, p)
    if fmt == 0x09:
        return sleb(buf, p)
    n = FSIZE[fmt]
    signed = fmt in (0x0A, 0x0B, 0x0C)
    return int.from_bytes(buf[p:p + n], "little", signed=signed), p + n


def parse_sections(data):
    _exact_image_data(data)
    _exact_tables()
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", data[0x3A:0x40])
    raw = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, _typ, _flags, addr, off, size = struct.unpack("<IIQQQQ", data[o:o + 40])
        raw.append((name, addr, off, size))
    str_off = raw[e_shstrndx][2]
    str_size = raw[e_shstrndx][3]
    strtab = data[str_off:str_off + str_size]
    secs = {}
    for name, addr, off, size in raw:
        end = strtab.index(b"\0", name)
        secs[strtab[name:end].decode()] = (addr, off, size)
    return secs


def parse_fdes(data, secs):
    _exact_image_data(data)
    _exact_dict(secs, "sections")
    _exact_value(secs, "sections")
    eh_addr, eh_off, eh_size = secs[".eh_frame"]
    cies = {}
    fdes = []
    p = eh_off
    end = eh_off + eh_size
    while p < end:
        entry_off = p
        length = struct.unpack("<I", data[p:p + 4])[0]
        if length == 0:
            break
        if length == 0xFFFFFFFF:
            raise ValueError("extended .eh_frame entry unsupported")
        cie_id = struct.unpack("<I", data[p + 4:p + 8])[0]
        if cie_id == 0:
            q = p + 8
            ver = data[q]
            q += 1
            aug_end = data.index(b"\0", q)
            aug = data[q:aug_end].decode()
            q = aug_end + 1
            _, q = uleb(data, q)
            _, q = sleb(data, q)
            if ver == 1:
                q += 1
            else:
                _, q = uleb(data, q)
            enc = None
            if aug.startswith("z"):
                _alen, q = uleb(data, q)
                qi = q
                if "P" in aug:
                    penc = data[qi]
                    qi += 1
                    _, qi = read_enc(data, qi, penc)
                if "L" in aug:
                    qi += 1
                if "R" in aug:
                    enc = data[qi]
                    qi += 1
                if "B" in aug:
                    qi += 1
            cies[entry_off] = enc
        else:
            cie_off = (entry_off + 4) - cie_id
            enc = cies.get(cie_off)
            if enc is None:
                raise ValueError("FDE at %s has unknown CIE" % hex(entry_off))
            f = p + 8
            field_va = eh_addr + (f - eh_off)
            init, f2 = read_enc(data, f, enc)
            if enc & 0x70 == 0x10:
                init += field_va
            rng, _ = read_enc(data, f2, enc & 0x0F)
            fdes.append((init, init + rng))
        p = entry_off + 4 + length
    fdes.sort()
    return fdes


# ------------------------------------------------------- prior-range collector
# Range-only collection (packets #253/#259 lessons): string range fields
# and [start, end] lists are collected wherever they appear outside
# skipped subtrees; dict start/end pairs are collected ONLY inside
# exhibits/windows containers or a dict literally named "window".
# Enclosing-fde annotations, census/cited-only metadata, next-caller
# pointers, and scan descriptors (direct_reference_scan, text_scan)
# are never claims and are never collected.
SKIP_KEYS = {"cited_not_claimed", "cited", "census", "raw_e8_census_top",
             "next_caller", "next_question", "fde",
             "direct_reference_scan", "text_scan", "cfg_edges"}
RANGE_RE = re.compile(r"^0x[0-9a-f]+\.\.0x[0-9a-f]+$")


def is_addr(v):
    if type(v) not in (str, int):
        raise ValueError("address must be exact text or an exact integer")
    if isinstance(v, str):
        return re.match(r"^0x[0-9a-f]+$", v) is not None and len(v) > 4
    return isinstance(v, int) and v > 0x100000


def _pair(s, e):
    if type(s) is int:
        _exact_int(s, "start", 1 << 128, -(1 << 128))
    elif type(s) is not str:
        raise ValueError("value must be exact text or an exact integer")
    if type(e) is int:
        _exact_int(e, "end", 1 << 128, -(1 << 128))
    elif type(e) is not str:
        raise ValueError("value must be exact text or an exact integer")
    s = int(s, 16) if isinstance(s, str) else s
    e = int(e, 16) if isinstance(e, str) else e
    return (s, e) if s < e else None


def collect_ranges(node, path="", in_window=False, parent_key=""):
    _exact_str(path, "path")
    _exact_bool(in_window, "in window")
    _exact_str(parent_key, "parent key")
    if isinstance(node, (dict, list, str)) and type(node) not in (dict, list, str):
        raise ValueError("record must be an exact dict, list or text")
    out = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k in SKIP_KEYS:
                continue
            out += collect_ranges(
                v, path + "/" + k,
                in_window or k in ("exhibits", "windows"), k)
        if "start" in node and "end" in node \
                and is_addr(node["start"]) and is_addr(node["end"]) \
                and (in_window or parent_key == "window"):
            pair = _pair(node["start"], node["end"])
            if pair:
                out.append(pair + (path,))
    elif isinstance(node, list):
        if len(node) == 2 and is_addr(node[0]) and is_addr(node[1]):
            pair = _pair(node[0], node[1])
            if pair:
                out.append(pair + (path,))
        for item in node:
            out += collect_ranges(item, path, in_window, parent_key)
    elif isinstance(node, str) and RANGE_RE.match(node):
        s, e = node.split("..")
        out.append((int(s, 16), int(e, 16), path))
    return out


def prior_records():
    _exact_tables()
    roots = os.environ.get("HL279_PRIOR_ROOTS")
    if roots:
        dirs = roots.split(os.pathsep)
    else:
        dirs = [os.path.join(ROOT, "research", "work-items")]
        dirs += glob.glob(os.path.join(os.path.expanduser("~"), "workspace",
                                       "hl-wt-calls*", "research", "work-items"))
    found = []
    for d in dirs:
        for path in glob.glob(os.path.join(d, "*", "records.json")):
            found.append(path)
    return found


def main():
    _exact_tables()
    with open(BINARY, "rb") as fh:
        data = fh.read()
    check("binary size", len(data) == EXPECTED_SIZE, str(len(data)))
    check("binary sha256",
          hashlib.sha256(data).hexdigest() == EXPECTED_SHA)

    secs = parse_sections(data)
    fdes = parse_fdes(data, secs)
    check("fde count sane", len(fdes) > 100000, str(len(fdes)))
    check("target fde present", (FDE_START, FDE_END) in fdes)
    idx = bisect.bisect_left([f[0] for f in fdes], FDE_START)
    if idx > 0:
        prev = fdes[idx - 1]
        gap = data[prev[1] - 0x1000:FDE_START - 0x1000]
        check("gap before fde", prev[1] == 0x63BD8B5
              and len(gap) == 11 and set(gap) == {0xCC},
              "prev ends %s gap %d" % (hex(prev[1]), len(gap)))
    if idx + 1 < len(fdes):
        nxt = fdes[idx + 1]
        pad = data[FDE_END - 0x1000:nxt[0] - 0x1000]
        check("padding after fde", nxt[0] == 0x63BE4D0
              and len(pad) == 2 and set(pad) == {0xCC},
              "next starts %s pad %d" % (hex(nxt[0]), len(pad)))
    check("fde byte size", FDE_END - FDE_START == 3086,
          str(FDE_END - FDE_START))

    hex_path = os.path.join(PACKET, "bintableinit_caller_walk_5sites.hex")
    with open(hex_path, "rb") as fh:
        exhibit = fh.read()
    expect = data[FDE_START - 0x1000:FDE_START - 0x1000 + 3086]
    check("hex exhibit bytes", exhibit == expect,
          "len %d vs %d" % (len(exhibit), len(expect)))
    check("hex exhibit length", len(exhibit) == 3086)

    obj_path = os.path.join(PACKET, "bintableinit_caller_walk_5sites.objdump.txt")
    with open(obj_path) as fh:
        obj_lines = fh.read().splitlines()
    strict = [ln for ln in obj_lines if STRICT_RE.match(ln)]
    check("strict count", len(strict) == EXPECTED_STRICT, str(len(strict)))
    calls = []
    for ln in obj_lines:
        m = CALL_RE.match(ln)
        if m:
            calls.append((int(m.group(1), 16), int(m.group(2), 16)))
    check("call count", len(calls) == EXPECTED_CALLS, str(len(calls)))
    bti = sorted(a for a, t in calls if t == BTI)
    check("bin_table_init sites", bti == EXPECTED_SITES,
          ",".join(hex(a) for a in bti))
    miss = [a for a, t in calls if t == LU_MISS]
    check("lu-miss sites", miss == EXPECTED_MISS,
          ",".join(hex(a) for a in miss))
    rets = [int(m.group(1), 16) for ln in obj_lines
            for m in [RET_RE.match(ln)] if m]
    check("ret count and address", rets == [0x63BDAD2],
          ",".join(hex(r) for r in rets))
    check("stack_chk_fail call present",
          any(t == 0x63F0D70 for _a, t in calls))
    check("canary check present",
          any("0x1a8(%rsp)" in ln for ln in obj_lines))
    # Null-context branch shape: each site block is the target of a
    # je whose preceding test is rdi (entry) or r15 (variants),
    # and each site passes lea 0x20(%rsp) in rdi.
    by_addr = {}
    for i, ln in enumerate(obj_lines):
        m = re.match(r"^\s*([0-9a-f]+):", ln)
        if m:
            by_addr[int(m.group(1), 16)] = i
    for site, block, je_addr, rejoin in zip(
            EXPECTED_SITES, EXPECTED_BLOCKS, EXPECTED_JE, EXPECTED_REJOINS):
        si = by_addr.get(site)
        bi = by_addr.get(block)
        ji = by_addr.get(je_addr)
        ok = si is not None and bi is not None and ji is not None
        if ok:
            block_lines = obj_lines[bi:si + 1]
            ok = any("lea    0x20(%rsp)" in ln for ln in block_lines) \
                and any("mov    %rbx,%rdi" in ln or "mov    %rbp,%rdi" in ln
                        or "mov    %r13,%rdi" in ln for ln in block_lines)
            je_line = obj_lines[ji]
            ok = ok and ("\tje" in je_line) \
                and (("%x" % block) in je_line)
            test_lines = obj_lines[max(0, ji - 2):ji]
            ok = ok and any("test   %rdi,%rdi" in ln
                            or "test   %r15,%r15" in ln for ln in test_lines)
            # rejoin: the instruction after the call jumps to it.
            after = obj_lines[si + 1:si + 4]
            ok = ok and any(("%x" % rejoin) in ln and "\tjmp" in ln
                            for ln in after)
        check("null-context branch at %s" % hex(site), ok)
    # Lu-miss rejoin shape: the instruction after each miss call
    # restores r11d and jumps to the recorded rejoin.
    for site, rejoin in zip(EXPECTED_MISS, EXPECTED_MISS_REJOINS):
        si = by_addr.get(site)
        ok = si is not None and any(
            ("%x" % rejoin) in ln and "\tjmp" in ln
            for ln in obj_lines[si + 1:si + 4])
        check("lu-miss rejoin at %s" % hex(site), ok)

    with open(os.path.join(PACKET, "records.json")) as fh:
        rec = json.load(fh)
    check("records fde", rec["fde"]["start"] == "0x63bd8c0"
          and rec["fde"]["end"] == "0x63be4ce"
          and rec["fde"]["bytes"] == 3086
          and rec["fde"]["strict"] == 661
          and rec["fde"]["calls"] == 23
          and rec["fde"]["rets"] == 1)
    check("records sites",
          [s["site"] for s in rec["bin_table_init_sites"]] ==
          ["0x63bdbcd", "0x63bdea5", "0x63bdf68",
           "0x63be099", "0x63be24a"])
    check("records miss sites",
          [s["site"] for s in rec["lu_miss_sites"]] ==
          ["0x63be1ee", "0x63be362", "0x63be44e",
           "0x63be487", "0x63be4c0"])
    check("records target sha", rec["target"]["sha256"] == EXPECTED_SHA)
    check("records prior pointer verified",
          rec["prior_pointer_verified"]["claimed_bytes"] == 3086
          and rec["prior_pointer_verified"]["verified_bytes"] == 3086)

    rela_addr, rela_off, rela_size = secs[".rela.dyn"]
    total = rela_size // 24
    rel_count = 0
    for i in range(total):
        info = struct.unpack("<Q", data[rela_off + i * 24 + 8:
                                        rela_off + i * 24 + 16])[0]
        if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
            rel_count += 1
    check("rela.dyn total", total == 60723, str(total))
    check("rela.dyn relative", rel_count == 59534, str(rel_count))

    # Disjointness: own records excluded by identical bytes.
    with open(os.path.join(PACKET, "records.json"), "rb") as fh:
        own_bytes = fh.read()
    overlaps = []
    for path in prior_records():
        with open(path, "rb") as fh:
            raw = fh.read()
        if raw == own_bytes:
            continue
        try:
            prior = json.loads(raw)
        except ValueError:
            continue
        for (s, e, pth) in collect_ranges(prior):
            if s < FDE_END and FDE_START < e:
                overlaps.append((path, hex(s), hex(e), pth))
    check("disjoint from priors", not overlaps, str(overlaps[:3]))

    # Slug collision: another directory with this slug but different bytes.
    collision = False
    roots = os.environ.get("HL279_PRIOR_ROOTS")
    dirs = roots.split(os.pathsep) if roots else [
        os.path.join(ROOT, "research", "work-items")] + glob.glob(
        os.path.join(os.path.expanduser("~"), "workspace",
                      "hl-wt-calls*", "research", "work-items"))
    for d in dirs:
        cand = os.path.join(d, SLUG, "records.json")
        if os.path.exists(cand):
            with open(cand, "rb") as fh:
                if fh.read() != own_bytes:
                    collision = True
    check("slug no collision", not collision)

    # Raw-e8 census for bin_table_init, grouped by enclosing FDE.
    text_addr, text_off, text_size = secs[".text"]
    text = data[text_off:text_off + text_size]
    starts = [f[0] for f in fdes]
    cnt = Counter()
    i = -1
    while True:
        i = text.find(b"\xe8", i + 1)
        if i < 0:
            break
        if i + 5 > len(text):
            break
        va = text_addr + i
        rel = struct.unpack("<i", text[i + 1:i + 5])[0]
        if va + 5 + rel == BTI:
            j = bisect.bisect_right(starts, va) - 1
            if j >= 0 and fdes[j][0] <= va < fdes[j][1]:
                cnt[fdes[j]] += 1
    check("raw-e8 this fde", cnt[(FDE_START, FDE_END)] == 5,
          str(cnt[(FDE_START, FDE_END)]))
    expect_rank = {(0x63CBA10, 0x63CCD22): 10, (0x63C9C80, 0x63CB146): 8,
                   (0x63CE8C0, 0x63CF8BC): 6, (0x63D4BBE, 0x63D5428): 6,
                   (FDE_START, FDE_END): 5,
                   (0x63CB150, 0x63CBA04): 4}
    check("raw-e8 ranking",
          all(cnt[k] == v for k, v in expect_rank.items()),
          str({hex(k[0]): cnt[k] for k in expect_rank}))

    # MANIFEST entries resolve and hash-match; MANIFEST excludes itself.
    manifest = os.path.join(PACKET, "MANIFEST.sha256")
    with open(manifest) as fh:
        entries = [ln.split() for ln in fh if ln.strip()]
    check("manifest entry count", len(entries) == 7, str(len(entries)))
    ok = True
    for digest, rel in entries:
        target = os.path.normpath(os.path.join(PACKET, rel))
        if not os.path.exists(target):
            ok = False
            break
        with open(target, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != digest:
                ok = False
                break
    check("manifest digests", ok)
    check("manifest excludes itself",
          not any("MANIFEST.sha256" in rel for _d, rel in entries))

    print("PASS count: %d, FAIL count: %d" % (len(PASSES), len(FAILURES)))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())

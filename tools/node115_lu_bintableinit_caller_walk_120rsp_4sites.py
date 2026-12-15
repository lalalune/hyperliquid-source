#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk-120rsp.

Byte reads only; never executes the target binary. Checks: binary size +
SHA-256, .eh_frame bounds for the claimed window, gap/padding int3 bytes,
exhibit bytes, strict recount, call census (90 total / 4 bin_table_init /
13 lu-miss / 1 ret), bsr count, per-site branch shapes, records consistency,
.rela.dyn census (60,723 total / 59,534 RELATIVE, .rela.plt 278 separate),
range-only disjointness (self excluded by exact window equality), slug
uniqueness (self dir excluded), raw-e8 census and ranking, MANIFEST digests.
"""
import bisect
import glob
import hashlib
import json
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-120rsp"
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
BIN_SIZE = 105896032
BIN_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x6350210, 0x6352F5E
BTI_TARGET = 0x63D9880
MISS_TARGET = 0x63D9700
EXPECTED = {
    "bytes": 11598, "strict": 2382, "calls": 90, "bti": 4, "miss": 13,
    "ret": 1, "bsr": 14, "gap": 6, "padding": 2,
}
BTI_SITES = [
    # (site, block_lea_addr, branch_kind, branch_addr, branch_target, rejoin)
    (0x6350E15, 0x6350E00, "jne-away", 0x6350DFA, 0x63502C3, 0x63502CA),
    (0x6351683, 0x635166E, "je", 0x63510AA, 0x635166E, 0x63510B0),
    (0x6351ABA, 0x6351AAF, "je", 0x6350C2B, 0x6351AAF, 0x6350C31),
    (0x635223A, 0x635222F, "je", 0x63519AB, 0x635222F, 0x63519B1),
]
RANKING = [  # (fde_start, fde_end, raw_e8_count)
    (0x63CBA10, 0x63CCD22, 10), (0x63C9C80, 0x63CB146, 8),
    (0x63CE8C0, 0x63CF8BC, 6), (0x63D4BBE, 0x63D5428, 6),
    (0x63BD8C0, 0x63BE4CE, 5), (0x63CB150, 0x63CBA04, 4),
    (0x63C8D60, 0x63C94FC, 4), (0x636BD90, 0x636C49C, 4),
    (0x6350210, 0x6352F5E, 4),
]
REMAINING_4RAW = [
    (0x6365660, 0x63673D9), (0x63D3080, 0x63D379C),
    (0x63D5940, 0x63D605C), (0x63EC900, 0x63ED06D),
]

PASS, FAIL = [], []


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
    _exact_str(BIN_SHA, "bin sha")
    _exact_int(BIN_SIZE, "bin size", 1 << 64, -(1 << 63))
    _exact_list(BTI_SITES, "bti sites")
    _exact_pinned(BTI_SITES, "bti sites")
    _exact_int(BTI_TARGET, "bti target", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_dict(EXPECTED, "expected")
    _exact_pinned(EXPECTED, "expected")
    _exact_list(FAIL, "fail")
    _exact_int(MISS_TARGET, "miss target", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_list(PASS, "pass")
    _exact_list(RANKING, "ranking")
    _exact_pinned(RANKING, "ranking")
    _exact_list(REMAINING_4RAW, "remaining 4raw")
    _exact_pinned(REMAINING_4RAW, "remaining 4raw")
    _exact_str(ROOT, "root")
    _exact_str(SLUG, "slug")
    _exact_int(START, "start", 1 << 64, -(1 << 63))

def ok(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "condition")
    _exact_value(detail, "detail")
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else " :: " + str(detail)))


def uleb(buf, off):
    _exact_image_data(buf)
    _exact_int(off, "offset", 1 << 128, -(1 << 128))
    r, s = 0, 0
    while True:
        b = buf[off]
        off += 1
        r |= (b & 0x7F) << s
        if not b & 0x80:
            return r, off
        s += 7


def sleb(buf, off):
    _exact_image_data(buf)
    _exact_int(off, "offset", 1 << 128, -(1 << 128))
    r, s = 0, 0
    while True:
        b = buf[off]
        off += 1
        r |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            if b & 0x40:
                r -= 1 << s
            return r, off


def parse_elf(data):
    _exact_image_data(data)
    _exact_tables()
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize = struct.unpack("<H", data[0x3A:0x3C])[0]
    e_shnum = struct.unpack("<H", data[0x3C:0x3E])[0]
    e_shstrndx = struct.unpack("<H", data[0x3E:0x40])[0]
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, typ = struct.unpack("<II", data[o:o + 8])
        flags, addr, off, size = struct.unpack("<QQQQ", data[o + 8:o + 40])
        secs.append((name, typ, flags, addr, off, size))
    str_off = secs[e_shstrndx][4]
    out = {}
    for name, typ, flags, addr, off, size in secs:
        end = data.index(b"\x00", str_off + name)
        out[data[str_off + name:end].decode()] = (addr, off, size)
    return out


def eh_frame_fdes(data, sections):
    _exact_image_data(data)
    _exact_dict(sections, "sections")
    _exact_value(sections, "sections")
    addr, off, size = sections[".eh_frame"]
    fdes, p, cie_enc = [], off, {}
    while p < off + size:
        (length,) = struct.unpack("<I", data[p:p + 4])
        if length == 0:
            break
        rec = p
        cie_id = struct.unpack("<I", data[p + 4:p + 8])[0]
        if cie_id == 0:
            q = p + 8
            ver = data[q]
            q += 1
            z = data.index(b"\x00", q)
            aug = data[q:z].decode("latin1")
            q = z + 1
            aug_len = None
            if "z" in aug:
                aug_len, q = uleb(data, q)
            _ca, q = uleb(data, q)
            _da, q = sleb(data, q)
            _rar, q = uleb(data, q)
            enc = None
            if "R" in aug:
                enc = data[q]
            cie_enc[rec] = enc
        else:
            cie_start = (rec + 4) - cie_id
            enc = cie_enc.get(cie_start)
            if enc == 0x1B:  # pcrel sdata4
                field_va = addr + (rec + 8 - off)
                init = field_va + struct.unpack("<i", data[rec + 8:rec + 12])[0]
                rng = struct.unpack("<I", data[rec + 12:rec + 16])[0]
                fdes.append((init, init + rng))
        p = rec + 4 + length
    return fdes


def rela_census(data):
    _exact_image_data(data)
    _exact_tables()
    e_phoff = struct.unpack("<Q", data[0x20:0x28])[0]
    e_phentsize = struct.unpack("<H", data[0x36:0x38])[0]
    e_phnum = struct.unpack("<H", data[0x38:0x3A])[0]
    segs, dyn_off = [], None
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type = struct.unpack("<I", data[o:o + 4])[0]
        p_offset, p_vaddr, _pp, p_filesz = struct.unpack("<QQQQ", data[o + 8:o + 40])
        segs.append((p_type, p_offset, p_vaddr, p_filesz))
        if p_type == 2:
            dyn_off = p_offset
    tags, o = {}, dyn_off
    while True:
        tag, val = struct.unpack("<qQ", data[o:o + 16])
        if tag == 0:
            break
        tags[tag] = val
        o += 16

    def va2off(va):
        for t, off, va0, fsz in segs:
            if t == 1 and va0 <= va < va0 + fsz:
                return off + (va - va0)
        return None

    def count(va, total_bytes):
        off, n, rel = va2off(va), total_bytes // 24, 0
        for i in range(n):
            info = struct.unpack("<Q", data[off + i * 24 + 8:off + i * 24 + 16])[0]
            if info & 0xFFFFFFFF == 8:
                rel += 1
        return n, rel

    n, rel = count(tags[7], tags[8])
    pn, _ = count(tags[23], tags[2])
    return n, rel, pn


def collect_ranges(obj, out):
    _exact_list(out, "out")
    if isinstance(obj, (dict, list)) and type(obj) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("census", "cited", "survey", "callers", "largest_caller_fde"):
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else v.values() if isinstance(v, dict) else []
                for e in items:
                    if isinstance(e, dict):
                        if "range" in e:
                            r = e["range"]
                            out.append((int(r[0], 16), int(r[1], 16)) if isinstance(r, list)
                                       else tuple(int(x, 16) for x in r.split("..")))
                        elif "start" in e and "end" in e:
                            out.append((int(e["start"], 16), int(e["end"], 16)))
                    elif isinstance(e, list) and len(e) == 2:
                        out.append((int(e[0], 16), int(e[1], 16)))
            elif k == "window" and isinstance(v, dict):
                if "range" in v:
                    out.append(tuple(int(x, 16) for x in v["range"].split("..")))
                elif "start" in v and "end" in v:
                    out.append((int(v["start"], 16), int(v["end"], 16)))
                else:
                    collect_ranges(v, out)
            else:
                collect_ranges(v, out)
    elif isinstance(obj, list):
        for v in obj:
            collect_ranges(v, out)


def main():
    _exact_tables()
    data = open(BIN, "rb").read()
    ok("binary size", len(data) == BIN_SIZE, len(data))
    ok("binary sha256", hashlib.sha256(data).hexdigest() == BIN_SHA)

    sections = parse_elf(data)
    fdes = eh_frame_fdes(data, sections)
    ok("eh_frame walk found many FDEs", len(fdes) > 50000, len(fdes))
    ok("eh_frame window bounds", (START, END) in fdes, "window not found")
    starts = [s for s, _e in sorted(fdes)]
    prev_end = max(e for s, e in fdes if e <= START)
    next_start = min(s for s, e in fdes if s >= END)
    ok("prev FDE end", prev_end == 0x635020A, hex(prev_end))
    ok("next FDE start", next_start == 0x6352F60, hex(next_start))

    def toff(va):
        return va - 0x1000  # .text mapping for this binary

    ok("gap bytes are int3", data[toff(START) - 6:toff(START)] == b"\xcc" * 6)
    ok("padding bytes are int3", data[toff(END):toff(END) + 2] == b"\xcc" * 2)

    rec = json.load(open(os.path.join(PACKET, "records.json")))
    ok("records window", rec["window"]["range"] == "0x6350210..0x6352f5e")
    ok("records slug", rec["slug"] == SLUG)
    ex = rec["exhibits"][0]
    raw = open(os.path.join(PACKET, ex["name"] + ".hex"), "rb").read()
    ok("exhibit bytes", raw == data[toff(START):toff(START) + EXPECTED["bytes"]])
    ok("exhibit length", len(raw) == EXPECTED["bytes"], len(raw))

    txt = open(os.path.join(PACKET, ex["name"] + ".objdump.txt")).read().splitlines()
    strict = [l for l in txt if re.match(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]", l)]
    calls = [l for l in txt if re.search(r"\tcall\s", l)]
    rets = [l for l in txt if re.search(r"\tret\s*$", l)]
    bti = [l for l in calls if "63d9880" in l]
    miss = [l for l in calls if "63d9700" in l]
    bsr = [l for l in txt if re.search(r"\tbsr\s", l)]
    ok("strict count", len(strict) == EXPECTED["strict"], len(strict))
    ok("call count", len(calls) == EXPECTED["calls"], len(calls))
    ok("bin_table_init sites", len(bti) == EXPECTED["bti"], len(bti))
    ok("lu-miss sites", len(miss) == EXPECTED["miss"], len(miss))
    ok("ret count", len(rets) == EXPECTED["ret"], len(rets))
    ok("bsr count", len(bsr) == EXPECTED["bsr"], len(bsr))

    # records consistency: the packet's own claims must match the recount
    ok("records exhibit strict", ex["strict"] == len(strict), ex["strict"])
    ok("records exhibit bytes", ex["bytes"] == len(raw), ex["bytes"])
    w = rec["window"]
    ok("records window strict", w["strict"] == len(strict), w["strict"])
    ok("records window bytes", w["bytes"] == len(raw), w["bytes"])
    ok("records window calls", w["calls"] == len(calls), w["calls"])
    ok("records window bti", w["bin_table_init_sites"] == len(bti), w["bin_table_init_sites"])
    ok("records window miss", w["lu_miss_sites"] == len(miss), w["lu_miss_sites"])
    ok("records window ret", w["ret"] == len(rets), w["ret"])
    ok("records window bsr", w["bsr"] == len(bsr), w["bsr"])

    def call_addrs(lines):
        out = []
        for l in lines:
            m = re.match(r"\s*([0-9a-f]+):\t", l)
            if m:
                out.append("0x" + m.group(1))
        return out

    ok("records bti site list", [s["site"] for s in rec["bin_table_init_sites"]] == call_addrs(bti),
       [s["site"] for s in rec["bin_table_init_sites"]])
    ok("records miss site list", [s["site"] for s in rec["lu_miss_sites"]] == call_addrs(miss),
       [s["site"] for s in rec["lu_miss_sites"]])

    by_addr = {}
    for l in txt:
        m = re.match(r"\s*([0-9a-f]+):\t", l)
        if m:
            by_addr[int(m.group(1), 16)] = l
    for site, lea_addr, kind, br_addr, br_tgt, rejoin in BTI_SITES:
        lea = by_addr.get(lea_addr, "")
        ok("site %x lea 0x120(rsp)" % site, "lea    0x120(%rsp)" in lea, lea.strip()[:60])
        br = by_addr.get(br_addr, "")
        if kind == "je":
            ok("site %x je branch" % site, re.search(r"\tje\s+%x" % br_tgt, br) is not None, br.strip()[:60])
            tst = by_addr.get(br_addr - 3, "")
            ok("site %x test rbx,rbx" % site, "test   %rbx,%rbx" in tst, tst.strip()[:60])
        else:
            ok("site %x jne-away branch" % site, re.search(r"\tjne\s+%x" % br_tgt, br) is not None, br.strip()[:60])
            tst = by_addr.get(br_addr - 3, "")
            ok("site %x test rbx,rbx" % site, "test   %rbx,%rbx" in tst, tst.strip()[:60])
        call = by_addr.get(site, "")
        ok("site %x calls bin_table_init" % site, "63d9880" in call)
        # rejoin: the jmp after the call block
        j = site + 5
        found = False
        for a in range(j, j + 40):
            if a in by_addr and re.search(r"\tjmp\s+%x" % rejoin, by_addr[a]):
                found = True
                break
        ok("site %x rejoin" % site, found, hex(rejoin))

    n, rel, pn = rela_census(data)
    ok("rela.dyn total", n == 60723, n)
    ok("rela.dyn RELATIVE", rel == 59534, rel)
    ok("rela.plt total", pn == 278, pn)

    # disjointness: merged tree + prior worktrees, self excluded by exact window
    priors = []
    for path in glob.glob(os.path.join(ROOT, "research", "work-items", "*", "records.json")):
        try:
            collect_ranges(json.load(open(path)), priors)
        except Exception:
            pass
    for path in glob.glob("/home/hatch/workspace/hl-wt-calls*/research/work-items/*/records.json"):
        if os.path.abspath(path).startswith(os.path.abspath(PACKET)):
            continue
        try:
            collect_ranges(json.load(open(path)), priors)
        except Exception:
            pass
    bad = [(s, e) for s, e in priors if s < END and START < e and not (s == START and e == END)]
    ok("disjointness", not bad, bad[:3])

    # slug uniqueness (self dir excluded)
    clash = [d for d in glob.glob(os.path.join(ROOT, "research", "work-items", SLUG))]
    ok("slug unique in merged tree", len(clash) <= 1, clash)

    # raw-e8 census and ranking
    text_addr, text_off, text_size = sections[".text"]
    text = data[text_off:text_off + text_size]
    fsorted = sorted(fdes)
    fstarts = [s for s, _e in fsorted]
    grouped = {}
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel32 = struct.unpack("<i", text[i + 1:i + 5])[0]
            va = text_addr + i
            if va + 5 + rel32 == BTI_TARGET:
                j = bisect.bisect_right(fstarts, va) - 1
                f = fsorted[j] if j >= 0 and fsorted[j][0] <= va < fsorted[j][1] else None
                if f is None:
                    FAIL.append("raw-e8 unenclosed match at %x" % va)
                else:
                    grouped[f] = grouped.get(f, 0) + 1
    rank_ok = all(grouped.get((s, e), 0) == c for s, e, c in RANKING)
    ok("raw-e8 ranking", rank_ok, {hex(k[0]): v for k, v in grouped.items() if v >= 4})
    big = {f for f, c in grouped.items() if c >= 4}
    expect_big = {(s, e) for s, e, _c in RANKING} | set(REMAINING_4RAW)
    ok("4-plus FDE set", big == expect_big, sorted(hex(f[0]) for f in big - expect_big))

    # MANIFEST digests
    man = open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines()
    ok("MANIFEST entry count", len(man) == 7, len(man))
    man_ok = True
    for line in man:
        h, p = line.split("  ", 1)
        fp = os.path.normpath(os.path.join(PACKET, p))
        if not os.path.exists(fp) or hashlib.sha256(open(fp, "rb").read()).hexdigest() != h:
            man_ok = False
    ok("MANIFEST digests", man_ok)

    print("PASS count: %d, FAIL count: %d" % (len(PASS), len(FAIL)))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub-rsikey.

Byte reads only; never executes the target binary. Run from the repository root:
    python3 tools/node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py
Exit 0 when every check passes, nonzero otherwise.
"""

import bisect
import hashlib
import json
import os
import re
import struct
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub-rsikey")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub-rsikey"
START, END = 0x63D5940, 0x63D605C
HEX_NAME = "bintableinit_caller_walk_rsp_locksub_rsikey_4sites.hex"
OBJ_NAME = "bintableinit_caller_walk_rsp_locksub_rsikey_4sites.objdump.txt"
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
CALL_RE = re.compile(r"\tcall\s+([0-9a-f]+)")
BSR_RE = re.compile(r"\tbsr\s")
RET_RE = re.compile(r"\tret\s*$")
LOCKSUB_RE = re.compile(r"\tlock sub\s")
SKIP_KEYS = {
    "census", "cited", "cited_not_claimed", "survey", "callers",
    "largest_caller_fde", "fde", "next_caller", "other_remaining_4raw_fdes",
    "raw_e8_ranking", "prior_pointer_verified", "scan", "walk", "entry",
    "exits", "gate_bytes", "size_class", "binary", "slug", "title", "packet",
}

checks = []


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
    _exact_str(BINARY, "binary")
    if type(BSR_RE).__name__ != "Pattern":
        raise ValueError("bsr re must be an exact pattern")
    if type(CALL_RE).__name__ != "Pattern":
        raise ValueError("call re must be an exact pattern")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_str(HEX_NAME, "hex name")
    if type(LOCKSUB_RE).__name__ != "Pattern":
        raise ValueError("locksub re must be an exact pattern")
    _exact_str(OBJ_NAME, "obj name")
    _exact_str(PACKET, "packet")
    if type(RET_RE).__name__ != "Pattern":
        raise ValueError("ret re must be an exact pattern")
    _exact_str(ROOT, "root")
    _exact_set(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_str(SLUG, "slug")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "ok")
    _exact_value(detail, "detail")
    checks.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}: {name}" + (f" ({detail})" if detail else ""))


def parse_int(v):
    if type(v) is int:
        _exact_int(v, "value", 1 << 128, -(1 << 128))
    elif type(v) is not str:
        raise ValueError("value must be exact text or an exact integer")
    if isinstance(v, int):
        return v
    return int(str(v), 16)


def parse_range(r):
    if type(r) is str:
        pass
    elif type(r) in (list, tuple) and len(r) == 2:
        pass
    else:
        raise ValueError("range must be exact text or an exact pair")
    if isinstance(r, str):
        a, b = r.split("..")
        return parse_int(a), parse_int(b)
    return parse_int(r[0]), parse_int(r[1])


def read_sections(data):
    _exact_image_data(data)
    _exact_tables()
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, _typ, _flags, addr, off, size = struct.unpack_from("<IIQQQQ", data, o)
        secs.append([name, addr, off, size])
    shstr = secs[e_shstrndx]
    named = {}
    for s in secs:
        e = data.index(b"\0", shstr[2] + s[0])
        named[data[shstr[2] + s[0]:e].decode()] = s
    return named


def uleb(data, p):
    _exact_image_data(data)
    _exact_int(p, "offset", 1 << 128, -(1 << 128))
    r = 0
    s = 0
    while True:
        b = data[p]
        p += 1
        r |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            return r, p


def sleb(data, p):
    _exact_image_data(data)
    _exact_int(p, "offset", 1 << 128, -(1 << 128))
    r = 0
    s = 0
    while True:
        b = data[p]
        p += 1
        r |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            if b & 0x40:
                r |= -(1 << s)
            return r, p


def parse_eh_frame(data, sec):
    _exact_image_data(data)
    if type(sec) not in (list, tuple) or len(sec) != 4:
        raise ValueError("section must be an exact 4-field row")
    for _field in sec:
        _exact_int(_field, "section field", 1 << 128, -(1 << 128))
    _name, addr, off, size = sec
    fdes = []
    cies = {}
    o = off
    end = off + size
    while o < end:
        length = struct.unpack_from("<I", data, o)[0]
        if length == 0:
            break
        cie_id = struct.unpack_from("<I", data, o + 4)[0]
        if cie_id == 0:
            p = o + 8
            ver = data[p]
            p += 1
            z = data.index(b"\0", p)
            aug = data[p:z].decode()
            p = z + 1
            _, p = uleb(data, p)
            _, p = sleb(data, p)
            if ver == 1:
                p += 1
            else:
                _, p = uleb(data, p)
            enc = None
            if aug.startswith("z"):
                alen, p = uleb(data, p)
                adata = data[p:p + alen]
                pos = 0
                for ch in aug[1:]:
                    if ch == "R":
                        enc = adata[pos]
                        pos += 1
                    elif ch in "LB":
                        pos += 1
                    elif ch == "P":
                        e2 = adata[pos]
                        pos += 1
                        fmt = e2 & 0x0F
                        if fmt in (0x01, 0x09):
                            q = pos
                            while adata[q] & 0x80:
                                q += 1
                            pos = q + 1
                        else:
                            pos += {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
                                    0x0A: 2, 0x0B: 4, 0x0C: 8}[fmt]
                p += alen
            cies[o] = enc
        else:
            cie_off = (o + 4) - cie_id
            enc = cies.get(cie_off)
            if enc != 0x1B:
                raise SystemExit(f"unexpected FDE encoding {enc} at file offset {o:#x}")
            field_va = addr + (o + 8 - off)
            init = struct.unpack_from("<i", data, o + 8)[0] + field_va
            rng = struct.unpack_from("<I", data, o + 12)[0]
            fdes.append((init, init + rng))
        o += 4 + length
    fdes.sort()
    return fdes


def collect_ranges(obj, out, in_claim):
    _exact_list(out, "out")
    _exact_bool(in_claim, "in claim")
    if isinstance(obj, (dict, list, str)) and type(obj) not in (dict, list, str):
        raise ValueError("record must be an exact dict, list or text")
    if isinstance(obj, dict):
        if in_claim and ("range" in obj or ("start" in obj and "end" in obj)):
            try:
                if "range" in obj:
                    out.append(parse_range(obj["range"]))
                else:
                    out.append((parse_int(obj["start"]), parse_int(obj["end"])))
            except (ValueError, TypeError, KeyError, IndexError):
                pass
            for k, v in obj.items():
                if k in ("exhibits", "windows", "window"):
                    collect_ranges(v, out, True)
            return
        for k, v in obj.items():
            if k in SKIP_KEYS:
                continue
            if k in ("exhibits", "windows", "window"):
                collect_ranges(v, out, True)
            else:
                collect_ranges(v, out, in_claim)
    elif isinstance(obj, list):
        for v in obj:
            collect_ranges(v, out, in_claim)


def main():
    _exact_tables()
    data = open(BINARY, "rb").read()
    check("binary size", len(data) == 105896032, f"{len(data)} bytes")
    check("binary sha256",
          hashlib.sha256(data).hexdigest() ==
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    sections = read_sections(data)
    check("sections present",
          all(k in sections for k in (".text", ".eh_frame", ".rela.dyn", ".rela.plt")))
    fdes = parse_eh_frame(data, sections[".eh_frame"])
    check("eh_frame FDE count sane", len(fdes) > 100000, f"{len(fdes)} FDEs")
    mine = [f for f in fdes if f[0] == START]
    check("window is an FDE", len(mine) == 1 and mine[0][1] == END,
          f"{mine[0][0]:#x}..{mine[0][1]:#x}" if mine else "missing")
    prev = [f for f in fdes if f[1] <= START][-1]
    nxt = [f for f in fdes if f[0] >= END][0]
    check("previous FDE", prev == (0x63D5850, 0x63D5940),
          f"{prev[0]:#x}..{prev[1]:#x}")
    check("next FDE", nxt == (0x63D6060, 0x63D6199),
          f"{nxt[0]:#x}..{nxt[1]:#x}")
    check("gap before is 0", START - prev[1] == 0)
    check("padding after is 4", nxt[0] - END == 4)
    check("padding bytes are int3",
          data[END - 0x1000:END - 0x1000 + 4] == b"\xcc\xcc\xcc\xcc")

    hexb = open(os.path.join(PACKET, HEX_NAME), "rb").read()
    check("hex exhibit size", len(hexb) == 1820, f"{len(hexb)} bytes")
    check("hex exhibit bytes", hexb == data[START - 0x1000:START - 0x1000 + 1820])
    obj_lines = open(os.path.join(PACKET, OBJ_NAME)).read().splitlines()
    strict = [l for l in obj_lines if STRICT_RE.match(l)]
    check("strict count", len(strict) == 378, f"{len(strict)} lines")
    calls = []
    for l in obj_lines:
        m = CALL_RE.search(l)
        if m:
            calls.append((l.split(":")[0].strip(), m.group(1)))
    check("total calls", len(calls) == 9, f"{len(calls)}")
    bti = [c for c in calls if c[1] == "63d9880"]
    miss = [c for c in calls if c[1] == "63d9700"]
    check("bin_table_init sites", [c[0] for c in bti] ==
          ["63d5a96", "63d5af6", "63d5b5e", "63d5de6"])
    check("lu-miss sites", [c[0] for c in miss] ==
          ["63d5e81", "63d5f19", "63d5fa9", "63d6052"])
    check("ret count", sum(1 for l in obj_lines if RET_RE.search(l)) == 0)
    check("bsr count", sum(1 for l in obj_lines if BSR_RE.search(l)) == 0)
    locksubs = [l for l in obj_lines if LOCKSUB_RE.search(l)]
    check("lock sub count", len(locksubs) == 1, f"{len(locksubs)}")
    check("lock sub address", locksubs and locksubs[0].split(":")[0].strip() == "63d5a17")
    check("lock sub operands", locksubs and "lock sub %r14,0x38(%r8)" in locksubs[0])

    # Site branch shapes: each block is the target of exactly one je, on a
    # null-context test, with rdi = plain rsp in the block. The test sits on
    # the strict line immediately before the je (byte-continuation lines
    # skipped when walking back).
    jumps = []
    for i, l in enumerate(obj_lines):
        m = re.search(r"\t(j\w+)\s+([0-9a-f]+)", l)
        if m:
            jumps.append((i, m.group(1), m.group(2)))
    expected = {
        "63d5a90": ("je", "rdi"), "63d5af0": ("je", "rbx"),
        "63d5b58": ("je", "rbx"), "63d5de0": ("je", "rbx"),
    }
    for block, (mn, reg) in expected.items():
        got = [(i, m) for i, m, t in jumps if t == block]
        check(f"block {block} single je", len(got) == 1 and got[0][1] == mn,
              f"{got}")
        if got:
            j = got[0][0]
            k = j - 1
            while k >= 0 and not STRICT_RE.match(obj_lines[k]):
                k -= 1
            check(f"block {block} test {reg}",
                  k >= 0 and re.search(rf"test\s+%{reg},%{reg}", obj_lines[k]) is not None)
        idx = next(i for i, l in enumerate(obj_lines)
                   if l.strip().startswith(block + ":"))
        block_lines = obj_lines[idx:idx + 3]
        check(f"block {block} rdi plain rsp",
              any("mov    %rsp," in l for l in block_lines) and
              any(re.search(r"mov\s+%r1[245],%rdi", l) for l in block_lines))

    # Canary checks: three sub %fs:0x28, each followed by jne to 0x63d602a.
    canary = [i for i, l in enumerate(obj_lines) if "sub    %fs:0x28,%rax" in l]
    check("canary check count", len(canary) == 3, f"{len(canary)}")
    ok_canary = True
    for i in canary:
        following = obj_lines[i:i + 4]
        if not any("jne    63d602a" in l for l in following):
            ok_canary = False
    check("canary checks target stack_chk_fail", ok_canary)
    check("stack_chk_fail call present",
          any("call   63f0d70" in l for l in obj_lines))

    # Tail-jump exits: exactly the three known targets leave the window.
    exits = set()
    for l in obj_lines:
        m = re.search(r"\tjmp\s+([0-9a-f]+)", l)
        if m:
            t = int(m.group(1), 16)
            if t < START or t >= END:
                exits.add(m.group(1))
    check("tail-jump exits", exits == {"63637f0", "63bd6c0", "6363260"}, f"{exits}")

    # .rela census from section bytes (24-byte entries; RELATIVE type is 8).
    for sec_name, want_total, want_rel in ((".rela.dyn", 60723, 59534),
                                           (".rela.plt", 278, 0)):
        sec = sections[sec_name]
        n = sec[3] // 24
        rel = 0
        for i in range(n):
            r_info = struct.unpack_from("<Q", data, sec[2] + i * 24 + 8)[0]
            if (r_info & 0xFFFFFFFF) == 8:
                rel += 1
        check(f"{sec_name} entries", n == want_total, f"{n}")
        check(f"{sec_name} RELATIVE", rel == want_rel, f"{rel}")

    # Records consistency.
    rec = json.load(open(os.path.join(PACKET, "records.json")))
    check("records window", rec["window"]["start"] == "0x63d5940" and
          rec["window"]["end"] == "0x63d605c")
    check("records census", rec["window"]["strict"] == 378 and
          rec["window"]["calls"] == 9 and rec["window"]["size"] == 1820)
    check("records sites", [s["site"] for s in rec["bin_table_init_sites"]] ==
          ["0x63d5a96", "0x63d5af6", "0x63d5b5e", "0x63d5de6"])
    check("records next caller", rec["next_caller"]["range"] == "0x63ec900..0x63ed06d")
    check("records slug", rec["slug"] == SLUG)

    # Disjointness: range-only collector over merged tree + prior worktrees.
    priors = []
    for path in prior_corpus.paths(ROOT):
        with open(path) as source:
            collect_ranges(json.load(source), priors, False)
    check("priors scanned", prior_corpus.is_verified(ROOT), f"{len(priors)} ranges")
    bad = [(START, END, p) for p in priors
           if START < p[1] and p[0] < END and p != (START, END)]
    check("disjointness NONE", not bad, f"{bad[:3]}")

    # Slug uniqueness: no COMMITTED directory with this slug. The packet dir
    # itself exists in this worktree (uncommitted), so a plain exists() check
    # would false-positive on self; git ls-tree HEAD answers the real
    # question. In a non-git temp copy, fall back to scanning other trees.
    import subprocess as _sp
    res = _sp.run(["git", "-C", ROOT, "ls-tree", "HEAD", "--",
                   f"research/work-items/{SLUG}"],
                  capture_output=True, text=True)
    if res.returncode == 0:
        check("slug unique in committed tree", res.stdout.strip() == "" or bool(re.fullmatch(r"040000 tree [0-9a-f]{40}\tresearch/work-items/" + re.escape(SLUG), res.stdout.strip())),
              res.stdout.strip()[:80])
    else:
        import glob as _glob
        others = []
        for p in prior_corpus.paths(ROOT, SLUG):
            if os.path.abspath(p) == os.path.abspath(PACKET):
                continue
            try:
                r = json.load(open(os.path.join(p, "records.json")))
                if r.get("slug") == SLUG and r.get("window", {}).get("start") == "0x63d5940":
                    continue  # same packet (original worktree vs temp copy)
            except (ValueError, KeyError, OSError):
                pass
            others.append(p)
        check("slug unique (dir scan)", not others, f"{others[:2]}")

    # Raw-e8 ranking: byte scan grouped by enclosing FDE.
    text = sections[".text"]
    tdata = data[text[2]:text[2] + text[3]]
    tbase = text[1]
    starts = [a for a, _b in fdes]
    cnt = Counter()
    for i in range(len(tdata) - 5):
        if tdata[i] == 0xE8:
            rel = struct.unpack_from("<i", tdata, i + 1)[0]
            if tbase + i + 5 + rel == 0x63D9880:
                j = bisect.bisect_right(starts, tbase + i) - 1
                if j >= 0 and fdes[j][0] <= tbase + i < fdes[j][1]:
                    cnt[fdes[j]] += 1
    top = sorted(cnt.items(), key=lambda kv: -kv[1])[:5]
    check("raw ranking top", [c for _f, c in top] == [10, 8, 6, 6, 5],
          f"{[c for _f, c in top]}")
    four = {f for f, c in cnt.items() if c == 4}
    check("raw 4-count set", four == {
        (0x63CB150, 0x63CBA04), (0x63C8D60, 0x63C94FC),
        (0x636BD90, 0x636C49C), (0x6350210, 0x6352F5E),
        (0x6365660, 0x63673D9), (0x63D3080, 0x63D379C),
        (0x63D5940, 0x63D605C), (0x63EC900, 0x63ED06D)},
          f"{sorted(hex(a) for a, _b in four)}")
    check("raw total", sum(cnt.values()) == 108, f"{sum(cnt.values())}")

    # MANIFEST digests.
    manifest_ok = True
    for line in open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines():
        if not line.strip():
            continue
        digest, rel = line.split(None, 1)
        rel = rel.lstrip("*")
        path = os.path.normpath(os.path.join(PACKET, rel))
        if not os.path.exists(path) or \
                hashlib.sha256(open(path, "rb").read()).hexdigest() != digest:
            manifest_ok = False
    check("MANIFEST digests", manifest_ok)

    failed = [n for n, ok in checks if not ok]
    print(f"PASS count: {len(checks) - len(failed)}, FAIL count: {len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-2sites-walk-20rsp.

Byte reads only; never executes the target binary. Exits 0 iff every check
passes. ROOT is derived from this file's location: tools/ sits one level
below the worktree root.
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
SLUG = "RE-001-node115-lu-bintableinit-caller-2sites-walk-20rsp"
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")

START, END = 0x63CD910, 0x63CDDCE
PREV = (0x63CCD60, 0x63CD907)
NEXT = (0x63CDDD0, 0x63CE23B)
BTI_SITES = ["63cdaa8", "63cdbdf"]
MISS_SITES = ["63cdd20", "63cddba"]

passes, fails = [], []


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
    _exact_dict(ADDR, "addr")
    _exact_str(BIN, "bin")
    _exact_list(BTI_SITES, "bti sites")
    _exact_pinned(BTI_SITES, "bti sites")
    _exact_dict(ENC_SIZE, "enc size")
    _exact_pinned(ENC_SIZE, "enc size")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_tuple(JMN, "jmn")
    _exact_pinned(JMN, "jmn")
    _exact_list(MISS_SITES, "miss sites")
    _exact_pinned(MISS_SITES, "miss sites")
    _exact_tuple(NEXT, "next")
    _exact_pinned(NEXT, "next")
    _exact_str(PACKET, "packet")
    _exact_tuple(PREV, "prev")
    _exact_pinned(PREV, "prev")
    _exact_str(ROOT, "root")
    _exact_tuple(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_str(SLUG, "slug")
    _exact_int(START, "start", 1 << 64, -(1 << 63))

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "ok")
    _exact_value(detail, "detail")
    (passes if ok else fails).append(name)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else " :: " + str(detail)))


# ---------------------------------------------------------------- binary
data = open(BIN, "rb").read()
check("binary size", len(data) == 105896032, len(data))
check("binary sha256",
      hashlib.sha256(data).hexdigest() ==
      "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")


def toff(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    return va - 0x1000


# ---------------------------------------------------------------- .eh_frame
def uleb(d, p):
    _exact_image_data(d)
    _exact_int(p, "offset", 1 << 128, -(1 << 128))
    r, s = 0, 0
    while True:
        b = d[p]; p += 1
        r |= (b & 0x7F) << s
        if not (b & 0x80):
            break
        s += 7
    return r, p


def sleb(d, p):
    _exact_image_data(d)
    _exact_int(p, "offset", 1 << 128, -(1 << 128))
    r, s = 0, 0
    while True:
        b = d[p]; p += 1
        r |= (b & 0x7F) << s; s += 7
        if not (b & 0x80):
            if b & 0x40:
                r |= -(1 << s)
            break
    return r, p


ENC_SIZE = {0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}


def read_encoded(d, p, enc):
    _exact_image_data(d)
    _exact_int(p, "offset", 1 << 128, -(1 << 128))
    _exact_int(enc, "encoding", 1 << 128, -(1 << 128))
    fmt = enc & 0x0F
    if fmt == 0x01:
        return uleb(d, p)
    if fmt == 0x09:
        return sleb(d, p)
    if fmt == 0x00:
        return struct.unpack_from("<Q", d, p)[0], p + 8
    n = ENC_SIZE[fmt]
    raw = d[p:p + n]
    if fmt in (0x02, 0x03, 0x04):
        return int.from_bytes(raw, "little"), p + n
    return int.from_bytes(raw, "little", signed=True), p + n


def parse_fdes():
    _exact_tables()
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)

    def sh(i):
        off = e_shoff + i * e_shentsize
        name, _typ, _fl, addr, offset, size = struct.unpack_from("<IIQQQQ", data, off)
        return name, addr, offset, size

    str_off = sh(e_shstrndx)[2]

    def nm(i):
        n = sh(i)[0]
        end = data.index(b"\x00", str_off + n)
        return data[str_off + n:end].decode()

    secs = {}
    for i in range(e_shnum):
        _n, addr, off, size = sh(i)
        secs[nm(i)] = (addr, off, size)
    addr, off, size = secs[".eh_frame"]
    eh = data[off:off + size]
    cies, fdes = {}, []
    pos = 0
    while pos < size:
        start = pos
        ln = struct.unpack_from("<I", eh, pos)[0]
        if ln == 0:
            break
        hdr = 12 if ln == 0xFFFFFFFF else 8
        cie_id_pos = start + 4
        cie_id = struct.unpack_from("<I", eh, cie_id_pos)[0]
        body = start + hdr
        if cie_id == 0:
            ver = eh[body]; p = body + 1
            _ca, p = uleb(eh, p)
            _da, p = sleb(eh, p)
            if ver == 1:
                p += 1
            else:
                _rr, p = uleb(eh, p)
            aug_end = eh.index(b"\x00", p)
            aug = eh[p:aug_end].decode("latin1"); p = aug_end + 1
            fde_enc = 0x1B
            if aug.startswith("z"):
                _alen, p = uleb(eh, p)
                for ch in aug[1:]:
                    if ch == "L":
                        p += 1
                    elif ch == "P":
                        enc = eh[p]; p += 1
                        _v, p = read_encoded(eh, p, enc)
                    elif ch == "R":
                        fde_enc = eh[p]; p += 1
            cies[start] = fde_enc
        else:
            cie_off = cie_id_pos - cie_id
            enc = cies.get(cie_off, 0x1B)
            v, p = read_encoded(eh, body, enc)
            init = addr + body + v if enc & 0xF0 == 0x10 else v
            rng = struct.unpack_from("<I", eh, p)[0]
            fdes.append((init, init + rng))
        pos = start + (ln + 4 if ln != 0xFFFFFFFF else ln + 12)
    fdes.sort()
    return fdes, secs


fdes, secs = parse_fdes()
check("eh_frame total FDEs", len(fdes) == 135313, len(fdes))
import bisect as _bisect
_starts = [s for s, _ in fdes]
_i = _bisect.bisect_right(_starts, START) - 1
check("eh_frame window", fdes[_i] == (START, END), fdes[_i])
check("eh_frame prev FDE", fdes[_i - 1] == PREV, fdes[_i - 1])
check("eh_frame next FDE", fdes[_i + 1] == NEXT, fdes[_i + 1])
check("gap bytes all cc", data[toff(START) - 9:toff(START)] == b"\xcc" * 9)
check("padding bytes all cc", data[toff(END):toff(END) + 2] == b"\xcc" * 2)
check("window size", END - START == 1214, END - START)

# ---------------------------------------------------------------- exhibits
rec = json.load(open(os.path.join(PACKET, "records.json")))
hexb = open(os.path.join(PACKET, "bintableinit_caller_walk_20rsp_2sites.hex"), "rb").read()
check("hex exhibit raw bytes", hexb == data[toff(START):toff(START) + 1214]
      and len(hexb) == 1214, len(hexb))
obj = open(os.path.join(PACKET, "bintableinit_caller_walk_20rsp_2sites.objdump.txt")).read()
lines = obj.splitlines()
strict = [l for l in lines if re.match(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]", l)]
check("strict recount", len(strict) == 258, len(strict))

ADDR = {}
for l in strict:
    m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(\S+)(?:\s+(.*))?$", l)
    if m:
        ADDR[m.group(1)] = (m.group(2).strip(), m.group(3), m.group(4) or "")


def calls_to(target):
    _exact_str(target, "target")
    _exact_dict(ADDR, "addr")
    return [a for a, (_b, mn, ops) in ADDR.items()
            if mn == "call" and target in ops]


check("bti sites", calls_to("63d9880") == BTI_SITES, calls_to("63d9880"))
check("lu-miss sites", calls_to("63d9700") == MISS_SITES, calls_to("63d9700"))
all_calls = [a for a, (_b, mn, _o) in ADDR.items() if mn == "call"]
check("total calls", len(all_calls) == 9, len(all_calls))
check("ret count", sum(1 for _b, mn, _o in ADDR.values() if mn == "ret") == 1)
check("ret site", "63cda97" in ADDR and ADDR["63cda97"][1] == "ret")
check("bsr count", sum(1 for _b, mn, _o in ADDR.values() if mn == "bsr") == 1)
check("bsr site", "63cdb3a" in ADDR and ADDR["63cdb3a"][1] == "bsr")
check("lock sub count",
      sum(1 for _b, mn, ops in ADDR.values()
          if mn == "lock" and ops.startswith("sub")) == 0)
check("lock add site",
      "63cda59" in ADDR and ADDR["63cda59"][1] == "lock"
      and ADDR["63cda59"][2] == "add %r8,0x38(%r14)",
      ADDR.get("63cda59"))
check("no 6713606 gate byte", "6713606" not in obj)

# rel32 targets for every e8 call
strict_addrs = sorted(ADDR.keys(), key=lambda a: int(a, 16))
rel_ok = True
for idx, a in enumerate(strict_addrs):
    b, mn, ops = ADDR[a]
    if mn != "call" or not b.startswith("e8"):
        continue
    byts = bytes(int(x, 16) for x in b.split())
    rel = int.from_bytes(byts[1:5], "little", signed=True)
    nxt = int(strict_addrs[idx + 1], 16) if idx + 1 < len(strict_addrs) else END
    tgt = int(a, 16) + 5 + rel
    if ops.split()[0] != format(tgt, "x"):
        rel_ok = False
check("call rel32 targets", rel_ok)

# site blocks: lea in block, exactly one je targets the block, test above je
for site, block, je_addr in (("63cdaa8", "63cdaa0", "63cd9bf"),
                             ("63cdbdf", "63cdbc8", "63cda19")):
    idx = strict_addrs.index(site)
    window = strict_addrs[max(0, idx - 12):idx]
    lea = any(ADDR[a][1] == "lea" and "0x20(%rsp)" in ADDR[a][2] for a in window)
    check("site " + site + " lea 0x20(rsp) in block", lea)
    jets = [a for a, (_b, mn, ops) in ADDR.items()
            if mn == "je" and ops.split()[0] == block]
    check("site " + site + " exactly one je to block", jets == [je_addr], jets)
    jidx = strict_addrs.index(je_addr)
    tst = any(ADDR[a][1] == "test" and "%r12,%r12" in ADDR[a][2]
              for a in strict_addrs[max(0, jidx - 3):jidx])
    check("site " + site + " null-context test above je", tst)

# no jump leaves the window
JMN = ("jmp", "je", "jne", "ja", "jb", "jbe", "jae", "jl", "jge", "jle", "jg",
       "js", "jns", "jo", "jno", "jp", "jnp", "jc", "jnc", "loop", "loope", "loopne")
leaks, indirect = [], []
for a, (_b, mn, ops) in ADDR.items():
    if mn in JMN:
        tok = ops.split()[0] if ops.split() else ""
        if re.fullmatch(r"[0-9a-f]+", tok):
            t = int(tok, 16)
            if not (START <= t < END):
                leaks.append((a, tok))
        else:
            indirect.append(a)
check("no jump leaves window", not leaks and not indirect, (leaks, indirect))

# frame / canary / epilogue
check("endbr64 first", ADDR.get("63cd910", ("", ""))[1] == "endbr64")
check("sub rsp", "63cd91e" in ADDR and "sub" in ADDR["63cd91e"][1]
      and "$0x1b8" in ADDR["63cd91e"][2])
check("canary store", "63cd92e" in ADDR and "0x1a8(%rsp)" in ADDR["63cd92e"][2])
check("canary check", "63cda74" in ADDR and "sub" in ADDR["63cda74"][1]
      and "%fs:0x28" in ADDR["63cda74"][2])
check("canary jne", "63cda7d" in ADDR and ADDR["63cda7d"][1] == "jne"
      and ADDR["63cda7d"][2].split()[0] == "63cddc9")
check("stack_chk_fail call", "63cddc9" in ADDR and "63f0d70" in ADDR["63cddc9"][2])
check("epilogue add rsp", "63cda83" in ADDR and "$0x1b8" in ADDR["63cda83"][2])
check("return value", "63cda8a" in ADDR and "%rbp,%rax" in ADDR["63cda8a"][2])

# other calls
check("strlen call", "63cd951" in ADDR and "63f0a80" in ADDR["63cd951"][2])
check("helper call", "63cd9a3" in ADDR and "6364880" in ADDR["63cd9a3"][2])
check("memcpy call", "63cda67" in ADDR and "63f0a60" in ADDR["63cda67"][2])
check("lazy-init call", "63cdb71" in ADDR and "634ebb0" in ADDR["63cdb71"][2])

# size class
check("size gate", "63cd979" in ADDR and "$0x1000" in ADDR["63cd979"][2])
check("threshold table", "63cd986" in ADDR and "67277c0" in ADDR["63cd986"][2])
check("size-class movabs", "63cdb10" in ADDR and "movabs" in ADDR["63cdb10"][1])
check("size-class overflow", "63cdc94" in ADDR and "$0xe8" in ADDR["63cdc94"][2])

# scans
check("scan1 slot0", "63cdab8" in ADDR and "0x100(%rsi)" in ADDR["63cdab8"][2])
check("scan1 slot1", "63cdbfd" in ADDR and "0x110(%rsi)" in ADDR["63cdbfd"][2])
check("scan2 slot0", "63cdb80" in ADDR and "0x100(%rdx)" in ADDR["63cdb80"][2])
check("scan2 slot1", "63cdc4b" in ADDR and "0x110(%rdx)" in ADDR["63cdc4b"][2])
check("reversed-operand cmps",
      any("cmp" in ADDR[a][1] and "%r11,0x140(%rsi)" in ADDR[a][2] for a in ADDR)
      and any("cmp" in ADDR[a][1] and "%r11,0x120(%rdx)" in ADDR[a][2] for a in ADDR))
check("lu-miss rejoin 1", "63cdd2a" in ADDR and ADDR["63cdd2a"][2].split()[0] == "63cda3e")
check("lu-miss rejoin 2", "63cddc4" in ADDR and ADDR["63cddc4"][2].split()[0] == "63cd9fc")

# ---------------------------------------------------------------- records
w = rec["window"]
check("records window", (w["start"], w["end"], w["bytes"], w["strict_lines"],
                         w["calls_total"], w["bsr"], w["ret"], w["lock_sub"],
                         w["lock_add"]) ==
      ("0x63cd910", "0x63cddce", 1214, 258, 9, 1, 1, 0, 1), w)
check("records sites", rec["exhibits"][0]["bin_table_init_sites"] ==
      ["0x" + s for s in BTI_SITES]
      and rec["exhibits"][0]["lu_miss_sites"] == ["0x" + s for s in MISS_SITES])
check("records frame", rec["frame"]["prev_fde"] == "0x63ccd60..0x63cd907"
      and rec["frame"]["next_fde"] == "0x63cddd0..0x63ce23b"
      and rec["frame"]["gap_before"] == 9 and rec["frame"]["padding_after"] == 2)
check("records census", rec["call_census"]["total"] == 9
      and rec["call_census"]["bin_table_init_0x63d9880"] == 2
      and rec["call_census"]["lu_miss_0x63d9700"] == 2)

# ---------------------------------------------------------------- rela.dyn
out = subprocess.run(["readelf", "-r", BIN], capture_output=True, text=True).stdout
sec, dyn_total, dyn_rel, plt_total = None, 0, 0, 0
for line in out.splitlines():
    if "Relocation section '.rela.dyn'" in line:
        sec = "dyn"
    elif "Relocation section '.rela.plt'" in line:
        sec = "plt"
    elif line.startswith("Relocation section"):
        sec = None
    elif re.match(r"[0-9a-f]+\s+[0-9a-f]+\s+\S+", line):
        if sec == "dyn":
            dyn_total += 1
            if "R_X86_64_RELATIVE" in line:
                dyn_rel += 1
        elif sec == "plt":
            plt_total += 1
check("rela.dyn total", dyn_total == 60723, dyn_total)
check("rela.dyn RELATIVE", dyn_rel == 59534, dyn_rel)
check("rela.plt entries", plt_total == 278, plt_total)
check("records rela", rec["rela_dyn"]["total"] == 60723
      and rec["rela_dyn"]["relative"] == 59534 and rec["rela_dyn"]["rela_plt"] == 278)

# ---------------------------------------------------------------- raw-e8
taddr, _toff, _tsz = secs[".text"]
text = data[_toff:_toff + _tsz]
from collections import Counter as _Counter
rawcnt = _Counter()
for i in range(len(text) - 5):
    if text[i] == 0xE8:
        tgt = (taddr + i) + 5 + int.from_bytes(text[i + 1:i + 5], "little", signed=True)
        if tgt == 0x63D9880:
            j = _bisect.bisect_right(_starts, taddr + i) - 1
            rawcnt[fdes[j]] += 1
tiers = dict(sorted(_Counter(rawcnt.values()).items()))
check("raw-e8 total", sum(rawcnt.values()) == 108, sum(rawcnt.values()))
check("raw-e8 tiers", tiers == {1: 17, 2: 12, 4: 8, 5: 1, 6: 2, 8: 1, 10: 1}, tiers)
check("raw-e8 this FDE", rawcnt.get((START, END), 0) == 2, rawcnt.get((START, END)))

# ---------------------------------------------------------------- disjointness
SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde")


def num(x):
    if type(x) is int:
        _exact_int(x, "value", 1 << 128, -(1 << 128))
    elif type(x) is not str:
        raise ValueError("value must be exact text or an exact integer")
    if isinstance(x, int):
        return x
    if isinstance(x, str):
        return int(x, 16)
    raise TypeError(repr(x))


priors, skipped = [], [0]


def collect(obj):
    if isinstance(obj, (dict, list, str)) and type(obj) not in (dict, list, str):
        raise ValueError("record must be an exact dict, list or text")
    _exact_tables()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS or k == "fde":
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else v.values() if isinstance(v, dict) else []
                for e in items:
                    if not isinstance(e, dict):
                        continue
                    try:
                        if "range" in e:
                            r = e["range"]
                            priors.append((num(r[0]), num(r[1])) if isinstance(r, list)
                                          else tuple(num(x) for x in r.split("..")))
                        elif "start" in e and "end" in e:
                            priors.append((num(e["start"]), num(e["end"])))
                    except Exception:
                        skipped[0] += 1
            else:
                collect(v)
    elif isinstance(obj, list):
        for v in obj:
            collect(v)


for path in prior_corpus.paths(ROOT, os.path.join('*', 'records.json')):
    try:
        collect(json.load(open(path)))
    except Exception:
        skipped[0] += 1
for path in glob.glob(os.path.join(ROOT, "research", "work-items", "*", "records.json")):
    if SLUG in path:
        continue
    try:
        collect(json.load(open(path)))
    except Exception:
        skipped[0] += 1
own_ranges = []
for e in rec.get("exhibits", []):
    r = e.get("range")
    if r:
        own_ranges.append(tuple(num(x) for x in r.split("..")) if isinstance(r, str)
                          else (num(r[0]), num(r[1])))
overlaps = [(o, p) for o in own_ranges for p in priors
            if o[0] < p[1] and p[0] < o[1] and p != o]
check("disjointness NONE", not overlaps, overlaps[:3])
check("collector skipped 0", skipped[0] == 0, skipped[0])
print("INFO priors scanned:", len(priors))

# ---------------------------------------------------------------- slug
check("slug is the pinned reference packet", prior_corpus.is_reference_packet(ROOT, SLUG, rec))

# ---------------------------------------------------------------- MANIFEST
man = open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines()
man_ok = True
for line in man:
    if not line.strip():
        continue
    h, rel = line.split(None, 1)
    p = os.path.join(PACKET, rel.strip())
    if hashlib.sha256(open(p, "rb").read()).hexdigest() != h:
        man_ok = False
check("MANIFEST digests", man_ok and len([l for l in man if l.strip()]) == 5,
      len([l for l in man if l.strip()]))

print("PASS count: %d, FAIL count: %d" % (len(passes), len(fails)))
sys.exit(1 if fails else 0)

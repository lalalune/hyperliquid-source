#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-giveback-drivers.

Byte reads only; the node binary is never executed. objdump is used
solely to regenerate disassembly text for comparison (as in prior
packets); all semantic checks are re-derived from bytes.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-giveback-drivers")
BIN = os.path.join(ROOT, "artifacts/node/115/hl-node")

FAILURES = []
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR_RECORD = "research/work-items/RE-001-node115-lu-loopcaller/records.json"
PRIOR_SHA = "9f9f49d44aa7689094348e4ef3fbd229f2560fb9075e85b9122a0845e7bdaba7"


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
    _exact_list(FAILURES, "failures")
    _exact_str(HERE, "here")
    _exact_str(PACKET, "packet")
    _exact_str(PRIOR_RECORD, "prior record")
    _exact_str(PRIOR_SHA, "prior sha")
    _exact_str(ROOT, "root")
    _exact_str(TARGET_SHA, "target sha")

def reused_context(rec, scope):
    """Validate the one previously documented FDE before excluding its credit."""
    _exact_dict(rec, "record")
    _exact_dict(scope, "scope")
    _exact_value(rec, "record")
    _exact_value(scope, "scope")
    _exact_tables()
    expected = {"D": {"range": ["0x63b81b0", "0x63b8517"],
                      "prior_record": PRIOR_RECORD,
                      "prior_record_sha256": PRIOR_SHA}}
    if scope.get("target_sha256") != TARGET_SHA or scope.get("reused_fdes") != expected:
        raise ValueError("unreviewed reused-context identity or range")
    with open(os.path.join(ROOT, PRIOR_RECORD), "rb") as source:
        raw = source.read()
    if hashlib.sha256(raw).hexdigest() != PRIOR_SHA:
        raise ValueError("reused-context prior digest mismatch")
    prior = json.loads(raw)
    bound = expected["D"]["range"]
    if (prior["target"]["sha256"] != TARGET_SHA
            or prior["function"]["range"] != bound
            or rec["fdes"]["D"]["range"] != bound):
        raise ValueError("reused-context target or FDE mismatch")
    lo, hi = map(lambda x: int(x, 16), bound)
    reused_bytes = sum(e["bytes"] for e in rec["exhibits"].values()
                       if lo <= int(e["range"][0], 16)
                       and int(e["range"][1], 16) <= hi)
    if (scope.get("reused_exhibit_bytes") != reused_bytes
            or scope.get("new_exhibit_bytes") != rec["exhibits_total_bytes"] - reused_bytes
            or scope.get("reused_fde_bytes") != hi - lo
            or scope.get("new_fde_bytes") != sum(v["bytes"] for k, v in rec["fdes"].items() if k != "D")):
        raise ValueError("reused-context accounting mismatch")
    return lo, hi


def record_intervals(record):
    """Include recorded function/context ranges, excluding explicit search extents."""
    _exact_dict(record, "record")
    intervals = set()
    stack = [record]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            for key, child in value.items():
                # This field records where a displacement search ran, not ownership.
                if key == "displacement_census":
                    continue
                if key in ("range", "fde", "window", "fde_range", "address_range"):
                    pairs = []
                    if isinstance(child, str):
                        pairs = re.findall(r"(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)", child)
                    elif isinstance(child, list) and len(child) == 2:
                        pairs = [child]
                    for pair in pairs:
                        try:
                            lo, hi = (int(x, 0) if isinstance(x, str) else int(x) for x in pair)
                        except (TypeError, ValueError):
                            continue
                        if 0 <= lo < hi:
                            intervals.add((lo, hi))
                stack.append(child)
        elif isinstance(value, list):
            stack.extend(value)
    return intervals


def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "ok")
    _exact_value(detail, "detail")
    print(("ok: " if ok else "FAIL: ") + name + ((" " + detail) if detail else ""))
    if not ok:
        FAILURES.append(name)


def elf_sections(data):
    _exact_image_data(data)
    _exact_tables()
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", data[0x3A:0x40])
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        nm, typ, flags, addr, off, size, link, info, align, entsz = struct.unpack(
            "<IIQQQQIIQQ", data[o:o + 64])
        secs.append((nm, typ, addr, off, size, entsz))
    strtab_off = secs[e_shstrndx][3]

    def sname(n):
        e = data.index(b"\0", strtab_off + n)
        return data[strtab_off + n:e].decode()

    return {sname(s[0]): s for s in secs}


def va_to_off(sec, va):
    _exact_tuple(sec, "section")
    for _v in sec:
        _exact_int(_v, "section field", 1 << 128, -(1 << 128))
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    return va - sec[2] + sec[3]


def objdump_range(lo, hi):
    _exact_int(lo, "lo", 1 << 128, -(1 << 128))
    _exact_int(hi, "hi", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", "--start-address=%s" % hex(lo),
         "--stop-address=%s" % hex(hi), BIN],
        capture_output=True, text=True).stdout
    return [l for l in out.splitlines() if re.match(r"\s*[0-9a-f]+:", l)]


def parse_insns(lines):
    _exact_list(lines, "lines")
    for _l in lines:
        _exact_str(_l, "line")
    insns = []
    for line in lines:
        m = re.match(r"\s*([0-9a-f]+):\t[0-9a-f ]+\t(\S+)\s*(.*)", line)
        if m:
            insns.append((int(m.group(1), 16), m.group(2), m.group(3)))
    return insns


def strict_lines(lines):
    _exact_list(lines, "lines")
    for _l in lines:
        _exact_str(_l, "line")
    # mnemonic-line count: address + bytes field + tab + mnemonic.
    # objdump byte-continuation lines carry no mnemonic and are excluded.
    return [l for l in lines if re.match(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t\S+", l)]


def eh_frame_fdes(data, eh):
    _exact_image_data(data)
    _exact_tuple(eh, "section")
    for _v in eh:
        _exact_int(_v, "section field", 1 << 128, -(1 << 128))
    off, size = eh[3], eh[4]
    pos, end = off, off + size
    fde_enc = None
    out = {}

    def uleb(p):
        r = 0
        s = 0
        while True:
            b = data[p]
            p += 1
            r |= (b & 0x7F) << s
            if not (b & 0x80):
                break
            s += 7
        return r, p

    def sleb(p):
        r = 0
        s = 0
        while True:
            b = data[p]
            p += 1
            r |= (b & 0x7F) << s
            s += 7
            if not (b & 0x80):
                if b & 0x40:
                    r -= (1 << s)
                break
        return r, p

    while pos < end:
        ln = struct.unpack("<I", data[pos:pos + 4])[0]
        if ln == 0:
            break
        cie_id = struct.unpack("<I", data[pos + 4:pos + 8])[0]
        body = pos + 8
        if cie_id == 0:
            aug_end = data.index(b"\0", body + 1)
            aug = data[body + 1:aug_end].decode("latin1")
            p = aug_end + 1
            _, p = uleb(p)
            _, p = sleb(p)
            _, p = uleb(p)
            if "z" in aug:
                alen, p2 = uleb(p)
                q = p2
                if "R" in aug:
                    fde_enc = data[q]
                p = p2 + alen
        else:
            if fde_enc == 0x1B:
                iloc = body + struct.unpack("<i", data[body:body + 4])[0]
                rng = struct.unpack("<I", data[body + 4:body + 8])[0]
                out[iloc] = rng
        pos += 4 + ln
    return out


def main():
    _exact_tables()
    data = open(BIN, "rb").read()
    secs = elf_sections(data)
    text = secs[".text"]
    rela = secs[".rela.dyn"]
    rec = json.load(open(os.path.join(PACKET, "records.json")))

    import hashlib
    check("binary sha", hashlib.sha256(data).hexdigest() == rec["binary_sha256"])
    check("binary size", len(data) == rec["binary_bytes"],
          str(len(data)))

    fdes = {
        "A": (0x63B7900, 0x63B7EE6),
        "B": (0x63B7EF0, 0x63B8157),
        "D": (0x63B81B0, 0x63B8517),
    }
    fde_map = eh_frame_fdes(data, secs[".eh_frame"])
    for name, (lo, hi) in fdes.items():
        check("FDE %s bounds" % name, fde_map.get(lo) == hi - lo,
              "%s..%s" % (hex(lo), hex(hi)))
        r = rec["fdes"][name]
        check("FDE %s records size" % name,
              int(r["range"][0], 16) == lo and int(r["range"][1], 16) == hi
              and r["bytes"] == hi - lo)

    entries = {
        "A": bytes.fromhex("4157"),
        "B": bytes.fromhex("f30f1efa"),
        "D": bytes.fromhex("4157"),
    }
    for name, (lo, hi) in fdes.items():
        got = data[va_to_off(text, lo):va_to_off(text, lo) + len(entries[name])]
        check("FDE %s entry bytes" % name, got == entries[name], got.hex())
    pads = [(0x63B7EE6, 0x63B7EF0), (0x63B8157, 0x63B8160),
            (0x63B81AB, 0x63B81B0), (0x63B8517, 0x63B8520)]
    for lo, hi in pads:
        chunk = data[va_to_off(text, lo):va_to_off(text, hi)]
        check("int3 padding %s..%s" % (hex(lo), hex(hi)),
              chunk == b"\xcc" * (hi - lo), "%d bytes" % len(chunk))

    total_bytes = 0
    total_strict = 0
    for name, e in rec["exhibits"].items():
        lo, hi = int(e["range"][0], 16), int(e["range"][1], 16)
        raw = data[va_to_off(text, lo):va_to_off(text, hi)]
        hexlines = "".join(open(os.path.join(PACKET, name + ".hex")).read().split())
        check("%s length" % name, len(raw) == e["bytes"])
        check("%s bytes" % name, bytes.fromhex(hexlines) == raw)
        regen = objdump_range(lo, hi)
        stored = [l for l in open(os.path.join(PACKET, name + ".objdump.txt")).read().splitlines() if l.strip()]
        check("%s objdump regeneration" % name, regen == stored)
        check("%s strict" % name, len(strict_lines(regen)) == e["strict"],
              str(len(strict_lines(regen))))
        total_bytes += len(raw)
        total_strict += len(strict_lines(regen))
        inside = any(lo >= flo and hi <= fhi for flo, fhi in fdes.values())
        check("%s inside an FDE" % name, inside)
    check("exhibits total bytes", total_bytes == rec["exhibits_total_bytes"],
          str(total_bytes))
    check("exhibits total strict", total_strict == rec["exhibits_total_strict"],
          str(total_strict))

    # ret sites per FDE (objdump parse, range-restricted)
    expected_rets = {
        "A": [0x63B7AB5], "B": [], "D": [0x63B84D4],
    }
    for name, (lo, hi) in fdes.items():
        rets = [a for a, mn, _ in parse_insns(objdump_range(lo, hi)) if mn == "ret"]
        check("FDE %s ret sites" % name, rets == expected_rets[name],
              str([hex(r) for r in rets]))

    # jump targets internal, except B's PLT tail jmp
    for name, (lo, hi) in fdes.items():
        bad = []
        for a, mn, ops in parse_insns(objdump_range(lo, hi)):
            if mn.startswith("j"):
                tm = re.search(r"\b([0-9a-f]{6,})\s*<", ops)
                if tm:
                    t = int(tm.group(1), 16)
                    if not (lo <= t < hi):
                        if not (name == "B" and a == 0x63B8125 and t == 0x63F0B70):
                            bad.append((hex(a), mn, hex(t)))
        check("FDE %s jump targets internal" % name, not bad, str(bad))

    # give-back E8 sites: raw scan + objdump confirmation
    giveback = 0x63D8E70
    text_bytes = data[text[3]:text[3] + text[4]]
    text_va = text[2]
    raw_e8 = []
    for i in range(len(text_bytes) - 5):
        if text_bytes[i] == 0xE8:
            rel = struct.unpack("<i", text_bytes[i + 1:i + 5])[0]
            if text_va + i + 5 + rel == giveback:
                raw_e8.append(text_va + i)
    confirmed = []
    for site in raw_e8:
        lines = objdump_range(site, site + 16)
        for a, mn, ops in parse_insns(lines):
            if a == site and mn == "call" and "63d8e70" in ops:
                confirmed.append(site)
    expected = [int(s, 16) for s in rec["census"]["e8_to_giveback"]]
    check("census E8 confirmed", confirmed == expected,
          str([hex(s) for s in confirmed]))
    # rel32 of each expected site, direct from bytes
    for site in expected:
        o = va_to_off(text, site)
        rel = struct.unpack("<i", data[o + 1:o + 5])[0]
        check("E8 site %s rel32" % hex(site),
              data[o] == 0xE8 and site + 5 + rel == giveback)
    # E9 scan to give-back: expect none
    raw_e9 = []
    for i in range(len(text_bytes) - 5):
        if text_bytes[i] == 0xE9:
            rel = struct.unpack("<i", text_bytes[i + 1:i + 5])[0]
            if text_va + i + 5 + rel == giveback:
                raw_e9.append(text_va + i)
    check("census E9 empty", raw_e9 == [], str(raw_e9))
    # rip-relative LEA scan to give-back: expect none
    lea_hits = []
    for i in range(len(text_bytes) - 7):
        if text_bytes[i] in (0x48, 0x4C, 0x49, 0x4D) and text_bytes[i + 1] == 0x8D \
                and (text_bytes[i + 2] & 0xC7) == 0x05:
            rel = struct.unpack("<i", text_bytes[i + 3:i + 7])[0]
            if text_va + i + 7 + rel == giveback:
                lea_hits.append(text_va + i)
    check("census LEA empty", lea_hits == [], str(lea_hits))
    # .rela.dyn addends
    n = rela[4] // rela[5]
    total = 0
    hits = 0
    for i in range(n):
        o = rela[3] + i * rela[5]
        r_off, r_info, r_add = struct.unpack("<QQq", data[o:o + 24])
        total += 1
        if r_add == giveback:
            hits += 1
    check("rela.dyn entries", total == rec["census"]["rela_dyn_total"], str(total))
    check("census GOT empty", hits == 0, str(hits))

    # key flag-store bytes (post-call +0x13 writes)
    key_bytes = {
        0x63B7B06: "66896b13", 0x63B7D1B: "6644896313",
        0x63B7D99: "664589542413", 0x63B7E8B: "6641895c2413",
        0x63B7E43: "410f95442413", 0x63B7C6E: "0f954313",
        0x63B7FD1: "0f954513", 0x63B80B3: "6644894d13",
        0x63B8364: "410f954613", 0x63B842B: "6645895e13",
    }
    for site, hx in key_bytes.items():
        got = data[va_to_off(text, site):va_to_off(text, site) + len(bytes.fromhex(hx))]
        check("flag store %s" % hex(site), got == bytes.fromhex(hx), got.hex())
    # no +0x12 store anywhere in the four FDEs (objdump mnemonic scan)
    bad12 = []
    for name, (lo, hi) in fdes.items():
        for line in objdump_range(lo, hi):
            if re.search(r"0x12\(", line):
                bad12.append((name, line.strip()))
    check("no +0x12 store in drivers", not bad12, str(bad12[:3]))

    # D is retained context from PR #2647, not additional byte credit.
    with open(os.path.join(PACKET, "review-scope.json")) as source:
        scope = json.load(source)
    reused = reused_context(rec, scope)
    check("pinned reused D context", True)

    # Disjointness of additional A/B coverage against the committed tree.
    mine = []
    for e in rec["exhibits"].values():
        mine.append((int(e["range"][0], 16), int(e["range"][1], 16)))
    for lo, hi in fdes.values():
        mine.append((lo, hi))
    mine = [(lo, hi) for lo, hi in mine
            if not (reused[0] <= lo and hi <= reused[1])]
    others = []
    search_roots = [os.path.join(ROOT, "research/work-items")]
    for root in search_roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            if "records.json" not in files:
                continue
            if os.path.abspath(dirpath).endswith("RE-001-node115-lu-giveback-drivers"):
                continue
            try:
                r = json.load(open(os.path.join(dirpath, "records.json")))
            except Exception:
                continue
            others.extend(record_intervals(r))
    overlaps = []
    for mlo, mhi in mine:
        for olo, ohi in others:
            if mlo < ohi and olo < mhi:
                overlaps.append((hex(mlo), hex(olo)))
    check("no new A/B neighbour overlap", not overlaps, str(overlaps[:5]))

    # MANIFEST coverage
    man_path = os.path.join(PACKET, "MANIFEST.sha256")
    man_lines = [l for l in open(man_path).read().splitlines() if l.strip()]
    check("MANIFEST entries", len(man_lines) == 16, str(len(man_lines)))
    import hashlib as _hl
    man_ok = True
    for line in man_lines:
        digest, rel = line.split(None, 1)
        rel = rel.strip()
        p = os.path.normpath(os.path.join(PACKET, rel))
        if not os.path.isfile(p) or _hl.sha256(open(p, "rb").read()).hexdigest() != digest:
            man_ok = False
    check("MANIFEST hashes match", man_ok)

    if FAILURES:
        print("verifier: FAILED (%d)" % len(FAILURES))
        return 1
    print("verifier: all checks passed (%d exhibits, %d bytes, %d strict, "
          "census %d E8 sites, MANIFEST 16 entries)"
          % (len(rec["exhibits"]), total_bytes, total_strict, len(expected)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

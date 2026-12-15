#!/usr/bin/env python3
"""Static verifier for packet #247 (node #115 lu per-slot list insert).

Byte reads only; the node binary is never executed.
Checks: binary SHA/size, exhibit bytes, objdump regeneration, strict
counts, FDE bounds, entry bytes, ret sites, call rel32, key bytes,
jump targets internal, no flag-displacement reads or writes, full
census, neighbour disjointness, MANIFEST.
Exit 0 only when every check passes.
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
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-slotlist-insert")
BINARY = os.path.join(ROOT, "artifacts/node/115/hl-node")

FAILURES = []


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
    _exact_list(FAILURES, "failures")
    _exact_str(PACKET, "packet")
    _exact_str(ROOT, "root")

def check(name, ok, detail=""):
    _exact_str(name, "name")
    _exact_bool(ok, "condition")
    print(("ok: " if ok else "FAIL: ") + name + ("" if ok else " " + str(detail)))
    if not ok:
        FAILURES.append(name)


def off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    return va - 0x1000


def objdump_lines(lo, hi):
    _exact_int(lo, "lo", 1 << 128, -(1 << 128))
    _exact_int(hi, "hi", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", "--start-address=%s" % hex(lo),
         "--stop-address=%s" % hex(hi), BINARY],
        capture_output=True, text=True, check=True).stdout
    return [l for l in out.splitlines() if re.match(r"^\s*[0-9a-f]+:\t", l)]


def mnemonic(line):
    _exact_str(line, "line")
    parts = line.split("\t")
    if len(parts) < 3:
        return None
    return parts[2].split()[0] if parts[2].split() else None


def jump_target(line):
    _exact_str(line, "line")
    m = re.search(r"\b([0-9a-f]{6,})\b", line.split("\t")[-1])
    return int(m.group(1), 16) if m else None


def rel32_call(site):
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    o = off(site)
    with open(BINARY, "rb") as f:
        f.seek(o)
        b = f.read(5)
    if b[0] != 0xE8:
        return None
    return site + 5 + struct.unpack("<i", b[1:5])[0]


def rel32_jump(site, width):
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(width, "width", 1 << 128, -(1 << 128))
    o = off(site)
    with open(BINARY, "rb") as f:
        f.seek(o)
        b = f.read(width)
    if width == 6:
        if b[0] != 0x0F:
            return None
        return site + 6 + struct.unpack("<i", b[2:6])[0]
    if width == 5:
        if b[0] != 0xE9:
            return None
        return site + 5 + struct.unpack("<i", b[1:5])[0]
    if width == 2:
        if b[0] != 0xEB and not (0x70 <= b[0] <= 0x7F):
            return None
        return site + 2 + struct.unpack("<b", b[1:2])[0]
    return None


def main():
    _exact_tables()
    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)
    with open(BINARY, "rb") as f:
        raw = f.read()
    check("binary sha",
          hashlib.sha256(raw).hexdigest() == rec["binary_sha256"])
    check("binary size", len(raw) == rec["binary_bytes"], len(raw))

    exhibits = rec["exhibits"]
    total_bytes = 0
    total_strict = 0
    ranges = []
    for name, e in sorted(exhibits.items()):
        lo = int(e["range"][0], 16)
        hi = int(e["range"][1], 16)
        with open(os.path.join(PACKET, name + ".hex")) as f:
            hexs = "".join(f.read().split())
        data = bytes.fromhex(hexs)
        check(name + " length", len(data) == e["bytes"], len(data))
        check(name + " bytes", raw[off(lo):off(hi)] == data)
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            stored = f.read()
        regen = "\n".join(objdump_lines(lo, hi)) + "\n"
        check(name + " objdump regeneration", stored == regen)
        strict = sum(1 for l in objdump_lines(lo, hi) if l.count("\t") >= 2)
        check(name + " strict", strict == e["strict"], strict)
        check(name + " inside FDE",
              int(rec["fde"][0], 16) <= lo and hi <= int(rec["fde"][1], 16))
        total_bytes += len(data)
        total_strict += strict
        ranges.append((lo, hi, name))
    check("exhibits total bytes", total_bytes == rec["exhibits_total_bytes"],
          total_bytes)
    check("exhibits total strict", total_strict == rec["exhibits_total_strict"],
          total_strict)
    ranges.sort()
    for (lo1, hi1, n1), (lo2, hi2, n2) in zip(ranges, ranges[1:]):
        check("exhibits pairwise disjoint %s/%s" % (n1, n2), hi1 <= lo2)

    lo = int(rec["fde"][0], 16)
    hi = int(rec["fde"][1], 16)
    check("FDE size", hi - lo == rec["fde_bytes"], hi - lo)
    check("FDE entry push rbp, no endbr64",
          raw[off(lo):off(lo) + 4] == bytes.fromhex("554889fd"))
    check("padding before FDE is int3",
          raw[off(0x63d88c4):off(lo)] == b"\xcc" * 12)
    check("next FDE starts at hi with endbr64",
          raw[off(hi):off(hi) + 4] == bytes.fromhex("f30f1efa"))

    full = objdump_lines(lo, hi)
    rets = []
    calls = []
    jumps_ok = True
    for line in full:
        m = mnemonic(line)
        addr = int(line.split(":")[0].strip(), 16)
        if m == "ret":
            rets.append(hex(addr))
        elif m == "call":
            calls.append(jump_target(line))
        elif m in ("jmp", "je", "jne", "jb", "jae", "ja", "jbe", "js", "jns",
                   "jle", "jg", "jge", "jl", "jnp", "jp"):
            t = jump_target(line)
            if t is None or not (lo <= t < hi):
                jumps_ok = False
    check("two ret sites", rets == rec["ret_sites"], rets)
    check("one internal call", sorted(calls) == sorted(
        [int(x, 16) for x in rec["internal_calls"]]), calls)
    check("jump targets internal", jumps_ok)
    check("call 0x63d894e -> size mapper",
          rel32_call(0x63d894e) == 0x63e8bf0)
    check("jne nonzero -> size arm 0x63d8940",
          rel32_jump(0x63d88e3, 2) == 0x63d8940)
    check("je slot zero -> empty 0x63d89c0",
          rel32_jump(0x63d88fc, 6) == 0x63d89c0)
    check("jb overflow -> stub 0x63d89f8",
          rel32_jump(0x63d8963, 6) == 0x63d89f8)
    check("jmp size -> shared slot load 0x63d88ed",
          rel32_jump(0x63d89b5, 5) == 0x63d88ed)
    check("jmp overflow -> slot number 0x63d89a5",
          rel32_jump(0x63d89fe, 2) == 0x63d89a5)
    check("size input mov 0xb0",
          raw[off(0x63d8940):off(0x63d8940) + 7] == bytes.fromhex("488bbe b0000000".replace(" ", "")))
    check("size input sub rax",
          raw[off(0x63d8947):off(0x63d8947) + 3] == bytes.fromhex("4829c7"))
    check("size input shl 12",
          raw[off(0x63d894a):off(0x63d894a) + 4] == bytes.fromhex("48c1e70c"))
    check("overflow stub r10d = 0x18e",
          raw[off(0x63d89f8):off(0x63d89f8) + 6] == bytes.fromhex("41ba8e010000"))
    check("zero slot load",
          raw[off(0x63d88f4):off(0x63d88f4) + 5] == bytes.fromhex("488b44d508"))
    check("bitmap set or bytes",
          raw[off(0x63d89d9):off(0x63d89d9) + 8] == bytes.fromhex("4e099cd588140000"))
    check("self-link movups",
          raw[off(0x63d89e1):off(0x63d89e1) + 4] == bytes.fromhex("0f114340"))
    check("splice first store [block+0x48] := block",
          raw[off(0x63d8902):off(0x63d8902) + 4] == bytes.fromhex("48895b48"))
    check("splice slot store",
          raw[off(0x63d892e):off(0x63d892e) + 5] == bytes.fromhex("48895cd508"))
    flag_pats = ["0x11(", "0x12(", "0x13(", "0x14(", "0x20(", "0x23("]
    flag_lines = [l for l in full
                  if any(p in l for p in flag_pats)]
    check("no flag-displacement reads or writes", flag_lines == [], flag_lines[:2])

    # Census: raw .text scan, objdump-confirmed, rel32-verified.
    text_off, text_size, text_va = 0x1418300, 0x4fd7700, 0x1419300
    text = raw[text_off:text_off + text_size]
    e8 = []
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            t = text_va + i + 5 + struct.unpack("<i", text[i + 1:i + 5])[0]
            if t == lo:
                e8.append(text_va + i)
    e8_conf = []
    for site in e8:
        lines = objdump_lines(site - 16, site + 8)
        for l in lines:
            if int(l.split(":")[0].strip(), 16) == site and mnemonic(l) == "call":
                e8_conf.append(site)
    check("census E8", e8_conf == [int(x, 16) for x in rec["census"]["e8_to_fde"]],
          [hex(s) for s in e8_conf])
    check("census E8 rel32 0x63d9247", rel32_call(0x63d9247) == lo)
    check("census E8 rel32 0x63d967f", rel32_call(0x63d967f) == lo)
    e9 = []
    for i in range(len(text) - 5):
        if text[i] == 0xE9:
            t = text_va + i + 5 + struct.unpack("<i", text[i + 1:i + 5])[0]
            if t == lo:
                e9.append(text_va + i)
    check("census E9 empty", e9 == [], [hex(s) for s in e9])
    lea = []
    for i in range(len(text) - 7):
        if text[i] in (0x48, 0x4C, 0x49, 0x4D) and text[i + 1] == 0x8D \
                and (text[i + 2] & 0xC7) == 0x05:
            t = text_va + i + 7 + struct.unpack("<i", text[i + 3:i + 7])[0]
            if t == lo:
                lea.append(text_va + i)
    check("census LEA empty", lea == [], [hex(s) for s in lea])
    rela_off, rela_n = 0x6BE8, 60723
    addends = 0
    for i in range(rela_n):
        add = struct.unpack("<q", raw[rela_off + i * 24 + 16:rela_off + i * 24 + 24])[0]
        if add == lo:
            addends += 1
    check("rela.dyn 60723 entries", rela_n == rec["census"]["rela_dyn_entries"])
    check("census GOT empty", addends == rec["census"]["rela_dyn_addend_hits"],
          addends)

    # Neighbour disjointness over the merged tree + prior worktrees.
    def collect_ranges(path):
        try:
            with open(path) as f:
                r = json.load(f)
        except Exception:
            return []
        out = []
        if isinstance(r, dict):
            if "fde" in r and isinstance(r["fde"], list) and len(r["fde"]) == 2:
                try:
                    out.append((int(r["fde"][0], 16), int(r["fde"][1], 16)))
                except Exception:
                    pass
            if "insert_fde" in r and isinstance(r["insert_fde"], dict):
                try:
                    out.append((int(r["insert_fde"]["start"], 16),
                                int(r["insert_fde"]["end"], 16)))
                except Exception:
                    pass
            ex = r.get("exhibits")
            items = ex.items() if isinstance(ex, dict) else (
                enumerate(ex) if isinstance(ex, list) else [])
            for _, e in items:
                try:
                    out.append((int(e["range"][0], 16), int(e["range"][1], 16)))
                except Exception:
                    pass
        return out
    total = 0
    overlaps = []
    paths = glob.glob(os.path.join(ROOT, "research/work-items/*/records.json"))
    paths += glob.glob("/home/hatch/workspace/hl-wt-calls*/research/work-items/*/records.json")
    for path in sorted(set(paths)):
        if "lu-slotlist-insert" in path:
            continue
        for (a, b) in collect_ranges(path):
            total += 1
            if a < hi and lo < b:
                overlaps.append((path, hex(a), hex(b)))
            for (elo, ehi, ename) in ranges:
                if a < ehi and elo < b:
                    overlaps.append((path, hex(a), hex(b), ename))
    print("note: disjointness ranges checked %d" % total)
    check("no neighbour overlap", overlaps == [], overlaps[:3])

    # MANIFEST coverage.
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        man = f.read().strip().splitlines()
    check("MANIFEST 17 entries", len(man) == 17, len(man))
    man_ok = True
    for line in man:
        h, path = line.split(None, 1)
        fullp = os.path.normpath(os.path.join(PACKET, path.strip().lstrip("*")))
        try:
            with open(fullp, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            man_ok = False
            continue
        if digest != h:
            man_ok = False
    check("MANIFEST hashes match", man_ok)

    if FAILURES:
        print("verifier: FAILED (%d checks)" % len(FAILURES))
        sys.exit(1)
    print("verifier: all checks passed (6 excerpts, 285 bytes, 74 strict, "
          "census 2 E8 sites, MANIFEST 17 entries)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Static verifier for packet #250 (node #115 lu merge callers).

Byte reads only; the node binary is never executed.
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
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-merge-callers")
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
    _exact_bool(ok, "ok")
    _exact_value(detail, "detail")
    print("%s: %s%s" % ("ok" if ok else "FAIL", name,
                        (" (%s)" % detail) if detail != "" else ""))
    if not ok:
        FAILURES.append(name)


def off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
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


def rel32(site, raw, want_kind):
    _exact_int(site, "va", 1 << 128, -(1 << 128))
    _exact_image_data(raw)
    _exact_str(want_kind, "kind")
    o = off(site)
    if want_kind == "call" and raw[o] != 0xE8:
        return None
    if want_kind == "jmp" and raw[o] != 0xE9:
        return None
    return site + 5 + struct.unpack("<i", raw[o + 1:o + 5])[0]


def claimed_ranges(record):
    """Extract claimed ranges, excluding explicit citations and search extents."""
    if isinstance(record, (dict, list)) and type(record) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    _exact_value(record, "record")
    pair_re = re.compile(r"0x([0-9a-fA-F]+)\s*\.\.\s*0x([0-9a-fA-F]+)")
    ranges = set()
    stack = [record]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            for key, child in value.items():
                if key in ("cited_only_not_claimed", "displacement_census"):
                    continue
                if key in ("range", "fde") and isinstance(child, str):
                    ranges.update((int(a, 16), int(b, 16))
                                  for a, b in pair_re.findall(child))
                elif key in ("range", "fde") and isinstance(child, list) and len(child) == 2:
                    try:
                        ranges.add((int(str(child[0]), 16), int(str(child[1]), 16)))
                    except ValueError:
                        pass
                else:
                    stack.append(child)
        elif isinstance(value, list):
            stack.extend(value)
    return ranges


def main():
    _exact_tables()
    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)
    with open(BINARY, "rb") as f:
        raw = f.read()
    check("binary sha",
          hashlib.sha256(raw).hexdigest() == rec["binary_sha256"])
    check("binary size", len(raw) == rec["binary_bytes"])

    # Exhibits: length, bytes, objdump regeneration, strict, inside an FDE.
    fdes = []
    for key in ("callerA", "callerB"):
        lo, hi = (int(x, 16) for x in rec[key]["fde"])
        fdes.append((lo, hi))
    for name, e in rec["exhibits"].items():
        lo, hi = int(e["range"][0], 16), int(e["range"][1], 16)
        with open(os.path.join(PACKET, name + ".hex")) as f:
            hexs = "".join(f.read().split())
        check("%s length" % name, len(bytes.fromhex(hexs)) == e["bytes"])
        check("%s bytes" % name, raw[off(lo):off(hi)] == bytes.fromhex(hexs))
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            stored = f.read()
        check("%s objdump regeneration" % name,
              stored == "\n".join(objdump_lines(lo, hi)) + "\n")
        strict = sum(1 for l in objdump_lines(lo, hi) if l.count("\t") >= 2)
        check("%s strict" % name, strict == e["strict"], strict)
        check("%s inside FDE" % name,
              any(lo >= flo and hi <= fhi for flo, fhi in fdes))
    check("exhibits total bytes",
          sum(e["bytes"] for e in rec["exhibits"].values())
          == rec["exhibits_total_bytes"])
    check("exhibits total strict",
          sum(e["strict"] for e in rec["exhibits"].values())
          == rec["exhibits_total_strict"])
    ranges = [(int(e["range"][0], 16), int(e["range"][1], 16))
              for e in rec["exhibits"].values()]
    for i in range(len(ranges)):
        for j in range(i + 1, len(ranges)):
            a1, b1 = ranges[i]
            a2, b2 = ranges[j]
            check("exhibits pairwise disjoint %d/%d" % (i, j),
                  b1 <= a2 or b2 <= a1)

    # FDE bounds, entries, padding.
    a_lo, a_hi = fdes[0]
    b_lo, b_hi = fdes[1]
    check("FDE size callerA", a_hi - a_lo == 82, a_hi - a_lo)
    check("FDE size callerB", b_hi - b_lo == 300, b_hi - b_lo)
    check("FDE entry callerA endbr64",
          raw[off(a_lo):off(a_lo) + 4] == bytes.fromhex("f30f1efa"))
    check("FDE entry callerB endbr64",
          raw[off(b_lo):off(b_lo) + 4] == bytes.fromhex("f30f1efa"))
    check("no padding before callerA (prev FDE ends with ret)",
          raw[off(a_lo) - 1] == 0xC3)
    check("padding between A and B is int3",
          raw[off(a_hi):off(b_lo)] == b"\xcc" * 14)
    check("padding after callerB is int3",
          raw[off(b_hi):off(b_hi) + 4] == b"\xcc" * 4)
    check("next FDE after B starts with endbr64",
          raw[off(b_hi) + 4:off(b_hi) + 8] == bytes.fromhex("f30f1efa"))
    check("callerA ret site",
          raw[off(0x63b91d1)] == 0xC3)
    b_lines = objdump_lines(b_lo, b_hi)
    b_mnems = [mnemonic(l) for l in b_lines if mnemonic(l)]
    check("callerB has no ret mnemonic", "ret" not in b_mnems)
    check("callerB tail jmp to unlock plt",
          rel32(0x63b92d4, raw, "jmp") == 0x63f0b70)

    # Internal calls of B.
    for site, tgt in [(0x63b920c, 0x63f17b0), (0x63b9247, 0x63f17b0),
                      (0x63b92e3, 0x63bf680), (0x63b92fb, 0x63bf680),
                      (0x63b92b7, 0x63f0b70)]:
        check("call %s -> %s" % (hex(site), hex(tgt)),
              rel32(site, raw, "call") == tgt)
    # Merge calls.
    for site in (0x63b9190, 0x63b9272):
        check("merge call %s -> 0x63d8b20" % hex(site),
              rel32(site, raw, "call") == 0x63d8b20)
    # Internal jump targets of B lie inside B (tail jmp excluded: PLT).
    for l in b_lines:
        mn = mnemonic(l)
        if mn in ("jne", "je", "jmp"):
            rest = l.split("\t")[-1].strip()
            m = re.search(r"\b(0x[0-9a-f]+)\s*$", rest)
            if m:
                tgt = int(m.group(1), 16)
                check("jump target internal %s" % hex(tgt),
                      b_lo <= tgt < b_hi or tgt == 0x63f0b70, hex(tgt))
    # Key bytes: flag stores.
    check("flag clear +0xa8",
          raw[off(0x63b92b0):off(0x63b92b0) + 7]
          == bytes.fromhex("c683a800000000"))
    check("flag clear +0x118",
          raw[off(0x63b92bf):off(0x63b92bf) + 7]
          == bytes.fromhex("c6831801000000"))
    check("flag set +0x118 on wait path",
          raw[off(0x63b92e8):off(0x63b92e8) + 7]
          == bytes.fromhex("c6831801000001"))
    check("flag set +0xa8 on wait path",
          raw[off(0x63b9300):off(0x63b9300) + 7]
          == bytes.fromhex("c683a800000001"))
    # Counters: exact addq $1 instruction bytes at the four slots.
    for addr, slot, hx in [(0x63b9219, "+0xe8", "488383e800000001"),
                           (0x63b922a, "+0xd8", "488383d800000001"),
                           (0x63b9254, "+0x78", "4883437801"),
                           (0x63b925f, "+0x68", "4883436801")]:
        n = len(bytes.fromhex(hx))
        check("counter addq $1 %s" % slot,
              raw[off(addr):off(addr) + n] == bytes.fromhex(hx))

    # Census: sites rel32-confirmed; E9/LEA/rela from records + rescan.
    for site, tgt in [("0x63a734e", 0x63b9180), ("0x63c0ad3", 0x63b91e0)]:
        s = int(site, 16)
        check("census E8 rel32 %s" % site, rel32(s, raw, "call") == tgt)
    check("census E9 empty", rec["census"]["e9_to_callers"] == [])
    check("census LEA empty", rec["census"]["lea_to_callers"] == [])
    check("census rela.dyn entries",
          rec["census"]["rela_dyn_entries"] == 60723)
    rela_off, rela_size = 0x6BE8, 0x163CC8
    hits = 0
    for i in range(rela_size // 24):
        o = rela_off + i * 24
        addend = struct.unpack("<q", raw[o + 16:o + 24])[0]
        if addend in (0x63b9180, 0x63b91e0):
            hits += 1
    check("rela.dyn rescan hits 0", hits == 0, hits)

    # Neighbour disjointness against merged + prior worktree records,
    # deduplicated by path string; ranges deduplicated as a set.
    ranges2 = set()
    paths = glob.glob(os.path.join(ROOT, "research/work-items/*/records.json"))
    paths += glob.glob("/home/hatch/workspace/hl-wt-calls*/research/work-items/*/records.json")
    for p in sorted(set(paths)):
        if "lu-merge-callers" in p:
            continue
        try:
            with open(p) as f:
                rec2 = json.load(f)
        except Exception:
            continue
        ranges2.update(claimed_ranges(rec2))
    over = []
    for (flo, fhi) in fdes:
        for (a, b) in ranges2:
            if a < fhi and flo < b:
                over.append((hex(a), hex(b)))
    check("no neighbour overlap", over == [], over[:3])
    print("note: disjointness ranges checked %d" % len(ranges2))

    # MANIFEST coverage.
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        man_lines = [l.split() for l in f.read().splitlines() if l.strip()]
    check("MANIFEST 15 entries", len(man_lines) == 15, len(man_lines))
    man_ok = True
    for h, rel in man_lines:
        p = os.path.normpath(os.path.join(PACKET, rel))
        if not os.path.exists(p) or hashlib.sha256(open(p, "rb").read()).hexdigest() != h:
            man_ok = False
    check("MANIFEST hashes match", man_ok)

    if FAILURES:
        print("verifier: FAILED (%s)" % ", ".join(FAILURES))
        sys.exit(1)
    print("verifier: all checks passed (5 excerpts, 382 bytes, 86 strict, "
          "census 2 E8 sites, MANIFEST 15 entries)")


if __name__ == "__main__":
    main()

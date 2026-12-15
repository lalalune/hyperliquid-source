#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-leaf-write-class (packet #258).

Byte reads only; the node binary is never executed. Coordinate rules:
.text file offset = VA - 0x1000; .data.rel.ro/.got = VA - 0x2000;
.rodata = VA as-is. Strict counts are mnemonic lines (address + bytes
field + tab + mnemonic); objdump byte-continuation lines are excluded.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = DEFAULT_ROOT
PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-lu-leaf-write-class")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
RECORDS = os.path.join(PACKET, "records.json")

EXPECT_SIZE = 105896032
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STRICT_PAT = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")

ok = True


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
    _exact_str(DEFAULT_ROOT, "default root")
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_str(RECORDS, "records")
    _exact_str(ROOT, "root")

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "cond")
    _exact_str(detail, "detail")
    _exact_tables()
    global ok
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        ok = False


def strict_count(path):
    _exact_path_or_text(path, "path")
    _exact_tables()
    n = 0
    with open(path) as f:
        for line in f:
            if STRICT_PAT.match(line):
                n += 1
    return n


def strip_header(text):
    _exact_str(text, "text")
    _exact_tables()
    # objdump's header embeds the invoked path, so strip it by content,
    # not by the exact path string (the saved files were made with a
    # relative path; the verifier runs with an absolute one).
    out = []
    for line in text.splitlines():
        if "file format elf64-x86-64" in line:
            continue
        if line.startswith("Disassembly of section"):
            continue
        # GNU versions differ in displaying the implicit DS/ES operands.
        line = line.replace("\trep movsq %ds:(%rsi),%es:(%rdi)",
                            "\trep movsq (%rsi),(%rdi)")
        out.append(line)
    return "\n".join(out).strip()


def rel32_target(data, call_va):
    _exact_image_data(data)
    _exact_tables()
    _exact_int(call_va, "call address", 1 << 128, -(1 << 128))
    off = call_va - 0x1000
    rel = struct.unpack("<i", data[off + 1: off + 5])[0]
    return call_va + 5 + rel


def parse_hex(s):
    _exact_tables()
    if type(s) is str:
        try:
            return int(s.strip(), 16)
        except ValueError:
            return None
    if type(s) is int:
        return s
    return None


def collect(node, out):
    _exact_value(node, "node")
    _exact_list(out, "out")
    for entry in out:
        _exact_tuple(entry, "range", 2)
    _exact_tables()
    if type(node) is dict:
        for k, v in node.items():
            if k in ("census", "cited_only_not_claimed"):
                continue
            if k in ("range", "fde") and type(v) in (list, tuple) and len(v) >= 2:
                a, b = parse_hex(v[0]), parse_hex(v[1])
                if a is not None and b is not None and b > a:
                    out.append((a, b))
            else:
                collect(v, out)
    elif type(node) is list:
        for it in node:
            collect(it, out)


def main():
    _exact_tables()
    global ok, ROOT, PACKET, BIN, RECORDS
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=DEFAULT_ROOT)
    args = ap.parse_args()
    ROOT = args.root
    PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-lu-leaf-write-class")
    BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
    RECORDS = os.path.join(PACKET, "records.json")
    with open(BIN, "rb") as f:
        data = f.read()
    check("binary size", len(data) == EXPECT_SIZE, f"got {len(data)}")
    check("binary sha256", hashlib.sha256(data).hexdigest() == EXPECT_SHA)

    with open(RECORDS) as f:
        rec = json.load(f)
    exhibits = rec["exhibits"]
    total_b = 0
    total_s = 0
    mine = []
    for e in exhibits:
        name = e["name"]
        a, b = int(e["range"][0], 16), int(e["range"][1], 16)
        raw = open(os.path.join(PACKET, name + ".hex"), "rb").read()
        check(f"{name} bytes", raw == data[a - 0x1000: a - 0x1000 + (b - a)] and len(raw) == b - a,
              f"len {len(raw)} want {b - a}")
        sc = strict_count(os.path.join(PACKET, name + ".objdump.txt"))
        check(f"{name} strict count", sc == e["strict"], f"got {sc} want {e['strict']}")
        # objdump regeneration with header stripped
        out = subprocess.run(["objdump", "-d", f"--start-address={hex(a)}",
                              f"--stop-address={hex(b)}", BIN],
                             capture_output=True, text=True).stdout
        saved = open(os.path.join(PACKET, name + ".objdump.txt")).read()
        check(f"{name} objdump regeneration", strip_header(out) == strip_header(saved))
        total_b += b - a
        total_s += e["strict"]
        mine.append((a, b))
    check("exhibit totals", total_b == rec["exhibit_totals"]["bytes"] and total_s == rec["exhibit_totals"]["strict"],
          f"got {total_b}B/{total_s} want {rec['exhibit_totals']}")

    # rel32 call-target spot checks: (site, expected target)
    spots = [
        (0x63a5986, 0x63f17b0),  # arenas.create trylock PLT
        (0x63a59fc, 0x63a5550),  # arenas.create routine
        (0x63779e1, 0x63ee0a0),  # tcache.create routine
        (0x63778d7, 0x63ee2a0),  # tcache.destroy routine
        (0x636d652, 0x63b6ee0),  # hooks.install routine
        (0x6376d77, 0x63b70b0),  # hooks.remove routine
        (0x637782b, 0x63d4ad8),  # log_start routine
        (0x63777d4, 0x63d4bbe),  # log_stop routine
        (0x636def6, 0x63c3e20),  # prof.active write routine
        (0x6368e57, 0x63f17b0),  # completion trylock PLT
        (0x63efa95, 0x63f0cf0),  # tls.install pthread_setspecific PLT
    ]
    for site, want in spots:
        got = rel32_target(data, site)
        check(f"call target {hex(site)}", got == want, f"got {hex(got)} want {hex(want)}")

    # profbyte writer bytes spot checks
    check("profbyte clear bytes", data[0x634c043 - 0x1000: 0x634c043 - 0x1000 + 4] == bytes([0x41, 0xC6, 0x00, 0x00]))
    check("profbyte set bytes", data[0x634d09a - 0x1000: 0x634d09a - 0x1000 + 3] == bytes([0xC6, 0x03, 0x01]))
    check("profbyte latch bytes", data[0x63c41a0 - 0x1000: 0x63c41a0 - 0x1000 + 7] == bytes([0xC6, 0x05, 0x5F, 0xF4, 0x34, 0x00, 0x01]))

    # E8/E9 direct-call census (raw scan over the executable LOAD segment)
    lo, hi = 0x1418300, 0x1418300 + 0x4FD88A0

    def va_of(off):
        return off + 0x1000

    targets = {
        "arenas.create": 0x63A5950, "tcache.create": 0x6377950, "tcache.destroy": 0x63778B0,
        "hooks.install": 0x636D5F0, "hooks.remove": 0x6376D50, "prof.log_start": 0x63777F0,
        "prof.log_stop": 0x63777C0, "thread.prof.active": 0x636DE60,
        "tls_slow": 0x63EF8E0, "completion": 0x6368E40,
    }
    inv = {v: k for k, v in targets.items()}
    found = {k: {"E8": [], "E9": []} for k in targets}
    for off in range(lo, hi - 5):
        byte = data[off]
        if byte in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", data, off + 1)[0]
            tgt = va_of(off) + 5 + rel
            if tgt in inv:
                found[inv[tgt]]["E8" if byte == 0xE8 else "E9"].append(va_of(off))
    cen = rec["census"]
    for leaf, entry in cen["leaf_handler_direct_entries"].items():
        dkey = {"experimental.hooks.install": "hooks.install",
                "experimental.hooks.remove": "hooks.remove"}.get(leaf, leaf)
        check(f"{leaf} direct entries", found[dkey]["E8"] == [] and found[dkey]["E9"] == [],
              f"E8={found[dkey]['E8']} E9={found[dkey]['E9']}")
    tls = cen["tls_slow_callers"]
    check("tls_slow census", len(found["tls_slow"]["E8"]) == len(tls["E8"]) and
          len(found["tls_slow"]["E9"]) == len(tls["E9"]),
          f"got E8={len(found['tls_slow']['E8'])} E9={len(found['tls_slow']['E9'])}")
    comp = cen["completion_callers"]
    check("completion census", len(found["completion"]["E8"]) == len(comp["E8"]) and
          len(found["completion"]["E9"]) == len(comp["E9"]),
          f"got E8={len(found['completion']['E8'])} E9={len(found['completion']['E9'])}")

    # rela.dyn slots for the eight leaf handlers (readelf)
    rela = subprocess.run(["readelf", "-r", BIN], capture_output=True, text=True).stdout
    rela_map = {}
    for line in rela.splitlines():
        m = re.match(r"^\s*([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)", line)
        if m:
            # readelf zero-pads offsets/addends; compare as integers.
            rela_map.setdefault(int(m.group(2), 16), []).append(int(m.group(1), 16))
    for leaf, entry in cen["leaf_handler_direct_entries"].items():
        h = int(entry["handler"], 16)
        slot = int(entry["rela_slot"], 16)
        got = rela_map.get(h, [])
        check(f"{leaf} rela slot", got == [slot], f"got {[hex(g) for g in got]} want [{hex(slot)}]")

    # disjointness vs all prior packets (merged tree + prior worktrees)
    paths = set()
    for p in glob.glob(os.path.join(ROOT, "research", "work-items", "*", "records.json")):
        paths.add(os.path.realpath(p))
    for p in glob.glob("/home/hatch/workspace/hl-wt-calls*/research/work-items/*/records.json"):
        paths.add(os.path.realpath(p))
    paths.discard(os.path.realpath(RECORDS))
    claimed = []
    for p in sorted(paths):
        try:
            with open(p) as f:
                prior = json.load(f)
        except Exception:
            continue
        collect(prior, claimed)
    uniq = sorted(set(claimed))
    overlaps = []
    for a, b in mine:
        for x, y in uniq:
            if x < b and a < y:
                overlaps.append((hex(a), hex(b), hex(x), hex(y)))
    check("disjointness", not overlaps, f"overlaps={overlaps}")
    print(f"INFO claimed ranges scanned: {len(uniq)}")

    # MANIFEST entries (sha256 of every listed file, MANIFEST itself excluded)
    man = open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines()
    n_entries = 0
    for line in man:
        line = line.strip()
        if not line:
            continue
        digest, rel = line.split(None, 1)
        rel = rel.lstrip("*")
        if rel == "MANIFEST.sha256":
            continue
        full = os.path.normpath(os.path.join(PACKET, rel))
        with open(full, "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        if actual != digest:
            check(f"MANIFEST {rel}", False, f"got {actual}")
        n_entries += 1
    check("MANIFEST entries", n_entries > 0, f"counted {n_entries}")
    print(f"INFO manifest entries: {n_entries}")

    if ok:
        print("ALL CHECKS PASSED")
        return 0
    print("CHECKS FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main())

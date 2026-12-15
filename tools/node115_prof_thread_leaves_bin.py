#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-prof-thread-leaves-bin (packet #262).

Byte reads only; never executes the node binary. Checks:
  1. binary identity (size + SHA-256)
  2. exhibit bytes against binary slices (.text: VA - 0x1000)
  3. strict counts (address + bytes field + tab + mnemonic starting
     with a lowercase letter; objdump byte-continuation lines excluded)
  4. objdump regeneration with the path-embedding header lines stripped
  5. .rela.dyn slots for the 5 leaves (node+0x20 holds exactly one
     RELATIVE addend equal to the handler address)
  6. named E8/E9 sites by exact byte arithmetic
  7. raw-scan census totals (all sites objdump-confirmed at build time;
     leaf zero-counts are airtight: a real E8/E9 opcode byte is always
     present in the byte stream)
  8. disjointness against packets #183-#261 (range-only collector:
     exhibited windows only, all prior record shapes, census/cited-only
     subtrees and enclosing-fde annotations excluded)
  9. MANIFEST hashes
 10. leaf arithmetic: 33 + 5 + 166 = 204

Usage: python3 tools/node115_prof_thread_leaves_bin.py [worktree-root]
Exit 0 on PASS, 1 on any failure. Failure propagation is explicit: every
check appends to the failures list; the exit code reflects its length.
"""

import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

BINARY_REL = os.path.join("artifacts", "node", "115", "hl-node")
BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = os.path.join("research", "work-items",
                          "RE-001-node115-lu-prof-thread-leaves-bin")
OWN_SLUG = "RE-001-node115-lu-prof-thread-leaves-bin"
STRICT = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")

LEAVES = [
    ("opt/prof_prefix", 0x64dea88, 0x6373850),
    ("opt/prof_active", 0x64deab0, 0x6373a60),
    ("opt/lg_prof_sample", 0x64deb00, 0x6373b80),
    ("thread/allocatedp", 0x64def50, 0x6374c00),
    ("thread/deallocated", 0x64def78, 0x6374e10),
]

# (site, opcode, target) — opcode 0xe8 = call, 0xe9 = jmp
NAMED_SITES = [
    (0x63ed478, 0xe8, 0x63d9880), (0x63ed4e7, 0xe8, 0x63d9880),
    (0x63ec975, 0xe8, 0x63ec7a0), (0x63ed59c, 0xe8, 0x63ec7a0),
    (0x63ed629, 0xe8, 0x63ec7a0), (0x63edcbf, 0xe8, 0x63ec7a0),
    (0x63c41ed, 0xe8, 0x63bf840), (0x63c4225, 0xe8, 0x63bf840),
    (0x63c4243, 0xe8, 0x63bf840), (0x63c4261, 0xe8, 0x63bf840),
    (0x63c427f, 0xe8, 0x63bf840), (0x63c42a1, 0xe8, 0x63bf840),
    (0x63c42c3, 0xe8, 0x63bf840), (0x63c42e5, 0xe8, 0x63bf840),
    (0x63c4307, 0xe8, 0x63bf840), (0x63c441b, 0xe8, 0x63bf840),
    (0x63c4478, 0xe8, 0x63bf840),
    (0x63b6ed9, 0xe9, 0x63bf840), (0x63d96f9, 0xe9, 0x63bf840),
]

# Raw-scan census totals: (target, e8_count, e9_count)
CENSUS_TOTALS = [
    (0x6373850, 0, 0), (0x6373a60, 0, 0), (0x6373b80, 0, 0),
    (0x6374c00, 0, 0), (0x6374e10, 0, 0),
    (0x63d9880, 108, 0), (0x63ec7a0, 4, 0), (0x63bf840, 35, 2),
]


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
    _exact_str(BINARY_REL, "binary rel")
    _exact_str(BINARY_SHA256, "binary sha256")
    _exact_int(BINARY_SIZE, "binary size", 1 << 64, -(1 << 63))
    _exact_list(CENSUS_TOTALS, "census totals")
    _exact_pinned(CENSUS_TOTALS, "census totals")
    _exact_list(LEAVES, "leaves")
    _exact_pinned(LEAVES, "leaves")
    _exact_list(NAMED_SITES, "named sites")
    _exact_pinned(NAMED_SITES, "named sites")
    _exact_str(OWN_SLUG, "own slug")
    _exact_str(PACKET_REL, "packet rel")
    if type(STRICT).__name__ != "Pattern":
        raise ValueError("strict must be an exact pattern")

def main():
    _exact_tables()
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))
    pkt = os.path.join(root, PACKET_REL)
    binary = os.path.join(root, BINARY_REL)
    passes = []
    failures = []

    def ok(msg):
        passes.append(msg)
        print("PASS " + msg)

    def fail(msg):
        failures.append(msg)
        print("FAIL " + msg)

    data = open(binary, "rb").read()

    # 1. binary identity
    if len(data) == BINARY_SIZE:
        ok("binary size %d" % BINARY_SIZE)
    else:
        fail("binary size %d != %d" % (len(data), BINARY_SIZE))
    if hashlib.sha256(data).hexdigest() == BINARY_SHA256:
        ok("binary sha256")
    else:
        fail("binary sha256 mismatch")

    rec = json.load(open(os.path.join(pkt, "records.json")))
    exhibits = rec["exhibits"]

    def toff(va):
        return va - 0x1000

    # 2. exhibit bytes
    for ex in exhibits:
        s, e = int(ex["range"][0], 16), int(ex["range"][1], 16)
        raw = open(os.path.join(pkt, ex["name"] + ".hex"), "rb").read()
        if raw == data[toff(s):toff(s) + (e - s)] and len(raw) == e - s:
            ok("exhibit bytes %s" % ex["name"])
        else:
            fail("exhibit bytes %s" % ex["name"])

    # 3+4. strict counts + objdump regeneration (header lines stripped)
    for ex in exhibits:
        s, e = int(ex["range"][0], 16), int(ex["range"][1], 16)
        stored = open(os.path.join(pkt, ex["name"] + ".objdump.txt")).read()
        strict = sum(1 for l in stored.splitlines() if STRICT.match(l))
        if strict == ex["strict"]:
            ok("strict count %s = %d" % (ex["name"], strict))
        else:
            fail("strict count %s: got %d want %d"
                 % (ex["name"], strict, ex["strict"]))
        out = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % s,
             "--stop-address=%#x" % e, binary],
            capture_output=True, text=True, check=True).stdout
        regen = "\n".join(out.splitlines()[2:]) + "\n"
        if regen == stored:
            ok("objdump regen %s" % ex["name"])
        else:
            fail("objdump regen %s" % ex["name"])

    # 5. .rela.dyn slots (section headers parsed, not hardcoded)
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from(
            "<IIQQQQ", data, off)
        sections.append((name, typ, flags, addr, offset, size))
    shstr = sections[e_shstrndx]
    strtab = data[shstr[4]:shstr[4] + shstr[5]]

    def sec_name(n):
        end = strtab.index(b"\x00", n)
        return strtab[n:end].decode()

    rela = None
    for s in sections:
        if sec_name(s[0]) == ".rela.dyn":
            rela = s
            break
    if rela is None:
        fail("no .rela.dyn section")
        rela_entries = []
    else:
        rela_entries = []
        off, end = rela[4], rela[4] + rela[5]
        while off < end:
            r_off, r_info, r_add = struct.unpack_from("<QQq", data, off)
            rela_entries.append((r_off, r_info & 0xFFFFFFFF, r_add))
            off += 24
    for name, node, handler in LEAVES:
        slot = node + 0x20
        hits = [(t, a) for (o, t, a) in rela_entries if o == slot]
        if len(hits) == 1 and hits[0][0] == 8 and hits[0][1] == handler:
            ok("rela slot %s -> %s" % (hex(slot), hex(handler)))
        else:
            fail("rela slot %s: %s" % (hex(slot), hits))

    # 6. named sites by exact byte arithmetic
    for site, op, tgt in NAMED_SITES:
        b = data[toff(site):toff(site) + 5]
        if len(b) == 5 and b[0] == op and \
                site + 5 + struct.unpack("<i", b[1:5])[0] == tgt:
            ok("site %#x -> %#x" % (site, tgt))
        else:
            fail("site %#x does not target %#x" % (site, tgt))

    # 7. raw-scan census totals (.text bounds from section headers)
    text_sec = None
    for s in sections:
        if sec_name(s[0]) == ".text":
            text_sec = s
            break
    if text_sec is None:
        fail("no .text section")
        text = b""
        TEXT_VA = 0
    else:
        text = data[text_sec[4]:text_sec[4] + text_sec[5]]
        TEXT_VA = text_sec[3]
    for tgt, want_e8, want_e9 in CENSUS_TOTALS:
        counts = {0xe8: 0, 0xe9: 0}
        for op in (0xe8, 0xe9):
            i = text.find(bytes([op]))
            while i != -1:
                if i + 5 <= len(text):
                    rel = struct.unpack("<i", text[i + 1:i + 5])[0]
                    if TEXT_VA + i + 5 + rel == tgt:
                        counts[op] += 1
                i = text.find(bytes([op]), i + 1)
        if counts[0xe8] == want_e8 and counts[0xe9] == want_e9:
            ok("census %#x: %d E8 + %d E9" % (tgt, want_e8, want_e9))
        else:
            fail("census %#x: got %d E8 + %d E9, want %d + %d"
                 % (tgt, counts[0xe8], counts[0xe9], want_e8, want_e9))

    # 8. disjointness (range-only collector)
    def toint(v):
        return v if isinstance(v, int) else int(v, 16)

    def parse_range(v):
        if isinstance(v, list) and len(v) == 2:
            return (toint(v[0]), toint(v[1]))
        if isinstance(v, str) and ".." in v:
            a, b = v.split("..")
            return (int(a, 16), int(b, 16))
        raise ValueError("bad range %r" % (v,))

    def collect(obj, out, in_exhibits=False):
        # Range-only: gather ONLY exhibited windows. Census/cited-only
        # subtrees and enclosing-fde annotations are never collected.
        if isinstance(obj, dict):
            if in_exhibits:
                if "start" in obj and "end" in obj:
                    try:
                        out.append((toint(obj["start"]), toint(obj["end"])))
                    except (ValueError, TypeError):
                        pass
                if "range" in obj:
                    try:
                        out.append(parse_range(obj["range"]))
                    except ValueError:
                        pass
            for k, v in obj.items():
                if k in ("census", "cited_only_not_claimed", "fde"):
                    continue
                collect(v, out, in_exhibits or k in ("exhibits", "windows"))
        elif isinstance(obj, list):
            for item in obj:
                collect(item, out, in_exhibits)

    scan_dirs = [os.path.join(root, "research/work-items")]
    scan_dirs += glob.glob(os.path.expanduser(
        "~/workspace/hl-wt-calls*-115/research/work-items"))
    prior = set()
    for d in scan_dirs:
        for rf in glob.glob(os.path.join(d, "*/records.json")):
            slug = os.path.basename(os.path.dirname(rf))
            if slug == OWN_SLUG:
                continue
            try:
                obj = json.load(open(rf))
            except (ValueError, OSError):
                continue
            rs = []
            if isinstance(obj, list):
                # Top-level-list-shaped records: each top item that
                # directly carries a range is an exhibit; others are
                # scanned only for exhibits/windows keys.
                for item in obj:
                    if isinstance(item, dict) and (
                            "range" in item or
                            ("start" in item and "end" in item)):
                        collect(item, rs, in_exhibits=True)
                    else:
                        collect(item, rs, in_exhibits=False)
            else:
                collect(obj, rs, in_exhibits=False)
            for s, e in rs:
                prior.add((slug, s, e))
    mine = [parse_range(ex["range"]) for ex in exhibits]
    overlap = [(s, e) for (s, e) in mine
               if any(ps <= s < pe or ps < e <= pe or (s <= ps and pe <= e)
                      for (_, ps, pe) in prior)]
    if overlap:
        fail("overlap with prior packets: %s" % overlap)
    else:
        ok("disjoint from %d unique prior ranges" % len(prior))

    # 9. MANIFEST
    man = {}
    for line in open(os.path.join(pkt, "MANIFEST.sha256")):
        parts = line.split()
        if len(parts) == 2:
            man[parts[1]] = parts[0]
    expect = set()
    for ex in exhibits:
        expect.add(ex["name"] + ".hex")
        expect.add(ex["name"] + ".objdump.txt")
    expect.update(["README.md", "EVIDENCE.md", "records.json",
                   "../../../tools/node115_prof_thread_leaves_bin.py",
                   "../../../tests/test_node115_prof_thread_leaves_bin.py"])
    man_ok = True
    for p in sorted(expect):
        if p.startswith("../../../"):
            fs = os.path.join(root, p.replace("../../../", ""))
        else:
            fs = os.path.join(pkt, p)
        digest = hashlib.sha256(open(fs, "rb").read()).hexdigest()
        if man.get(p) != digest:
            fail("MANIFEST mismatch %s" % p)
            man_ok = False
    if man_ok:
        ok("MANIFEST hashes (%d entries)" % len(expect))
    if set(man) != expect:
        fail("MANIFEST entry set mismatch: extra %s missing %s"
             % (sorted(set(man) - expect), sorted(expect - set(man))))
    else:
        ok("MANIFEST entry set")

    # 10. leaf arithmetic
    tot = rec["exhibit_totals"]
    if tot["bytes"] == 3240 and tot["strict"] == 801 and tot["windows"] == 9:
        ok("exhibit totals 3240 bytes / 801 strict / 9 windows")
    else:
        fail("exhibit totals %s" % tot)
    if rec["census"]["leaf_arithmetic"] == "33 + 5 + 166 = 204":
        ok("leaf arithmetic 33 + 5 + 166 = 204")
    else:
        fail("leaf arithmetic %s" % rec["census"]["leaf_arithmetic"])

    print("RESULT: %s (%d PASS, %d FAIL)"
          % ("PASS" if not failures else "FAIL", len(passes), len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

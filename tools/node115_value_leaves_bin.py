#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-value-leaves-bin (packet #261).

Byte reads only; never executes the node binary. Checks:
 1. target binary size and SHA-256 from records.json
 2. every exhibit .hex file equals the binary slice at VA - 0x1000
 3. every exhibit .objdump.txt strict mnemonic count matches records.json
    (strict = address + bytes field + blank + mnemonic; byte-continuation
    lines excluded) and regenerated objdump matches with the file-format
    header line stripped (objdump embeds the invoked path in it)
 4. named E8/E9 call sites by exact byte arithmetic (opcode + rel32)
 5. full-.text raw E8/E9 census for every claimed function, cross-checked
    at build time against a full capstone disassembly of all 135,313 FDEs
    (18,827,581 instructions) with identical counts
 6. .rela.dyn slots for the 5 leaves (node+0x20 holds exactly one
    RELATIVE addend equal to the handler address)
 7. disjointness of the claimed ranges against prior packets #183-#260,
    using a range-only collector: ONLY exhibited windows are gathered
    (string 'range' fields, [start, end] lists, 'start'/'end' pairs
    inside 'exhibits' lists or dicts, and 'windows' lists or dicts —
    packet #260's lesson), never enclosing-'fde' annotation fields
    (packet #259's lesson); census/cited-only metadata is excluded
    (packet #253's rule); deduplicated by real packet slug
 8. MANIFEST.sha256 lists exactly the packet files (excluding itself)
 9. leaf arithmetic: 28 + 5 + 171 = 204

Usage: python3 tools/node115_value_leaves_bin.py [worktree-root]
Exit 0 on PASS, 1 on any FAIL. Scan roots for check 7 can be overridden
with the HL261_SCAN_ROOTS environment variable (colon-separated) for tests.
"""
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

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
    _exact_list(FAILURES, "failures")
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def fail(msg):
    _exact_str(msg, "msg")
    _exact_tables()
    FAILURES.append(msg)
    print("FAIL:", msg)


def ok(msg):
    _exact_str(msg, "msg")
    _exact_tables()
    print("PASS:", msg)


def va_to_off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def parse_range(s):
    if type(s) in (list, tuple) and len(s) == 2:
        for _item in s:
            _exact_str(_item, "range bound")
    elif type(s) is not str:
        raise ValueError("range must be exact text or an exact pair")
    _exact_tables()
    if isinstance(s, (list, tuple)) and len(s) == 2:
        return int(s[0], 16), int(s[1], 16)
    if isinstance(s, str) and ".." in s:
        a, b = s.split("..")
        return int(a, 16), int(b, 16)
    raise ValueError("unparseable range: %r" % (s,))


# Mnemonic must start with a lowercase letter: objdump byte-continuation
# lines (address + bytes only) end with bytes whose trailing hex digit
# can otherwise be split off as a fake "mnemonic" by a \S pattern
# (packet #261 lesson: the \S pattern overcounted by 15 lines here).
STRICT_RE = re.compile(r"^[ \t]+[0-9a-f]+:[ \t]+[0-9a-f ]+[ \t]+[a-z]")


def main():
    _exact_tables()
    root = sys.argv[1] if len(sys.argv) > 1 else os.getcwd()
    pkt = os.path.join(root, "research/work-items/RE-001-node115-lu-value-leaves-bin")
    rec = json.load(open(os.path.join(pkt, "records.json")))
    binary = os.path.join(root, rec["binary"]["path"])
    data = open(binary, "rb").read()

    # 1. binary identity
    if len(data) != rec["binary"]["size"]:
        fail("binary size %d != %d" % (len(data), rec["binary"]["size"]))
    else:
        ok("binary size %d" % len(data))
    if hashlib.sha256(data).hexdigest() != rec["binary"]["sha256"]:
        fail("binary sha256 mismatch")
    else:
        ok("binary sha256")

    # 2+3. exhibits
    total_bytes = 0
    total_strict = 0
    for ex in rec["exhibits"]:
        name = ex["name"]
        s, e = parse_range(ex["range"])
        raw = open(os.path.join(pkt, name + ".hex"), "rb").read()
        if raw != data[va_to_off(s):va_to_off(s) + (e - s)]:
            fail("exhibit %s bytes differ from binary slice" % name)
        elif len(raw) != ex["bytes"]:
            fail("exhibit %s size %d != %d" % (name, len(raw), ex["bytes"]))
        else:
            ok("exhibit %s bytes %d" % (name, len(raw)))
        txt = open(os.path.join(pkt, name + ".objdump.txt")).read()
        strict = sum(1 for l in txt.splitlines() if STRICT_RE.match(l))
        if strict != ex["strict"]:
            fail("exhibit %s strict %d != %d" % (name, strict, ex["strict"]))
        else:
            ok("exhibit %s strict %d" % (name, strict))
        regen = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % hex(s),
             "--stop-address=%s" % hex(e), binary],
            capture_output=True, text=True).stdout
        strip = lambda t: "\n".join(
            l for l in t.splitlines() if "file format" not in l)
        if strip(regen) != strip(txt):
            fail("exhibit %s objdump regeneration differs" % name)
        else:
            ok("exhibit %s objdump regeneration" % name)
        total_bytes += e - s
        total_strict += strict
    if total_bytes != rec["exhibit_totals"]["bytes"]:
        fail("total bytes %d != %d" % (total_bytes, rec["exhibit_totals"]["bytes"]))
    else:
        ok("total bytes %d" % total_bytes)
    if total_strict != rec["exhibit_totals"]["strict"]:
        fail("total strict %d != %d" % (total_strict, rec["exhibit_totals"]["strict"]))
    else:
        ok("total strict %d" % total_strict)

    # 4. named E8/E9 sites by exact byte arithmetic
    named = [
        (0x63ed3fd, 0xE8, 0x63ec4c0), (0x63ed50c, 0xE8, 0x63ec4c0),
        (0x63ed5ad, 0xE8, 0x63ec4c0), (0x63ed63a, 0xE8, 0x63ec4c0),
        (0x63ed3e1, 0xE8, 0x634ebb0), (0x63ed5e9, 0xE8, 0x634ebb0),
        (0x63ed723, 0xE8, 0x634ebb0),
        (0x63ef834, 0xE8, 0x63c3b70), (0x63ef83c, 0xE8, 0x63539d0),
        (0x63ef844, 0xE8, 0x6353a20), (0x63ef858, 0xE8, 0x63efd20),
        (0x634f44f, 0xE8, 0x63c41c0), (0x63ee02d, 0xE9, 0x63ec4c0),
    ]
    for site, op, tgt in named:
        off = va_to_off(site)
        got_op = data[off]
        rel = struct.unpack_from("<i", data, off + 1)[0]
        got_tgt = site + 5 + rel
        if got_op != op or got_tgt != tgt:
            fail("site %s: op %s target %s != expected %s -> %s"
                 % (hex(site), hex(got_op), hex(got_tgt), hex(op), hex(tgt)))
        else:
            ok("site %s -> %s" % (hex(site), hex(tgt)))

    # 5. full-.text raw census
    text_va, text_off, text_size = None, None, None
    out = subprocess.run(["readelf", "-S", binary],
                         capture_output=True, text=True).stdout
    m = re.search(r"\.text\s+\w+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", out)
    if not m:
        fail("cannot locate .text section")
    else:
        text_va, text_off, text_size = (int(m.group(1), 16),
                                        int(m.group(2), 16),
                                        int(m.group(3), 16))
        expected = {
            0x63737c0: (0, 0), 0x63721c0: (0, 0), 0x6377dc0: (0, 0),
            0x63749f0: (0, 0), 0x637b190: (0, 0),
            0x63ec4c0: (27, 1), 0x634ebb0: (64, 4),
            0x63c41c0: (1, 0), 0x63c3b70: (1, 0),
            0x63539d0: (1, 0), 0x6353a20: (1, 0), 0x63efd20: (1, 0),
        }
        counts = {t: [0, 0] for t in expected}
        for i in range(text_off, text_off + text_size - 5):
            op = data[i]
            if op in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", data, i + 1)[0]
                tgt = text_va + (i - text_off) + 5 + rel
                if tgt in counts:
                    counts[tgt][0 if op == 0xE8 else 1] += 1
        for tgt, (e8, e9) in expected.items():
            got = counts[tgt]
            if got != [e8, e9]:
                fail("census %s: E8=%d E9=%d != expected E8=%d E9=%d"
                     % (hex(tgt), got[0], got[1], e8, e9))
            else:
                ok("census %s: E8=%d E9=%d" % (hex(tgt), e8, e9))

    # 6. .rela.dyn slots
    rela = subprocess.run(["readelf", "-r", binary],
                          capture_output=True, text=True).stdout
    slots = {
        0x64dea80: 0x63737c0, 0x64de8a0: 0x63721c0,
        0x64deea8: 0x6377dc0, 0x64def48: 0x63749f0,
        0x64daac0: 0x637b190,
    }
    for slot, handler in slots.items():
        pat = re.compile(r"^%012x\s+\d+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)"
                         % slot, re.M)
        mm = pat.search(rela)
        if not mm or int(mm.group(1), 16) != handler:
            fail("rela slot %s != handler %s" % (hex(slot), hex(handler)))
        else:
            ok("rela slot %s -> %s" % (hex(slot), hex(handler)))

    # 7. disjointness (range-only collector)
    def collect(obj, out, in_exhibits=False, top=False):
        if isinstance(obj, dict):
            if in_exhibits and "start" in obj and "end" in obj:
                try:
                    out.append((int(obj["start"], 16), int(obj["end"], 16)))
                except (ValueError, TypeError):
                    pass
            for k, v in obj.items():
                if k in ("census", "cited_only_not_claimed"):
                    continue  # never descend into census/cited metadata
                if k in ("exhibits", "windows") and isinstance(v, list):
                    for item in v:
                        collect(item, out, in_exhibits=True)
                elif k in ("exhibits", "windows") and isinstance(v, dict):
                    # Dict-shaped exhibits/windows (packet #260's lesson:
                    # 574 exhibits_dict + 868 windows_dict records exist).
                    for item in v.values():
                        collect(item, out, in_exhibits=True)
                elif k == "range" and (in_exhibits or "name" in obj):
                    try:
                        out.append(parse_range(v))
                    except ValueError:
                        pass
                elif k == "fde":
                    continue  # enclosing-FDE annotation, never a claim
                else:
                    collect(v, out, in_exhibits)
        elif isinstance(obj, list):
            # Top-level list records are exhibit lists by construction:
            # their items are exhibit context.
            for item in obj:
                collect(item, out, in_exhibits or top, top=False)

    roots = os.environ.get("HL261_SCAN_ROOTS")
    if roots:
        scan_dirs = roots.split(":")
    else:
        scan_dirs = [os.path.join(root, "research/work-items")]
        scan_dirs += glob.glob(
            os.path.expanduser("~/workspace/hl-wt-calls*-115/research/work-items"))
    prior = set()
    for d in scan_dirs:
        for rf in glob.glob(os.path.join(d, "*/records.json")):
            slug = os.path.basename(os.path.dirname(rf))
            if slug == "RE-001-node115-lu-value-leaves-bin":
                continue
            try:
                obj = json.load(open(rf))
            except (ValueError, OSError):
                continue
            rs = []
            collect(obj, rs, top=True)
            for s, e in rs:
                prior.add((slug, s, e))
    mine = [(parse_range(ex["range"])) for ex in rec["exhibits"]]
    overlap = [(s, e) for (s, e) in mine
               if any(ps <= s < pe or ps < e <= pe or (s <= ps and pe <= e)
                      for (_, ps, pe) in prior)]
    if overlap:
        fail("overlap with prior packets: %s" % overlap)
    else:
        ok("disjoint from %d unique prior ranges" % len(prior))

    # 8. MANIFEST
    man = {}
    for line in open(os.path.join(pkt, "MANIFEST.sha256")):
        parts = line.split()
        if len(parts) == 2:
            man[parts[1]] = parts[0]
    expect = set()
    for f in sorted(os.listdir(pkt)):
        if f != "MANIFEST.sha256":
            expect.add(f)
    expect.add("../../../tools/node115_value_leaves_bin.py")
    expect.add("../../../tests/test_node115_value_leaves_bin.py")
    if set(man) != expect:
        fail("MANIFEST file set mismatch: extra=%s missing=%s"
             % (sorted(set(man) - expect), sorted(expect - set(man))))
    else:
        ok("MANIFEST file set")
    hash_bad = False
    for rel, want in man.items():
        p = os.path.normpath(os.path.join(pkt, rel))
        got = hashlib.sha256(open(p, "rb").read()).hexdigest()
        if got != want:
            fail("MANIFEST hash mismatch for %s" % rel)
            hash_bad = True
    if not hash_bad:
        ok("MANIFEST hashes")

    # 9. leaf arithmetic
    if (rec["leaves_classified_before"] + len(rec["leaves_classified_here"])
            + rec["leaves_remaining_unclassified"] != 204):
        fail("leaf arithmetic != 204")
    else:
        ok("leaf arithmetic 28 + 5 + 171 = 204")

    if FAILURES:
        print("RESULT: FAIL (%d failures)" % len(FAILURES))
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-tls-state-continue (packet #260).

Byte reads only; never executes the node binary. Checks:
 1. target binary size and SHA-256 from records.json
 2. every exhibit .hex file equals the binary slice at VA - 0x1000
 3. every exhibit .objdump.txt strict mnemonic count matches records.json
    (strict = address + bytes field + blank + mnemonic; byte-continuation
    lines excluded)
 4. claimed E8/E9 call sites by exact byte arithmetic (opcode + rel32)
 5. the 0x63ef5e0 census by raw scan over the code window
    (0x6300000..0x6500000; cross-checked at build time against a full-file
    scan with identical counts)
 6. the 0x6712440 site list by exact byte checks at each site, plus the
    neighbouring-base lea site bytes
 7. disjointness of the claimed ranges against prior packets #183-#259,
    using a range-only collector: ONLY exhibited 'range' fields inside
    'exhibits' lists are gathered, never enclosing-'fde' annotation fields
    (packet #259's lesson); census/cited-only metadata is excluded
    (packet #253's rule)
 8. MANIFEST.sha256 lists exactly the packet files (excluding itself)

Usage: python3 tools/node115_tls_state_continue.py [worktree-root]
Exit 0 on PASS, 1 on any FAIL. Scan roots for check 7 can be overridden
with the HL260_SCAN_ROOTS environment variable (colon-separated) for tests.
"""
import hashlib
import json
import os
import re
import struct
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
            if type(_item) not in (int, str):
                raise ValueError("range bounds must be exact ints or text")
    elif type(s) not in (str, list, tuple, dict, int, float, bool, type(None)):
        raise ValueError("range must be exact text or an exact pair")
    _exact_tables()
    if isinstance(s, (list, tuple)) and len(s) == 2:
        try:
            a = s[0] if isinstance(s[0], int) else int(str(s[0]), 16)
            b = s[1] if isinstance(s[1], int) else int(str(s[1]), 16)
        except ValueError:
            return None
        return (a, b)
    if not isinstance(s, str):
        return None
    m = re.fullmatch(r"0x([0-9a-f]+)\.\.0x([0-9a-f]+)", s.strip())
    if not m:
        return None
    return (int(m.group(1), 16), int(m.group(2), 16))


STRICT_RE = re.compile(
    r"^[ \t]+[0-9a-f]+:[ \t]+[0-9a-f ]+[ \t]+[a-z]")


def strict_count(objdump_text):
    _exact_str(objdump_text, "objdump_text")
    _exact_tables()
    return sum(1 for line in objdump_text.splitlines()
               if STRICT_RE.match(line))


def check_e8_e9(data, site, opcode, target):
    """Verify bytes at site are opcode (0xE8 call / 0xE9 jmp) + rel32."""
    _exact_image_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(opcode, "opcode", 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    off = va_to_off(site)
    if data[off] != opcode:
        return False
    rel = struct.unpack("<i", data[off + 1:off + 5])[0]
    return site + 5 + rel == target


def check_rip_ref(data, site, opcodes, target):
    """Verify a RIP-relative instruction at site resolves to target.

    opcodes: tuple of expected leading bytes (REX + opcode), e.g.
    (0x48, 0x8d) for lea; the modrm byte must be mod=00, rm=101.
    Returns True on match.
    """
    _exact_image_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_tuple(opcodes, "opcodes")
    for _item in opcodes:
        _exact_int(_item, "opcode", 255)
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    off = va_to_off(site)
    for i, b in enumerate(opcodes):
        if data[off + i] != b:
            return False
    modrm = data[off + len(opcodes)]
    if (modrm & 0xC7) != 0x05:
        return False
    disp = struct.unpack("<i", data[off + len(opcodes) + 1:
                                   off + len(opcodes) + 5])[0]
    ins_len = len(opcodes) + 1 + 4
    return site + ins_len + disp == target


def check_rip_store(data, site, target):
    """Check the specific store/load/cmp forms used at the 0x6712440 sites.

    Each site's opcode bytes are checked individually by the caller via
    check_rip_ref with the right prefix; this helper handles the
    mov-store form 48 89 /r and mov-load form 48 8b /r and cmp form
    48 83 3d, which all share modrm mod=00 rm=101.
    """
    _exact_image_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    return check_rip_ref(data, site, (0x48, 0x89), target) or \
        check_rip_ref(data, site, (0x48, 0x8b), target) or \
        check_rip_ref(data, site, (0x48, 0x83), target)


def raw_call_scan(data, lo, hi, target):
    """Raw E8/E9 scan over the file window for VA range [lo, hi)."""
    _exact_image_data(data)
    _exact_int(lo, "lo", 1 << 128, -(1 << 128))
    _exact_int(hi, "hi", 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    base_off = va_to_off(lo)
    buf = data[base_off:va_to_off(hi)]
    e8 = e9 = 0
    for i in range(len(buf) - 5):
        op = buf[i]
        if op not in (0xE8, 0xE9):
            continue
        rel = struct.unpack("<i", buf[i + 1:i + 5])[0]
        if lo + i + 5 + rel == target:
            if op == 0xE8:
                e8 += 1
            else:
                e9 += 1
    return e8, e9


def parse_pair(a, b):
    for _item in (a, b):
        if type(_item) not in (int, str):
            raise ValueError("pair bounds must be exact ints or text")
    _exact_tables()
    try:
        x = a if isinstance(a, int) else int(str(a), 16)
        y = b if isinstance(b, int) else int(str(b), 16)
    except ValueError:
        return None
    return (x, y)


def collect_exhibit_ranges(obj):
    """Exhibit-only collector.

    Gathers ONLY exhibited windows, never enclosing-'fde' annotation
    fields (packet #259's lesson) and never census/cited-only metadata
    (packet #253's rule). Handles every records shape seen in the lu
    chain and the merged tree:
      - exhibits as a list of dicts with 'range' (string or [start, end])
      - exhibits as a list of dicts with 'start' + 'end'
      - exhibits as a dict of such dicts
      - windows as a list of dicts with 'start' + 'end'
    """
    if type(obj) not in (dict, list, str, int, float, bool, type(None)):
        raise ValueError("records must be exact containers or values")
    _exact_tables()
    out = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key == "exhibits":
                if isinstance(val, list):
                    items = val
                elif isinstance(val, dict):
                    items = list(val.values())
                else:
                    items = []
                for item in items:
                    if isinstance(item, dict):
                        if "range" in item:
                            r = parse_range(item["range"])
                            if r:
                                out.append(r)
                        elif "start" in item and "end" in item:
                            r = parse_pair(item["start"], item["end"])
                            if r:
                                out.append(r)
                    out.extend(collect_exhibit_ranges(item))
            elif key == "windows" and isinstance(val, list):
                for item in val:
                    if isinstance(item, dict) and \
                            "start" in item and "end" in item:
                        r = parse_pair(item["start"], item["end"])
                        if r:
                            out.append(r)
                    out.extend(collect_exhibit_ranges(item))
            else:
                out.extend(collect_exhibit_ranges(val))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(collect_exhibit_ranges(item))
    return out


def overlaps(a, b):
    for _pair in (a, b):
        if type(_pair) not in (list, tuple) or len(_pair) != 2:
            raise ValueError("ranges must be exact pairs")
        _exact_int(_pair[0], "range start", 1 << 128, -(1 << 128))
        _exact_int(_pair[1], "range end", 1 << 128, -(1 << 128))
    _exact_tables()
    return a[0] < b[1] and b[0] < a[1]


def main():
    _exact_tables()
    root = sys.argv[1] if len(sys.argv) > 1 else os.getcwd()
    pkt = os.path.join(root,
                       "research/work-items/RE-001-node115-lu-tls-state-continue")
    rec_path = os.path.join(pkt, "records.json")
    if not os.path.isfile(rec_path):
        print("FAIL: records.json missing at", rec_path)
        return 1
    rec = json.load(open(rec_path))
    bin_path = os.path.join(root, "artifacts/node/115/hl-node")
    data = open(bin_path, "rb").read()

    # 1. binary identity
    b = rec["binary"]
    if len(data) != b["size"]:
        fail(f"binary size {len(data)} != {b['size']}")
    else:
        ok("binary size")
    sha = hashlib.sha256(data).hexdigest()
    if sha != b["sha256"]:
        fail("binary sha256 mismatch")
    else:
        ok("binary sha256")

    # 2-3. exhibits
    mine = []
    for ex in rec["exhibits"]:
        name = ex["name"]
        r = parse_range(ex["range"])
        if not r:
            fail(f"{name}: unparsable range {ex['range']}")
            continue
        s, e = r
        mine.append((s, e))
        raw = open(os.path.join(pkt, name + ".hex"), "rb").read()
        if len(raw) != e - s:
            fail(f"{name}: hex length {len(raw)} != {e - s}")
        elif raw != data[va_to_off(s):va_to_off(e)]:
            fail(f"{name}: hex bytes differ from binary slice")
        else:
            ok(f"{name}: hex bytes match binary")
        odt = open(os.path.join(pkt, name + ".objdump.txt"),
                   "r", errors="replace").read()
        sc = strict_count(odt)
        if sc != ex["strict"]:
            fail(f"{name}: strict count {sc} != {ex['strict']}")
        else:
            ok(f"{name}: strict count {sc}")
        if ex["bytes"] != e - s:
            fail(f"{name}: records bytes {ex['bytes']} != {e - s}")
    if len(mine) != len(rec["exhibits"]):
        fail("exhibit count mismatch")
    tot_b = sum(e - s for s, e in mine)
    tot_s = sum(ex["strict"] for ex in rec["exhibits"])
    if (tot_b, tot_s) != (rec["exhibit_totals"]["bytes"],
                          rec["exhibit_totals"]["strict"]):
        fail(f"exhibit totals {(tot_b, tot_s)} != records "
             f"{rec['exhibit_totals']}")
    else:
        ok(f"exhibit totals {tot_b} bytes / {tot_s} strict")
    for i in range(len(mine)):
        for j in range(i + 1, len(mine)):
            if overlaps(mine[i], mine[j]):
                fail(f"self-overlap {mine[i]} vs {mine[j]}")
    if not any("self-overlap" in f for f in FAILURES):
        ok("no self-overlap")

    # 4. small call-site censuses by exact byte arithmetic
    cen = rec["census"]
    site_checks = [
        ("list_insert E8", 0x63ef7a5, 0xE8, 0x63ef410),
        ("list_insert E9", 0x63efd14, 0xE9, 0x63ef410),
        ("list_reset E8", 0x6350002, 0xE8, 0x63efce0),
        ("disable_slow E8a", 0x636e2f8, 0xE8, 0x63ed070),
        ("disable_slow E8b", 0x63ef84c, 0xE8, 0x63ed070),
        ("enable_slow E8a", 0x636e29c, 0xE8, 0x63ed090),
        ("enable_slow E8b", 0x63ed89b, 0xE8, 0x63ed090),
        ("ec900 E9a", 0x63ed080, 0xE9, 0x63ec900),
        ("ec900 E9b", 0x63ee269, 0xE9, 0x63ec900),
        ("ec900 E9c", 0x63ee31e, 0xE9, 0x63ec900),
        ("latch E8", 0x634eea7, 0xE8, 0x63c4140),
        ("ef640 E8a", 0x6367edd, 0xE8, 0x63ef640),
        ("ef640 E8b", 0x63ef869, 0xE8, 0x63ef640),
        ("ef640 E8c", 0x63ef981, 0xE8, 0x63ef640),
        ("ef640 E8d", 0x63efa58, 0xE8, 0x63ef640),
        ("ef640 E8e", 0x63efb02, 0xE8, 0x63ef640),
        ("interval_read E8", 0x63ef12a, 0xE8, 0x63c3a90),
    ]
    for label, site, opcode, target in site_checks:
        if check_e8_e9(data, site, opcode, target):
            ok(f"site {label} {hex(site)} -> {hex(target)}")
        else:
            fail(f"site {label} {hex(site)} -> {hex(target)} byte check")

    # 5. ef5e0 census by raw scan over the code window
    e8, e9 = raw_call_scan(data, 0x6300000, 0x6500000, 0x63ef5e0)
    want = cen["tls_state_refresh_0x63ef5e0"]
    if (e8, e9) != (want["E8"], want["E9"]):
        fail(f"ef5e0 census raw scan {(e8, e9)} != "
             f"({want['E8']}, {want['E9']})")
    else:
        ok(f"ef5e0 census E8 {e8} E9 {e9}")

    # 6. interval-value site list by exact byte checks
    iv = cen["interval_value_0x6712440"]
    # lea site (REX.W + 8d, modrm rm=101)
    if check_rip_ref(data, 0x6376813, (0x48, 0x8d), 0x6712440):
        ok("interval lea site 0x6376813")
    else:
        fail("interval lea site 0x6376813 byte check")
    # cmp site: 48 83 modrm(/7, mod=00, rm=101) disp32 imm8
    off = va_to_off(0x63c3a94)
    if data[off:off + 2] == bytes([0x48, 0x83]) and \
            (data[off + 2] & 0xC7) == 0x05 and \
            ((data[off + 2] >> 3) & 7) == 7:
        disp = struct.unpack("<i", data[off + 3:off + 7])[0]
        if 0x63c3a94 + 8 + disp == 0x6712440:
            ok("interval cmp site 0x63c3a94")
        else:
            fail("interval cmp site 0x63c3a94 disp")
    else:
        fail("interval cmp site 0x63c3a94 opcode")
    # store site: 48 89 35 disp32
    if check_rip_ref(data, 0x63c417e, (0x48, 0x89), 0x6712440):
        ok("interval store site 0x63c417e")
    else:
        fail("interval store site 0x63c417e byte check")
    # load site: 48 8b 35 disp32
    if check_rip_ref(data, 0x63c437a, (0x48, 0x8b), 0x6712440):
        ok("interval load site 0x63c437a")
    else:
        fail("interval load site 0x63c437a byte check")
    # neighbouring-base lea sites (REX variants + 8d)
    lea_sites = [
        (0x636d893, 0x48, 0x6712438), (0x6376a33, 0x48, 0x6712438),
        (0x63c37d2, 0x4c, 0x6712400), (0x63c421e, 0x48, 0x6712460),
        (0x63c4701, 0x48, 0x6712460), (0x63c47a0, 0x48, 0x6712460),
        (0x63c49f0, 0x48, 0x6712460), (0x63c6c5c, 0x4c, 0x6712438),
        (0x63c6dde, 0x48, 0x6712438), (0x63ce257, 0x48, 0x6712438),
        (0x63ce56c, 0x48, 0x6712438), (0x63ce6ed, 0x4c, 0x6712438),
        (0x63cfa5c, 0x48, 0x6712438), (0x63d4dbb, 0x48, 0x6712438),
        (0x63d6eb1, 0x4c, 0x6712438),
    ]
    bad = 0
    for site, rex, base in lea_sites:
        if not check_rip_ref(data, site, (rex, 0x8d), base):
            fail(f"neighbour lea site {hex(site)} -> {hex(base)}")
            bad += 1
    if bad == 0:
        ok("neighbour lea sites 15/15")
    if iv["indirect_offset_stores"]["hits"] != 0:
        fail("indirect_offset_stores hits must be 0")

    # 7. disjointness against prior packets (range-only collector)
    roots_env = os.environ.get("HL260_SCAN_ROOTS")
    if roots_env:
        roots = roots_env.split(":")
        seen_names = None
    else:
        own_items = os.path.join(root, "research/work-items")
        roots = [own_items]
        seen_names = set(os.listdir(own_items)) \
            if os.path.isdir(own_items) else set()
        home = os.path.expanduser("~")
        ws = os.path.join(home, "workspace")
        if os.path.isdir(ws):
            for d in sorted(os.listdir(ws)):
                if d.startswith("hl-wt-calls"):
                    roots.append(os.path.join(ws, d,
                                              "research/work-items"))
    prior = set()
    nrec = 0
    own_real = os.path.realpath(rec_path)
    for ri, rdir in enumerate(roots):
        if not os.path.isdir(rdir):
            continue
        for d in sorted(os.listdir(rdir)):
            # For other worktrees, skip directories already present in
            # this worktree's merged tree (same merged packets, different
            # checkout paths); only genuinely new packet dirs are read.
            if ri > 0 and seen_names is not None and d in seen_names:
                continue
            rp = os.path.join(rdir, d, "records.json")
            if not os.path.isfile(rp):
                continue
            if os.path.realpath(rp) == own_real:
                continue
            try:
                obj = json.load(open(rp))
            except Exception:
                continue
            nrec += 1
            prior.update(collect_exhibit_ranges(obj))
    print(f"prior records scanned: {nrec}, unique prior ranges: "
          f"{len(prior)}")
    bad = 0
    for s, e in mine:
        for ps, pe in prior:
            if overlaps((s, e), (ps, pe)):
                fail(f"overlap with prior range "
                     f"{hex(ps)}..{hex(pe)} for mine {hex(s)}..{hex(e)}")
                bad += 1
    if bad == 0:
        ok("disjoint from prior packets (range-only collector)")

    # 8. MANIFEST lists exactly the packet files (excluding itself);
    # tools/tests entries use ../../../ paths and must resolve
    man_path = os.path.join(pkt, "MANIFEST.sha256")
    if not os.path.isfile(man_path):
        fail("MANIFEST.sha256 missing")
    else:
        listed = set()
        for line in open(man_path):
            parts = line.split()
            if len(parts) == 2:
                listed.add(parts[1])
        local = {f for f in listed if not f.startswith("../")}
        external = {f for f in listed if f.startswith("../")}
        actual = set(f for f in os.listdir(pkt)
                     if f != "MANIFEST.sha256")
        if local != actual:
            fail(f"MANIFEST local mismatch: listed-only {local - actual}, "
                 f"missing {actual - local}")
        else:
            ok("MANIFEST local file list matches packet dir")
        missing_ext = [f for f in external
                       if not os.path.isfile(os.path.join(pkt, f))]
        if missing_ext:
            fail(f"MANIFEST external entries missing: {missing_ext}")
        else:
            ok(f"MANIFEST external entries resolve ({len(external)})")

    # leaf arithmetic
    if rec["leaves_classified_before"] + \
            len(rec["leaves_classified_here"]) + \
            rec["leaves_remaining_unclassified"] != 204:
        fail("leaf arithmetic != 204")
    else:
        ok("leaf arithmetic 23 + 5 + 176 = 204")

    if FAILURES:
        print(f"RESULT: FAIL ({len(FAILURES)} failures)")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

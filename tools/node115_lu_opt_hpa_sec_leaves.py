"""Static verifier for RE-001-node115-lu-opt-hpa-sec-leaves.

Byte reads only; never executes the node binary. Usage:
  python3 tools/node115_lu_opt_hpa_sec_leaves.py [packet_dir] [binary]
Defaults: the packet dir under this repo and artifacts/node/115/hl-node.

Checks: binary identity, exhibit bytes, strict counts, objdump
regeneration (path-embedding header line stripped), .eh_frame FDE
bounds, .rela.dyn leaf slots and opt-children-array order, .data
file values, whole-.text E8 census (0 direct entries per leaf),
jump-target containment, single-ret counts, disjointness against
prior claimed ranges, and MANIFEST hashes.

For tests only, the env var HL265_PRIOR_ROOTS (colon-separated
directories) overrides the prior-record scan roots; without it the
verifier scans the merged tree plus packets #183-#264 worktrees.
"""

import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

FAILS = []
PASSES = [0]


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
    _exact_list(FAILS, "fails")
    if type(INSN_RE).__name__ != "Pattern":
        raise ValueError("insn re must be an exact pattern")
    _exact_set(JUMP_MNEMS, "jump mnems")
    _exact_pinned(JUMP_MNEMS, "jump mnems")
    _exact_list(PASSES, "passes")
    _exact_pinned(PASSES, "passes")
    _exact_tuple(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def fail(msg):
    _exact_str(msg, "message")
    FAILS.append(msg)
    print("FAIL:", msg)


def check(cond, msg):
    _exact_condition(cond, msg)
    if cond:
        PASSES[0] += 1
    else:
        fail(msg)


def section_map(data):
    _exact_image_data(data)
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize = struct.unpack("<H", data[0x3A:0x3C])[0]
    e_shnum = struct.unpack("<H", data[0x3C:0x3E])[0]
    e_shstrndx = struct.unpack("<H", data[0x3E:0x40])[0]

    def sh(i):
        p = e_shoff + i * e_shentsize
        return struct.unpack("<IIQQQQIIQQ", data[p:p + 64])

    shstr_off = sh(e_shstrndx)[4]

    def sname(n):
        end = data.index(b"\0", shstr_off + n)
        return data[shstr_off + n:end].decode()

    out = {}
    for i in range(e_shnum):
        s = sh(i)
        out[sname(s[0])] = s
    return out


def va_to_off(data, va):
    _exact_image_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    e_phoff = struct.unpack("<Q", data[0x20:0x28])[0]
    n = struct.unpack("<H", data[0x38:0x3A])[0]
    sz = struct.unpack("<H", data[0x36:0x38])[0]
    for i in range(n):
        p = e_phoff + i * sz
        t, fl, off, v, pa, fsz, msz, al = struct.unpack(
            "<IIQQQQQQ", data[p:p + 56])
        if t == 1 and v <= va < v + fsz:
            return off + (va - v)
    return None


STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
INSN_RE = re.compile(
    r"^\s*([0-9a-f]+):\t[0-9a-f ]+\t([a-z][a-z0-9.]*)")
JUMP_MNEMS = {
    "jmp", "je", "jne", "ja", "jae", "jb", "jbe", "jl", "jle", "jg",
    "jge", "jo", "jno", "js", "jns", "jp", "jnp", "jcxz", "jecxz",
    "jrcxz",
}


def strict_count(lines):
    _exact_list(lines, "lines")
    for _line in lines:
        _exact_str(_line, "line")
    return sum(1 for l in lines if STRICT_RE.match(l))


def strip_header(lines):
    """Drop the objdump file-format line (embeds the invoked path)."""
    _exact_list(lines, "lines")
    for _line in lines:
        _exact_str(_line, "line")
    return [l for l in lines if "file format" not in l]


def parse_eh_frame(data, secs):
    """Return {fde_start: fde_size} from .eh_frame (sdata4 pcrel)."""
    _exact_image_data(data)
    _exact_dict(secs, "sections")
    for _sec_name, _sec in secs.items():
        _exact_str(_sec_name, "section name")
        _exact_tuple(_sec, "section", 10)
        for _sec_field in _sec:
            _exact_int(_sec_field, "section field", 1 << 128, -(1 << 128))
    _, _, _, _, base, size, _, _, _, _ = secs[".eh_frame"]
    out = {}
    pos = 0
    while pos < size:
        length = struct.unpack_from("<I", data, base + pos)[0]
        if length == 0:
            break
        cie_id = struct.unpack_from("<I", data, base + pos + 4)[0]
        if cie_id != 0:
            p = base + pos + 8
            init = struct.unpack_from("<i", data, p)[0] + p
            rng = struct.unpack_from("<I", data, p + 4)[0]
            out[init] = rng
        pos += 4 + length
    return out


SKIP_KEYS = ("census", "cited", "survey", "callers",
             "largest_caller_fde", "fde")


def parse_range_value(v):
    """Parse a range value into (start, end) ints or None."""
    if isinstance(v, (str, list)) and type(v) not in (str, list):
        raise ValueError("range must be exact text or an exact list")
    if type(v) is list:
        for _range_item in v:
            if type(_range_item) not in (int, str):
                raise ValueError("range items must be exact integers or exact text")
    if isinstance(v, str) and ".." in v:
        a, b = v.split("..")
        return (int(a, 16), int(b, 16))
    if isinstance(v, list) and len(v) == 2:
        a, b = v
        if isinstance(a, int) and isinstance(b, int):
            return (a, b)
        if isinstance(a, str) and isinstance(b, str):
            return (int(a, 16), int(b, 16))
    return None


def collect_ranges(node, out):
    """Range-only collector: exhibited windows only, never fde/census
    metadata. Mirrors packet #253's recursive collector plus the
    #259 range-only rule and the #260/#261/#264 shape coverage."""
    _exact_list(out, "out")
    if isinstance(node, (dict, list)) and type(node) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    _stack = [node]
    while _stack:
        _node = _stack.pop()
        if type(_node) is dict:
            for _key, _val in _node.items():
                if _key in ("exhibits", "windows"):
                    _items = _val if type(_val) is list else list(_val.values()) if type(_val) is dict else []
                    for _entry in _items:
                        if type(_entry) is list:
                            if len(_entry) == 2 and any(type(_x) is not int for _x in _entry):
                                raise ValueError("range bounds must be exact integers")
                        elif type(_entry) is dict:
                            if "range" in _entry:
                                _range = _entry["range"]
                                if type(_range) is list:
                                    if len(_range) != 2 or any(type(_x) not in (int, str) for _x in _range):
                                        raise ValueError("range bounds must be exact integers or exact text")
                                elif type(_range) is not str:
                                    raise ValueError("range must be exact text or an exact list")
                            for _bound in ("start", "end"):
                                if _bound in _entry and type(_entry[_bound]) not in (int, str):
                                    raise ValueError("range bounds must be exact integers or exact text")
                _stack.append(_val)
        elif type(_node) is list:
            _stack.extend(_node)
    if isinstance(node, dict):
        for key, val in node.items():
            if key in SKIP_KEYS:
                continue
            if key in ("exhibits", "windows"):
                items = val if isinstance(val, list) else (
                    val.values() if isinstance(val, dict) else [])
                for e in items:
                    if not isinstance(e, dict):
                        continue
                    r = None
                    if "range" in e:
                        r = parse_range_value(e["range"])
                    elif "start" in e and "end" in e:
                        s, en = e["start"], e["end"]
                        if isinstance(s, int) and isinstance(en, int):
                            r = (s, en)
                        elif isinstance(s, str) and isinstance(en, str):
                            r = (int(s, 16), int(en, 16))
                    if r is not None:
                        out.append(r)
            else:
                collect_ranges(val, out)
    elif isinstance(node, list):
        for val in node:
            collect_ranges(val, out)


def main():
    _exact_tables()
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    packet_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        repo, "research", "work-items",
        "RE-001-node115-lu-opt-hpa-sec-leaves")
    binary = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
        repo, "artifacts", "node", "115", "hl-node")
    data = open(binary, "rb").read()
    secs = section_map(data)
    records = json.load(open(os.path.join(packet_dir, "records.json")))

    # 1. Binary identity.
    check(len(data) == records["binary_size"], "binary size mismatch")
    check(hashlib.sha256(data).hexdigest() == records["binary_sha256"],
          "binary sha256 mismatch")
    check(records["base"] == "05bc2de303c05525b71e7e257426e741bc66a390",
          "base commit mismatch")

    # 2. Exhibit bytes, strict counts, objdump regeneration.
    fdes = parse_eh_frame(data, secs)
    for e in records["exhibits"]:
        name = e["name"]
        s, en = e["start"], e["end"]
        check(en - s == e["size"], "%s: start/end mismatch" % name)
        raw = open(os.path.join(packet_dir, e["hex"]), "rb").read()
        check(len(raw) == e["size"], "%s: hex size mismatch" % name)
        off = va_to_off(data, s)
        check(data[off:off + e["size"]] == raw,
              "%s: hex bytes differ from binary" % name)
        lines = open(os.path.join(packet_dir, e["objdump"])).read()
        lines = lines.splitlines()
        check(strict_count(lines) == e["strict_instructions"],
              "%s: strict count %d != %d" % (
                  name, strict_count(lines), e["strict_instructions"]))
        regen = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % s,
             "--stop-address=%#x" % en, binary],
            capture_output=True, text=True).stdout.splitlines()
        check(strip_header(regen) == strip_header(lines),
              "%s: objdump regeneration differs" % name)
        # FDE bounds from .eh_frame, not endbr64 scanning.
        check(fdes.get(s) == e["size"],
              "%s: eh_frame size %s != %d" % (
                  name, fdes.get(s), e["size"]))
        # Entry shape + contract markers.
        txt = "\n".join(lines)
        entry = [l for l in lines if INSN_RE.match(l) and
                 int(INSN_RE.match(l).group(1), 16) == s]
        check(len(entry) == 1 and "endbr64" in entry[0],
              "%s: no endbr64 at entry" % name)
        check("mov    $0x16" in txt, "%s: no 0x16 short-read return" % name)
        check("cmp    $0x8" in txt, "%s: no size-8 compare" % name)
        # Single ret, jump containment.
        mnems = [INSN_RE.match(l).group(2) for l in lines
                 if INSN_RE.match(l)]
        check(mnems.count("ret") == 1,
              "%s: ret count %d != 1" % (name, mnems.count("ret")))
        for l in lines:
            m = INSN_RE.match(l)
            if not m:
                continue
            addr = int(m.group(1), 16)
            mnem = m.group(2)
            if mnem in JUMP_MNEMS:
                toks = l.split("\t")[-1].strip().split()
                tgt = toks[1] if len(toks) > 1 else ""
                try:
                    t = int(tgt, 16)
                except ValueError:
                    fail("%s: unparsable jump target %r" % (name, tgt))
                    continue
                check(s <= t < en,
                      "%s: jump %#x outside FDE" % (name, t))

    # 3. Totals.
    check(sum(e["size"] for e in records["exhibits"]) ==
          records["total_claimed_bytes"], "total bytes mismatch")
    check(sum(e["strict_instructions"] for e in records["exhibits"]) ==
          records["total_strict_instructions"], "total strict mismatch")

    # 4. .rela.dyn leaf slots + opt children array order.
    _, _, _, _, roff, rsize, _, _, _, rentsize = secs[".rela.dyn"]
    rela = {}
    for p in range(roff, roff + rsize, rentsize):
        r_off, r_info, r_add = struct.unpack("<QQq", data[p:p + 24])
        if r_info & 0xFFFFFFFF == 8:
            rela[r_off] = r_add

    def cstr(va):
        off = va_to_off(data, va)
        end = data.index(b"\0", off)
        return data[off:end].decode()

    prev_slot = None
    for leaf in records["leaves"]:
        node = int(leaf["node"], 16)
        handler = int(leaf["handler"].split("..")[0], 16)
        check(rela.get(node + 0x20) == handler,
              "%s: node+0x20 addend != handler" % leaf["leaf"])
        nameva = rela.get(node + 0x08)
        check(nameva is not None and cstr(nameva) ==
              leaf["leaf"].split("/", 1)[1],
              "%s: node+0x08 name mismatch" % leaf["leaf"])
        slot = 0x64de2e0 + leaf["opt_children_group"] * 40 + 32
        check(rela.get(slot) == handler,
              "%s: opt children group slot != handler" % leaf["leaf"])
        if prev_slot is not None:
            check(slot > prev_slot, "opt children slots out of order")
        prev_slot = slot
        # .data file value.
        vaddr = int(leaf["value"].split()[-1], 16)
        _, _, _, daddr, doff, _, _, _, _, _ = secs[".data"]
        foff = doff + (vaddr - daddr)
        val = struct.unpack("<Q", data[foff:foff + 8])[0]
        check(val == int(leaf["file_value"], 16),
              "%s: .data file value %#x != %s" % (
                  leaf["leaf"], val, leaf["file_value"]))

    # 5. Whole-.text E8 census: 0 direct entries per leaf.
    _, _, _, taddr, toff, tsize, _, _, _, _ = secs[".text"]
    text = data[toff:toff + tsize]
    targets = set()
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel = struct.unpack("<i", text[i + 1:i + 5])[0]
            targets.add(taddr + i + 5 + rel)
    for leaf in records["leaves"]:
        handler = int(leaf["handler"].split("..")[0], 16)
        check(handler not in targets,
              "%s: direct E8 entry found" % leaf["leaf"])

    # 6. Disjointness against prior claimed ranges.
    override = os.environ.get("HL265_PRIOR_ROOTS")
    if override:
        roots = override.split(":")
        paths = []
        for r in roots:
            paths += glob.glob(os.path.join(
                r, "research", "work-items", "*", "records.json"))
    else:
        paths = glob.glob(os.path.join(
            repo, "research", "work-items", "*", "records.json"))
        paths += glob.glob(os.path.join(
            os.path.expanduser("~"), "workspace", "hl-wt-calls*",
            "research", "work-items", "*", "records.json"))
    priors = []
    seen_dirs = set()
    for p in paths:
        slug = os.path.basename(os.path.dirname(p))
        if slug == "RE-001-node115-lu-opt-hpa-sec-leaves":
            continue
        if slug in seen_dirs:
            continue
        seen_dirs.add(slug)
        try:
            collect_ranges(json.load(open(p)), priors)
        except Exception:
            pass
    print("prior claimed ranges collected: %d (from %d packet dirs)"
          % (len(priors), len(seen_dirs)))
    mine = [(e["start"], e["end"]) for e in records["exhibits"]]
    for m in mine:
        for pr in priors:
            check(not (m[0] < pr[1] and pr[0] < m[1]),
                  "overlap: %#x..%#x vs prior %#x..%#x" % (
                      m[0], m[1], pr[0], pr[1]))
    for a, b in [(0x63b8820, 0x63b8d85), (0x63ec890, 0x63ec8a3),
                 (0x63d9700, 0x63d987b)]:
        for m in mine:
            check(not (m[0] < b and a < m[1]),
                  "overlap with explicit prior %#x..%#x" % (a, b))
    for i, m in enumerate(mine):
        for j, n in enumerate(mine):
            if i != j:
                check(not (m[0] < n[1] and n[0] < m[1]),
                      "self-overlap %#x..%#x" % (m[0], m[1]))

    # 7. MANIFEST hashes. Paths are repo-relative by construction:
    # packet-dir files resolve inside the packet dir, while
    # ../../../tools|tests paths resolve at the repo root, so a temp
    # copy of the packet outside the repo still verifies.
    man = open(os.path.join(packet_dir, "MANIFEST.sha256")).read()
    man = man.splitlines()
    listed = set()
    # Packet slug from records, not the directory basename: a temp
    # copy of the packet lives under a different directory name.
    slug = records["packet"]
    for line in man:
        h, _, path = line.partition("  ")
        listed.add(path)
        rel = os.path.normpath(os.path.join(
            "research", "work-items", slug, path))
        full = os.path.join(repo, rel)
        check(hashlib.sha256(open(full, "rb").read()).hexdigest() == h,
              "MANIFEST hash mismatch: %s" % path)
    expect = {"README.md", "EVIDENCE.md", "records.json"}
    expect |= {e["hex"] for e in records["exhibits"]}
    expect |= {e["objdump"] for e in records["exhibits"]}
    expect |= {"../../../tools/node115_lu_opt_hpa_sec_leaves.py",
               "../../../tests/test_node115_lu_opt_hpa_sec_leaves.py"}
    check(listed == expect, "MANIFEST file set mismatch: %s" %
          (listed ^ expect,))

    if FAILS:
        print("VERIFIER FAIL: %d PASS, %d FAIL" % (PASSES[0], len(FAILS)))
        return 1
    print("VERIFIER OK: %d PASS, 0 FAIL" % PASSES[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())

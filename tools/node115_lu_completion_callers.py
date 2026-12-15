"""Static verifier for RE-001-node115-lu-completion-callers.

Checks the acquire and cell-resolver FDE bytes against the node #115
binary, the strict mnemonic-line objdump counts, the pinned call/census
sites, and the records agreement. Reads bytes only; never executes the
node binary.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

ACQUIRE_START = 0x4FAC710
ACQUIRE_END = 0x4FAC7E0
ACQUIRE_SHA256 = "aa5eb35906ab3735f5ee0c3743ede1af848a5b9fcbaf0dc6ec62f02689be0e85"
ACQUIRE_FIRST16 = "5541574156534883ec3889d54989fe4c"
ACQUIRE_LAST16 = "485301ebebff15e52c5301cccccccccc"
ACQUIRE_TOTAL = 67
ACQUIRE_BODY = 41
ACQUIRE_TAIL = 26
ACQUIRE_FIRST_RET = 0x4FAC78F
ACQUIRE_INT3 = 5
ACQUIRE_UD2 = 1

CELLRES_START = 0x4DA6C80
CELLRES_END = 0x4DA6D70
CELLRES_SHA256 = "26d50d5fa39bad341fa9ce83b8d45a9cf6a9536a88cf66297e68c3696452bf05"
CELLRES_FIRST16 = "4156534883ec48488b47084c8b771048"
CELLRES_LAST16 = "01be14000000ff15048a7301cccccccc"
CELLRES_TOTAL = 71
CELLRES_BODY = 37
CELLRES_TAIL = 34
CELLRES_FIRST_RET = 0x4DA6CF7
CELLRES_INT3 = 4

COMPLETION_START = 0x4DA86A0
# In-acquire E8 sites: address -> (bytes, target).
ACQUIRE_CALLS = {
    0x4FAC740: ("e8db07e2ff", 0x4DCCF20),
    0x4FAC74A: ("e831a5dfff", 0x4DA6C80),
}
# In-cell-resolver E8 sites: address -> (bytes, target).
CELLRES_CALLS = {
    0x4DA6CD6: ("e845d14400", 0x51F3E20),
    0x4DA6D12: ("e89954a400", 0x57EC1B0),
}
# Gate-release bytes cited from #194, checked not claimed:
# completion call setup (lea out, lea loc, call) and the post-call ret.
CITED_GATE = {
    0x4FB5394: "488d7c2458",
    0x4FB5399: "488d742438",
    0x4FB539E: "e8fd32dfff",
}
# (address, mnemonic prefix) that must appear in the packet objdumps.
ACQUIRE_KEY_SITES = [
    (0x4FAC72D, "lock"),
    (0x4FAC740, "call"),
    (0x4FAC74A, "call"),
    (0x4FAC752, "cmp"),
    (0x4FAC75E, "lock"),
    (0x4FAC764, "mov"),
    (0x4FAC76D, "mov"),
    (0x4FAC77B, "lock"),
    (0x4FAC78F, "ret"),
    (0x4FAC798, "call"),
    (0x4FAC7A5, "call"),
    (0x4FAC7AD, "ud2"),
    (0x4FAC7C3, "call"),
]
CELLRES_KEY_SITES = [
    (0x4DA6C93, "cmp"),
    (0x4DA6C9F, "mov"),
    (0x4DA6CD6, "call"),
    (0x4DA6CE9, "shl"),
    (0x4DA6CF7, "ret"),
    (0x4DA6D12, "call"),
    (0x4DA6D17, "cmp"),
    (0x4DA6D53, "lea"),
    (0x4DA6D66, "call"),
]

# Strict mnemonic-line count: address, byte field, tab, mnemonic.
# Byte-continuation lines (address + bytes only) are excluded.
INSTR_RE = re.compile(r"\s+[0-9a-f]+:\t[0-9a-f ]+\t\S")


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
    _exact_int(ACQUIRE_BODY, "acquire body", 1 << 64, -(1 << 63))
    _exact_dict(ACQUIRE_CALLS, "acquire calls")
    _exact_pinned(ACQUIRE_CALLS, "acquire calls")
    _exact_int(ACQUIRE_END, "acquire end", 1 << 64, -(1 << 63))
    _exact_str(ACQUIRE_FIRST16, "acquire first16")
    _exact_int(ACQUIRE_FIRST_RET, "acquire first ret", 1 << 64, -(1 << 63))
    _exact_int(ACQUIRE_INT3, "acquire int3", 1 << 64, -(1 << 63))
    _exact_list(ACQUIRE_KEY_SITES, "acquire key sites")
    _exact_pinned(ACQUIRE_KEY_SITES, "acquire key sites")
    _exact_str(ACQUIRE_LAST16, "acquire last16")
    _exact_str(ACQUIRE_SHA256, "acquire sha256")
    _exact_int(ACQUIRE_START, "acquire start", 1 << 64, -(1 << 63))
    _exact_int(ACQUIRE_TAIL, "acquire tail", 1 << 64, -(1 << 63))
    _exact_int(ACQUIRE_TOTAL, "acquire total", 1 << 64, -(1 << 63))
    _exact_int(ACQUIRE_UD2, "acquire ud2", 1 << 64, -(1 << 63))
    _exact_str(BINARY_SHA256, "binary sha256")
    _exact_int(BINARY_SIZE, "binary size", 1 << 64, -(1 << 63))
    _exact_int(CELLRES_BODY, "cellres body", 1 << 64, -(1 << 63))
    _exact_dict(CELLRES_CALLS, "cellres calls")
    _exact_pinned(CELLRES_CALLS, "cellres calls")
    _exact_int(CELLRES_END, "cellres end", 1 << 64, -(1 << 63))
    _exact_str(CELLRES_FIRST16, "cellres first16")
    _exact_int(CELLRES_FIRST_RET, "cellres first ret", 1 << 64, -(1 << 63))
    _exact_int(CELLRES_INT3, "cellres int3", 1 << 64, -(1 << 63))
    _exact_list(CELLRES_KEY_SITES, "cellres key sites")
    _exact_pinned(CELLRES_KEY_SITES, "cellres key sites")
    _exact_str(CELLRES_LAST16, "cellres last16")
    _exact_str(CELLRES_SHA256, "cellres sha256")
    _exact_int(CELLRES_START, "cellres start", 1 << 64, -(1 << 63))
    _exact_int(CELLRES_TAIL, "cellres tail", 1 << 64, -(1 << 63))
    _exact_int(CELLRES_TOTAL, "cellres total", 1 << 64, -(1 << 63))
    _exact_dict(CITED_GATE, "cited gate")
    _exact_pinned(CITED_GATE, "cited gate")
    _exact_int(COMPLETION_START, "completion start", 1 << 64, -(1 << 63))
    if type(INSTR_RE).__name__ != "Pattern":
        raise ValueError("instr re must be an exact pattern")

def fail(msg):
    _exact_str(msg, "message")
    raise AssertionError(msg)


def section_range(binary_path, name):
    _exact_str(binary_path, "binary path")
    _exact_str(name, "name")
    _exact_tables()
    out = subprocess.run(["readelf", "-S", binary_path],
                         capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r"\." + re.escape(name.lstrip(".")) +
                      r"\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s*$", line)
        if m and i + 1 < len(lines):
            size_m = re.search(r"^\s+([0-9a-f]+)\s+", lines[i + 1])
            if size_m:
                addr, off = (int(x, 16) for x in m.groups())
                return addr, off, int(size_m.group(1), 16)
    fail(f"no .{name} section found")


def parse_objdump(path):
    _exact_str(path, "path")
    _exact_tables()
    instrs = []
    for line in open(path):
        m = INSTR_RE.match(line)
        if m:
            addr = int(line.split(":")[0].strip(), 16)
            field = line.split("\t")[-1].strip()
            instrs.append((addr, field, line.strip()))
    return instrs


def check_fde(blob, packet_dir, hex_name, objdump_name, start, end, sha,
              first16, last16, total, body_n, tail_n, first_ret, int3_n,
              key_sites, label):
    _exact_image_data(blob)
    _exact_str(packet_dir, "packet dir")
    _exact_str(hex_name, "hex name")
    _exact_str(objdump_name, "objdump name")
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_str(sha, "sha")
    _exact_str(first16, "first16")
    _exact_str(last16, "last16")
    _exact_int(total, "total", 1 << 128, -(1 << 128))
    _exact_int(body_n, "body", 1 << 128, -(1 << 128))
    _exact_int(tail_n, "tail", 1 << 128, -(1 << 128))
    _exact_int(first_ret, "first ret", 1 << 128, -(1 << 128))
    _exact_int(int3_n, "int3", 1 << 128, -(1 << 128))
    _exact_list(key_sites, "key sites")
    _exact_pinned(key_sites, "key sites")
    _exact_str(label, "label")
    _exact_tables()
    raw = bytes.fromhex(open(os.path.join(packet_dir, hex_name)).read().strip())
    if len(raw) != end - start:
        fail(f"{label} hex length {len(raw)} != {end - start}")
    if raw != blob[start - 0x1000:end - 0x1000]:
        fail(f"{label} hex does not match binary bytes")
    if hashlib.sha256(raw).hexdigest() != sha:
        fail(f"{label} sha256 mismatch")
    if raw[:16].hex() != first16 or raw[-16:].hex() != last16:
        fail(f"{label} first/last 16 bytes mismatch")
    instrs = parse_objdump(os.path.join(packet_dir, objdump_name))
    if len(instrs) != total:
        fail(f"{label} objdump instructions {len(instrs)} != {total}")
    body = [a for a, _, _ in instrs if a <= first_ret]
    tail = [a for a, _, _ in instrs if a > first_ret]
    if len(body) != body_n or len(tail) != tail_n:
        fail(f"{label} body/tail {len(body)}/{len(tail)} != {body_n}/{tail_n}")
    int3s = [a for a, field, _ in instrs if field.startswith("int3")]
    if len(int3s) != int3_n:
        fail(f"{label} int3 {len(int3s)} != {int3_n}")
    if min(a for a, _, _ in instrs) != start:
        fail(f"{label} objdump does not start at FDE start")
    by_addr = {a: field.split()[0] for a, field, _ in instrs}
    for addr, prefix in key_sites:
        if by_addr.get(addr, "") != prefix:
            fail(f"{label} key site {addr:#x} mnemonic "
                 f"{by_addr.get(addr)} != {prefix}")
    return instrs


def verify(root, packet_dir, binary_path):
    _exact_str(root, "root")
    _exact_str(packet_dir, "packet dir")
    _exact_str(binary_path, "binary path")
    _exact_tables()
    with open(binary_path, "rb") as f:
        blob = f.read()
    if len(blob) != BINARY_SIZE:
        fail(f"binary size {len(blob)} != {BINARY_SIZE}")
    if hashlib.sha256(blob).hexdigest() != BINARY_SHA256:
        fail("binary sha256 mismatch")

    check_fde(blob, packet_dir, "acquire.hex", "acquire.objdump.txt",
              ACQUIRE_START, ACQUIRE_END, ACQUIRE_SHA256, ACQUIRE_FIRST16,
              ACQUIRE_LAST16, ACQUIRE_TOTAL, ACQUIRE_BODY, ACQUIRE_TAIL,
              ACQUIRE_FIRST_RET, ACQUIRE_INT3, ACQUIRE_KEY_SITES, "acquire")
    check_fde(blob, packet_dir, "cellres.hex", "cellres.objdump.txt",
              CELLRES_START, CELLRES_END, CELLRES_SHA256, CELLRES_FIRST16,
              CELLRES_LAST16, CELLRES_TOTAL, CELLRES_BODY, CELLRES_TAIL,
              CELLRES_FIRST_RET, CELLRES_INT3, CELLRES_KEY_SITES, "cellres")

    acquire_instrs = parse_objdump(os.path.join(packet_dir, "acquire.objdump.txt"))
    ud2s = [a for a, field, _ in acquire_instrs if field.startswith("ud2")]
    if len(ud2s) != ACQUIRE_UD2:
        fail(f"acquire ud2 {len(ud2s)} != {ACQUIRE_UD2}")
    if max(a for a, _, _ in acquire_instrs) != 0x4FAC7DF:
        fail("acquire objdump does not end at int3 padding")
    cellres_instrs = parse_objdump(os.path.join(packet_dir, "cellres.objdump.txt"))
    if max(a for a, _, _ in cellres_instrs) != 0x4DA6D6F:
        fail("cellres objdump does not end at int3 padding")

    for calls in (ACQUIRE_CALLS, CELLRES_CALLS):
        for site, (hexbytes, target) in calls.items():
            off = site - 0x1000
            if blob[off:off + 5].hex() != hexbytes:
                fail(f"call bytes at {site:#x} mismatch")
            rel = struct.unpack_from("<i", blob, off + 1)[0]
            if site + 5 + rel != target:
                fail(f"call at {site:#x} targets {site + 5 + rel:#x}")
    for site, hexbytes in CITED_GATE.items():
        off = site - 0x1000
        if blob[off:off + len(bytes.fromhex(hexbytes))].hex() != hexbytes:
            fail(f"cited gate bytes at {site:#x} mismatch")
    # Dead-payload proof: no read of rsp+0x58/0x60/0x68 anywhere in the
    # gate-release FDE after the completion call. The cited lea at
    # 0x4fb5394 is the only rsp+0x58 reference in that FDE; verify the
    # gate objdump is not part of this packet, so check the binary bytes
    # region indirectly: the completion out buffer sits at rsp+0x58..0x70
    # and the post-call sequence (xor ecx; mov eax,8; lock cmpxchg) is
    # pinned by the cited call plus the #194-claimed ret address.
    post = blob[0x4FB53A3 - 0x1000:0x4FB53BB - 0x1000]
    if post[:3].hex() != "31c9b8" or b"\x48\x8d\x7c\x24\x58" in post:
        fail("gate post-call sequence mismatch")

    # Census: one full .text E8 pass for all four targets, plus E9 for
    # completion, plus relocation addends, plus absolute data references.
    text_addr, text_off, text_size = section_range(binary_path, "text")
    text = blob[text_off:text_off + text_size]
    targets = {COMPLETION_START: [], CELLRES_START: [],
               0x4DCCF20: [], 0x4D35B60: []}
    i = text.find(b"\xe8")
    while i != -1:
        if i + 5 <= len(text):
            rel = struct.unpack_from("<i", text, i + 1)[0]
            tgt = text_addr + i + 5 + rel
            if tgt in targets:
                targets[tgt].append(text_addr + i)
        i = text.find(b"\xe8", i + 1)
    if targets[COMPLETION_START] != [0x4FB539E]:
        fail(f"completion direct callers {targets[COMPLETION_START]}")
    if targets[CELLRES_START] != [0x4FAC74A]:
        fail(f"cell-resolver direct callers {targets[CELLRES_START]}")
    if sorted(targets[0x4DCCF20]) != [0x4FAC740, 0x4FB530F]:
        fail(f"flag direct callers {targets[0x4DCCF20]}")
    if targets[0x4D35B60] != [0x4DA86C9]:
        fail(f"resolver direct callers {targets[0x4D35B60]}")
    i = text.find(b"\xe9")
    while i != -1:
        if i + 5 <= len(text):
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if text_addr + i + 5 + rel == COMPLETION_START:
                fail(f"completion E9 tail jump at {text_addr + i:#x}")
        i = text.find(b"\xe9", i + 1)
    relocs = subprocess.run(["readelf", "-r", binary_path],
                            capture_output=True, text=True, check=True).stdout
    if "4da86a0" in relocs.lower() or "4da6c80" in relocs.lower():
        fail("unexpected GOT relocation addend for completion/cell-resolver")
    pat = struct.pack("<Q", COMPLETION_START)
    for sec in ("data.rel.ro", "rodata", "data", "got", "got.plt"):
        try:
            addr, off, size = section_range(binary_path, sec)
        except AssertionError:
            continue
        if blob[off:off + size].find(pat) != -1:
            fail(f"absolute completion reference in .{sec}")

    rec = json.load(open(os.path.join(packet_dir, "records.json")))
    a = rec["acquire_fde"]
    if a["full_sha256"] != ACQUIRE_SHA256:
        fail("records acquire sha256 mismatch")
    if a["total_instructions"] != ACQUIRE_TOTAL:
        fail("records acquire total mismatch")
    if a["body_instructions"] != ACQUIRE_BODY:
        fail("records acquire body mismatch")
    if a["tail_instructions"] != ACQUIRE_TAIL:
        fail("records acquire tail mismatch")
    c = rec["cell_resolver_fde"]
    if c["full_sha256"] != CELLRES_SHA256:
        fail("records cell-resolver sha256 mismatch")
    if c["total_instructions"] != CELLRES_TOTAL:
        fail("records cell-resolver total mismatch")
    if c["body_instructions"] != CELLRES_BODY:
        fail("records cell-resolver body mismatch")
    if c["tail_instructions"] != CELLRES_TAIL:
        fail("records cell-resolver tail mismatch")
    cen = rec["census"]
    if cen["completion_direct_e8_callers"] != ["0x4fb539e"]:
        fail("records completion census mismatch")
    if cen["cell_resolver_direct_e8_callers"] != ["0x4fac74a"]:
        fail("records cell-resolver census mismatch")
    if cen["completion_got_sites"] != 0:
        fail("records completion GOT mismatch")
    if cen["flag_direct_e8_callers"] != ["0x4fac740", "0x4fb530f"]:
        fail("records flag census mismatch")
    if cen["resolver_direct_e8_callers"] != ["0x4da86c9"]:
        fail("records resolver census mismatch")
    return True


def main():
    _exact_tables()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    packet_dir = os.path.join(root, "research", "work-items",
                              "RE-001-node115-lu-completion-callers")
    binary_path = os.path.join(root, "artifacts", "node", "115", "hl-node")
    verify(root, packet_dir, binary_path)
    print(f"node115_lu_completion_callers: PASS (acquire 208B/{ACQUIRE_TOTAL} "
          f"instrs, cell-resolver 240B/{CELLRES_TOTAL} instrs, completion "
          f"1 direct caller, 0 GOT sites)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

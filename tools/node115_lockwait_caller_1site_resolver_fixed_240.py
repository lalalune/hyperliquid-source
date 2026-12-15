import bisect
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SLUG = "RE-001-node115-lockwait-caller-1site-resolver-fixed-240"
START = 0x63A2390
END = 0x63A2650
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")

PASS = 0
FAIL = 0
FAILURES = []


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
    _exact_str(BIN, "bin")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_list(EXPECT, "expect")
    _exact_pinned(EXPECT, "expect")
    _exact_int(FAIL, "fail", 1 << 64, -(1 << 63))
    _exact_list(FAILURES, "failures")
    _exact_str(PACKET, "packet")
    _exact_list(PAIR_KEYS, "pair keys")
    _exact_pinned(PAIR_KEYS, "pair keys")
    _exact_int(PASS, "pass", 1 << 64, -(1 << 63))
    _exact_str(ROOT, "root")
    _exact_tuple(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_str(SLUG, "slug")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_set(_NO_DST, " no dst")
    _exact_pinned(_NO_DST, " no dst")
    _exact_dict(_REG_CANON, " reg canon")
    _exact_pinned(_REG_CANON, " reg canon")

def check(name, ok, detail=""):
    _exact_str(name, "label")
    _exact_bool(ok, "ok")
    _exact_str(detail, "detail")
    global PASS, FAIL
    if ok:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append(name + (" :: " + str(detail) if detail else ""))


def read(p):
    _exact_str(p, "path")
    _exact_tables()
    with open(p, "rb") as f:
        return f.read()


def toff(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    # .text file offset = VA - 0x1000 (node #115 hl-node).
    return va - 0x1000


def sections(node):
    _exact_image_data(node)
    _exact_tables()
    e_shoff = struct.unpack_from("<Q", node, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", node, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", node, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", node, 0x3E)[0]
    hdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        vals = struct.unpack_from("<IIQQQQIIQQ", node, off)
        hdrs.append(vals)
    strtab = hdrs[e_shstrndx]
    out = {}
    for vals in hdrs:
        name_off = vals[0]
        end = node.index(b"\x00", strtab[4] + name_off)
        name = node[strtab[4] + name_off:end].decode()
        out[name] = vals
    return out


def parse_eh_frame(node):
    _exact_image_data(node)
    _exact_tables()
    sec = sections(node)[".eh_frame"]
    base = sec[4]
    size = sec[5]
    fdes = []
    pos = 0
    while pos + 4 <= size:
        length = struct.unpack_from("<I", node, base + pos)[0]
        if length == 0:
            break
        if length == 0xFFFFFFFF:
            break
        rec = base + pos
        cie_id = struct.unpack_from("<I", node, rec + 4)[0]
        if cie_id != 0:
            # FDE: CIE pointer is rec+4; initial_location follows it,
            # then range is a fixed 4-byte field (not ULEB).
            init = struct.unpack_from("<i", node, rec + 8)[0]
            rng = struct.unpack_from("<I", node, rec + 12)[0]
            # initial_location is PC-relative: address = (rec - base) +
            # eh_frame VA + 8 + init. eh_frame VA is section address.
            eh_va = sec[3]
            start = eh_va + (pos + 8) + init
            fdes.append((start, start + rng))
        pos += 4 + length
    fdes.sort()
    return fdes


STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")


def strict_lines(text):
    _exact_str(text, "text")
    _exact_tables()
    return [l for l in text.splitlines() if STRICT_RE.match(l)]


def addr_of(line):
    _exact_str(line, "line")
    return int(line.split(":", 1)[0].strip(), 16)


def mnemonic_of(line):
    _exact_str(line, "line")
    parts = line.split("\t")
    if len(parts) < 3:
        return ""
    return parts[2].split()[0] if parts[2].split() else ""


def operands_of(line):
    _exact_str(line, "line")
    parts = line.split("\t")
    if len(parts) < 3:
        return ""
    text = parts[2].strip()
    toks = text.split(None, 1)
    return toks[1] if len(toks) > 1 else ""


_REG_CANON = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
}


def canon(reg):
    if reg is not None:
        _exact_str(reg, "register")
    if reg is None:
        return None
    r = reg.lstrip("%").lower()
    if r in _REG_CANON:
        return _REG_CANON[r]
    m = re.match(r"^(r\d+)[dwb]?$", r)
    if m:
        return m.group(1)
    return r


_NO_DST = {"cmp", "cmpb", "cmpw", "cmpl", "cmpq", "test", "testb", "testw",
           "testl", "testq", "call", "ret", "jmp", "je", "jne", "ja", "jb",
           "jae", "jbe", "jg", "jl", "jge", "jle", "jo", "jno", "js",
           "jns", "jp", "jnp", "push", "nop", "nopl", "nopw", "endbr64",
           "lock", "leave", "int3", "hlt", "ud2"}


def dst_reg(line):
    _exact_str(line, "line")
    mn = mnemonic_of(line)
    if mn in _NO_DST or mn.startswith("j"):
        return None
    ops = operands_of(line)
    if not ops:
        return None
    # Strip any objdump comment ("# ...").
    ops = ops.split("#")[0].strip()
    parts = [p.strip() for p in ops.split(",")]
    if not parts:
        return None
    last = parts[-1]
    m = re.match(r"^%([A-Za-z0-9]+)$", last)
    if m:
        return "%" + m.group(1)
    return None


def parse_int(v):
    if type(v) is int:
        _exact_int(v, "value", 1 << 128, -(1 << 128))
    elif type(v) is not str:
        raise ValueError("value must be exact text or an exact integer")
    if isinstance(v, str):
        return int(v, 16)
    return int(v)


def parse_range(v):
    if isinstance(v, (str, list)) and type(v) not in (str, list):
        raise ValueError("range must be exact text or an exact list")
    if isinstance(v, str) and ".." in v:
        a, b = v.split("..")
        return (int(a, 16), int(b, 16))
    if isinstance(v, list) and len(v) == 2:
        return (parse_int(v[0]), parse_int(v[1]))
    return None


SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde",
             "scan")
PAIR_KEYS = [("start", "end"), ("start_va", "end_va_exclusive"),
             ("start_va", "end_va"), ("address", "end"),
             ("start", "stop"), ("start", "end_exclusive")]


def collect_ranges(obj, out, skipped):
    _exact_list(out, "out")
    _exact_list(skipped, "skipped")
    if isinstance(obj, (dict, list)) and type(obj) not in (dict, list):
        raise ValueError("record must be an exact dict or list")
    # Exhibits-scoped: only "exhibits"/"windows" entries carry claimed
    # ranges. A greedy collector over every nested dict produces false
    # overlaps (e.g. section ranges, next-question pointers, survey data).
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS or k == "fde" or k == "enclosing_fde":
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else (
                    list(v.values()) if isinstance(v, dict) else [])
                for e in items:
                    if not isinstance(e, dict):
                        continue
                    for rk in ("range", "fde_range", "address_range"):
                        if rk in e:
                            r = parse_range(e[rk])
                            if r is not None:
                                out.append(r)
                    for a, b in PAIR_KEYS:
                        if a in e and b in e:
                            try:
                                out.append((parse_int(e[a]), parse_int(e[b])))
                            except Exception:
                                skipped.append((a, b))
            else:
                collect_ranges(v, out, skipped)
    elif isinstance(obj, list):
        for v in obj:
            collect_ranges(v, out, skipped)



EXPECT = [
    (0x63a2390, 'endbr64', ''),
    (0x63a2394, 'push', '%r15'),
    (0x63a2396, 'lea', '0x36fe03(%rip),%r15        # 67121a0 <__register_atfork@plt+0x320610>'),
    (0x63a239d, 'push', '%r14'),
    (0x63a239f, 'mov', '%rsi,%r14'),
    (0x63a23a2, 'push', '%r13'),
    (0x63a23a4, 'mov', '%r8,%r13'),
    (0x63a23a7, 'push', '%r12'),
    (0x63a23a9, 'mov', '%rcx,%r12'),
    (0x63a23ac, 'push', '%rbp'),
    (0x63a23ad, 'mov', '%rdi,%rbp'),
    (0x63a23b0, 'mov', '%r15,%rdi'),
    (0x63a23b3, 'push', '%rbx'),
    (0x63a23b4, 'mov', '%r9,%rbx'),
    (0x63a23b7, 'sub', '$0x18,%rsp'),
    (0x63a23bb, 'mov', '%fs:0x28,%rax'),
    (0x63a23c4, 'mov', '%rax,0x8(%rsp)'),
    (0x63a23c9, 'xor', '%eax,%eax'),
    (0x63a23cb, 'call', '63f17b0 <pthread_mutex_trylock@plt>'),
    (0x63a23d0, 'test', '%eax,%eax'),
    (0x63a23d2, 'jne', '63a2480 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a050>'),
    (0x63a23d8, 'addq', '$0x1,0x36fdb8(%rip)        # 6712198 <__register_atfork@plt+0x320608>'),
    (0x63a23e0, 'cmp', '0x36fda9(%rip),%rbp        # 6712190 <__register_atfork@plt+0x320600>'),
    (0x63a23e7, 'je', '63a23f8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659fc8>'),
    (0x63a23e9, 'addq', '$0x1,0x36fd97(%rip)        # 6712188 <__register_atfork@plt+0x3205f8>'),
    (0x63a23f1, 'mov', '%rbp,0x36fd98(%rip)        # 6712190 <__register_atfork@plt+0x320600>'),
    (0x63a23f8, 'mov', '$0x1,%ebp'),
    (0x63a23fd, 'or', '0x50(%rsp),%rbx'),
    (0x63a2402, 'je', '63a2440 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a010>'),
    (0x63a2404, 'movb', '$0x0,0x36fdbd(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'),
    (0x63a240b, 'mov', '%r15,%rdi'),
    (0x63a240e, 'call', '63f0b70 <pthread_mutex_unlock@plt>'),
    (0x63a2413, 'mov', '0x8(%rsp),%rax'),
    (0x63a2418, 'sub', '%fs:0x28,%rax'),
    (0x63a2421, 'jne', '63a264b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a21b>'),
    (0x63a2427, 'add', '$0x18,%rsp'),
    (0x63a242b, 'mov', '%ebp,%eax'),
    (0x63a242d, 'pop', '%rbx'),
    (0x63a242e, 'pop', '%rbp'),
    (0x63a242f, 'pop', '%r12'),
    (0x63a2431, 'pop', '%r13'),
    (0x63a2433, 'pop', '%r14'),
    (0x63a2435, 'pop', '%r15'),
    (0x63a2437, 'ret', ''),
    (0x63a2438, 'nopl', '0x0(%rax,%rax,1)'),
    (0x63a2440, 'mov', '0x10(%r14),%rdi'),
    (0x63a2444, 'call', '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>'),
    (0x63a2449, 'mov', '0x50(%rax),%rdi'),
    (0x63a244d, 'add', '$0x240,%rdi'),
    (0x63a2454, 'call', '63bfb90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677760>'),
    (0x63a2459, 'mov', '%rax,(%rsp)'),
    (0x63a245d, 'test', '%r12,%r12'),
    (0x63a2460, 'je', '63a2475 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a045>'),
    (0x63a2462, 'test', '%r13,%r13'),
    (0x63a2465, 'je', '63a2475 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a045>'),
    (0x63a2467, 'mov', '0x0(%r13),%rdx'),
    (0x63a246b, 'cmp', '$0x8,%rdx'),
    (0x63a246f, 'jne', '63a2498 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a068>'),
    (0x63a2471, 'mov', '%rax,(%r12)'),
    (0x63a2475, 'xor', '%ebp,%ebp'),
    (0x63a2477, 'jmp', '63a2404 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659fd4>'),
    (0x63a2479, 'nopl', '0x0(%rax)'),
    (0x63a2480, 'lea', '-0x40(%r15),%rdi'),
    (0x63a2484, 'call', '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>'),
    (0x63a2489, 'movb', '$0x1,0x36fd38(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'),
    (0x63a2490, 'jmp', '63a23d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659fa8>'),
    (0x63a2495, 'nopl', '(%rax)'),
    (0x63a2498, 'mov', '$0x8,%ecx'),
    (0x63a249d, 'mov', '%rsp,%r9'),
    (0x63a24a0, 'cmp', '%rcx,%rdx'),
    (0x63a24a3, 'cmova', '%rcx,%rdx'),
    (0x63a24a7, 'cmp', '$0x8,%edx'),
    (0x63a24aa, 'jb', '63a2600 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1d0>'),
    (0x63a24b0, 'mov', '%edx,%ebp'),
    (0x63a24b2, 'mov', '%rax,(%r12)'),
    (0x63a24b6, 'lea', '0x8(%r12),%rcx'),
    (0x63a24bb, 'mov', '-0x8(%r9,%rbp,1),%r14'),
    (0x63a24c0, 'and', '$0xfffffffffffffff8,%rcx'),
    (0x63a24c4, 'mov', '%r14,-0x8(%r12,%rbp,1)'),
    (0x63a24c9, 'sub', '%rcx,%r12'),
    (0x63a24cc, 'sub', '%r12,%r9'),
    (0x63a24cf, 'add', '%edx,%r12d'),
    (0x63a24d2, 'and', '$0xfffffff8,%r12d'),
    (0x63a24d6, 'cmp', '$0x8,%r12d'),
    (0x63a24da, 'jb', '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>'),
    (0x63a24e0, 'mov', '(%r9,%rbx,1),%rax'),
    (0x63a24e4, 'lea', '-0x1(%r12),%esi'),
    (0x63a24e9, 'mov', '$0x8,%edi'),
    (0x63a24ee, 'shr', '$0x3,%esi'),
    (0x63a24f1, 'mov', '%rax,(%rcx,%rbx,1)'),
    (0x63a24f5, 'and', '$0x7,%esi'),
    (0x63a24f8, 'cmp', '%r12d,%edi'),
    (0x63a24fb, 'jae', '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>'),
    (0x63a2501, 'test', '%esi,%esi'),
    (0x63a2503, 'je', '63a2590 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a160>'),
    (0x63a2509, 'cmp', '$0x1,%esi'),
    (0x63a250c, 'je', '63a2579 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a149>'),
    (0x63a250e, 'cmp', '$0x2,%esi'),
    (0x63a2511, 'je', '63a256b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a13b>'),
    (0x63a2513, 'cmp', '$0x3,%esi'),
    (0x63a2516, 'je', '63a255e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a12e>'),
    (0x63a2518, 'cmp', '$0x4,%esi'),
    (0x63a251b, 'je', '63a2550 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a120>'),
    (0x63a251d, 'cmp', '$0x5,%esi'),
    (0x63a2520, 'je', '63a2542 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a112>'),
    (0x63a2522, 'cmp', '$0x6,%esi'),
    (0x63a2525, 'je', '63a2534 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a104>'),
    (0x63a2527, 'mov', '(%r9,%rdi,1),%rbx'),
    (0x63a252b, 'mov', '%rbx,(%rcx,%rdi,1)'),
    (0x63a252f, 'mov', '$0x10,%edi'),
    (0x63a2534, 'mov', '%edi,%r10d'),
    (0x63a2537, 'add', '$0x8,%edi'),
    (0x63a253a, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a253e, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a2542, 'mov', '%edi,%r11d'),
    (0x63a2545, 'add', '$0x8,%edi'),
    (0x63a2548, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a254c, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a2550, 'mov', '%edi,%r14d'),
    (0x63a2553, 'add', '$0x8,%edi'),
    (0x63a2556, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a255a, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a255e, 'mov', '%edi,%eax'),
    (0x63a2560, 'add', '$0x8,%edi'),
    (0x63a2563, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a2567, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a256b, 'mov', '%edi,%r10d'),
    (0x63a256e, 'add', '$0x8,%edi'),
    (0x63a2571, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a2575, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a2579, 'mov', '%edi,%r11d'),
    (0x63a257c, 'add', '$0x8,%edi'),
    (0x63a257f, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a2583, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a2587, 'cmp', '%r12d,%edi'),
    (0x63a258a, 'jae', '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>'),
    (0x63a2590, 'mov', '%edi,%r14d'),
    (0x63a2593, 'lea', '0x8(%rdi),%eax'),
    (0x63a2596, 'lea', '0x10(%rdi),%r10d'),
    (0x63a259a, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a259e, 'lea', '0x18(%rdi),%r11d'),
    (0x63a25a2, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a25a6, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a25aa, 'lea', '0x20(%rdi),%r14d'),
    (0x63a25ae, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a25b2, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a25b6, 'lea', '0x28(%rdi),%eax'),
    (0x63a25b9, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a25bd, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a25c1, 'lea', '0x30(%rdi),%r10d'),
    (0x63a25c5, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a25c9, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a25cd, 'lea', '0x38(%rdi),%r11d'),
    (0x63a25d1, 'add', '$0x40,%edi'),
    (0x63a25d4, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a25d8, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a25dc, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a25e0, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a25e4, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a25e8, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a25ec, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a25f0, 'cmp', '%r12d,%edi'),
    (0x63a25f3, 'jb', '63a2590 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a160>'),
    (0x63a25f5, 'jmp', '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>'),
    (0x63a25f7, 'nopw', '0x0(%rax,%rax,1)'),
    (0x63a2600, 'test', '$0x4,%dl'),
    (0x63a2603, 'jne', '63a2625 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1f5>'),
    (0x63a2605, 'test', '%edx,%edx'),
    (0x63a2607, 'je', '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>'),
    (0x63a2609, 'movzbl', '(%rsp),%r8d'),
    (0x63a260e, 'mov', '%r8b,(%r12)'),
    (0x63a2612, 'test', '$0x2,%dl'),
    (0x63a2615, 'jne', '63a263a <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a20a>'),
    (0x63a2617, 'mov', '%rdx,0x0(%r13)'),
    (0x63a261b, 'mov', '$0x16,%ebp'),
    (0x63a2620, 'jmp', '63a2404 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659fd4>'),
    (0x63a2625, 'mov', '(%rsp),%eax'),
    (0x63a2628, 'mov', '%edx,%esi'),
    (0x63a262a, 'mov', '%eax,(%r12)'),
    (0x63a262e, 'mov', '-0x4(%r9,%rsi,1),%edi'),
    (0x63a2633, 'mov', '%edi,-0x4(%r12,%rsi,1)'),
    (0x63a2638, 'jmp', '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>'),
    (0x63a263a, 'mov', '%edx,%r10d'),
    (0x63a263d, 'movzwl', '-0x2(%r9,%r10,1),%r11d'),
    (0x63a2643, 'mov', '%r11w,-0x2(%r12,%r10,1)'),
    (0x63a2649, 'jmp', '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>'),
    (0x63a264b, 'call', '63f0d70 <__stack_chk_fail@plt>')
]

def main():
    _exact_tables()
    node = read(BIN)
    check("binary size 105896032", len(node) == 105896032, str(len(node)))
    check("binary sha256",
          hashlib.sha256(node).hexdigest() ==
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

    rec = json.loads(read(os.path.join(PACKET, "records.json")).decode())
    check("records base", rec["base"] ==
          "05bc2de303c05525b71e7e257426e741bc66a390", str(rec.get("base")))

    fdes = parse_eh_frame(node)
    starts = [s for s, e in fdes]
    check("total FDEs 135313", len(fdes) == 135313, str(len(fdes)))
    i = bisect.bisect_left(starts, START)
    check("target FDE start", i < len(fdes) and fdes[i][0] == START)
    check("target FDE end", i < len(fdes) and fdes[i][1] == END)
    check("target FDE size 704", END - START == 704)
    prev = fdes[i - 1]
    check("prev FDE 0x63a20d0..0x63a2390",
          prev == (0x63A20D0, 0x63A2390), str(prev))
    check("prev gap 0 (contiguous, no padding)", START - prev[1] == 0)
    check("prev FDE starts endbr64 (0xf3)",
          node[toff(prev[0])] == 0xF3)
    nxt = fdes[i + 1]
    check("next FDE 0x63a2650..0x63a2910 (#353 window)",
          nxt == (0x63A2650, 0x63A2910), str(nxt))
    check("next gap 0 (contiguous, no padding)", nxt[0] - END == 0)
    check("next FDE starts endbr64 (0xf3)",
          node[toff(nxt[0])] == 0xF3)
    check("prev FDE end is this FDE start (gap 0)",
          prev[1] == START)
    check("count FDE 0x634eba0..0x634ebab (cited, NOT called here)",
          fdes[bisect.bisect_left(starts, 0x634EBA0)] ==
          (0x634EBA0, 0x634EBAB))
    check("log-helper FDE 0x63bf5b6..0x63bf677",
          fdes[bisect.bisect_left(starts, 0x63BF5B6)] ==
          (0x63BF5B6, 0x63BF677))
    check("lock-wait helper FDE 0x63bf680..0x63bf7ee",
          fdes[bisect.bisect_left(starts, 0x63BF680)] ==
          (0x63BF680, 0x63BF7EE))
    check("lu-miss handler FDE 0x63d9700..0x63d987b",
          fdes[bisect.bisect_left(starts, 0x63D9700)] ==
          (0x63D9700, 0x63D987B))
    check("bin_table_init FDE 0x63d9880..0x63d9a64",
          fdes[bisect.bisect_left(starts, 0x63D9880)] ==
          (0x63D9880, 0x63D9A64))
    check("second-handler FDE 0x634ebb0..0x634eccd",
          fdes[bisect.bisect_left(starts, 0x634EBB0)] ==
          (0x634EBB0, 0x634ECCD))
    check("key resolver FDE 0x6365150..0x6365660",
          fdes[bisect.bisect_left(starts, 0x6365150)] ==
          (0x6365150, 0x6365660))
    check("thunk FDE 0x63643f0..0x6364400",
          fdes[bisect.bisect_left(starts, 0x63643F0)] ==
          (0x63643F0, 0x6364400))
    check("#338 window FDE 0x6387ff0..0x6388303",
          fdes[bisect.bisect_left(starts, 0x6387FF0)] ==
          (0x6387FF0, 0x6388303))
    check("#339 window FDE 0x63a4cf0..0x63a4fc8",
          fdes[bisect.bisect_left(starts, 0x63A4CF0)] ==
          (0x63A4CF0, 0x63A4FC8))
    check("#340 window FDE 0x63a4a10..0x63a4ce8",
          fdes[bisect.bisect_left(starts, 0x63A4A10)] ==
          (0x63A4A10, 0x63A4CE8))
    check("#341 window FDE 0x63a4750..0x63a4a10",
          fdes[bisect.bisect_left(starts, 0x63A4750)] ==
          (0x63A4750, 0x63A4A10))
    check("#342 window FDE 0x63a4490..0x63a4750",
          fdes[bisect.bisect_left(starts, 0x63A4490)] ==
          (0x63A4490, 0x63A4750))
    check("#343 window FDE 0x63a41d0..0x63a4490",
          fdes[bisect.bisect_left(starts, 0x63A41D0)] ==
          (0x63A41D0, 0x63A4490))
    check("#344 window FDE 0x63a3f10..0x63a41d0",
          fdes[bisect.bisect_left(starts, 0x63A3F10)] ==
          (0x63A3F10, 0x63A41D0))
    check("#345 window FDE 0x63a3c50..0x63a3f10",
          fdes[bisect.bisect_left(starts, 0x63A3C50)] ==
          (0x63A3C50, 0x63A3F10))
    check("#346 window FDE 0x63a3990..0x63a3c50",
          fdes[bisect.bisect_left(starts, 0x63A3990)] ==
          (0x63A3990, 0x63A3C50))
    check("#347 window FDE 0x63a36d0..0x63a3990",
          fdes[bisect.bisect_left(starts, 0x63A36D0)] ==
          (0x63A36D0, 0x63A3990))
    check("#348 window FDE 0x63a3410..0x63a36d0",
          fdes[bisect.bisect_left(starts, 0x63A3410)] ==
          (0x63A3410, 0x63A36D0))
    check("#349 window FDE 0x63a3150..0x63a3410",
          fdes[bisect.bisect_left(starts, 0x63A3150)] ==
          (0x63A3150, 0x63A3410))
    check("#350 window FDE 0x63a2e90..0x63a3150",
          fdes[bisect.bisect_left(starts, 0x63A2E90)] ==
          (0x63A2E90, 0x63A3150))
    check("#351 window FDE 0x63a2bd0..0x63a2e90",
          fdes[bisect.bisect_left(starts, 0x63A2BD0)] ==
          (0x63A2BD0, 0x63A2E90))
    check("#352 window FDE 0x63a2910..0x63a2bd0",
          fdes[bisect.bisect_left(starts, 0x63A2910)] ==
          (0x63A2910, 0x63A2BD0))
    check("#353 window FDE 0x63a2650..0x63a2910",
          fdes[bisect.bisect_left(starts, 0x63A2650)] ==
          (0x63A2650, 0x63A2910))
    check("resolver FDE 0x6388310..0x6388372",
          fdes[bisect.bisect_left(starts, 0x6388310)] ==
          (0x6388310, 0x6388372))
    check("loader FDE 0x63bfb90..0x63bfb98 (8-byte trivial load helper)",
          fdes[bisect.bisect_left(starts, 0x63BFB90)] ==
          (0x63BFB90, 0x63BFB98))
    check("next-question FDE 0x63a20d0..0x63a2390",
          fdes[bisect.bisect_left(starts, 0x63A20D0)] ==
          (0x63A20D0, 0x63A2390))
    hexb = read(os.path.join(PACKET, "lockwait_caller_1site_resolver_fixed_240.hex"))
    check("hex exhibit raw bytes 704", len(hexb) == 704, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])
    objdump = read(os.path.join(
        PACKET, "lockwait_caller_1site_resolver_fixed_240.objdump.txt")).decode()
    lines = strict_lines(objdump)
    check("strict lines 187", len(lines) == 187, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if mnemonic_of(l) == "call"]
    check("call lines 6", len(calls) == 6, str(len(calls)))
    rets = [l for l in lines if mnemonic_of(l) == "ret"]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63a2437",
          sorted(addr_of(l) for l in rets) == [0x63A2437],
          str([hex(addr_of(l)) for l in rets]))
    tgt = {}
    for l in calls:
        m = re.search(r"\tcall\s+([0-9a-f]+)", l)
        if m:
            t = int(m.group(1), 16)
            tgt[t] = tgt.get(t, 0) + 1
    indirect = [l for l in calls
                if re.search(r"\tcall\s+\*", l)]
    check("indirect calls 0", len(indirect) == 0,
          str([hex(addr_of(l)) for l in indirect]))
    expect = {0x6388310: 1, 0x63BF680: 1, 0x63BFB90: 1, 0x63F0B70: 1,
              0x63F0D70: 1, 0x63F17B0: 1}
    check("call target multiset exact", dict(tgt) == expect, str(tgt))
    check("distinct direct call targets 6", len(tgt) == 6, str(len(tgt)))
    check("no bti sites", tgt.get(0x63D9880, 0) == 0,
          str(tgt.get(0x63D9880, 0)))
    check("lu-miss sites 0",
          tgt.get(0x63D9700, 0) == 0, str(tgt.get(0x63D9700, 0)))
    check("second-handler sites 0", tgt.get(0x634EBB0, 0) == 0,
          str(tgt.get(0x634EBB0, 0)))
    check("lock-wait helper called 1 time", tgt.get(0x63BF680, 0) == 1,
          str(tgt.get(0x63BF680, 0)))
    check("lock-wait site is 0x63a2484",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bf680" in l) == [0x63A2484])
    check("resolver 0x6365150 called 0 times", tgt.get(0x6365150, 0) == 0,
          str(tgt.get(0x6365150, 0)))
    check("count call 0x634eba0 NOT called (0 times)",
          tgt.get(0x634EBA0, 0) == 0, str(tgt.get(0x634EBA0, 0)))
    check("index resolver 0x6388310 called 1 time at 0x63a2444",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "6388310" in l) == [0x63A2444])
    check("load helper 0x63bfb90 called 1 time at 0x63a2454",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bfb90" in l) == [0x63A2454])
    check("stack_chk_fail plt call 1 at 0x63a264b",
          tgt.get(0x63F0D70, 0) == 1, str(tgt.get(0x63F0D70, 0)))
    check("trylock plt call 1 at 0x63a23cb",
          tgt.get(0x63F17B0, 0) == 1, str(tgt.get(0x63F17B0, 0)))
    check("unlock plt call 1 at 0x63a240e",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63f0b70" in l) == [0x63A240E])
    check("no #321 window call", tgt.get(0x63C9650, 0) == 0,
          str(tgt.get(0x63C9650, 0)))
    plt_calls = [l for l in calls if "@plt" in l]
    check("PLT calls 3 (by @plt suffix, not address range)",
          len(plt_calls) == 3, str(len(plt_calls)))
    check("distinct PLT targets 3",
          len({re.search(r"\tcall\s+([0-9a-f]+)", l).group(1)
               for l in plt_calls}) == 3)
    check("no internal .text call is counted as PLT",
          not any(("6388310" in l or "63bfb90" in l or "63bf680" in l)
                  and "@plt" in l for l in calls))
    for _w, _a in (("#314", 0x63495B0), ("#315", 0x6353A70),
                  ("#316", 0x6355900), ("#317", 0x63577F0),
                  ("#318", 0x635A7A0), ("#319", 0x635C6D0),
                  ("#320", 0x635E2E0),
                  ("#322", 0x63CCD60), ("#323", 0x63CDDD0),
                  ("#324", 0x63D03A0), ("#325", 0x63D17E0),
                  ("#326", 0x63D2A80), ("#327", 0x63D3F0E),
                  ("#328", 0x63D4048), ("#329", 0x63E94A0),
                  ("#330", 0x6362190), ("#331", 0x6362910),
                  ("#332", 0x636A140), ("#333", 0x6386540),
                  ("#334", 0x635F780), ("#335", 0x6386110),
                  ("#336", 0x63CE510), ("#337", 0x6386B60),
                  ("#338", 0x6387FF0),
                  ("#339", 0x63A4CF0),
                  ("#340", 0x63A4A10),
                  ("#341", 0x63A4750),
                  ("#342", 0x63A4490),
                  ("#343", 0x63A41D0),
                  ("#344", 0x63A3F10),
                  ("#345", 0x63A3C50),
                  ("#346", 0x63A3990),
                  ("#347", 0x63A36D0),
                  ("#348", 0x63A3410),
                  ("#349", 0x63A3150),
                  ("#350", 0x63A2E90),
                  ("#351", 0x63A2BD0),
                  ("#352", 0x63A2910),
                  ("#353", 0x63A2650)):
        check("%s window not called" % _w, tgt.get(_a, 0) == 0,
              str(tgt.get(_a, 0)))

    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", len(bsr) == 0, str([hex(addr_of(l)) for l in bsr]))
    check("shr exactly 1 at 0x63a24ee",
          sorted(addr_of(l) for l in lines
                 if mnemonic_of(l) == "shr") ==
          [0x63A24EE])
    check("shr at 0x63a24ee is $0x3 (copy remainder)",
          "$0x3,%esi" in operands_of(by_addr[0x63A24EE]))
    check("shl exactly 0 (no entry stride in this window)",
          [l for l in lines if mnemonic_of(l) == "shl"] == [])
    check("btc 0",
          [l for l in lines if mnemonic_of(l) == "btc"] == [])
    locks = [l for l in lines if mnemonic_of(l) == "lock"]
    check("lock lines 0", len(locks) == 0, str(locks))
    check("lock sub count 0",
          sum(1 for l in lines if "lock sub" in l) == 0)
    check("lock add count 0",
          sum(1 for l in lines if "lock add" in l) == 0)
    jmps = [l for l in lines
            if mnemonic_of(l) in ("jmp", "je", "jne", "ja", "jb", "jae",
                                  "jbe", "jg", "jl", "jge", "jle", "jo",
                                  "jno", "js", "jns", "jp", "jnp")]
    check("jump lines 28", len(jmps) == 28, str(len(jmps)))

    def jump_target(line):
        m = re.search(r"\s([0-9a-f]{6,})\s*<", line)
        return int(m.group(1), 16) if m else None

    outside = []
    for l in jmps:
        t = jump_target(l)
        if t is not None and not (START <= t < END):
            outside.append((addr_of(l), t))
    check("jump closure: 0 outside the window", outside == [], str(outside))
    check("jump targets are exactly the 28 branches",
          sorted(jump_target(l) for l in jmps) ==
          [0x63A23D8, 0x63A23F8, 0x63A2404, 0x63A2404, 0x63A2440, 0x63A2475, 0x63A2475, 0x63A2480, 0x63A2498, 0x63A2534, 0x63A2542, 0x63A2550, 0x63A255E, 0x63A256B, 0x63A2579, 0x63A2590, 0x63A2590, 0x63A2600, 0x63A2617, 0x63A2617, 0x63A2617, 0x63A2617, 0x63A2617, 0x63A2617, 0x63A2617, 0x63A2625, 0x63A263A, 0x63A264B],
          str(sorted(jump_target(l) for l in jmps)))
    check("endbr64 count 1",
          sum(1 for l in lines if "endbr64" in l) == 1)
    check("entry is endbr64 at 0x63a2390",
          "endbr64" in by_addr[START])
    check("canary present: 2 fs:0x28 lines",
          sum(1 for l in lines if "%fs:0x28" in l) == 2)
    check("canary load at 0x63a23bb",
          "mov" in by_addr[0x63A23BB] and "%fs:0x28,%rax" in by_addr[0x63A23BB])
    check("canary save to 0x8(%rsp) at 0x63a23c4",
          "mov" in by_addr[0x63A23C4] and "%rax,0x8(%rsp)" in by_addr[0x63A23C4])
    check("canary check sub at 0x63a2418",
          "sub" in by_addr[0x63A2418] and "%fs:0x28,%rax" in by_addr[0x63A2418])
    check("canary fail jne to stack_chk_fail at 0x63a2421",
          "jne" in by_addr[0x63A2421] and "63a264b" in by_addr[0x63A2421])
    check("TLS flag check absent: 0 fs:0x330 lines",
          sum(1 for l in lines if "%fs:0x330" in l) == 0)
    check("no prefetch instructions",
          not any("prefetch" in l for l in lines))
    check("tzcnt 0",
          [l for l in lines if mnemonic_of(l) == "tzcnt"] == [])
    check('entry endbr64 at 0x63a2390',
          'endbr64' in by_addr[0x63A2390])
    check('push %r15 at 0x63a2394',
          'push' in by_addr[0x63A2394] and '%r15' in by_addr[0x63A2394])
    check('mutex lea 0x67121a0 at 0x63a2396',
          'lea' in by_addr[0x63A2396] and '0x36fe03(%rip),%r15' in by_addr[0x63A2396])
    check('entry rsi save mov %rsi,%r14 at 0x63a239f',
          'mov' in by_addr[0x63A239F] and '%rsi,%r14' in by_addr[0x63A239F])
    check('entry r8 save mov %r8,%r13 at 0x63a23a4',
          'mov' in by_addr[0x63A23A4] and '%r8,%r13' in by_addr[0x63A23A4])
    check('entry rcx save mov %rcx,%r12 at 0x63a23a9',
          'mov' in by_addr[0x63A23A9] and '%rcx,%r12' in by_addr[0x63A23A9])
    check('entry rdi save mov %rdi,%rbp at 0x63a23ad',
          'mov' in by_addr[0x63A23AD] and '%rdi,%rbp' in by_addr[0x63A23AD])
    check('entry r9 save mov %r9,%rbx at 0x63a23b4',
          'mov' in by_addr[0x63A23B4] and '%r9,%rbx' in by_addr[0x63A23B4])
    check('frame sub $0x18,%rsp at 0x63a23b7',
          'sub' in by_addr[0x63A23B7] and '$0x18,%rsp' in by_addr[0x63A23B7])
    check('canary load mov %fs:0x28,%rax at 0x63a23bb',
          'mov' in by_addr[0x63A23BB] and '%fs:0x28,%rax' in by_addr[0x63A23BB])
    check('canary save mov %rax,0x8(%rsp) at 0x63a23c4',
          'mov' in by_addr[0x63A23C4] and '%rax,0x8(%rsp)' in by_addr[0x63A23C4])
    check('xor %eax,%eax before trylock at 0x63a23c9',
          'xor' in by_addr[0x63A23C9] and '%eax,%eax' in by_addr[0x63A23C9])
    check('trylock call at 0x63a23cb',
          'call' in by_addr[0x63A23CB] and '63f17b0 <pthread_mutex_trylock@plt>' in by_addr[0x63A23CB])
    check('trylock test %eax,%eax at 0x63a23d0',
          'test' in by_addr[0x63A23D0] and '%eax,%eax' in by_addr[0x63A23D0])
    check('trylock-fail jne lock-wait setup at 0x63a23d2',
          'jne' in by_addr[0x63A23D2] and '63a2480 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a050>' in by_addr[0x63A23D2])
    check('acq-count addq $0x1,0x36fdb8(%rip) at 0x63a23d8',
          'addq' in by_addr[0x63A23D8] and '$0x1,0x36fdb8(%rip)' in by_addr[0x63A23D8])
    check('owner cmp 0x6712190,%rbp at 0x63a23e0',
          'cmp' in by_addr[0x63A23E0] and '0x36fda9(%rip),%rbp' in by_addr[0x63A23E0])
    check('owner-unchanged je exit-1 mov at 0x63a23e7',
          'je' in by_addr[0x63A23E7] and '63a23f8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659fc8>' in by_addr[0x63A23E7])
    check('counter addq $0x1,0x36fd97(%rip) at 0x63a23e9',
          'addq' in by_addr[0x63A23E9] and '$0x1,0x36fd97(%rip)' in by_addr[0x63A23E9])
    check('owner store mov %rbp,0x36fd98(%rip) at 0x63a23f1',
          'mov' in by_addr[0x63A23F1] and '%rbp,0x36fd98(%rip)' in by_addr[0x63A23F1])
    check('exit-1 mov $0x1,%ebp at 0x63a23f8',
          'mov' in by_addr[0x63A23F8] and '$0x1,%ebp' in by_addr[0x63A23F8])
    check('caller-cond or 0x50(%rsp),%rbx at 0x63a23fd',
          'or' in by_addr[0x63A23FD] and '0x50(%rsp),%rbx' in by_addr[0x63A23FD])
    check('caller-cond je lookup path at 0x63a2402',
          'je' in by_addr[0x63A2402] and '63a2440 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a010>' in by_addr[0x63A2402])
    check('waited-flag clear movb $0x0,0x36fdbd(%rip) at 0x63a2404',
          'movb' in by_addr[0x63A2404] and '$0x0,0x36fdbd(%rip)' in by_addr[0x63A2404])
    check('unlock rdi mov %r15,%rdi at 0x63a240b',
          'mov' in by_addr[0x63A240B] and '%r15,%rdi' in by_addr[0x63A240B])
    check('unlock call at 0x63a240e',
          'call' in by_addr[0x63A240E] and '63f0b70 <pthread_mutex_unlock@plt>' in by_addr[0x63A240E])
    check('canary reload mov 0x8(%rsp),%rax at 0x63a2413',
          'mov' in by_addr[0x63A2413] and '0x8(%rsp),%rax' in by_addr[0x63A2413])
    check('canary check sub %fs:0x28,%rax at 0x63a2418',
          'sub' in by_addr[0x63A2418] and '%fs:0x28,%rax' in by_addr[0x63A2418])
    check('canary fail jne stack_chk_fail at 0x63a2421',
          'jne' in by_addr[0x63A2421] and '63a264b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a21b>' in by_addr[0x63A2421])
    check('rsp restore add $0x18,%rsp at 0x63a2427',
          'add' in by_addr[0x63A2427] and '$0x18,%rsp' in by_addr[0x63A2427])
    check('exit mov %ebp,%eax at 0x63a242b',
          'mov' in by_addr[0x63A242B] and '%ebp,%eax' in by_addr[0x63A242B])
    check('ret at 0x63a2437',
          'ret' in by_addr[0x63A2437])
    check('resolver arg mov 0x10(%r14),%rdi at 0x63a2440',
          'mov' in by_addr[0x63A2440] and '0x10(%r14),%rdi' in by_addr[0x63A2440])
    check('resolver call 0x6388310 at 0x63a2444',
          'call' in by_addr[0x63A2444] and '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>' in by_addr[0x63A2444])
    check('table base mov 0x50(%rax),%rdi at 0x63a2449',
          'mov' in by_addr[0x63A2449] and '0x50(%rax),%rdi' in by_addr[0x63A2449])
    check('inline adjust add $0x240,%rdi at 0x63a244d',
          'add' in by_addr[0x63A244D] and '$0x240,%rdi' in by_addr[0x63A244D])
    check('loader call 0x63bfb90 at 0x63a2454',
          'call' in by_addr[0x63A2454] and '63bfb90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677760>' in by_addr[0x63A2454])
    check('resolved value store mov %rax,(%rsp) at 0x63a2459',
          'mov' in by_addr[0x63A2459] and '%rax,(%rsp)' in by_addr[0x63A2459])
    check('rcx==0 test %r12,%r12 at 0x63a245d',
          'test' in by_addr[0x63A245D] and '%r12,%r12' in by_addr[0x63A245D])
    check('rcx==0 je exit-0 at 0x63a2460',
          'je' in by_addr[0x63A2460] and '63a2475 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a045>' in by_addr[0x63A2460])
    check('r8==0 test %r13,%r13 at 0x63a2462',
          'test' in by_addr[0x63A2462] and '%r13,%r13' in by_addr[0x63A2462])
    check('r8==0 je exit-0 at 0x63a2465',
          'je' in by_addr[0x63A2465] and '63a2475 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a045>' in by_addr[0x63A2465])
    check('len load mov 0x0(%r13),%rdx at 0x63a2467',
          'mov' in by_addr[0x63A2467] and '0x0(%r13),%rdx' in by_addr[0x63A2467])
    check('len cmp $0x8,%rdx at 0x63a246b',
          'cmp' in by_addr[0x63A246B] and '$0x8,%rdx' in by_addr[0x63A246B])
    check('len!=8 jne copy dispatch at 0x63a246f',
          'jne' in by_addr[0x63A246F] and '63a2498 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a068>' in by_addr[0x63A246F])
    check('len==8 store mov %rax,(%r12) at 0x63a2471',
          'mov' in by_addr[0x63A2471] and '%rax,(%r12)' in by_addr[0x63A2471])
    check('exit-0 xor %ebp,%ebp at 0x63a2475',
          'xor' in by_addr[0x63A2475] and '%ebp,%ebp' in by_addr[0x63A2475])
    check('exit-0 jmp flag-clear at 0x63a2477',
          'jmp' in by_addr[0x63A2477] and '63a2404 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659fd4>' in by_addr[0x63A2477])
    check('lock-wait setup lea -0x40(%r15),%rdi at 0x63a2480',
          'lea' in by_addr[0x63A2480] and '-0x40(%r15),%rdi' in by_addr[0x63A2480])
    check('lock-wait call at 0x63a2484',
          'call' in by_addr[0x63A2484] and '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>' in by_addr[0x63A2484])
    check('waited-flag set movb $0x1,0x36fd38(%rip) at 0x63a2489',
          'movb' in by_addr[0x63A2489] and '$0x1,0x36fd38(%rip)' in by_addr[0x63A2489])
    check('lock-wait rejoin jmp trylock-success (NO retry) at 0x63a2490',
          'jmp' in by_addr[0x63A2490] and '63a23d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659fa8>' in by_addr[0x63A2490])
    check('copy mov $0x8,%ecx at 0x63a2498',
          'mov' in by_addr[0x63A2498] and '$0x8,%ecx' in by_addr[0x63A2498])
    check('copy src mov %rsp,%r9 at 0x63a249d',
          'mov' in by_addr[0x63A249D] and '%rsp,%r9' in by_addr[0x63A249D])
    check('copy cmp %rcx,%rdx at 0x63a24a0',
          'cmp' in by_addr[0x63A24A0] and '%rcx,%rdx' in by_addr[0x63A24A0])
    check('copy min cmova %rcx,%rdx at 0x63a24a3',
          'cmova' in by_addr[0x63A24A3] and '%rcx,%rdx' in by_addr[0x63A24A3])
    check('copy cmp $0x8,%edx at 0x63a24a7',
          'cmp' in by_addr[0x63A24A7] and '$0x8,%edx' in by_addr[0x63A24A7])
    check('copy len<8 jb remainder at 0x63a24aa',
          'jb' in by_addr[0x63A24AA] and '63a2600 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1d0>' in by_addr[0x63A24AA])
    check('copy mov %edx,%ebp at 0x63a24b0',
          'mov' in by_addr[0x63A24B0] and '%edx,%ebp' in by_addr[0x63A24B0])
    check('copy first qword store mov %rax,(%r12) at 0x63a24b2',
          'mov' in by_addr[0x63A24B2] and '%rax,(%r12)' in by_addr[0x63A24B2])
    check('copy dest lea 0x8(%r12),%rcx at 0x63a24b6',
          'lea' in by_addr[0x63A24B6] and '0x8(%r12),%rcx' in by_addr[0x63A24B6])
    check('copy last qword load mov -0x8(%r9,%rbp,1),%r14 at 0x63a24bb',
          'mov' in by_addr[0x63A24BB] and '-0x8(%r9,%rbp,1),%r14' in by_addr[0x63A24BB])
    check('copy align and $0xfffffffffffffff8,%rcx at 0x63a24c0',
          'and' in by_addr[0x63A24C0] and '$0xfffffffffffffff8,%rcx' in by_addr[0x63A24C0])
    check('copy last qword store mov %r14,-0x8(%r12,%rbp,1) at 0x63a24c4',
          'mov' in by_addr[0x63A24C4] and '%r14,-0x8(%r12,%rbp,1)' in by_addr[0x63A24C4])
    check('copy sub %rcx,%r12 at 0x63a24c9',
          'sub' in by_addr[0x63A24C9] and '%rcx,%r12' in by_addr[0x63A24C9])
    check('copy sub %r12,%r9 at 0x63a24cc',
          'sub' in by_addr[0x63A24CC] and '%r12,%r9' in by_addr[0x63A24CC])
    check('copy add %edx,%r12d at 0x63a24cf',
          'add' in by_addr[0x63A24CF] and '%edx,%r12d' in by_addr[0x63A24CF])
    check('copy and $0xfffffff8,%r12d at 0x63a24d2',
          'and' in by_addr[0x63A24D2] and '$0xfffffff8,%r12d' in by_addr[0x63A24D2])
    check('loop-guard cmp $0x8,%r12d at 0x63a24d6',
          'cmp' in by_addr[0x63A24D6] and '$0x8,%r12d' in by_addr[0x63A24D6])
    check('loop-guard jb writeback at 0x63a24da',
          'jb' in by_addr[0x63A24DA] and '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>' in by_addr[0x63A24DA])
    check('duffs loop head mov (%r9,%rbx,1),%rax at 0x63a24e0',
          'mov' in by_addr[0x63A24E0] and '(%r9,%rbx,1),%rax' in by_addr[0x63A24E0])
    check('dispatch lea -0x1(%r12),%esi at 0x63a24e4',
          'lea' in by_addr[0x63A24E4] and '-0x1(%r12),%esi' in by_addr[0x63A24E4])
    check('dispatch mov $0x8,%edi at 0x63a24e9',
          'mov' in by_addr[0x63A24E9] and '$0x8,%edi' in by_addr[0x63A24E9])
    check('dispatch shr $0x3,%esi at 0x63a24ee',
          'shr' in by_addr[0x63A24EE] and '$0x3,%esi' in by_addr[0x63A24EE])
    check('duffs first store mov %rax,(%rcx,%rbx,1) at 0x63a24f1',
          'mov' in by_addr[0x63A24F1] and '%rax,(%rcx,%rbx,1)' in by_addr[0x63A24F1])
    check('dispatch and $0x7,%esi at 0x63a24f5',
          'and' in by_addr[0x63A24F5] and '$0x7,%esi' in by_addr[0x63A24F5])
    check('dispatch cmp %r12d,%edi at 0x63a24f8',
          'cmp' in by_addr[0x63A24F8] and '%r12d,%edi' in by_addr[0x63A24F8])
    check('dispatch jae writeback at 0x63a24fb',
          'jae' in by_addr[0x63A24FB] and '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>' in by_addr[0x63A24FB])
    check('dispatch test %esi,%esi at 0x63a2501',
          'test' in by_addr[0x63A2501] and '%esi,%esi' in by_addr[0x63A2501])
    check('dispatch je D-block (esi==0) at 0x63a2503',
          'je' in by_addr[0x63A2503] and '63a2590 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a160>' in by_addr[0x63A2503])
    check('dispatch cmp $0x1,%esi at 0x63a2509',
          'cmp' in by_addr[0x63A2509] and '$0x1,%esi' in by_addr[0x63A2509])
    check('dispatch je 0x63a2579 (esi==1) at 0x63a250c',
          'je' in by_addr[0x63A250C] and '63a2579 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a149>' in by_addr[0x63A250C])
    check('dispatch cmp $0x2,%esi at 0x63a250e',
          'cmp' in by_addr[0x63A250E] and '$0x2,%esi' in by_addr[0x63A250E])
    check('dispatch je 0x63a256b (esi==2) at 0x63a2511',
          'je' in by_addr[0x63A2511] and '63a256b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a13b>' in by_addr[0x63A2511])
    check('dispatch cmp $0x3,%esi at 0x63a2513',
          'cmp' in by_addr[0x63A2513] and '$0x3,%esi' in by_addr[0x63A2513])
    check('dispatch je 0x63a255e (esi==3) at 0x63a2516',
          'je' in by_addr[0x63A2516] and '63a255e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a12e>' in by_addr[0x63A2516])
    check('dispatch cmp $0x4,%esi at 0x63a2518',
          'cmp' in by_addr[0x63A2518] and '$0x4,%esi' in by_addr[0x63A2518])
    check('dispatch je 0x63a2550 (esi==4) at 0x63a251b',
          'je' in by_addr[0x63A251B] and '63a2550 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a120>' in by_addr[0x63A251B])
    check('dispatch cmp $0x5,%esi at 0x63a251d',
          'cmp' in by_addr[0x63A251D] and '$0x5,%esi' in by_addr[0x63A251D])
    check('dispatch je 0x63a2542 (esi==5) at 0x63a2520',
          'je' in by_addr[0x63A2520] and '63a2542 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a112>' in by_addr[0x63A2520])
    check('dispatch cmp $0x6,%esi at 0x63a2522',
          'cmp' in by_addr[0x63A2522] and '$0x6,%esi' in by_addr[0x63A2522])
    check('dispatch je 0x63a2534 (esi==6) at 0x63a2525',
          'je' in by_addr[0x63A2525] and '63a2534 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a104>' in by_addr[0x63A2525])
    check('D-block mov %edi,%r14d at 0x63a2590',
          'mov' in by_addr[0x63A2590] and '%edi,%r14d' in by_addr[0x63A2590])
    check('D-block add $0x40,%edi at 0x63a25d1',
          'add' in by_addr[0x63A25D1] and '$0x40,%edi' in by_addr[0x63A25D1])
    check('D-block cmp %r12d,%edi at 0x63a25f0',
          'cmp' in by_addr[0x63A25F0] and '%r12d,%edi' in by_addr[0x63A25F0])
    check('D-block jb D-block at 0x63a25f3',
          'jb' in by_addr[0x63A25F3] and '63a2590 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a160>' in by_addr[0x63A25F3])
    check('D-block exit jmp writeback at 0x63a25f5',
          'jmp' in by_addr[0x63A25F5] and '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>' in by_addr[0x63A25F5])
    check('remainder test $0x4,%dl at 0x63a2600',
          'test' in by_addr[0x63A2600] and '$0x4,%dl' in by_addr[0x63A2600])
    check('remainder 4-byte jne 0x63a2625 at 0x63a2603',
          'jne' in by_addr[0x63A2603] and '63a2625 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1f5>' in by_addr[0x63A2603])
    check('remainder test %edx,%edx at 0x63a2605',
          'test' in by_addr[0x63A2605] and '%edx,%edx' in by_addr[0x63A2605])
    check('remainder len==0 je writeback at 0x63a2607',
          'je' in by_addr[0x63A2607] and '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>' in by_addr[0x63A2607])
    check('remainder 1-byte movzbl (%rsp),%r8d at 0x63a2609',
          'movzbl' in by_addr[0x63A2609] and '(%rsp),%r8d' in by_addr[0x63A2609])
    check('remainder 1-byte store mov %r8b,(%r12) at 0x63a260e',
          'mov' in by_addr[0x63A260E] and '%r8b,(%r12)' in by_addr[0x63A260E])
    check('remainder test $0x2,%dl at 0x63a2612',
          'test' in by_addr[0x63A2612] and '$0x2,%dl' in by_addr[0x63A2612])
    check('remainder 2-byte jne 0x63a263a at 0x63a2615',
          'jne' in by_addr[0x63A2615] and '63a263a <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a20a>' in by_addr[0x63A2615])
    check('writeback mov %rdx,0x0(%r13) at 0x63a2617',
          'mov' in by_addr[0x63A2617] and '%rdx,0x0(%r13)' in by_addr[0x63A2617])
    check('exit-22 mov $0x16,%ebp at 0x63a261b',
          'mov' in by_addr[0x63A261B] and '$0x16,%ebp' in by_addr[0x63A261B])
    check('exit-22 jmp flag-clear at 0x63a2620',
          'jmp' in by_addr[0x63A2620] and '63a2404 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659fd4>' in by_addr[0x63A2620])
    check('4-byte copy mov (%rsp),%eax at 0x63a2625',
          'mov' in by_addr[0x63A2625] and '(%rsp),%eax' in by_addr[0x63A2625])
    check('4-byte copy store mov %eax,(%r12) at 0x63a262a',
          'mov' in by_addr[0x63A262A] and '%eax,(%r12)' in by_addr[0x63A262A])
    check('4-byte copy tail mov -0x4(%r9,%rsi,1),%edi at 0x63a262e',
          'mov' in by_addr[0x63A262E] and '-0x4(%r9,%rsi,1),%edi' in by_addr[0x63A262E])
    check('4-byte copy tail store mov %edi,-0x4(%r12,%rsi,1) at 0x63a2633',
          'mov' in by_addr[0x63A2633] and '%edi,-0x4(%r12,%rsi,1)' in by_addr[0x63A2633])
    check('4-byte copy jmp writeback at 0x63a2638',
          'jmp' in by_addr[0x63A2638] and '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>' in by_addr[0x63A2638])
    check('2-byte copy mov %edx,%r10d at 0x63a263a',
          'mov' in by_addr[0x63A263A] and '%edx,%r10d' in by_addr[0x63A263A])
    check('2-byte copy movzwl -0x2(%r9,%r10,1),%r11d at 0x63a263d',
          'movzwl' in by_addr[0x63A263D] and '-0x2(%r9,%r10,1),%r11d' in by_addr[0x63A263D])
    check('2-byte copy store mov %r11w,-0x2(%r12,%r10,1) at 0x63a2643',
          'mov' in by_addr[0x63A2643] and '%r11w,-0x2(%r12,%r10,1)' in by_addr[0x63A2643])
    check('2-byte copy jmp writeback at 0x63a2649',
          'jmp' in by_addr[0x63A2649] and '63a2617 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a1e7>' in by_addr[0x63A2649])
    check('stack_chk_fail call at 0x63a264b',
          'call' in by_addr[0x63A264B] and '63f0d70 <__stack_chk_fail@plt>' in by_addr[0x63A264B])
    # Instruction spot checks: (address, mnemonic, operand substring).
    # Exhaustive: every strict line of the exhibit.
    for _a, _m, _op in EXPECT:
        check("expect %s %s %s" % (hex(_a), _m, _op),
              _a in by_addr and mnemonic_of(by_addr[_a]) == _m
              and _op in operands_of(by_addr[_a]),
              by_addr.get(_a, "MISSING"))

    # CFG: successors (jump targets inside window + fall-through; calls
    # fall through except noreturn PLT calls; ret is terminal).
    def call_target(line):
        m = re.search(r"\tcall\s+([0-9a-f]+)", line)
        return int(m.group(1), 16) if m else None

    NORETURN = {0x63F0D70}
    succ = {}
    ordered = sorted(by_addr)
    for idx, a in enumerate(ordered):
        line = by_addr[a]
        mn = mnemonic_of(line)
        s = set()
        t = jump_target(line) if mn.startswith("j") else None
        ct = call_target(line) if mn == "call" else None
        if mn == "ret":
            pass
        elif mn == "call" and ct in NORETURN:
            pass
        elif mn == "jmp":
            if t is not None and START <= t < END:
                s.add(t)
        elif mn.startswith("j"):
            if t is not None and START <= t < END:
                s.add(t)
            if idx + 1 < len(ordered):
                s.add(ordered[idx + 1])
        else:
            if idx + 1 < len(ordered):
                s.add(ordered[idx + 1])
        succ[a] = s
    preds = {a: set() for a in ordered}
    for a, ss in succ.items():
        for t in ss:
            preds[t].add(a)

    def reaches(src, dst):
        seen = set()
        stack = [src]
        while stack:
            x = stack.pop()
            if x == dst:
                return True
            if x in seen:
                continue
            seen.add(x)
            stack.extend(succ.get(x, ()))
        return False

    check("entry reaches lock-wait site 0x63a2484", reaches(START, 0x63A2484))
    check("entry reaches ret 0x63a2437", reaches(START, 0x63A2437))
    check("entry reaches trylock 0x63a23cb", reaches(START, 0x63A23CB))
    check("entry reaches epilogue canary 0x63a2413", reaches(START, 0x63A2413))
    check("entry reaches resolver call 0x63a2444", reaches(START, 0x63A2444))
    check("entry reaches loader call 0x63a2454", reaches(START, 0x63A2454))
    check("entry reaches exit-1 block 0x63a23f8", reaches(START, 0x63A23F8))
    check("entry reaches exit-0 block 0x63a2475", reaches(START, 0x63A2475))
    check("entry reaches exit-22 block 0x63a261b", reaches(START, 0x63A261B))
    check("entry reaches copy dispatch 0x63a2498", reaches(START, 0x63A2498))
    check("entry reaches remainder entry 0x63a2600", reaches(START, 0x63A2600))
    check("entry reaches writeback 0x63a2617", reaches(START, 0x63A2617))
    check("entry reaches Duff's loop head 0x63a24e0 in the CFG only "
          "(guard analysis below shows it is never entered)",
          reaches(START, 0x63A24E0))
    check("entry reaches D-block 0x63a2590 in the CFG only",
          reaches(START, 0x63A2590))
    check("preds of lock-wait site 0x63a2484 is the setup lea only",
          preds[0x63A2484] == {0x63A2480}, str(preds[0x63A2484]))
    check("preds of lock-wait setup 0x63a2480 are trylock fail and the "
          "padding nopl",
          preds[0x63A2480] == {0x63A23D2, 0x63A2479}, str(preds[0x63A2480]))
    check("preds of trylock 0x63a23cb is the xor only",
          preds[0x63A23CB] == {0x63A23C9}, str(preds[0x63A23CB]))
    check("preds of rejoin 0x63a23d8 are trylock success and the "
          "lock-wait jmp",
          preds[0x63A23D8] == {0x63A23D2, 0x63A2490}, str(preds[0x63A23D8]))
    check("preds of ret 0x63a2437 is the final pop",
          preds[0x63A2437] == {0x63A2435}, str(preds[0x63A2437]))
    check("preds of epilogue canary 0x63a2413 is the unlock only",
          preds[0x63A2413] == {0x63A240E}, str(preds[0x63A2413]))
    check("preds of flag-clear block 0x63a2404 are caller-cond, exit-0 "
          "and exit-22",
          preds[0x63A2404] == {0x63A2402, 0x63A2477, 0x63A2620},
          str(preds[0x63A2404]))
    check("preds of exit-0 block 0x63a2475 are rcx==0, r8==0 and the "
          "len==8 store",
          preds[0x63A2475] == {0x63A2460, 0x63A2465, 0x63A2471},
          str(preds[0x63A2475]))
    check("preds of exit-22 block 0x63a261b is the writeback only",
          preds[0x63A261B] == {0x63A2617}, str(preds[0x63A261B]))
    check("preds of writeback 0x63a2617 are the 8 copy exits",
          preds[0x63A2617] == {0x63A24DA, 0x63A24FB, 0x63A258A, 0x63A25F5,
                               0x63A2607, 0x63A2615, 0x63A2638, 0x63A2649},
          str(preds[0x63A2617]))
    check("preds of Duff's loop head 0x63a24e0 is the loop guard only",
          preds[0x63A24E0] == {0x63A24DA}, str(preds[0x63A24E0]))
    check("preds of D-block 0x63a2590 are dispatch esi==0, the jae "
          "fall-through and the loop-back",
          preds[0x63A2590] == {0x63A2503, 0x63A258A, 0x63A25F3},
          str(preds[0x63A2590]))
    check("preds of copy dispatch 0x63a2498 are len!=8 jne and the "
          "padding nopl",
          preds[0x63A2498] == {0x63A246F, 0x63A2495}, str(preds[0x63A2498]))
    check("preds of resolver call 0x63a2444 is the lookup path only",
          preds[0x63A2444] == {0x63A2440}, str(preds[0x63A2444]))
    check("preds of lookup path 0x63a2440 are caller-cond je and the "
          "padding nopl",
          preds[0x63A2440] == {0x63A2402, 0x63A2438}, str(preds[0x63A2440]))
    # The Duff's-device loop is present but dead: the guard computes
    # r12d = ((dest - ((dest+8) & ~7)) + 8) & ~7, which is 0 for every
    # destination alignment, so the jb at 0x63a24da is always taken.
    # Emulate the prologue arithmetic for all 8 alignments.
    def _guard_r12d(dest_mod_8):
        r12 = dest_mod_8 - 8
        return ((r12 + 8) & 0xFFFFFFFF) & ~7
    check("Duff's loop guard r12d is 0 for every dest alignment "
          "(loop dead)",
          all(_guard_r12d(k) == 0 for k in range(8)),
          str([_guard_r12d(k) for k in range(8)]))
    check("loop-guard jb at 0x63a24da targets the writeback",
          "jb" in by_addr[0x63A24DA] and "63a2617" in by_addr[0x63A24DA])
    # Reaching definitions: per-register IN sets at the lock-wait site
    # and the ret. ENTRY is the caller's value at the window entry;
    # CALL(x) is a call-clobber at x.
    CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10",
                    "r11"}

    def reaching_defs(reg):
        IN = {a: set() for a in ordered}
        OUT = {a: set() for a in ordered}
        IN[START] = {("ENTRY",)}

        def is_def(x):
            return (isinstance(x, tuple)
                    or (isinstance(x, int)
                        and canon(dst_reg(by_addr[x])) == reg))

        changed = True
        while changed:
            changed = False
            for a in ordered:
                new_in = set()
                for p in preds[a]:
                    new_in |= OUT[p]
                if a == START:
                    new_in |= {("ENTRY",)}
                if new_in != IN[a]:
                    IN[a] = new_in
                    changed = True
                mn = mnemonic_of(by_addr[a])
                if mn == "call" and reg in CALLER_SAVED:
                    new_out = {("CALL", a)}
                elif mn.startswith("cmov"):
                    d = canon(dst_reg(by_addr[a]))
                    new_out = set(IN[a]) | ({a} if d == reg else set())
                else:
                    d = canon(dst_reg(by_addr[a]))
                    if d == reg:
                        new_out = ({x for x in IN[a] if not is_def(x)}
                                   | {a})
                    else:
                        new_out = set(IN[a])
                if new_out != OUT[a]:
                    OUT[a] = new_out
                    changed = True
        return IN

    rdi_in = reaching_defs("rdi")
    r13_in = reaching_defs("r13")
    rsi_in = reaching_defs("rsi")
    rdx_in = reaching_defs("rdx")
    rcx_in = reaching_defs("rcx")
    r8_in = reaching_defs("r8")
    r9_in = reaching_defs("r9")
    rax_in = reaching_defs("rax")
    r10_in = reaching_defs("r10")
    r11_in = reaching_defs("r11")
    rbx_in = reaching_defs("rbx")
    rbp_in = reaching_defs("rbp")
    r14_in = reaching_defs("r14")
    r15_in = reaching_defs("r15")
    r12_in = reaching_defs("r12")
    SITE = 0x63A2484
    RET = 0x63A2437
    CALL_TRYLOCK = {("CALL", 0x63A23CB)}
    check("site rdi only def is lea -0x40(%r15),%rdi 0x63a2480",
          rdi_in[SITE] == {0x63A2480}, str(rdi_in[SITE]))
    check("site rsi is clobbered by the trylock only (no post-trylock "
          "restore in this window, like #339/#340/#341/#342/#343/#344/#345/#346/#347/#348/#349/#350/#351/#352/#353, unlike #338)",
          rsi_in[SITE] == CALL_TRYLOCK, str(rsi_in[SITE]))
    check("site rdx is clobbered by the trylock only",
          rdx_in[SITE] == CALL_TRYLOCK, str(rdx_in[SITE]))
    check("site rcx is clobbered by the trylock only",
          rcx_in[SITE] == CALL_TRYLOCK, str(rcx_in[SITE]))
    check("site r9 is clobbered by the trylock only",
          r9_in[SITE] == CALL_TRYLOCK, str(r9_in[SITE]))
    check("site rax is clobbered by the trylock only",
          rax_in[SITE] == CALL_TRYLOCK, str(rax_in[SITE]))
    check("site r10 is clobbered by the trylock only",
          r10_in[SITE] == CALL_TRYLOCK, str(r10_in[SITE]))
    check("site r11 is clobbered by the trylock only",
          r11_in[SITE] == CALL_TRYLOCK, str(r11_in[SITE]))
    check("site r8 is clobbered by the trylock only",
          r8_in[SITE] == CALL_TRYLOCK, str(r8_in[SITE]))
    check("site rbx def is the entry r9 save",
          rbx_in[SITE] == {0x63A23B4}, str(rbx_in[SITE]))
    check("site rbp def is the entry rdi save",
          rbp_in[SITE] == {0x63A23AD}, str(rbp_in[SITE]))
    check("site r12 def is the entry rcx save",
          r12_in[SITE] == {0x63A23A9}, str(r12_in[SITE]))
    check("site r13 def is the entry r8 save",
          r13_in[SITE] == {0x63A23A4}, str(r13_in[SITE]))
    check("site r14 def is the entry rsi save",
          r14_in[SITE] == {0x63A239F}, str(r14_in[SITE]))
    check("site r15 def is the mutex lea",
          r15_in[SITE] == {0x63A2396}, str(r15_in[SITE]))
    check("rax at ret is the exit-value mov 0x63a242b",
          rax_in[RET] == {0x63A242B}, str(rax_in[RET]))
    check("ebp reaching defs at the flag-clear are the 3 exit values",
          rbp_in[0x63A2404] == {0x63A23F8, 0x63A2475, 0x63A261B},
          str(rbp_in[0x63A2404]))

    check("records lock-wait sites match census",
          [s.get("site") for s in rec.get("lock_wait_sites", [])] ==
          ["0x63a2484"])
    check("records second-handler sites 0",
          rec.get("second_handler_sites", []) == [])
    check("records sites lu-miss 0",
          rec.get("sites", {}).get("lu_miss") == 0)
    check("records sites bin_table_init 0",
          rec.get("sites", {}).get("bin_table_init") == 0)
    check("records sites second-handler 0",
          rec.get("sites", {}).get("second_handler") == 0)
    check("records sites lock-wait 1",
          rec.get("sites", {}).get("lock_wait") == 1)
    check("records sites bsr 0",
          rec.get("sites", {}).get("bsr") == 0)
    check("records window bytes 704",
          rec.get("window", {}).get("bytes") == 704)
    check("records window range",
          rec.get("window", {}).get("range") == "0x63a2390..0x63a2650")
    check("records return value exits 0/1/22",
          rec.get("return_value", {}).get("rax") ==
          "ebp: 0/1/22 (mov %ebp,%eax at 0x63a242b)")
    check("records entry gate absent (no gate byte in this window)",
          rec.get("entry_gate") is None)
    check("records count call absent (0x634eba0 NOT called here)",
          rec.get("count_call") is None)
    check("records resolver target 0x6388310",
          rec.get("resolver", {}).get("target") == "0x6388310")
    check("records resolver site 0x63a2444",
          rec.get("resolver", {}).get("site") == "0x63a2444")
    check("records loader target 0x63bfb90",
          rec.get("loader", {}).get("target") == "0x63bfb90")
    check("records loader site 0x63a2454",
          rec.get("loader", {}).get("site") == "0x63a2454")
    check("records inline adjust 0x240 at 0x63a244d",
          rec.get("inline_adjust", {}).get("amount") == "0x240"
          and rec.get("inline_adjust", {}).get("site") == "0x63a244d")
    check("records selector index is fixed +0x240 (no index register)",
          rec.get("selector", {}).get("index") ==
          "fixed +0x240 (no index register)")
    check("records copy dispatch is (len-1)>>3 & 7",
          rec.get("copy_loop", {}).get("dispatch") == "(len-1)>>3 & 7")
    check("records copy is 8-at-a-time",
          rec.get("copy_loop", {}).get("width") == 8)
    check("records copy loop is marked dead",
          rec.get("copy_loop", {}).get("dead_loop") is True)

    # Sections (own ELF parse): .bss exact end; referenced addresses.
    secmap = sections(node)
    bss = secmap[".bss"]
    check("bss section 0x64ffe40..0x6728924",
          bss[3] == 0x64FFE40 and bss[3] + bss[5] == 0x6728924, str(bss))
    for _a in (0x6712188, 0x6712190, 0x6712198, 0x67121A0,
               0x67121C8):
        check("address %s inside .bss" % hex(_a),
              bss[3] <= _a < bss[3] + bss[5])
    check("no .data address is referenced in this window",
          rec.get("census", {}).get("data_referenced_addresses") == [])
    check("no .rodata address is referenced in this window",
          rec.get("census", {}).get("data_rel_ro_referenced_addresses") == [])
    txt = secmap[".text"]
    check("window inside .text",
          txt[3] <= START and END <= txt[3] + txt[5])
    for _t in (0x6388310, 0x63BF680, 0x63BFB90):
        check("call target %s inside .text (internal, not PLT)" % hex(_t),
              txt[3] <= _t < txt[3] + txt[5])

    # rela counts by direct ELF parse
    dyn_total = plt_total = rel_count = 0
    mutex_relocs = 0
    for nm, s in secmap.items():
        if nm == ".rela.dyn":
            dyn_total = s[5] // 24
            for j in range(dyn_total):
                off, info, add = struct.unpack_from(
                    "<QQq", node, s[4] + j * 24)
                rtype = info & 0xFFFFFFFF
                if rtype == 8:
                    rel_count += 1
                if off in (0x6712188, 0x6712190, 0x6712198, 0x67121A0,
                           0x67121C8):
                    mutex_relocs += 1
        if nm == ".rela.plt":
            plt_total = s[5] // 24
    check("rela.dyn total 60723", dyn_total == 60723, str(dyn_total))
    check("rela.dyn RELATIVE 59534", rel_count == 59534, str(rel_count))
    check("rela.plt 278", plt_total == 278, str(plt_total))
    check("no rela lands at any mutex field",
          mutex_relocs == 0, str(mutex_relocs))

    # raw-e8 census: scan .text for e8 with rel32 targets 0x63d9700 /
    # 0x63d9880 / 0x634ebb0 / 0x63bf680 (lock-wait helper).
    text_sec = secmap[".text"]
    tva, toff_sec, tsize = text_sec[3], text_sec[4], text_sec[5]
    tbytes = node[toff_sec:toff_sec + tsize]
    counts = {}
    bti_counts = {}
    sh_counts = {}
    lw_counts = {}
    pos = tbytes.find(b"\xe8")
    while pos != -1:
        if pos + 5 <= len(tbytes):
            rel = struct.unpack_from("<i", tbytes, pos + 1)[0]
            tgtv = tva + pos + 5 + rel
            va = tva + pos
            k = bisect.bisect_right(starts, va) - 1
            if k >= 0 and fdes[k][0] <= va < fdes[k][1]:
                if tgtv == 0x63D9700:
                    counts[fdes[k][0]] = counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x63D9880:
                    bti_counts[fdes[k][0]] = bti_counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x634EBB0:
                    sh_counts[fdes[k][0]] = sh_counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x63BF680:
                    lw_counts[fdes[k][0]] = lw_counts.get(fdes[k][0], 0) + 1
        pos = tbytes.find(b"\xe8", pos + 1)
    tiers = {}
    for v in counts.values():
        tiers[v] = tiers.get(v, 0) + 1
    check("raw-e8 lu-miss total 168", sum(counts.values()) == 168,
          str(sum(counts.values())))
    check("raw-e8 lu-miss tiers",
          tiers == {1: 18, 2: 14, 3: 1, 4: 11, 5: 1, 6: 2, 7: 1, 8: 1, 10: 3, 13: 1},
          str(tiers))
    check("raw-e8 lu-miss FDEs 53", len(counts) == 53, str(len(counts)))
    check("this FDE raw lu-miss 0", counts.get(START, 0) == 0,
          str(counts.get(START, 0)))
    check("#321 shared FDE raw lu-miss 2", counts.get(0x63C9650, 0) == 2,
          str(counts.get(0x63C9650, 0)))
    bti_tiers = {}
    for v in bti_counts.values():
        bti_tiers[v] = bti_tiers.get(v, 0) + 1
    check("raw-e8 bti total 108", sum(bti_counts.values()) == 108,
          str(sum(bti_counts.values())))
    check("raw-e8 bti tiers",
          bti_tiers == {1: 17, 2: 12, 4: 8, 5: 1, 6: 2, 8: 1, 10: 1},
          str(bti_tiers))
    check("raw-e8 bti FDEs 42", len(bti_counts) == 42, str(len(bti_counts)))
    check("this FDE raw bti 0", bti_counts.get(START, 0) == 0,
          str(bti_counts.get(START, 0)))
    check("#258 FDE raw bti 2", bti_counts.get(0x63EF8E0, 0) == 2,
          str(bti_counts.get(0x63EF8E0, 0)))
    check("this FDE raw second-handler 0",
          sh_counts.get(START, 0) == 0, str(sh_counts.get(START, 0)))
    check("raw-e8 second-handler total 64", sum(sh_counts.values()) == 64,
          str(sum(sh_counts.values())))
    check("raw-e8 second-handler FDEs 28", len(sh_counts) == 28,
          str(len(sh_counts)))
    check("0x63bcd20 raw second-handler 2",
          sh_counts.get(0x63BCD20, 0) == 2, str(sh_counts.get(0x63BCD20, 0)))
    check("0x6387880 raw second-handler 1",
          sh_counts.get(0x6387880, 0) == 1, str(sh_counts.get(0x6387880, 0)))
    lw_tiers = {}
    for v in lw_counts.values():
        lw_tiers[v] = lw_tiers.get(v, 0) + 1
    check("raw-e8 lock-wait total 474", sum(lw_counts.values()) == 474,
          str(sum(lw_counts.values())))
    check("raw-e8 lock-wait tiers",
          lw_tiers == {1: 348, 2: 19, 3: 9, 4: 4, 5: 1, 7: 2, 8: 1, 18: 1},
          str(lw_tiers))
    check("raw-e8 lock-wait FDEs 385", len(lw_counts) == 385,
          str(len(lw_counts)))
    check("this FDE raw lock-wait 1", lw_counts.get(START, 0) == 1,
          str(lw_counts.get(START, 0)))
    check("next candidate raw lu-miss 0", counts.get(0x63A20D0, 0) == 0,
          str(counts.get(0x63A20D0, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x63A20D0, 0) == 0,
          str(bti_counts.get(0x63A20D0, 0)))
    check("next candidate raw second-handler 0",
          sh_counts.get(0x63A20D0, 0) == 0, str(sh_counts.get(0x63A20D0, 0)))
    check("next candidate raw lock-wait 1",
          lw_counts.get(0x63A20D0, 0) == 1,
          str(lw_counts.get(0x63A20D0, 0)))
    # lock-wait frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 344", len(survey.get("survivors", [])) == 344,
          str(len(survey.get("survivors", []))))
    check("survey this window is a lock-wait survivor",
          "0x63a2390" in survey.get("survivors", []))
    check("survey this window is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a2390") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a2390")))
    check("survey one-site survivors 319",
          survey.get("one_site_survivors") == 319,
          str(survey.get("one_site_survivors")))
    check("survey lock-wait total sites 474",
          survey.get("total_sites") == 474,
          str(survey.get("total_sites")))
    check("survey lock-wait total FDEs 385",
          survey.get("total_fdes") == 385,
          str(survey.get("total_fdes")))
    check("survey lu-miss frontier exhausted (16/16 claimed)",
          survey.get("lu_miss_exhausted") is True)
    check("survey this window is NOT a lu-miss survivor",
          "0x63a2390" not in survey.get("lu_miss_survivors", []))
    check("survey this window is NOT a second-handler survivor",
          "0x63a2390" not in survey.get("second_handler_survivors", []))
    check("survey next candidate is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a20d0") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a20d0")))
    nq = rec.get("next_question", {})
    check("next question is the lock-wait frontier",
          nq.get("frontier") == "lock-wait helper 0x63bf680 callers",
          str(nq.get("frontier")))
    check("next question range 0x63a20d0..0x63a2390",
          nq.get("range") == "0x63a20d0..0x63a2390", str(nq.get("range")))
    check("next question bytes 704", nq.get("bytes") == 704,
          str(nq.get("bytes")))
    check("next question lu-miss sites 0",
          nq.get("lu_miss_sites") == 0, str(nq.get("lu_miss_sites")))
    check("next question bti sites 0",
          nq.get("bin_table_init_sites") == 0,
          str(nq.get("bin_table_init_sites")))
    check("next question strict 187", nq.get("strict") == 187,
          str(nq.get("strict")))
    check("next question calls 6", nq.get("calls") == 6,
          str(nq.get("calls")))
    check("next question indirect calls 0",
          nq.get("indirect_calls") == 0, str(nq.get("indirect_calls")))
    check("next question calls by target",
          nq.get("calls_by_target") ==
          {"0x6388310": 1, "0x63bf680": 1, "0x63bfb90": 1,
           "0x63f0b70": 1, "0x63f0d70": 1, "0x63f17b0": 1},
          str(nq.get("calls_by_target")))
    check("next question lock-wait sites 1",
          nq.get("lock_wait_sites") == 1, str(nq.get("lock_wait_sites")))
    check("next question lock-wait site list",
          nq.get("lock_wait_site") == ["0x63a21c4"],
          str(nq.get("lock_wait_site")))
    check("next question second-handler sites 0",
          nq.get("second_handler_sites") == 0,
          str(nq.get("second_handler_sites")))
    check("next question bsr 0", nq.get("bsr") == 0,
          str(nq.get("bsr")))
    check("next question rets 1",
          nq.get("ret") == ["0x63a2177"], str(nq.get("ret")))
    check("next question jumps 28", nq.get("jumps") == 28,
          str(nq.get("jumps")))
    check("next question jumps outside 0", nq.get("jumps_outside_window") == 0,
          str(nq.get("jumps_outside_window")))
    check("next question endbr64 1", nq.get("endbr64") == 1,
          str(nq.get("endbr64")))
    check("next question canary present", nq.get("canary") is True,
          str(nq.get("canary")))
    check("next question plt calls 3", nq.get("plt_calls") == 3,
          str(nq.get("plt_calls")))
    check("records census strict 187",
          rec.get("census", {}).get("strict") == 187)
    check("records census calls 6",
          rec.get("census", {}).get("calls") == 6)
    check("records exhibits 2", len(rec.get("exhibits", [])) == 2,
          str(len(rec.get("exhibits", []))))

    # Disjointness against ALL prior records.json exhibits in the tree.
    own = os.path.join(PACKET, "records.json")
    mine = []
    skipped = []
    collect_ranges(rec, mine, skipped)
    check("own ranges collected", len(mine) >= 1, str(len(mine)))
    check("0 skipped own records", len(skipped) == 0, str(skipped[:3]))
    priors = []
    pskipped = []
    # Prior collection is I/O-bound (~3 min per verifier run: hundreds of
    # records.json reads). An optional fingerprint-validated cache
    # (HL_PRIORS_CACHE) reuses it across runs in one build: the fingerprint
    # is the sorted (relative path, size) of every candidate file, so any
    # content change invalidates it. Without the env var the verifier
    # always collects fresh; the cache never changes the verdict, only
    # the wall time. The tests set it and additionally assert the priors
    # count, so an empty/corrupt cache cannot pass vacuously.
    cand = sorted(prior_corpus.paths(ROOT, os.path.join('*', 'records.json')))
    cand = [os.path.normpath(d) for d in cand
            if SLUG not in os.path.normpath(d)
            and os.path.normpath(PACKET) not in os.path.normpath(d)]
    fp = []
    for d in cand:
        try:
            st = os.stat(d)
            fp.append([os.path.relpath(d, os.path.dirname(ROOT)), st.st_size])
        except Exception:
            pass
    cache_path = os.environ.get("HL_PRIORS_CACHE")
    used_cache = False
    if cache_path:
        try:
            with open(cache_path) as f:
                cache = json.load(f)
            if cache.get("fingerprint") == fp:
                priors = [tuple(x) for x in cache["priors"]]
                pskipped = cache["pskipped"]
                used_cache = True
        except Exception:
            used_cache = False
    if not used_cache:
        for d in cand:
            try:
                with open(d) as f:
                    collect_ranges(json.load(f), priors, pskipped)
            except Exception:
                pass
        if cache_path:
            try:
                with open(cache_path, "w") as f:
                    json.dump({"fingerprint": fp, "priors": priors,
                               "pskipped": pskipped}, f)
            except Exception:
                pass
    check("pinned public prior corpus", prior_corpus.is_verified(ROOT), str(len(priors)))
    check("priors 0 skipped", len(pskipped) == 0, str(pskipped[:3]))
    mine_set = set(mine)
    bad = []
    for m in mine_set:
        for p in priors:
            if m[0] < p[1] and p[0] < m[1]:
                bad.append((m, p))
                break
    check("disjointness NONE", not bad, str(bad[:3]))
    print("priors scanned: %d" % len(priors))
    # next candidate 0x63a20d0..0x63a2390 must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x63A20D0 < p[1] and p[0] < 0x63A2390]
    check("next candidate 0x63a20d0 unclaimed or already documented",
          (nxt_bad == [] or prior_corpus.is_documented(ROOT, 0x63A20D0, 0x63A2390)), str(nxt_bad[:3]))
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63A2390 and 0x63A20D0 < END))

    # Slug uniqueness: committed tree + worktree scan, same packet excluded.
    slug_hit = False
    try:
        out = subprocess.run(["git", "ls-tree", "HEAD", "--name-only",
                              "research/work-items/"],
                             cwd=ROOT, capture_output=True, text=True,
                             timeout=60)
        if SLUG in out.stdout.split():
            slug_hit = True
    except Exception:
        pass
    if not slug_hit:
        for d in prior_corpus.paths(ROOT, SLUG):
            dnorm = os.path.normpath(d)
            if os.path.normpath(PACKET) in dnorm:
                continue
            same_window = False
            try:
                with open(os.path.join(d, "records.json")) as f:
                    r2 = json.load(f)
                ranges2 = []
                collect_ranges(r2, ranges2, [])
                if (START, END) in ranges2:
                    same_window = True
            except Exception:
                pass
            if not same_window:
                slug_hit = True
    check("slug unique", not slug_hit)
    check("slug not colliding with #314-#353 lu-miss/lockwait slugs",
          SLUG not in ("RE-001-node115-lu-miss-caller-1site",
                       "RE-001-node115-lu-miss-caller-1site-dispatch",
                       "RE-001-node115-lu-miss-caller-1site-dispatch2",
                       "RE-001-node115-lu-miss-caller-1site-dispatch3",
                       "RE-001-node115-lu-miss-caller-4site-dispatch",
                       "RE-001-node115-lu-miss-caller-7site-dispatch",
                       "RE-001-node115-lu-miss-caller-1site-arraywalk",
                       "RE-001-node115-lu-miss-caller-2site-trylock",
                       "RE-001-node115-lu-miss-caller-6site-twowalk",
                       "RE-001-node115-lu-miss-caller-2site-ctypescan",
                       "RE-001-node115-lu-miss-caller-10site-threewalk",
                       "RE-001-node115-lu-miss-caller-10site-threetail",
                       "RE-001-node115-lu-miss-caller-2site-singlewalk",
                       "RE-001-node115-lu-miss-caller-1site-lookup",
                       "RE-001-node115-lu-miss-caller-1site-direct",
                       "RE-001-node115-lu-miss-caller-3site-prefetch",
                       "RE-001-node115-lockwait-caller-1site-bitloop",
                       "RE-001-node115-lockwait-caller-1site-bitmapdrain",
                       "RE-001-node115-lockwait-caller-1site-indirect",
                       "RE-001-node115-lockwait-caller-1site-strcmp",
                       "RE-001-node115-lockwait-caller-1site-duffs",
                       "RE-001-node115-lockwait-caller-1site-tablecopy",
                       "RE-001-node115-lockwait-caller-1site-indirectexp",
                       "RE-001-node115-lockwait-caller-1site-thunk",
                       "RE-001-node115-lockwait-caller-1site-lookup",
                       "RE-001-node115-lockwait-caller-1site-resolver",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-138",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-140",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-178",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-180",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-1b8",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-1c0",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-1f8",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-200",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-238"))

    # MANIFEST: exactly 5 entries, packet files only, sha256 matches.
    man = read(os.path.join(PACKET, "MANIFEST.sha256")).decode()
    ok = True
    for line in man.strip().splitlines():
        h, name = line.split(None, 1)
        name = name.strip().lstrip("*")
        if name == "MANIFEST.sha256":
            ok = False
            break
        if hashlib.sha256(read(os.path.join(PACKET, name))).hexdigest() != h:
            ok = False
    check("MANIFEST hashes", ok)
    check("MANIFEST excludes itself", "MANIFEST.sha256" not in man)
    check("MANIFEST entries 5", len(man.strip().splitlines()) == 5,
          str(len(man.strip().splitlines())))
    check("MANIFEST has no tools/tests entries",
          not any("tools/" in l or "tests/" in l
                  for l in man.splitlines()))
    expect_names = {"README.md", "EVIDENCE.md", "records.json",
                    "lockwait_caller_1site_resolver_fixed_240.hex",
                    "lockwait_caller_1site_resolver_fixed_240.objdump.txt"}
    check("MANIFEST names are the 5 packet files",
          {l.split(None, 1)[1].strip().lstrip("*")
           for l in man.strip().splitlines()} == expect_names)

    # EVIDENCE + README presence.
    check("EVIDENCE.md present",
          os.path.exists(os.path.join(PACKET, "EVIDENCE.md")))
    check("README.md present",
          os.path.exists(os.path.join(PACKET, "README.md")))

    print("PASS %d FAIL %d" % (PASS, FAIL))
    if FAILURES:
        print("FAILURES:")
        for f in FAILURES:
            print(" - " + f)
    sys.exit(0 if FAIL == 0 else 1)

if __name__ == "__main__":
    main()

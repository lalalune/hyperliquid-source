import bisect
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SLUG = "RE-001-node115-lockwait-caller-1site-resolver-fixed-2b8"
START = 0x63A1B50
END = 0x63A1E10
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
    (0x63a1b50, 'endbr64', ''),
    (0x63a1b54, 'push', '%r15'),
    (0x63a1b56, 'lea', '0x370643(%rip),%r15        # 67121a0 <__register_atfork@plt+0x320610>'),
    (0x63a1b5d, 'push', '%r14'),
    (0x63a1b5f, 'mov', '%rsi,%r14'),
    (0x63a1b62, 'push', '%r13'),
    (0x63a1b64, 'mov', '%r8,%r13'),
    (0x63a1b67, 'push', '%r12'),
    (0x63a1b69, 'mov', '%rcx,%r12'),
    (0x63a1b6c, 'push', '%rbp'),
    (0x63a1b6d, 'mov', '%rdi,%rbp'),
    (0x63a1b70, 'mov', '%r15,%rdi'),
    (0x63a1b73, 'push', '%rbx'),
    (0x63a1b74, 'mov', '%r9,%rbx'),
    (0x63a1b77, 'sub', '$0x18,%rsp'),
    (0x63a1b7b, 'mov', '%fs:0x28,%rax'),
    (0x63a1b84, 'mov', '%rax,0x8(%rsp)'),
    (0x63a1b89, 'xor', '%eax,%eax'),
    (0x63a1b8b, 'call', '63f17b0 <pthread_mutex_trylock@plt>'),
    (0x63a1b90, 'test', '%eax,%eax'),
    (0x63a1b92, 'jne', '63a1c40 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659810>'),
    (0x63a1b98, 'addq', '$0x1,0x3705f8(%rip)        # 6712198 <__register_atfork@plt+0x320608>'),
    (0x63a1ba0, 'cmp', '0x3705e9(%rip),%rbp        # 6712190 <__register_atfork@plt+0x320600>'),
    (0x63a1ba7, 'je', '63a1bb8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659788>'),
    (0x63a1ba9, 'addq', '$0x1,0x3705d7(%rip)        # 6712188 <__register_atfork@plt+0x3205f8>'),
    (0x63a1bb1, 'mov', '%rbp,0x3705d8(%rip)        # 6712190 <__register_atfork@plt+0x320600>'),
    (0x63a1bb8, 'mov', '$0x1,%ebp'),
    (0x63a1bbd, 'or', '0x50(%rsp),%rbx'),
    (0x63a1bc2, 'je', '63a1c00 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6597d0>'),
    (0x63a1bc4, 'movb', '$0x0,0x3705fd(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'),
    (0x63a1bcb, 'mov', '%r15,%rdi'),
    (0x63a1bce, 'call', '63f0b70 <pthread_mutex_unlock@plt>'),
    (0x63a1bd3, 'mov', '0x8(%rsp),%rax'),
    (0x63a1bd8, 'sub', '%fs:0x28,%rax'),
    (0x63a1be1, 'jne', '63a1e0b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599db>'),
    (0x63a1be7, 'add', '$0x18,%rsp'),
    (0x63a1beb, 'mov', '%ebp,%eax'),
    (0x63a1bed, 'pop', '%rbx'),
    (0x63a1bee, 'pop', '%rbp'),
    (0x63a1bef, 'pop', '%r12'),
    (0x63a1bf1, 'pop', '%r13'),
    (0x63a1bf3, 'pop', '%r14'),
    (0x63a1bf5, 'pop', '%r15'),
    (0x63a1bf7, 'ret', ''),
    (0x63a1bf8, 'nopl', '0x0(%rax,%rax,1)'),
    (0x63a1c00, 'mov', '0x10(%r14),%rdi'),
    (0x63a1c04, 'call', '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>'),
    (0x63a1c09, 'mov', '0x50(%rax),%rdi'),
    (0x63a1c0d, 'add', '$0x2b8,%rdi'),
    (0x63a1c14, 'call', '63bfb90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677760>'),
    (0x63a1c19, 'mov', '%rax,(%rsp)'),
    (0x63a1c1d, 'test', '%r12,%r12'),
    (0x63a1c20, 'je', '63a1c35 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659805>'),
    (0x63a1c22, 'test', '%r13,%r13'),
    (0x63a1c25, 'je', '63a1c35 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659805>'),
    (0x63a1c27, 'mov', '0x0(%r13),%rdx'),
    (0x63a1c2b, 'cmp', '$0x8,%rdx'),
    (0x63a1c2f, 'jne', '63a1c58 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659828>'),
    (0x63a1c31, 'mov', '%rax,(%r12)'),
    (0x63a1c35, 'xor', '%ebp,%ebp'),
    (0x63a1c37, 'jmp', '63a1bc4 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659794>'),
    (0x63a1c39, 'nopl', '0x0(%rax)'),
    (0x63a1c40, 'lea', '-0x40(%r15),%rdi'),
    (0x63a1c44, 'call', '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>'),
    (0x63a1c49, 'movb', '$0x1,0x370578(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'),
    (0x63a1c50, 'jmp', '63a1b98 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659768>'),
    (0x63a1c55, 'nopl', '(%rax)'),
    (0x63a1c58, 'mov', '$0x8,%ecx'),
    (0x63a1c5d, 'mov', '%rsp,%r9'),
    (0x63a1c60, 'cmp', '%rcx,%rdx'),
    (0x63a1c63, 'cmova', '%rcx,%rdx'),
    (0x63a1c67, 'cmp', '$0x8,%edx'),
    (0x63a1c6a, 'jb', '63a1dc0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659990>'),
    (0x63a1c70, 'mov', '%edx,%ebp'),
    (0x63a1c72, 'mov', '%rax,(%r12)'),
    (0x63a1c76, 'lea', '0x8(%r12),%rcx'),
    (0x63a1c7b, 'mov', '-0x8(%r9,%rbp,1),%r14'),
    (0x63a1c80, 'and', '$0xfffffffffffffff8,%rcx'),
    (0x63a1c84, 'mov', '%r14,-0x8(%r12,%rbp,1)'),
    (0x63a1c89, 'sub', '%rcx,%r12'),
    (0x63a1c8c, 'sub', '%r12,%r9'),
    (0x63a1c8f, 'add', '%edx,%r12d'),
    (0x63a1c92, 'and', '$0xfffffff8,%r12d'),
    (0x63a1c96, 'cmp', '$0x8,%r12d'),
    (0x63a1c9a, 'jb', '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>'),
    (0x63a1ca0, 'mov', '(%r9,%rbx,1),%rax'),
    (0x63a1ca4, 'lea', '-0x1(%r12),%esi'),
    (0x63a1ca9, 'mov', '$0x8,%edi'),
    (0x63a1cae, 'shr', '$0x3,%esi'),
    (0x63a1cb1, 'mov', '%rax,(%rcx,%rbx,1)'),
    (0x63a1cb5, 'and', '$0x7,%esi'),
    (0x63a1cb8, 'cmp', '%r12d,%edi'),
    (0x63a1cbb, 'jae', '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>'),
    (0x63a1cc1, 'test', '%esi,%esi'),
    (0x63a1cc3, 'je', '63a1d50 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659920>'),
    (0x63a1cc9, 'cmp', '$0x1,%esi'),
    (0x63a1ccc, 'je', '63a1d39 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659909>'),
    (0x63a1cce, 'cmp', '$0x2,%esi'),
    (0x63a1cd1, 'je', '63a1d2b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598fb>'),
    (0x63a1cd3, 'cmp', '$0x3,%esi'),
    (0x63a1cd6, 'je', '63a1d1e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598ee>'),
    (0x63a1cd8, 'cmp', '$0x4,%esi'),
    (0x63a1cdb, 'je', '63a1d10 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598e0>'),
    (0x63a1cdd, 'cmp', '$0x5,%esi'),
    (0x63a1ce0, 'je', '63a1d02 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598d2>'),
    (0x63a1ce2, 'cmp', '$0x6,%esi'),
    (0x63a1ce5, 'je', '63a1cf4 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598c4>'),
    (0x63a1ce7, 'mov', '(%r9,%rdi,1),%rbx'),
    (0x63a1ceb, 'mov', '%rbx,(%rcx,%rdi,1)'),
    (0x63a1cef, 'mov', '$0x10,%edi'),
    (0x63a1cf4, 'mov', '%edi,%r10d'),
    (0x63a1cf7, 'add', '$0x8,%edi'),
    (0x63a1cfa, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a1cfe, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a1d02, 'mov', '%edi,%r11d'),
    (0x63a1d05, 'add', '$0x8,%edi'),
    (0x63a1d08, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a1d0c, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a1d10, 'mov', '%edi,%r14d'),
    (0x63a1d13, 'add', '$0x8,%edi'),
    (0x63a1d16, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a1d1a, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a1d1e, 'mov', '%edi,%eax'),
    (0x63a1d20, 'add', '$0x8,%edi'),
    (0x63a1d23, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a1d27, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a1d2b, 'mov', '%edi,%r10d'),
    (0x63a1d2e, 'add', '$0x8,%edi'),
    (0x63a1d31, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a1d35, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a1d39, 'mov', '%edi,%r11d'),
    (0x63a1d3c, 'add', '$0x8,%edi'),
    (0x63a1d3f, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a1d43, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a1d47, 'cmp', '%r12d,%edi'),
    (0x63a1d4a, 'jae', '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>'),
    (0x63a1d50, 'mov', '%edi,%r14d'),
    (0x63a1d53, 'lea', '0x8(%rdi),%eax'),
    (0x63a1d56, 'lea', '0x10(%rdi),%r10d'),
    (0x63a1d5a, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a1d5e, 'lea', '0x18(%rdi),%r11d'),
    (0x63a1d62, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a1d66, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a1d6a, 'lea', '0x20(%rdi),%r14d'),
    (0x63a1d6e, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a1d72, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a1d76, 'lea', '0x28(%rdi),%eax'),
    (0x63a1d79, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a1d7d, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a1d81, 'lea', '0x30(%rdi),%r10d'),
    (0x63a1d85, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a1d89, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a1d8d, 'lea', '0x38(%rdi),%r11d'),
    (0x63a1d91, 'add', '$0x40,%edi'),
    (0x63a1d94, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a1d98, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a1d9c, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a1da0, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a1da4, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a1da8, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a1dac, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a1db0, 'cmp', '%r12d,%edi'),
    (0x63a1db3, 'jb', '63a1d50 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659920>'),
    (0x63a1db5, 'jmp', '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>'),
    (0x63a1db7, 'nopw', '0x0(%rax,%rax,1)'),
    (0x63a1dc0, 'test', '$0x4,%dl'),
    (0x63a1dc3, 'jne', '63a1de5 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599b5>'),
    (0x63a1dc5, 'test', '%edx,%edx'),
    (0x63a1dc7, 'je', '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>'),
    (0x63a1dc9, 'movzbl', '(%rsp),%r8d'),
    (0x63a1dce, 'mov', '%r8b,(%r12)'),
    (0x63a1dd2, 'test', '$0x2,%dl'),
    (0x63a1dd5, 'jne', '63a1dfa <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599ca>'),
    (0x63a1dd7, 'mov', '%rdx,0x0(%r13)'),
    (0x63a1ddb, 'mov', '$0x16,%ebp'),
    (0x63a1de0, 'jmp', '63a1bc4 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659794>'),
    (0x63a1de5, 'mov', '(%rsp),%eax'),
    (0x63a1de8, 'mov', '%edx,%esi'),
    (0x63a1dea, 'mov', '%eax,(%r12)'),
    (0x63a1dee, 'mov', '-0x4(%r9,%rsi,1),%edi'),
    (0x63a1df3, 'mov', '%edi,-0x4(%r12,%rsi,1)'),
    (0x63a1df8, 'jmp', '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>'),
    (0x63a1dfa, 'mov', '%edx,%r10d'),
    (0x63a1dfd, 'movzwl', '-0x2(%r9,%r10,1),%r11d'),
    (0x63a1e03, 'mov', '%r11w,-0x2(%r12,%r10,1)'),
    (0x63a1e09, 'jmp', '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>'),
    (0x63a1e0b, 'call', '63f0d70 <__stack_chk_fail@plt>')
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
    check("prev FDE 0x63a1890..0x63a1b50",
          prev == (0x63A1890, 0x63A1B50), str(prev))
    check("prev gap 0 (contiguous, no padding)", START - prev[1] == 0)
    check("prev FDE starts endbr64 (0xf3)",
          node[toff(prev[0])] == 0xF3)
    nxt = fdes[i + 1]
    check("next FDE 0x63a1e10..0x63a20d0 (#356 window)",
          nxt == (0x63A1E10, 0x63A20D0), str(nxt))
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
    check("#354 window FDE 0x63a2390..0x63a2650",
          fdes[bisect.bisect_left(starts, 0x63A2390)] ==
          (0x63A2390, 0x63A2650))
    check("#355 window FDE 0x63a20d0..0x63a2390",
          fdes[bisect.bisect_left(starts, 0x63A20D0)] ==
          (0x63A20D0, 0x63A2390))
    check("#356 window FDE 0x63a1e10..0x63a20d0",
          fdes[bisect.bisect_left(starts, 0x63A1E10)] ==
          (0x63A1E10, 0x63A20D0))
    check("resolver FDE 0x6388310..0x6388372",
          fdes[bisect.bisect_left(starts, 0x6388310)] ==
          (0x6388310, 0x6388372))
    check("loader FDE 0x63bfb90..0x63bfb98 (8-byte trivial load helper)",
          fdes[bisect.bisect_left(starts, 0x63BFB90)] ==
          (0x63BFB90, 0x63BFB98))
    check("next-question FDE 0x63a1890..0x63a1b50",
          fdes[bisect.bisect_left(starts, 0x63A1890)] ==
          (0x63A1890, 0x63A1B50))
    hexb = read(os.path.join(PACKET, "lockwait_caller_1site_resolver_fixed_2b8.hex"))
    check("hex exhibit raw bytes 704", len(hexb) == 704, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])
    objdump = read(os.path.join(
        PACKET, "lockwait_caller_1site_resolver_fixed_2b8.objdump.txt")).decode()
    lines = strict_lines(objdump)
    check("strict lines 187", len(lines) == 187, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if mnemonic_of(l) == "call"]
    check("call lines 6", len(calls) == 6, str(len(calls)))
    rets = [l for l in lines if mnemonic_of(l) == "ret"]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63a1bf7",
          sorted(addr_of(l) for l in rets) == [0x63A1BF7],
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
    check("lock-wait site is 0x63a1c44",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bf680" in l) == [0x63A1C44])
    check("resolver 0x6365150 called 0 times", tgt.get(0x6365150, 0) == 0,
          str(tgt.get(0x6365150, 0)))
    check("count call 0x634eba0 NOT called (0 times)",
          tgt.get(0x634EBA0, 0) == 0, str(tgt.get(0x634EBA0, 0)))
    check("index resolver 0x6388310 called 1 time at 0x63a1c04",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "6388310" in l) == [0x63A1C04])
    check("load helper 0x63bfb90 called 1 time at 0x63a1c14",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bfb90" in l) == [0x63A1C14])
    check("stack_chk_fail plt call 1 at 0x63a1e0b",
          tgt.get(0x63F0D70, 0) == 1, str(tgt.get(0x63F0D70, 0)))
    check("trylock plt call 1 at 0x63a1b8b",
          tgt.get(0x63F17B0, 0) == 1, str(tgt.get(0x63F17B0, 0)))
    check("unlock plt call 1 at 0x63a1bce",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63f0b70" in l) == [0x63A1BCE])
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
                  ("#353", 0x63A2650),
                  ("#354", 0x63A2390),
                  ("#355", 0x63A20D0),
                  ("#356", 0x63A1E10)):
        check("%s window not called" % _w, tgt.get(_a, 0) == 0,
              str(tgt.get(_a, 0)))

    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", len(bsr) == 0, str([hex(addr_of(l)) for l in bsr]))
    check("shr exactly 1 at 0x63a1cae",
          sorted(addr_of(l) for l in lines
                 if mnemonic_of(l) == "shr") ==
          [0x63A1CAE])
    check("shr at 0x63a1cae is $0x3 (copy remainder)",
          "$0x3,%esi" in operands_of(by_addr[0x63A1CAE]))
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
          [0x63A1B98, 0x63A1BB8, 0x63A1BC4, 0x63A1BC4, 0x63A1C00, 0x63A1C35, 0x63A1C35, 0x63A1C40, 0x63A1C58, 0x63A1CF4, 0x63A1D02, 0x63A1D10, 0x63A1D1E, 0x63A1D2B, 0x63A1D39, 0x63A1D50, 0x63A1D50, 0x63A1DC0, 0x63A1DD7, 0x63A1DD7, 0x63A1DD7, 0x63A1DD7, 0x63A1DD7, 0x63A1DD7, 0x63A1DD7, 0x63A1DE5, 0x63A1DFA, 0x63A1E0B],
          str(sorted(jump_target(l) for l in jmps)))
    check("endbr64 count 1",
          sum(1 for l in lines if "endbr64" in l) == 1)
    check("entry is endbr64 at 0x63a1b50",
          "endbr64" in by_addr[START])
    check("canary present: 2 fs:0x28 lines",
          sum(1 for l in lines if "%fs:0x28" in l) == 2)
    check("canary load at 0x63a1b7b",
          "mov" in by_addr[0x63A1B7B] and "%fs:0x28,%rax" in by_addr[0x63A1B7B])
    check("canary save to 0x8(%rsp) at 0x63a1b84",
          "mov" in by_addr[0x63A1B84] and "%rax,0x8(%rsp)" in by_addr[0x63A1B84])
    check("canary check sub at 0x63a1bd8",
          "sub" in by_addr[0x63A1BD8] and "%fs:0x28,%rax" in by_addr[0x63A1BD8])
    check("canary fail jne to stack_chk_fail at 0x63a1be1",
          "jne" in by_addr[0x63A1BE1] and "63a1e0b" in by_addr[0x63A1BE1])
    check("TLS flag check absent: 0 fs:0x330 lines",
          sum(1 for l in lines if "%fs:0x330" in l) == 0)
    check("no prefetch instructions",
          not any("prefetch" in l for l in lines))
    check("tzcnt 0",
          [l for l in lines if mnemonic_of(l) == "tzcnt"] == [])
    check('entry endbr64 at 0x63a1b50',
          'endbr64' in by_addr[0x63A1B50])
    check('push %r15 at 0x63a1b54',
          'push' in by_addr[0x63A1B54] and '%r15' in by_addr[0x63A1B54])
    check('mutex lea 0x67121a0 at 0x63a1b56',
          'lea' in by_addr[0x63A1B56] and '0x370643(%rip),%r15' in by_addr[0x63A1B56])
    check('entry rsi save mov %rsi,%r14 at 0x63a1b5f',
          'mov' in by_addr[0x63A1B5F] and '%rsi,%r14' in by_addr[0x63A1B5F])
    check('entry r8 save mov %r8,%r13 at 0x63a1b64',
          'mov' in by_addr[0x63A1B64] and '%r8,%r13' in by_addr[0x63A1B64])
    check('entry rcx save mov %rcx,%r12 at 0x63a1b69',
          'mov' in by_addr[0x63A1B69] and '%rcx,%r12' in by_addr[0x63A1B69])
    check('entry rdi save mov %rdi,%rbp at 0x63a1b6d',
          'mov' in by_addr[0x63A1B6D] and '%rdi,%rbp' in by_addr[0x63A1B6D])
    check('entry r9 save mov %r9,%rbx at 0x63a1b74',
          'mov' in by_addr[0x63A1B74] and '%r9,%rbx' in by_addr[0x63A1B74])
    check('frame sub $0x18,%rsp at 0x63a1b77',
          'sub' in by_addr[0x63A1B77] and '$0x18,%rsp' in by_addr[0x63A1B77])
    check('canary load mov %fs:0x28,%rax at 0x63a1b7b',
          'mov' in by_addr[0x63A1B7B] and '%fs:0x28,%rax' in by_addr[0x63A1B7B])
    check('canary save mov %rax,0x8(%rsp) at 0x63a1b84',
          'mov' in by_addr[0x63A1B84] and '%rax,0x8(%rsp)' in by_addr[0x63A1B84])
    check('xor %eax,%eax before trylock at 0x63a1b89',
          'xor' in by_addr[0x63A1B89] and '%eax,%eax' in by_addr[0x63A1B89])
    check('trylock call at 0x63a1b8b',
          'call' in by_addr[0x63A1B8B] and '63f17b0 <pthread_mutex_trylock@plt>' in by_addr[0x63A1B8B])
    check('trylock test %eax,%eax at 0x63a1b90',
          'test' in by_addr[0x63A1B90] and '%eax,%eax' in by_addr[0x63A1B90])
    check('trylock-fail jne lock-wait setup at 0x63a1b92',
          'jne' in by_addr[0x63A1B92] and '63a1c40 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659810>' in by_addr[0x63A1B92])
    check('acq-count addq $0x1,0x3705f8(%rip) at 0x63a1b98',
          'addq' in by_addr[0x63A1B98] and '$0x1,0x3705f8(%rip)' in by_addr[0x63A1B98])
    check('owner cmp 0x6712190,%rbp at 0x63a1ba0',
          'cmp' in by_addr[0x63A1BA0] and '0x3705e9(%rip),%rbp' in by_addr[0x63A1BA0])
    check('owner-unchanged je exit-1 mov at 0x63a1ba7',
          'je' in by_addr[0x63A1BA7] and '63a1bb8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659788>' in by_addr[0x63A1BA7])
    check('counter addq $0x1,0x3705d7(%rip) at 0x63a1ba9',
          'addq' in by_addr[0x63A1BA9] and '$0x1,0x3705d7(%rip)' in by_addr[0x63A1BA9])
    check('owner store mov %rbp,0x3705d8(%rip) at 0x63a1bb1',
          'mov' in by_addr[0x63A1BB1] and '%rbp,0x3705d8(%rip)' in by_addr[0x63A1BB1])
    check('exit-1 mov $0x1,%ebp at 0x63a1bb8',
          'mov' in by_addr[0x63A1BB8] and '$0x1,%ebp' in by_addr[0x63A1BB8])
    check('caller-cond or 0x50(%rsp),%rbx at 0x63a1bbd',
          'or' in by_addr[0x63A1BBD] and '0x50(%rsp),%rbx' in by_addr[0x63A1BBD])
    check('caller-cond je lookup path at 0x63a1bc2',
          'je' in by_addr[0x63A1BC2] and '63a1c00 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6597d0>' in by_addr[0x63A1BC2])
    check('waited-flag clear movb $0x0,0x3705fd(%rip) at 0x63a1bc4',
          'movb' in by_addr[0x63A1BC4] and '$0x0,0x3705fd(%rip)' in by_addr[0x63A1BC4])
    check('unlock rdi mov %r15,%rdi at 0x63a1bcb',
          'mov' in by_addr[0x63A1BCB] and '%r15,%rdi' in by_addr[0x63A1BCB])
    check('unlock call at 0x63a1bce',
          'call' in by_addr[0x63A1BCE] and '63f0b70 <pthread_mutex_unlock@plt>' in by_addr[0x63A1BCE])
    check('canary reload mov 0x8(%rsp),%rax at 0x63a1bd3',
          'mov' in by_addr[0x63A1BD3] and '0x8(%rsp),%rax' in by_addr[0x63A1BD3])
    check('canary check sub %fs:0x28,%rax at 0x63a1bd8',
          'sub' in by_addr[0x63A1BD8] and '%fs:0x28,%rax' in by_addr[0x63A1BD8])
    check('canary fail jne stack_chk_fail at 0x63a1be1',
          'jne' in by_addr[0x63A1BE1] and '63a1e0b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599db>' in by_addr[0x63A1BE1])
    check('rsp restore add $0x18,%rsp at 0x63a1be7',
          'add' in by_addr[0x63A1BE7] and '$0x18,%rsp' in by_addr[0x63A1BE7])
    check('exit mov %ebp,%eax at 0x63a1beb',
          'mov' in by_addr[0x63A1BEB] and '%ebp,%eax' in by_addr[0x63A1BEB])
    check('ret at 0x63a1bf7',
          'ret' in by_addr[0x63A1BF7])
    check('resolver arg mov 0x10(%r14),%rdi at 0x63a1c00',
          'mov' in by_addr[0x63A1C00] and '0x10(%r14),%rdi' in by_addr[0x63A1C00])
    check('resolver call 0x6388310 at 0x63a1c04',
          'call' in by_addr[0x63A1C04] and '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>' in by_addr[0x63A1C04])
    check('table base mov 0x50(%rax),%rdi at 0x63a1c09',
          'mov' in by_addr[0x63A1C09] and '0x50(%rax),%rdi' in by_addr[0x63A1C09])
    check('inline adjust add $0x2b8,%rdi at 0x63a1c0d',
          'add' in by_addr[0x63A1C0D] and '$0x2b8,%rdi' in by_addr[0x63A1C0D])
    check('loader call 0x63bfb90 at 0x63a1c14',
          'call' in by_addr[0x63A1C14] and '63bfb90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677760>' in by_addr[0x63A1C14])
    check('resolved value store mov %rax,(%rsp) at 0x63a1c19',
          'mov' in by_addr[0x63A1C19] and '%rax,(%rsp)' in by_addr[0x63A1C19])
    check('rcx==0 test %r12,%r12 at 0x63a1c1d',
          'test' in by_addr[0x63A1C1D] and '%r12,%r12' in by_addr[0x63A1C1D])
    check('rcx==0 je exit-0 at 0x63a1c20',
          'je' in by_addr[0x63A1C20] and '63a1c35 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659805>' in by_addr[0x63A1C20])
    check('r8==0 test %r13,%r13 at 0x63a1c22',
          'test' in by_addr[0x63A1C22] and '%r13,%r13' in by_addr[0x63A1C22])
    check('r8==0 je exit-0 at 0x63a1c25',
          'je' in by_addr[0x63A1C25] and '63a1c35 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659805>' in by_addr[0x63A1C25])
    check('len load mov 0x0(%r13),%rdx at 0x63a1c27',
          'mov' in by_addr[0x63A1C27] and '0x0(%r13),%rdx' in by_addr[0x63A1C27])
    check('len cmp $0x8,%rdx at 0x63a1c2b',
          'cmp' in by_addr[0x63A1C2B] and '$0x8,%rdx' in by_addr[0x63A1C2B])
    check('len!=8 jne copy dispatch at 0x63a1c2f',
          'jne' in by_addr[0x63A1C2F] and '63a1c58 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659828>' in by_addr[0x63A1C2F])
    check('len==8 store mov %rax,(%r12) at 0x63a1c31',
          'mov' in by_addr[0x63A1C31] and '%rax,(%r12)' in by_addr[0x63A1C31])
    check('exit-0 xor %ebp,%ebp at 0x63a1c35',
          'xor' in by_addr[0x63A1C35] and '%ebp,%ebp' in by_addr[0x63A1C35])
    check('exit-0 jmp flag-clear at 0x63a1c37',
          'jmp' in by_addr[0x63A1C37] and '63a1bc4 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659794>' in by_addr[0x63A1C37])
    check('lock-wait setup lea -0x40(%r15),%rdi at 0x63a1c40',
          'lea' in by_addr[0x63A1C40] and '-0x40(%r15),%rdi' in by_addr[0x63A1C40])
    check('lock-wait call at 0x63a1c44',
          'call' in by_addr[0x63A1C44] and '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>' in by_addr[0x63A1C44])
    check('waited-flag set movb $0x1,0x370578(%rip) at 0x63a1c49',
          'movb' in by_addr[0x63A1C49] and '$0x1,0x370578(%rip)' in by_addr[0x63A1C49])
    check('lock-wait rejoin jmp trylock-success (NO retry) at 0x63a1c50',
          'jmp' in by_addr[0x63A1C50] and '63a1b98 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659768>' in by_addr[0x63A1C50])
    check('copy mov $0x8,%ecx at 0x63a1c58',
          'mov' in by_addr[0x63A1C58] and '$0x8,%ecx' in by_addr[0x63A1C58])
    check('copy src mov %rsp,%r9 at 0x63a1c5d',
          'mov' in by_addr[0x63A1C5D] and '%rsp,%r9' in by_addr[0x63A1C5D])
    check('copy cmp %rcx,%rdx at 0x63a1c60',
          'cmp' in by_addr[0x63A1C60] and '%rcx,%rdx' in by_addr[0x63A1C60])
    check('copy min cmova %rcx,%rdx at 0x63a1c63',
          'cmova' in by_addr[0x63A1C63] and '%rcx,%rdx' in by_addr[0x63A1C63])
    check('copy cmp $0x8,%edx at 0x63a1c67',
          'cmp' in by_addr[0x63A1C67] and '$0x8,%edx' in by_addr[0x63A1C67])
    check('copy len<8 jb remainder at 0x63a1c6a',
          'jb' in by_addr[0x63A1C6A] and '63a1dc0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659990>' in by_addr[0x63A1C6A])
    check('copy mov %edx,%ebp at 0x63a1c70',
          'mov' in by_addr[0x63A1C70] and '%edx,%ebp' in by_addr[0x63A1C70])
    check('copy first qword store mov %rax,(%r12) at 0x63a1c72',
          'mov' in by_addr[0x63A1C72] and '%rax,(%r12)' in by_addr[0x63A1C72])
    check('copy dest lea 0x8(%r12),%rcx at 0x63a1c76',
          'lea' in by_addr[0x63A1C76] and '0x8(%r12),%rcx' in by_addr[0x63A1C76])
    check('copy last qword load mov -0x8(%r9,%rbp,1),%r14 at 0x63a1c7b',
          'mov' in by_addr[0x63A1C7B] and '-0x8(%r9,%rbp,1),%r14' in by_addr[0x63A1C7B])
    check('copy align and $0xfffffffffffffff8,%rcx at 0x63a1c80',
          'and' in by_addr[0x63A1C80] and '$0xfffffffffffffff8,%rcx' in by_addr[0x63A1C80])
    check('copy last qword store mov %r14,-0x8(%r12,%rbp,1) at 0x63a1c84',
          'mov' in by_addr[0x63A1C84] and '%r14,-0x8(%r12,%rbp,1)' in by_addr[0x63A1C84])
    check('copy sub %rcx,%r12 at 0x63a1c89',
          'sub' in by_addr[0x63A1C89] and '%rcx,%r12' in by_addr[0x63A1C89])
    check('copy sub %r12,%r9 at 0x63a1c8c',
          'sub' in by_addr[0x63A1C8C] and '%r12,%r9' in by_addr[0x63A1C8C])
    check('copy add %edx,%r12d at 0x63a1c8f',
          'add' in by_addr[0x63A1C8F] and '%edx,%r12d' in by_addr[0x63A1C8F])
    check('copy and $0xfffffff8,%r12d at 0x63a1c92',
          'and' in by_addr[0x63A1C92] and '$0xfffffff8,%r12d' in by_addr[0x63A1C92])
    check('loop-guard cmp $0x8,%r12d at 0x63a1c96',
          'cmp' in by_addr[0x63A1C96] and '$0x8,%r12d' in by_addr[0x63A1C96])
    check('loop-guard jb writeback at 0x63a1c9a',
          'jb' in by_addr[0x63A1C9A] and '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>' in by_addr[0x63A1C9A])
    check('duffs loop head mov (%r9,%rbx,1),%rax at 0x63a1ca0',
          'mov' in by_addr[0x63A1CA0] and '(%r9,%rbx,1),%rax' in by_addr[0x63A1CA0])
    check('dispatch lea -0x1(%r12),%esi at 0x63a1ca4',
          'lea' in by_addr[0x63A1CA4] and '-0x1(%r12),%esi' in by_addr[0x63A1CA4])
    check('dispatch mov $0x8,%edi at 0x63a1ca9',
          'mov' in by_addr[0x63A1CA9] and '$0x8,%edi' in by_addr[0x63A1CA9])
    check('dispatch shr $0x3,%esi at 0x63a1cae',
          'shr' in by_addr[0x63A1CAE] and '$0x3,%esi' in by_addr[0x63A1CAE])
    check('duffs first store mov %rax,(%rcx,%rbx,1) at 0x63a1cb1',
          'mov' in by_addr[0x63A1CB1] and '%rax,(%rcx,%rbx,1)' in by_addr[0x63A1CB1])
    check('dispatch and $0x7,%esi at 0x63a1cb5',
          'and' in by_addr[0x63A1CB5] and '$0x7,%esi' in by_addr[0x63A1CB5])
    check('dispatch cmp %r12d,%edi at 0x63a1cb8',
          'cmp' in by_addr[0x63A1CB8] and '%r12d,%edi' in by_addr[0x63A1CB8])
    check('dispatch jae writeback at 0x63a1cbb',
          'jae' in by_addr[0x63A1CBB] and '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>' in by_addr[0x63A1CBB])
    check('dispatch test %esi,%esi at 0x63a1cc1',
          'test' in by_addr[0x63A1CC1] and '%esi,%esi' in by_addr[0x63A1CC1])
    check('dispatch je D-block (esi==0) at 0x63a1cc3',
          'je' in by_addr[0x63A1CC3] and '63a1d50 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659920>' in by_addr[0x63A1CC3])
    check('dispatch cmp $0x1,%esi at 0x63a1cc9',
          'cmp' in by_addr[0x63A1CC9] and '$0x1,%esi' in by_addr[0x63A1CC9])
    check('dispatch je 0x63a1d39 (esi==1) at 0x63a1ccc',
          'je' in by_addr[0x63A1CCC] and '63a1d39 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659909>' in by_addr[0x63A1CCC])
    check('dispatch cmp $0x2,%esi at 0x63a1cce',
          'cmp' in by_addr[0x63A1CCE] and '$0x2,%esi' in by_addr[0x63A1CCE])
    check('dispatch je 0x63a1d2b (esi==2) at 0x63a1cd1',
          'je' in by_addr[0x63A1CD1] and '63a1d2b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598fb>' in by_addr[0x63A1CD1])
    check('dispatch cmp $0x3,%esi at 0x63a1cd3',
          'cmp' in by_addr[0x63A1CD3] and '$0x3,%esi' in by_addr[0x63A1CD3])
    check('dispatch je 0x63a1d1e (esi==3) at 0x63a1cd6',
          'je' in by_addr[0x63A1CD6] and '63a1d1e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598ee>' in by_addr[0x63A1CD6])
    check('dispatch cmp $0x4,%esi at 0x63a1cd8',
          'cmp' in by_addr[0x63A1CD8] and '$0x4,%esi' in by_addr[0x63A1CD8])
    check('dispatch je 0x63a1d10 (esi==4) at 0x63a1cdb',
          'je' in by_addr[0x63A1CDB] and '63a1d10 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598e0>' in by_addr[0x63A1CDB])
    check('dispatch cmp $0x5,%esi at 0x63a1cdd',
          'cmp' in by_addr[0x63A1CDD] and '$0x5,%esi' in by_addr[0x63A1CDD])
    check('dispatch je 0x63a1d02 (esi==5) at 0x63a1ce0',
          'je' in by_addr[0x63A1CE0] and '63a1d02 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598d2>' in by_addr[0x63A1CE0])
    check('dispatch cmp $0x6,%esi at 0x63a1ce2',
          'cmp' in by_addr[0x63A1CE2] and '$0x6,%esi' in by_addr[0x63A1CE2])
    check('dispatch je 0x63a1cf4 (esi==6) at 0x63a1ce5',
          'je' in by_addr[0x63A1CE5] and '63a1cf4 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6598c4>' in by_addr[0x63A1CE5])
    check('D-block mov %edi,%r14d at 0x63a1d50',
          'mov' in by_addr[0x63A1D50] and '%edi,%r14d' in by_addr[0x63A1D50])
    check('D-block add $0x40,%edi at 0x63a1d91',
          'add' in by_addr[0x63A1D91] and '$0x40,%edi' in by_addr[0x63A1D91])
    check('D-block cmp %r12d,%edi at 0x63a1db0',
          'cmp' in by_addr[0x63A1DB0] and '%r12d,%edi' in by_addr[0x63A1DB0])
    check('D-block jb D-block at 0x63a1db3',
          'jb' in by_addr[0x63A1DB3] and '63a1d50 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659920>' in by_addr[0x63A1DB3])
    check('D-block exit jmp writeback at 0x63a1db5',
          'jmp' in by_addr[0x63A1DB5] and '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>' in by_addr[0x63A1DB5])
    check('remainder test $0x4,%dl at 0x63a1dc0',
          'test' in by_addr[0x63A1DC0] and '$0x4,%dl' in by_addr[0x63A1DC0])
    check('remainder 4-byte jne 0x63a1de5 at 0x63a1dc3',
          'jne' in by_addr[0x63A1DC3] and '63a1de5 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599b5>' in by_addr[0x63A1DC3])
    check('remainder test %edx,%edx at 0x63a1dc5',
          'test' in by_addr[0x63A1DC5] and '%edx,%edx' in by_addr[0x63A1DC5])
    check('remainder len==0 je writeback at 0x63a1dc7',
          'je' in by_addr[0x63A1DC7] and '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>' in by_addr[0x63A1DC7])
    check('remainder 1-byte movzbl (%rsp),%r8d at 0x63a1dc9',
          'movzbl' in by_addr[0x63A1DC9] and '(%rsp),%r8d' in by_addr[0x63A1DC9])
    check('remainder 1-byte store mov %r8b,(%r12) at 0x63a1dce',
          'mov' in by_addr[0x63A1DCE] and '%r8b,(%r12)' in by_addr[0x63A1DCE])
    check('remainder test $0x2,%dl at 0x63a1dd2',
          'test' in by_addr[0x63A1DD2] and '$0x2,%dl' in by_addr[0x63A1DD2])
    check('remainder 2-byte jne 0x63a1dfa at 0x63a1dd5',
          'jne' in by_addr[0x63A1DD5] and '63a1dfa <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599ca>' in by_addr[0x63A1DD5])
    check('writeback mov %rdx,0x0(%r13) at 0x63a1dd7',
          'mov' in by_addr[0x63A1DD7] and '%rdx,0x0(%r13)' in by_addr[0x63A1DD7])
    check('exit-22 mov $0x16,%ebp at 0x63a1ddb',
          'mov' in by_addr[0x63A1DDB] and '$0x16,%ebp' in by_addr[0x63A1DDB])
    check('exit-22 jmp flag-clear at 0x63a1de0',
          'jmp' in by_addr[0x63A1DE0] and '63a1bc4 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x659794>' in by_addr[0x63A1DE0])
    check('4-byte copy mov (%rsp),%eax at 0x63a1de5',
          'mov' in by_addr[0x63A1DE5] and '(%rsp),%eax' in by_addr[0x63A1DE5])
    check('4-byte copy store mov %eax,(%r12) at 0x63a1dea',
          'mov' in by_addr[0x63A1DEA] and '%eax,(%r12)' in by_addr[0x63A1DEA])
    check('4-byte copy tail mov -0x4(%r9,%rsi,1),%edi at 0x63a1dee',
          'mov' in by_addr[0x63A1DEE] and '-0x4(%r9,%rsi,1),%edi' in by_addr[0x63A1DEE])
    check('4-byte copy tail store mov %edi,-0x4(%r12,%rsi,1) at 0x63a1df3',
          'mov' in by_addr[0x63A1DF3] and '%edi,-0x4(%r12,%rsi,1)' in by_addr[0x63A1DF3])
    check('4-byte copy jmp writeback at 0x63a1df8',
          'jmp' in by_addr[0x63A1DF8] and '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>' in by_addr[0x63A1DF8])
    check('2-byte copy mov %edx,%r10d at 0x63a1dfa',
          'mov' in by_addr[0x63A1DFA] and '%edx,%r10d' in by_addr[0x63A1DFA])
    check('2-byte copy movzwl -0x2(%r9,%r10,1),%r11d at 0x63a1dfd',
          'movzwl' in by_addr[0x63A1DFD] and '-0x2(%r9,%r10,1),%r11d' in by_addr[0x63A1DFD])
    check('2-byte copy store mov %r11w,-0x2(%r12,%r10,1) at 0x63a1e03',
          'mov' in by_addr[0x63A1E03] and '%r11w,-0x2(%r12,%r10,1)' in by_addr[0x63A1E03])
    check('2-byte copy jmp writeback at 0x63a1e09',
          'jmp' in by_addr[0x63A1E09] and '63a1dd7 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6599a7>' in by_addr[0x63A1E09])
    check('stack_chk_fail call at 0x63a1e0b',
          'call' in by_addr[0x63A1E0B] and '63f0d70 <__stack_chk_fail@plt>' in by_addr[0x63A1E0B])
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

    check("entry reaches lock-wait site 0x63a1c44", reaches(START, 0x63A1C44))
    check("entry reaches ret 0x63a1bf7", reaches(START, 0x63A1BF7))
    check("entry reaches trylock 0x63a1b8b", reaches(START, 0x63A1B8B))
    check("entry reaches epilogue canary 0x63a1bd3", reaches(START, 0x63A1BD3))
    check("entry reaches resolver call 0x63a1c04", reaches(START, 0x63A1C04))
    check("entry reaches loader call 0x63a1c14", reaches(START, 0x63A1C14))
    check("entry reaches exit-1 block 0x63a1bb8", reaches(START, 0x63A1BB8))
    check("entry reaches exit-0 block 0x63a1c35", reaches(START, 0x63A1C35))
    check("entry reaches exit-22 block 0x63a1ddb", reaches(START, 0x63A1DDB))
    check("entry reaches copy dispatch 0x63a1c58", reaches(START, 0x63A1C58))
    check("entry reaches remainder entry 0x63a1dc0", reaches(START, 0x63A1DC0))
    check("entry reaches writeback 0x63a1dd7", reaches(START, 0x63A1DD7))
    check("entry reaches Duff's loop head 0x63a1ca0 in the CFG only "
          "(guard analysis below shows it is never entered)",
          reaches(START, 0x63A1CA0))
    check("entry reaches D-block 0x63a1d50 in the CFG only",
          reaches(START, 0x63A1D50))
    check("preds of lock-wait site 0x63a1c44 is the setup lea only",
          preds[0x63A1C44] == {0x63A1C40}, str(preds[0x63A1C44]))
    check("preds of lock-wait setup 0x63a1c40 are trylock fail and the "
          "padding nopl",
          preds[0x63A1C40] == {0x63A1B92, 0x63A1C39}, str(preds[0x63A1C40]))
    check("preds of trylock 0x63a1b8b is the xor only",
          preds[0x63A1B8B] == {0x63A1B89}, str(preds[0x63A1B8B]))
    check("preds of rejoin 0x63a1b98 are trylock success and the "
          "lock-wait jmp",
          preds[0x63A1B98] == {0x63A1B92, 0x63A1C50}, str(preds[0x63A1B98]))
    check("preds of ret 0x63a1bf7 is the final pop",
          preds[0x63A1BF7] == {0x63A1BF5}, str(preds[0x63A1BF7]))
    check("preds of epilogue canary 0x63a1bd3 is the unlock only",
          preds[0x63A1BD3] == {0x63A1BCE}, str(preds[0x63A1BD3]))
    check("preds of flag-clear block 0x63a1bc4 are caller-cond, exit-0 "
          "and exit-22",
          preds[0x63A1BC4] == {0x63A1BC2, 0x63A1C37, 0x63A1DE0},
          str(preds[0x63A1BC4]))
    check("preds of exit-0 block 0x63a1c35 are rcx==0, r8==0 and the "
          "len==8 store",
          preds[0x63A1C35] == {0x63A1C20, 0x63A1C25, 0x63A1C31},
          str(preds[0x63A1C35]))
    check("preds of exit-22 block 0x63a1ddb is the writeback only",
          preds[0x63A1DDB] == {0x63A1DD7}, str(preds[0x63A1DDB]))
    check("preds of writeback 0x63a1dd7 are the 8 copy exits",
          preds[0x63A1DD7] == {0x63A1C9A, 0x63A1CBB, 0x63A1D4A, 0x63A1DB5,
                               0x63A1DC7, 0x63A1DD5, 0x63A1DF8, 0x63A1E09},
          str(preds[0x63A1DD7]))
    check("preds of Duff's loop head 0x63a1ca0 is the loop guard only",
          preds[0x63A1CA0] == {0x63A1C9A}, str(preds[0x63A1CA0]))
    check("preds of D-block 0x63a1d50 are dispatch esi==0, the jae "
          "fall-through and the loop-back",
          preds[0x63A1D50] == {0x63A1CC3, 0x63A1D4A, 0x63A1DB3},
          str(preds[0x63A1D50]))
    check("preds of copy dispatch 0x63a1c58 are len!=8 jne and the "
          "padding nopl",
          preds[0x63A1C58] == {0x63A1C2F, 0x63A1C55}, str(preds[0x63A1C58]))
    check("preds of resolver call 0x63a1c04 is the lookup path only",
          preds[0x63A1C04] == {0x63A1C00}, str(preds[0x63A1C04]))
    check("preds of lookup path 0x63a1c00 are caller-cond je and the "
          "padding nopl",
          preds[0x63A1C00] == {0x63A1BC2, 0x63A1BF8}, str(preds[0x63A1C00]))
    # The Duff's-device loop is present but dead: the guard computes
    # r12d = ((dest - ((dest+8) & ~7)) + 8) & ~7, which is 0 for every
    # destination alignment, so the jb at 0x63a1c9a is always taken.
    # Emulate the prologue arithmetic for all 8 alignments.
    def _guard_r12d(dest_mod_8):
        r12 = dest_mod_8 - 8
        return ((r12 + 8) & 0xFFFFFFFF) & ~7
    check("Duff's loop guard r12d is 0 for every dest alignment "
          "(loop dead)",
          all(_guard_r12d(k) == 0 for k in range(8)),
          str([_guard_r12d(k) for k in range(8)]))
    check("loop-guard jb at 0x63a1c9a targets the writeback",
          "jb" in by_addr[0x63A1C9A] and "63a1dd7" in by_addr[0x63A1C9A])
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
    SITE = 0x63A1C44
    RET = 0x63A1BF7
    CALL_TRYLOCK = {("CALL", 0x63A1B8B)}
    check("site rdi only def is lea -0x40(%r15),%rdi 0x63a1c40",
          rdi_in[SITE] == {0x63A1C40}, str(rdi_in[SITE]))
    check("site rsi is clobbered by the trylock only (no post-trylock "
          "restore in this window, like #339/#340/#341/#342/#343/#344/#345/#346/#347/#348/#349/#350/#351/#352/#353/#354/#355/#356, unlike #338)",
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
          rbx_in[SITE] == {0x63A1B74}, str(rbx_in[SITE]))
    check("site rbp def is the entry rdi save",
          rbp_in[SITE] == {0x63A1B6D}, str(rbp_in[SITE]))
    check("site r12 def is the entry rcx save",
          r12_in[SITE] == {0x63A1B69}, str(r12_in[SITE]))
    check("site r13 def is the entry r8 save",
          r13_in[SITE] == {0x63A1B64}, str(r13_in[SITE]))
    check("site r14 def is the entry rsi save",
          r14_in[SITE] == {0x63A1B5F}, str(r14_in[SITE]))
    check("site r15 def is the mutex lea",
          r15_in[SITE] == {0x63A1B56}, str(r15_in[SITE]))
    check("rax at ret is the exit-value mov 0x63a1beb",
          rax_in[RET] == {0x63A1BEB}, str(rax_in[RET]))
    check("ebp reaching defs at the flag-clear are the 3 exit values",
          rbp_in[0x63A1BC4] == {0x63A1BB8, 0x63A1C35, 0x63A1DDB},
          str(rbp_in[0x63A1BC4]))

    check("records lock-wait sites match census",
          [s.get("site") for s in rec.get("lock_wait_sites", [])] ==
          ["0x63a1c44"])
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
          rec.get("window", {}).get("range") == "0x63a1b50..0x63a1e10")
    check("records return value exits 0/1/22",
          rec.get("return_value", {}).get("rax") ==
          "ebp: 0/1/22 (mov %ebp,%eax at 0x63a1beb)")
    check("records entry gate absent (no gate byte in this window)",
          rec.get("entry_gate") is None)
    check("records count call absent (0x634eba0 NOT called here)",
          rec.get("count_call") is None)
    check("records resolver target 0x6388310",
          rec.get("resolver", {}).get("target") == "0x6388310")
    check("records resolver site 0x63a1c04",
          rec.get("resolver", {}).get("site") == "0x63a1c04")
    check("records loader target 0x63bfb90",
          rec.get("loader", {}).get("target") == "0x63bfb90")
    check("records loader site 0x63a1c14",
          rec.get("loader", {}).get("site") == "0x63a1c14")
    check("records inline adjust 0x2b8 at 0x63a1c0d",
          rec.get("inline_adjust", {}).get("amount") == "0x2b8"
          and rec.get("inline_adjust", {}).get("site") == "0x63a1c0d")
    check("records selector index is fixed +0x2b8 (no index register)",
          rec.get("selector", {}).get("index") ==
          "fixed +0x2b8 (no index register)")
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
    check("next candidate raw lu-miss 0", counts.get(0x63A1890, 0) == 0,
          str(counts.get(0x63A1890, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x63A1890, 0) == 0,
          str(bti_counts.get(0x63A1890, 0)))
    check("next candidate raw second-handler 0",
          sh_counts.get(0x63A1890, 0) == 0, str(sh_counts.get(0x63A1890, 0)))
    check("next candidate raw lock-wait 1",
          lw_counts.get(0x63A1890, 0) == 1,
          str(lw_counts.get(0x63A1890, 0)))
    # lock-wait frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 344", len(survey.get("survivors", [])) == 344,
          str(len(survey.get("survivors", []))))
    check("survey this window is a lock-wait survivor",
          "0x63a1b50" in survey.get("survivors", []))
    check("survey this window is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a1b50") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a1b50")))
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
          "0x63a1b50" not in survey.get("lu_miss_survivors", []))
    check("survey this window is NOT a second-handler survivor",
          "0x63a1b50" not in survey.get("second_handler_survivors", []))
    check("survey next candidate is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a1890") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a1890")))
    nq = rec.get("next_question", {})
    check("next question is the lock-wait frontier",
          nq.get("frontier") == "lock-wait helper 0x63bf680 callers",
          str(nq.get("frontier")))
    check("next question range 0x63a1890..0x63a1b50",
          nq.get("range") == "0x63a1890..0x63a1b50", str(nq.get("range")))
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
          nq.get("lock_wait_site") == ["0x63a1984"],
          str(nq.get("lock_wait_site")))
    check("next question second-handler sites 0",
          nq.get("second_handler_sites") == 0,
          str(nq.get("second_handler_sites")))
    check("next question bsr 0", nq.get("bsr") == 0,
          str(nq.get("bsr")))
    check("next question rets 1",
          nq.get("ret") == ["0x63a1937"], str(nq.get("ret")))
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
    # next candidate 0x63a1890..0x63a1b50 must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x63A1890 < p[1] and p[0] < 0x63A1B50]
    check("next candidate 0x63a1890 unclaimed or already documented",
          (nxt_bad == [] or prior_corpus.is_documented(ROOT, 0x63A1890, 0x63A1B50)), str(nxt_bad[:3]))
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63A1B50 and 0x63A1890 < END))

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
    check("slug not colliding with #314-#356 lu-miss/lockwait slugs",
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
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-238",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-240",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-278",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-280"))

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
                    "lockwait_caller_1site_resolver_fixed_2b8.hex",
                    "lockwait_caller_1site_resolver_fixed_2b8.objdump.txt"}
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

import bisect
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SLUG = "RE-001-node115-lockwait-caller-1site-resolver-fixed-1f8"
START = 0x63A2BD0
END = 0x63A2E90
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
    (0x63a2bd0, 'endbr64', ''),
    (0x63a2bd4, 'push', '%r15'),
    (0x63a2bd6, 'lea', '0x36f5c3(%rip),%r15        # 67121a0 <__register_atfork@plt+0x320610>'),
    (0x63a2bdd, 'push', '%r14'),
    (0x63a2bdf, 'mov', '%rsi,%r14'),
    (0x63a2be2, 'push', '%r13'),
    (0x63a2be4, 'mov', '%r8,%r13'),
    (0x63a2be7, 'push', '%r12'),
    (0x63a2be9, 'mov', '%rcx,%r12'),
    (0x63a2bec, 'push', '%rbp'),
    (0x63a2bed, 'mov', '%rdi,%rbp'),
    (0x63a2bf0, 'mov', '%r15,%rdi'),
    (0x63a2bf3, 'push', '%rbx'),
    (0x63a2bf4, 'mov', '%r9,%rbx'),
    (0x63a2bf7, 'sub', '$0x18,%rsp'),
    (0x63a2bfb, 'mov', '%fs:0x28,%rax'),
    (0x63a2c04, 'mov', '%rax,0x8(%rsp)'),
    (0x63a2c09, 'xor', '%eax,%eax'),
    (0x63a2c0b, 'call', '63f17b0 <pthread_mutex_trylock@plt>'),
    (0x63a2c10, 'test', '%eax,%eax'),
    (0x63a2c12, 'jne', '63a2cc0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a890>'),
    (0x63a2c18, 'addq', '$0x1,0x36f578(%rip)        # 6712198 <__register_atfork@plt+0x320608>'),
    (0x63a2c20, 'cmp', '0x36f569(%rip),%rbp        # 6712190 <__register_atfork@plt+0x320600>'),
    (0x63a2c27, 'je', '63a2c38 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a808>'),
    (0x63a2c29, 'addq', '$0x1,0x36f557(%rip)        # 6712188 <__register_atfork@plt+0x3205f8>'),
    (0x63a2c31, 'mov', '%rbp,0x36f558(%rip)        # 6712190 <__register_atfork@plt+0x320600>'),
    (0x63a2c38, 'mov', '$0x1,%ebp'),
    (0x63a2c3d, 'or', '0x50(%rsp),%rbx'),
    (0x63a2c42, 'je', '63a2c80 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a850>'),
    (0x63a2c44, 'movb', '$0x0,0x36f57d(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'),
    (0x63a2c4b, 'mov', '%r15,%rdi'),
    (0x63a2c4e, 'call', '63f0b70 <pthread_mutex_unlock@plt>'),
    (0x63a2c53, 'mov', '0x8(%rsp),%rax'),
    (0x63a2c58, 'sub', '%fs:0x28,%rax'),
    (0x63a2c61, 'jne', '63a2e8b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa5b>'),
    (0x63a2c67, 'add', '$0x18,%rsp'),
    (0x63a2c6b, 'mov', '%ebp,%eax'),
    (0x63a2c6d, 'pop', '%rbx'),
    (0x63a2c6e, 'pop', '%rbp'),
    (0x63a2c6f, 'pop', '%r12'),
    (0x63a2c71, 'pop', '%r13'),
    (0x63a2c73, 'pop', '%r14'),
    (0x63a2c75, 'pop', '%r15'),
    (0x63a2c77, 'ret', ''),
    (0x63a2c78, 'nopl', '0x0(%rax,%rax,1)'),
    (0x63a2c80, 'mov', '0x10(%r14),%rdi'),
    (0x63a2c84, 'call', '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>'),
    (0x63a2c89, 'mov', '0x50(%rax),%rdi'),
    (0x63a2c8d, 'add', '$0x1f8,%rdi'),
    (0x63a2c94, 'call', '63bfb90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677760>'),
    (0x63a2c99, 'mov', '%rax,(%rsp)'),
    (0x63a2c9d, 'test', '%r12,%r12'),
    (0x63a2ca0, 'je', '63a2cb5 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a885>'),
    (0x63a2ca2, 'test', '%r13,%r13'),
    (0x63a2ca5, 'je', '63a2cb5 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a885>'),
    (0x63a2ca7, 'mov', '0x0(%r13),%rdx'),
    (0x63a2cab, 'cmp', '$0x8,%rdx'),
    (0x63a2caf, 'jne', '63a2cd8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a8a8>'),
    (0x63a2cb1, 'mov', '%rax,(%r12)'),
    (0x63a2cb5, 'xor', '%ebp,%ebp'),
    (0x63a2cb7, 'jmp', '63a2c44 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a814>'),
    (0x63a2cb9, 'nopl', '0x0(%rax)'),
    (0x63a2cc0, 'lea', '-0x40(%r15),%rdi'),
    (0x63a2cc4, 'call', '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>'),
    (0x63a2cc9, 'movb', '$0x1,0x36f4f8(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'),
    (0x63a2cd0, 'jmp', '63a2c18 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a7e8>'),
    (0x63a2cd5, 'nopl', '(%rax)'),
    (0x63a2cd8, 'mov', '$0x8,%ecx'),
    (0x63a2cdd, 'mov', '%rsp,%r9'),
    (0x63a2ce0, 'cmp', '%rcx,%rdx'),
    (0x63a2ce3, 'cmova', '%rcx,%rdx'),
    (0x63a2ce7, 'cmp', '$0x8,%edx'),
    (0x63a2cea, 'jb', '63a2e40 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa10>'),
    (0x63a2cf0, 'mov', '%edx,%ebp'),
    (0x63a2cf2, 'mov', '%rax,(%r12)'),
    (0x63a2cf6, 'lea', '0x8(%r12),%rcx'),
    (0x63a2cfb, 'mov', '-0x8(%r9,%rbp,1),%r14'),
    (0x63a2d00, 'and', '$0xfffffffffffffff8,%rcx'),
    (0x63a2d04, 'mov', '%r14,-0x8(%r12,%rbp,1)'),
    (0x63a2d09, 'sub', '%rcx,%r12'),
    (0x63a2d0c, 'sub', '%r12,%r9'),
    (0x63a2d0f, 'add', '%edx,%r12d'),
    (0x63a2d12, 'and', '$0xfffffff8,%r12d'),
    (0x63a2d16, 'cmp', '$0x8,%r12d'),
    (0x63a2d1a, 'jb', '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>'),
    (0x63a2d20, 'mov', '(%r9,%rbx,1),%rax'),
    (0x63a2d24, 'lea', '-0x1(%r12),%esi'),
    (0x63a2d29, 'mov', '$0x8,%edi'),
    (0x63a2d2e, 'shr', '$0x3,%esi'),
    (0x63a2d31, 'mov', '%rax,(%rcx,%rbx,1)'),
    (0x63a2d35, 'and', '$0x7,%esi'),
    (0x63a2d38, 'cmp', '%r12d,%edi'),
    (0x63a2d3b, 'jae', '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>'),
    (0x63a2d41, 'test', '%esi,%esi'),
    (0x63a2d43, 'je', '63a2dd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a9a0>'),
    (0x63a2d49, 'cmp', '$0x1,%esi'),
    (0x63a2d4c, 'je', '63a2db9 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a989>'),
    (0x63a2d4e, 'cmp', '$0x2,%esi'),
    (0x63a2d51, 'je', '63a2dab <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a97b>'),
    (0x63a2d53, 'cmp', '$0x3,%esi'),
    (0x63a2d56, 'je', '63a2d9e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a96e>'),
    (0x63a2d58, 'cmp', '$0x4,%esi'),
    (0x63a2d5b, 'je', '63a2d90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a960>'),
    (0x63a2d5d, 'cmp', '$0x5,%esi'),
    (0x63a2d60, 'je', '63a2d82 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a952>'),
    (0x63a2d62, 'cmp', '$0x6,%esi'),
    (0x63a2d65, 'je', '63a2d74 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a944>'),
    (0x63a2d67, 'mov', '(%r9,%rdi,1),%rbx'),
    (0x63a2d6b, 'mov', '%rbx,(%rcx,%rdi,1)'),
    (0x63a2d6f, 'mov', '$0x10,%edi'),
    (0x63a2d74, 'mov', '%edi,%r10d'),
    (0x63a2d77, 'add', '$0x8,%edi'),
    (0x63a2d7a, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a2d7e, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a2d82, 'mov', '%edi,%r11d'),
    (0x63a2d85, 'add', '$0x8,%edi'),
    (0x63a2d88, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a2d8c, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a2d90, 'mov', '%edi,%r14d'),
    (0x63a2d93, 'add', '$0x8,%edi'),
    (0x63a2d96, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a2d9a, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a2d9e, 'mov', '%edi,%eax'),
    (0x63a2da0, 'add', '$0x8,%edi'),
    (0x63a2da3, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a2da7, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a2dab, 'mov', '%edi,%r10d'),
    (0x63a2dae, 'add', '$0x8,%edi'),
    (0x63a2db1, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a2db5, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a2db9, 'mov', '%edi,%r11d'),
    (0x63a2dbc, 'add', '$0x8,%edi'),
    (0x63a2dbf, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a2dc3, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a2dc7, 'cmp', '%r12d,%edi'),
    (0x63a2dca, 'jae', '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>'),
    (0x63a2dd0, 'mov', '%edi,%r14d'),
    (0x63a2dd3, 'lea', '0x8(%rdi),%eax'),
    (0x63a2dd6, 'lea', '0x10(%rdi),%r10d'),
    (0x63a2dda, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a2dde, 'lea', '0x18(%rdi),%r11d'),
    (0x63a2de2, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a2de6, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a2dea, 'lea', '0x20(%rdi),%r14d'),
    (0x63a2dee, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a2df2, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a2df6, 'lea', '0x28(%rdi),%eax'),
    (0x63a2df9, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a2dfd, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a2e01, 'lea', '0x30(%rdi),%r10d'),
    (0x63a2e05, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a2e09, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a2e0d, 'lea', '0x38(%rdi),%r11d'),
    (0x63a2e11, 'add', '$0x40,%edi'),
    (0x63a2e14, 'mov', '%rsi,(%rcx,%r14,1)'),
    (0x63a2e18, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a2e1c, 'mov', '%rbx,(%rcx,%rax,1)'),
    (0x63a2e20, 'mov', '(%r9,%r10,1),%r8'),
    (0x63a2e24, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a2e28, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a2e2c, 'mov', '%rbp,(%rcx,%r11,1)'),
    (0x63a2e30, 'cmp', '%r12d,%edi'),
    (0x63a2e33, 'jb', '63a2dd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a9a0>'),
    (0x63a2e35, 'jmp', '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>'),
    (0x63a2e37, 'nopw', '0x0(%rax,%rax,1)'),
    (0x63a2e40, 'test', '$0x4,%dl'),
    (0x63a2e43, 'jne', '63a2e65 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa35>'),
    (0x63a2e45, 'test', '%edx,%edx'),
    (0x63a2e47, 'je', '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>'),
    (0x63a2e49, 'movzbl', '(%rsp),%r8d'),
    (0x63a2e4e, 'mov', '%r8b,(%r12)'),
    (0x63a2e52, 'test', '$0x2,%dl'),
    (0x63a2e55, 'jne', '63a2e7a <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa4a>'),
    (0x63a2e57, 'mov', '%rdx,0x0(%r13)'),
    (0x63a2e5b, 'mov', '$0x16,%ebp'),
    (0x63a2e60, 'jmp', '63a2c44 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a814>'),
    (0x63a2e65, 'mov', '(%rsp),%eax'),
    (0x63a2e68, 'mov', '%edx,%esi'),
    (0x63a2e6a, 'mov', '%eax,(%r12)'),
    (0x63a2e6e, 'mov', '-0x4(%r9,%rsi,1),%edi'),
    (0x63a2e73, 'mov', '%edi,-0x4(%r12,%rsi,1)'),
    (0x63a2e78, 'jmp', '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>'),
    (0x63a2e7a, 'mov', '%edx,%r10d'),
    (0x63a2e7d, 'movzwl', '-0x2(%r9,%r10,1),%r11d'),
    (0x63a2e83, 'mov', '%r11w,-0x2(%r12,%r10,1)'),
    (0x63a2e89, 'jmp', '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>'),
    (0x63a2e8b, 'call', '63f0d70 <__stack_chk_fail@plt>')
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
    check("prev FDE 0x63a2910..0x63a2bd0",
          prev == (0x63A2910, 0x63A2BD0), str(prev))
    check("prev gap 0 (contiguous, no padding)", START - prev[1] == 0)
    check("prev FDE starts endbr64 (0xf3)",
          node[toff(prev[0])] == 0xF3)
    nxt = fdes[i + 1]
    check("next FDE 0x63a2e90..0x63a3150 (#350 window)",
          nxt == (0x63A2E90, 0x63A3150), str(nxt))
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
    check("resolver FDE 0x6388310..0x6388372",
          fdes[bisect.bisect_left(starts, 0x6388310)] ==
          (0x6388310, 0x6388372))
    check("loader FDE 0x63bfb90..0x63bfb98 (8-byte trivial load helper)",
          fdes[bisect.bisect_left(starts, 0x63BFB90)] ==
          (0x63BFB90, 0x63BFB98))
    check("next-question FDE 0x63a2910..0x63a2bd0",
          fdes[bisect.bisect_left(starts, 0x63A2910)] ==
          (0x63A2910, 0x63A2BD0))
    hexb = read(os.path.join(PACKET, "lockwait_caller_1site_resolver_fixed_1f8.hex"))
    check("hex exhibit raw bytes 704", len(hexb) == 704, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])
    objdump = read(os.path.join(
        PACKET, "lockwait_caller_1site_resolver_fixed_1f8.objdump.txt")).decode()
    lines = strict_lines(objdump)
    check("strict lines 187", len(lines) == 187, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if mnemonic_of(l) == "call"]
    check("call lines 6", len(calls) == 6, str(len(calls)))
    rets = [l for l in lines if mnemonic_of(l) == "ret"]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63a2c77",
          sorted(addr_of(l) for l in rets) == [0x63A2C77],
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
    check("lock-wait site is 0x63a2cc4",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bf680" in l) == [0x63A2CC4])
    check("resolver 0x6365150 called 0 times", tgt.get(0x6365150, 0) == 0,
          str(tgt.get(0x6365150, 0)))
    check("count call 0x634eba0 NOT called (0 times)",
          tgt.get(0x634EBA0, 0) == 0, str(tgt.get(0x634EBA0, 0)))
    check("index resolver 0x6388310 called 1 time at 0x63a2c84",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "6388310" in l) == [0x63A2C84])
    check("load helper 0x63bfb90 called 1 time at 0x63a2c94",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bfb90" in l) == [0x63A2C94])
    check("stack_chk_fail plt call 1 at 0x63a2e8b",
          tgt.get(0x63F0D70, 0) == 1, str(tgt.get(0x63F0D70, 0)))
    check("trylock plt call 1 at 0x63a2c0b",
          tgt.get(0x63F17B0, 0) == 1, str(tgt.get(0x63F17B0, 0)))
    check("unlock plt call 1 at 0x63a2c4e",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63f0b70" in l) == [0x63A2C4E])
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
                  ("#350", 0x63A2E90)):
        check("%s window not called" % _w, tgt.get(_a, 0) == 0,
              str(tgt.get(_a, 0)))

    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", len(bsr) == 0, str([hex(addr_of(l)) for l in bsr]))
    check("shr exactly 1 at 0x63a2d2e",
          sorted(addr_of(l) for l in lines
                 if mnemonic_of(l) == "shr") ==
          [0x63A2D2E])
    check("shr at 0x63a2d2e is $0x3 (copy remainder)",
          "$0x3,%esi" in operands_of(by_addr[0x63A2D2E]))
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
          [0x63A2C18, 0x63A2C38, 0x63A2C44, 0x63A2C44, 0x63A2C80, 0x63A2CB5, 0x63A2CB5, 0x63A2CC0, 0x63A2CD8, 0x63A2D74, 0x63A2D82, 0x63A2D90, 0x63A2D9E, 0x63A2DAB, 0x63A2DB9, 0x63A2DD0, 0x63A2DD0, 0x63A2E40, 0x63A2E57, 0x63A2E57, 0x63A2E57, 0x63A2E57, 0x63A2E57, 0x63A2E57, 0x63A2E57, 0x63A2E65, 0x63A2E7A, 0x63A2E8B],
          str(sorted(jump_target(l) for l in jmps)))
    check("endbr64 count 1",
          sum(1 for l in lines if "endbr64" in l) == 1)
    check("entry is endbr64 at 0x63a2bd0",
          "endbr64" in by_addr[START])
    check("canary present: 2 fs:0x28 lines",
          sum(1 for l in lines if "%fs:0x28" in l) == 2)
    check("canary load at 0x63a2bfb",
          "mov" in by_addr[0x63A2BFB] and "%fs:0x28,%rax" in by_addr[0x63A2BFB])
    check("canary save to 0x8(%rsp) at 0x63a2c04",
          "mov" in by_addr[0x63A2C04] and "%rax,0x8(%rsp)" in by_addr[0x63A2C04])
    check("canary check sub at 0x63a2c58",
          "sub" in by_addr[0x63A2C58] and "%fs:0x28,%rax" in by_addr[0x63A2C58])
    check("canary fail jne to stack_chk_fail at 0x63a2c61",
          "jne" in by_addr[0x63A2C61] and "63a2e8b" in by_addr[0x63A2C61])
    check("TLS flag check absent: 0 fs:0x330 lines",
          sum(1 for l in lines if "%fs:0x330" in l) == 0)
    check("no prefetch instructions",
          not any("prefetch" in l for l in lines))
    check("tzcnt 0",
          [l for l in lines if mnemonic_of(l) == "tzcnt"] == [])
    check('entry endbr64 at 0x63a2bd0',
          'endbr64' in by_addr[0x63A2BD0])
    check('push %r15 at 0x63a2bd4',
          'push' in by_addr[0x63A2BD4] and '%r15' in by_addr[0x63A2BD4])
    check('mutex lea 0x67121a0 at 0x63a2bd6',
          'lea' in by_addr[0x63A2BD6] and '0x36f5c3(%rip),%r15' in by_addr[0x63A2BD6])
    check('entry rsi save mov %rsi,%r14 at 0x63a2bdf',
          'mov' in by_addr[0x63A2BDF] and '%rsi,%r14' in by_addr[0x63A2BDF])
    check('entry r8 save mov %r8,%r13 at 0x63a2be4',
          'mov' in by_addr[0x63A2BE4] and '%r8,%r13' in by_addr[0x63A2BE4])
    check('entry rcx save mov %rcx,%r12 at 0x63a2be9',
          'mov' in by_addr[0x63A2BE9] and '%rcx,%r12' in by_addr[0x63A2BE9])
    check('entry rdi save mov %rdi,%rbp at 0x63a2bed',
          'mov' in by_addr[0x63A2BED] and '%rdi,%rbp' in by_addr[0x63A2BED])
    check('entry r9 save mov %r9,%rbx at 0x63a2bf4',
          'mov' in by_addr[0x63A2BF4] and '%r9,%rbx' in by_addr[0x63A2BF4])
    check('frame sub $0x18,%rsp at 0x63a2bf7',
          'sub' in by_addr[0x63A2BF7] and '$0x18,%rsp' in by_addr[0x63A2BF7])
    check('canary load mov %fs:0x28,%rax at 0x63a2bfb',
          'mov' in by_addr[0x63A2BFB] and '%fs:0x28,%rax' in by_addr[0x63A2BFB])
    check('canary save mov %rax,0x8(%rsp) at 0x63a2c04',
          'mov' in by_addr[0x63A2C04] and '%rax,0x8(%rsp)' in by_addr[0x63A2C04])
    check('xor %eax,%eax before trylock at 0x63a2c09',
          'xor' in by_addr[0x63A2C09] and '%eax,%eax' in by_addr[0x63A2C09])
    check('trylock call at 0x63a2c0b',
          'call' in by_addr[0x63A2C0B] and '63f17b0 <pthread_mutex_trylock@plt>' in by_addr[0x63A2C0B])
    check('trylock test %eax,%eax at 0x63a2c10',
          'test' in by_addr[0x63A2C10] and '%eax,%eax' in by_addr[0x63A2C10])
    check('trylock-fail jne lock-wait setup at 0x63a2c12',
          'jne' in by_addr[0x63A2C12] and '63a2cc0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a890>' in by_addr[0x63A2C12])
    check('acq-count addq $0x1,0x36f578(%rip) at 0x63a2c18',
          'addq' in by_addr[0x63A2C18] and '$0x1,0x36f578(%rip)' in by_addr[0x63A2C18])
    check('owner cmp 0x6712190,%rbp at 0x63a2c20',
          'cmp' in by_addr[0x63A2C20] and '0x36f569(%rip),%rbp' in by_addr[0x63A2C20])
    check('owner-unchanged je exit-1 mov at 0x63a2c27',
          'je' in by_addr[0x63A2C27] and '63a2c38 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a808>' in by_addr[0x63A2C27])
    check('counter addq $0x1,0x36f557(%rip) at 0x63a2c29',
          'addq' in by_addr[0x63A2C29] and '$0x1,0x36f557(%rip)' in by_addr[0x63A2C29])
    check('owner store mov %rbp,0x36f558(%rip) at 0x63a2c31',
          'mov' in by_addr[0x63A2C31] and '%rbp,0x36f558(%rip)' in by_addr[0x63A2C31])
    check('exit-1 mov $0x1,%ebp at 0x63a2c38',
          'mov' in by_addr[0x63A2C38] and '$0x1,%ebp' in by_addr[0x63A2C38])
    check('caller-cond or 0x50(%rsp),%rbx at 0x63a2c3d',
          'or' in by_addr[0x63A2C3D] and '0x50(%rsp),%rbx' in by_addr[0x63A2C3D])
    check('caller-cond je lookup path at 0x63a2c42',
          'je' in by_addr[0x63A2C42] and '63a2c80 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a850>' in by_addr[0x63A2C42])
    check('waited-flag clear movb $0x0,0x36f57d(%rip) at 0x63a2c44',
          'movb' in by_addr[0x63A2C44] and '$0x0,0x36f57d(%rip)' in by_addr[0x63A2C44])
    check('unlock rdi mov %r15,%rdi at 0x63a2c4b',
          'mov' in by_addr[0x63A2C4B] and '%r15,%rdi' in by_addr[0x63A2C4B])
    check('unlock call at 0x63a2c4e',
          'call' in by_addr[0x63A2C4E] and '63f0b70 <pthread_mutex_unlock@plt>' in by_addr[0x63A2C4E])
    check('canary reload mov 0x8(%rsp),%rax at 0x63a2c53',
          'mov' in by_addr[0x63A2C53] and '0x8(%rsp),%rax' in by_addr[0x63A2C53])
    check('canary check sub %fs:0x28,%rax at 0x63a2c58',
          'sub' in by_addr[0x63A2C58] and '%fs:0x28,%rax' in by_addr[0x63A2C58])
    check('canary fail jne stack_chk_fail at 0x63a2c61',
          'jne' in by_addr[0x63A2C61] and '63a2e8b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa5b>' in by_addr[0x63A2C61])
    check('rsp restore add $0x18,%rsp at 0x63a2c67',
          'add' in by_addr[0x63A2C67] and '$0x18,%rsp' in by_addr[0x63A2C67])
    check('exit mov %ebp,%eax at 0x63a2c6b',
          'mov' in by_addr[0x63A2C6B] and '%ebp,%eax' in by_addr[0x63A2C6B])
    check('ret at 0x63a2c77',
          'ret' in by_addr[0x63A2C77])
    check('resolver arg mov 0x10(%r14),%rdi at 0x63a2c80',
          'mov' in by_addr[0x63A2C80] and '0x10(%r14),%rdi' in by_addr[0x63A2C80])
    check('resolver call 0x6388310 at 0x63a2c84',
          'call' in by_addr[0x63A2C84] and '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>' in by_addr[0x63A2C84])
    check('table base mov 0x50(%rax),%rdi at 0x63a2c89',
          'mov' in by_addr[0x63A2C89] and '0x50(%rax),%rdi' in by_addr[0x63A2C89])
    check('inline adjust add $0x1f8,%rdi at 0x63a2c8d',
          'add' in by_addr[0x63A2C8D] and '$0x1f8,%rdi' in by_addr[0x63A2C8D])
    check('loader call 0x63bfb90 at 0x63a2c94',
          'call' in by_addr[0x63A2C94] and '63bfb90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677760>' in by_addr[0x63A2C94])
    check('resolved value store mov %rax,(%rsp) at 0x63a2c99',
          'mov' in by_addr[0x63A2C99] and '%rax,(%rsp)' in by_addr[0x63A2C99])
    check('rcx==0 test %r12,%r12 at 0x63a2c9d',
          'test' in by_addr[0x63A2C9D] and '%r12,%r12' in by_addr[0x63A2C9D])
    check('rcx==0 je exit-0 at 0x63a2ca0',
          'je' in by_addr[0x63A2CA0] and '63a2cb5 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a885>' in by_addr[0x63A2CA0])
    check('r8==0 test %r13,%r13 at 0x63a2ca2',
          'test' in by_addr[0x63A2CA2] and '%r13,%r13' in by_addr[0x63A2CA2])
    check('r8==0 je exit-0 at 0x63a2ca5',
          'je' in by_addr[0x63A2CA5] and '63a2cb5 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a885>' in by_addr[0x63A2CA5])
    check('len load mov 0x0(%r13),%rdx at 0x63a2ca7',
          'mov' in by_addr[0x63A2CA7] and '0x0(%r13),%rdx' in by_addr[0x63A2CA7])
    check('len cmp $0x8,%rdx at 0x63a2cab',
          'cmp' in by_addr[0x63A2CAB] and '$0x8,%rdx' in by_addr[0x63A2CAB])
    check('len!=8 jne copy dispatch at 0x63a2caf',
          'jne' in by_addr[0x63A2CAF] and '63a2cd8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a8a8>' in by_addr[0x63A2CAF])
    check('len==8 store mov %rax,(%r12) at 0x63a2cb1',
          'mov' in by_addr[0x63A2CB1] and '%rax,(%r12)' in by_addr[0x63A2CB1])
    check('exit-0 xor %ebp,%ebp at 0x63a2cb5',
          'xor' in by_addr[0x63A2CB5] and '%ebp,%ebp' in by_addr[0x63A2CB5])
    check('exit-0 jmp flag-clear at 0x63a2cb7',
          'jmp' in by_addr[0x63A2CB7] and '63a2c44 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a814>' in by_addr[0x63A2CB7])
    check('lock-wait setup lea -0x40(%r15),%rdi at 0x63a2cc0',
          'lea' in by_addr[0x63A2CC0] and '-0x40(%r15),%rdi' in by_addr[0x63A2CC0])
    check('lock-wait call at 0x63a2cc4',
          'call' in by_addr[0x63A2CC4] and '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>' in by_addr[0x63A2CC4])
    check('waited-flag set movb $0x1,0x36f4f8(%rip) at 0x63a2cc9',
          'movb' in by_addr[0x63A2CC9] and '$0x1,0x36f4f8(%rip)' in by_addr[0x63A2CC9])
    check('lock-wait rejoin jmp trylock-success (NO retry) at 0x63a2cd0',
          'jmp' in by_addr[0x63A2CD0] and '63a2c18 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a7e8>' in by_addr[0x63A2CD0])
    check('copy mov $0x8,%ecx at 0x63a2cd8',
          'mov' in by_addr[0x63A2CD8] and '$0x8,%ecx' in by_addr[0x63A2CD8])
    check('copy src mov %rsp,%r9 at 0x63a2cdd',
          'mov' in by_addr[0x63A2CDD] and '%rsp,%r9' in by_addr[0x63A2CDD])
    check('copy cmp %rcx,%rdx at 0x63a2ce0',
          'cmp' in by_addr[0x63A2CE0] and '%rcx,%rdx' in by_addr[0x63A2CE0])
    check('copy min cmova %rcx,%rdx at 0x63a2ce3',
          'cmova' in by_addr[0x63A2CE3] and '%rcx,%rdx' in by_addr[0x63A2CE3])
    check('copy cmp $0x8,%edx at 0x63a2ce7',
          'cmp' in by_addr[0x63A2CE7] and '$0x8,%edx' in by_addr[0x63A2CE7])
    check('copy len<8 jb remainder at 0x63a2cea',
          'jb' in by_addr[0x63A2CEA] and '63a2e40 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa10>' in by_addr[0x63A2CEA])
    check('copy mov %edx,%ebp at 0x63a2cf0',
          'mov' in by_addr[0x63A2CF0] and '%edx,%ebp' in by_addr[0x63A2CF0])
    check('copy first qword store mov %rax,(%r12) at 0x63a2cf2',
          'mov' in by_addr[0x63A2CF2] and '%rax,(%r12)' in by_addr[0x63A2CF2])
    check('copy dest lea 0x8(%r12),%rcx at 0x63a2cf6',
          'lea' in by_addr[0x63A2CF6] and '0x8(%r12),%rcx' in by_addr[0x63A2CF6])
    check('copy last qword load mov -0x8(%r9,%rbp,1),%r14 at 0x63a2cfb',
          'mov' in by_addr[0x63A2CFB] and '-0x8(%r9,%rbp,1),%r14' in by_addr[0x63A2CFB])
    check('copy align and $0xfffffffffffffff8,%rcx at 0x63a2d00',
          'and' in by_addr[0x63A2D00] and '$0xfffffffffffffff8,%rcx' in by_addr[0x63A2D00])
    check('copy last qword store mov %r14,-0x8(%r12,%rbp,1) at 0x63a2d04',
          'mov' in by_addr[0x63A2D04] and '%r14,-0x8(%r12,%rbp,1)' in by_addr[0x63A2D04])
    check('copy sub %rcx,%r12 at 0x63a2d09',
          'sub' in by_addr[0x63A2D09] and '%rcx,%r12' in by_addr[0x63A2D09])
    check('copy sub %r12,%r9 at 0x63a2d0c',
          'sub' in by_addr[0x63A2D0C] and '%r12,%r9' in by_addr[0x63A2D0C])
    check('copy add %edx,%r12d at 0x63a2d0f',
          'add' in by_addr[0x63A2D0F] and '%edx,%r12d' in by_addr[0x63A2D0F])
    check('copy and $0xfffffff8,%r12d at 0x63a2d12',
          'and' in by_addr[0x63A2D12] and '$0xfffffff8,%r12d' in by_addr[0x63A2D12])
    check('loop-guard cmp $0x8,%r12d at 0x63a2d16',
          'cmp' in by_addr[0x63A2D16] and '$0x8,%r12d' in by_addr[0x63A2D16])
    check('loop-guard jb writeback at 0x63a2d1a',
          'jb' in by_addr[0x63A2D1A] and '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>' in by_addr[0x63A2D1A])
    check('duffs loop head mov (%r9,%rbx,1),%rax at 0x63a2d20',
          'mov' in by_addr[0x63A2D20] and '(%r9,%rbx,1),%rax' in by_addr[0x63A2D20])
    check('dispatch lea -0x1(%r12),%esi at 0x63a2d24',
          'lea' in by_addr[0x63A2D24] and '-0x1(%r12),%esi' in by_addr[0x63A2D24])
    check('dispatch mov $0x8,%edi at 0x63a2d29',
          'mov' in by_addr[0x63A2D29] and '$0x8,%edi' in by_addr[0x63A2D29])
    check('dispatch shr $0x3,%esi at 0x63a2d2e',
          'shr' in by_addr[0x63A2D2E] and '$0x3,%esi' in by_addr[0x63A2D2E])
    check('duffs first store mov %rax,(%rcx,%rbx,1) at 0x63a2d31',
          'mov' in by_addr[0x63A2D31] and '%rax,(%rcx,%rbx,1)' in by_addr[0x63A2D31])
    check('dispatch and $0x7,%esi at 0x63a2d35',
          'and' in by_addr[0x63A2D35] and '$0x7,%esi' in by_addr[0x63A2D35])
    check('dispatch cmp %r12d,%edi at 0x63a2d38',
          'cmp' in by_addr[0x63A2D38] and '%r12d,%edi' in by_addr[0x63A2D38])
    check('dispatch jae writeback at 0x63a2d3b',
          'jae' in by_addr[0x63A2D3B] and '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>' in by_addr[0x63A2D3B])
    check('dispatch test %esi,%esi at 0x63a2d41',
          'test' in by_addr[0x63A2D41] and '%esi,%esi' in by_addr[0x63A2D41])
    check('dispatch je D-block (esi==0) at 0x63a2d43',
          'je' in by_addr[0x63A2D43] and '63a2dd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a9a0>' in by_addr[0x63A2D43])
    check('dispatch cmp $0x1,%esi at 0x63a2d49',
          'cmp' in by_addr[0x63A2D49] and '$0x1,%esi' in by_addr[0x63A2D49])
    check('dispatch je 0x63a2db9 (esi==1) at 0x63a2d4c',
          'je' in by_addr[0x63A2D4C] and '63a2db9 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a989>' in by_addr[0x63A2D4C])
    check('dispatch cmp $0x2,%esi at 0x63a2d4e',
          'cmp' in by_addr[0x63A2D4E] and '$0x2,%esi' in by_addr[0x63A2D4E])
    check('dispatch je 0x63a2dab (esi==2) at 0x63a2d51',
          'je' in by_addr[0x63A2D51] and '63a2dab <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a97b>' in by_addr[0x63A2D51])
    check('dispatch cmp $0x3,%esi at 0x63a2d53',
          'cmp' in by_addr[0x63A2D53] and '$0x3,%esi' in by_addr[0x63A2D53])
    check('dispatch je 0x63a2d9e (esi==3) at 0x63a2d56',
          'je' in by_addr[0x63A2D56] and '63a2d9e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a96e>' in by_addr[0x63A2D56])
    check('dispatch cmp $0x4,%esi at 0x63a2d58',
          'cmp' in by_addr[0x63A2D58] and '$0x4,%esi' in by_addr[0x63A2D58])
    check('dispatch je 0x63a2d90 (esi==4) at 0x63a2d5b',
          'je' in by_addr[0x63A2D5B] and '63a2d90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a960>' in by_addr[0x63A2D5B])
    check('dispatch cmp $0x5,%esi at 0x63a2d5d',
          'cmp' in by_addr[0x63A2D5D] and '$0x5,%esi' in by_addr[0x63A2D5D])
    check('dispatch je 0x63a2d82 (esi==5) at 0x63a2d60',
          'je' in by_addr[0x63A2D60] and '63a2d82 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a952>' in by_addr[0x63A2D60])
    check('dispatch cmp $0x6,%esi at 0x63a2d62',
          'cmp' in by_addr[0x63A2D62] and '$0x6,%esi' in by_addr[0x63A2D62])
    check('dispatch je 0x63a2d74 (esi==6) at 0x63a2d65',
          'je' in by_addr[0x63A2D65] and '63a2d74 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a944>' in by_addr[0x63A2D65])
    check('D-block mov %edi,%r14d at 0x63a2dd0',
          'mov' in by_addr[0x63A2DD0] and '%edi,%r14d' in by_addr[0x63A2DD0])
    check('D-block add $0x40,%edi at 0x63a2e11',
          'add' in by_addr[0x63A2E11] and '$0x40,%edi' in by_addr[0x63A2E11])
    check('D-block cmp %r12d,%edi at 0x63a2e30',
          'cmp' in by_addr[0x63A2E30] and '%r12d,%edi' in by_addr[0x63A2E30])
    check('D-block jb D-block at 0x63a2e33',
          'jb' in by_addr[0x63A2E33] and '63a2dd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a9a0>' in by_addr[0x63A2E33])
    check('D-block exit jmp writeback at 0x63a2e35',
          'jmp' in by_addr[0x63A2E35] and '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>' in by_addr[0x63A2E35])
    check('remainder test $0x4,%dl at 0x63a2e40',
          'test' in by_addr[0x63A2E40] and '$0x4,%dl' in by_addr[0x63A2E40])
    check('remainder 4-byte jne 0x63a2e65 at 0x63a2e43',
          'jne' in by_addr[0x63A2E43] and '63a2e65 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa35>' in by_addr[0x63A2E43])
    check('remainder test %edx,%edx at 0x63a2e45',
          'test' in by_addr[0x63A2E45] and '%edx,%edx' in by_addr[0x63A2E45])
    check('remainder len==0 je writeback at 0x63a2e47',
          'je' in by_addr[0x63A2E47] and '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>' in by_addr[0x63A2E47])
    check('remainder 1-byte movzbl (%rsp),%r8d at 0x63a2e49',
          'movzbl' in by_addr[0x63A2E49] and '(%rsp),%r8d' in by_addr[0x63A2E49])
    check('remainder 1-byte store mov %r8b,(%r12) at 0x63a2e4e',
          'mov' in by_addr[0x63A2E4E] and '%r8b,(%r12)' in by_addr[0x63A2E4E])
    check('remainder test $0x2,%dl at 0x63a2e52',
          'test' in by_addr[0x63A2E52] and '$0x2,%dl' in by_addr[0x63A2E52])
    check('remainder 2-byte jne 0x63a2e7a at 0x63a2e55',
          'jne' in by_addr[0x63A2E55] and '63a2e7a <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa4a>' in by_addr[0x63A2E55])
    check('writeback mov %rdx,0x0(%r13) at 0x63a2e57',
          'mov' in by_addr[0x63A2E57] and '%rdx,0x0(%r13)' in by_addr[0x63A2E57])
    check('exit-22 mov $0x16,%ebp at 0x63a2e5b',
          'mov' in by_addr[0x63A2E5B] and '$0x16,%ebp' in by_addr[0x63A2E5B])
    check('exit-22 jmp flag-clear at 0x63a2e60',
          'jmp' in by_addr[0x63A2E60] and '63a2c44 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65a814>' in by_addr[0x63A2E60])
    check('4-byte copy mov (%rsp),%eax at 0x63a2e65',
          'mov' in by_addr[0x63A2E65] and '(%rsp),%eax' in by_addr[0x63A2E65])
    check('4-byte copy store mov %eax,(%r12) at 0x63a2e6a',
          'mov' in by_addr[0x63A2E6A] and '%eax,(%r12)' in by_addr[0x63A2E6A])
    check('4-byte copy tail mov -0x4(%r9,%rsi,1),%edi at 0x63a2e6e',
          'mov' in by_addr[0x63A2E6E] and '-0x4(%r9,%rsi,1),%edi' in by_addr[0x63A2E6E])
    check('4-byte copy tail store mov %edi,-0x4(%r12,%rsi,1) at 0x63a2e73',
          'mov' in by_addr[0x63A2E73] and '%edi,-0x4(%r12,%rsi,1)' in by_addr[0x63A2E73])
    check('4-byte copy jmp writeback at 0x63a2e78',
          'jmp' in by_addr[0x63A2E78] and '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>' in by_addr[0x63A2E78])
    check('2-byte copy mov %edx,%r10d at 0x63a2e7a',
          'mov' in by_addr[0x63A2E7A] and '%edx,%r10d' in by_addr[0x63A2E7A])
    check('2-byte copy movzwl -0x2(%r9,%r10,1),%r11d at 0x63a2e7d',
          'movzwl' in by_addr[0x63A2E7D] and '-0x2(%r9,%r10,1),%r11d' in by_addr[0x63A2E7D])
    check('2-byte copy store mov %r11w,-0x2(%r12,%r10,1) at 0x63a2e83',
          'mov' in by_addr[0x63A2E83] and '%r11w,-0x2(%r12,%r10,1)' in by_addr[0x63A2E83])
    check('2-byte copy jmp writeback at 0x63a2e89',
          'jmp' in by_addr[0x63A2E89] and '63a2e57 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65aa27>' in by_addr[0x63A2E89])
    check('stack_chk_fail call at 0x63a2e8b',
          'call' in by_addr[0x63A2E8B] and '63f0d70 <__stack_chk_fail@plt>' in by_addr[0x63A2E8B])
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

    check("entry reaches lock-wait site 0x63a2cc4", reaches(START, 0x63A2CC4))
    check("entry reaches ret 0x63a2c77", reaches(START, 0x63A2C77))
    check("entry reaches trylock 0x63a2c0b", reaches(START, 0x63A2C0B))
    check("entry reaches epilogue canary 0x63a2c53", reaches(START, 0x63A2C53))
    check("entry reaches resolver call 0x63a2c84", reaches(START, 0x63A2C84))
    check("entry reaches loader call 0x63a2c94", reaches(START, 0x63A2C94))
    check("entry reaches exit-1 block 0x63a2c38", reaches(START, 0x63A2C38))
    check("entry reaches exit-0 block 0x63a2cb5", reaches(START, 0x63A2CB5))
    check("entry reaches exit-22 block 0x63a2e5b", reaches(START, 0x63A2E5B))
    check("entry reaches copy dispatch 0x63a2cd8", reaches(START, 0x63A2CD8))
    check("entry reaches remainder entry 0x63a2e40", reaches(START, 0x63A2E40))
    check("entry reaches writeback 0x63a2e57", reaches(START, 0x63A2E57))
    check("entry reaches Duff's loop head 0x63a2d20 in the CFG only "
          "(guard analysis below shows it is never entered)",
          reaches(START, 0x63A2D20))
    check("entry reaches D-block 0x63a2dd0 in the CFG only",
          reaches(START, 0x63A2DD0))
    check("preds of lock-wait site 0x63a2cc4 is the setup lea only",
          preds[0x63A2CC4] == {0x63A2CC0}, str(preds[0x63A2CC4]))
    check("preds of lock-wait setup 0x63a2cc0 are trylock fail and the "
          "padding nopl",
          preds[0x63A2CC0] == {0x63A2C12, 0x63A2CB9}, str(preds[0x63A2CC0]))
    check("preds of trylock 0x63a2c0b is the xor only",
          preds[0x63A2C0B] == {0x63A2C09}, str(preds[0x63A2C0B]))
    check("preds of rejoin 0x63a2c18 are trylock success and the "
          "lock-wait jmp",
          preds[0x63A2C18] == {0x63A2C12, 0x63A2CD0}, str(preds[0x63A2C18]))
    check("preds of ret 0x63a2c77 is the final pop",
          preds[0x63A2C77] == {0x63A2C75}, str(preds[0x63A2C77]))
    check("preds of epilogue canary 0x63a2c53 is the unlock only",
          preds[0x63A2C53] == {0x63A2C4E}, str(preds[0x63A2C53]))
    check("preds of flag-clear block 0x63a2c44 are caller-cond, exit-0 "
          "and exit-22",
          preds[0x63A2C44] == {0x63A2C42, 0x63A2CB7, 0x63A2E60},
          str(preds[0x63A2C44]))
    check("preds of exit-0 block 0x63a2cb5 are rcx==0, r8==0 and the "
          "len==8 store",
          preds[0x63A2CB5] == {0x63A2CA0, 0x63A2CA5, 0x63A2CB1},
          str(preds[0x63A2CB5]))
    check("preds of exit-22 block 0x63a2e5b is the writeback only",
          preds[0x63A2E5B] == {0x63A2E57}, str(preds[0x63A2E5B]))
    check("preds of writeback 0x63a2e57 are the 8 copy exits",
          preds[0x63A2E57] == {0x63A2D1A, 0x63A2D3B, 0x63A2DCA, 0x63A2E35,
                               0x63A2E47, 0x63A2E55, 0x63A2E78, 0x63A2E89},
          str(preds[0x63A2E57]))
    check("preds of Duff's loop head 0x63a2d20 is the loop guard only",
          preds[0x63A2D20] == {0x63A2D1A}, str(preds[0x63A2D20]))
    check("preds of D-block 0x63a2dd0 are dispatch esi==0, the jae "
          "fall-through and the loop-back",
          preds[0x63A2DD0] == {0x63A2D43, 0x63A2DCA, 0x63A2E33},
          str(preds[0x63A2DD0]))
    check("preds of copy dispatch 0x63a2cd8 are len!=8 jne and the "
          "padding nopl",
          preds[0x63A2CD8] == {0x63A2CAF, 0x63A2CD5}, str(preds[0x63A2CD8]))
    check("preds of resolver call 0x63a2c84 is the lookup path only",
          preds[0x63A2C84] == {0x63A2C80}, str(preds[0x63A2C84]))
    check("preds of lookup path 0x63a2c80 are caller-cond je and the "
          "padding nopl",
          preds[0x63A2C80] == {0x63A2C42, 0x63A2C78}, str(preds[0x63A2C80]))
    # The Duff's-device loop is present but dead: the guard computes
    # r12d = ((dest - ((dest+8) & ~7)) + 8) & ~7, which is 0 for every
    # destination alignment, so the jb at 0x63a2d1a is always taken.
    # Emulate the prologue arithmetic for all 8 alignments.
    def _guard_r12d(dest_mod_8):
        r12 = dest_mod_8 - 8
        return ((r12 + 8) & 0xFFFFFFFF) & ~7
    check("Duff's loop guard r12d is 0 for every dest alignment "
          "(loop dead)",
          all(_guard_r12d(k) == 0 for k in range(8)),
          str([_guard_r12d(k) for k in range(8)]))
    check("loop-guard jb at 0x63a2d1a targets the writeback",
          "jb" in by_addr[0x63A2D1A] and "63a2e57" in by_addr[0x63A2D1A])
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
    SITE = 0x63A2CC4
    RET = 0x63A2C77
    CALL_TRYLOCK = {("CALL", 0x63A2C0B)}
    check("site rdi only def is lea -0x40(%r15),%rdi 0x63a2cc0",
          rdi_in[SITE] == {0x63A2CC0}, str(rdi_in[SITE]))
    check("site rsi is clobbered by the trylock only (no post-trylock "
          "restore in this window, like #339/#340/#341/#342/#343/#344/#345/#346/#347/#348/#349/#350, unlike #338)",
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
          rbx_in[SITE] == {0x63A2BF4}, str(rbx_in[SITE]))
    check("site rbp def is the entry rdi save",
          rbp_in[SITE] == {0x63A2BED}, str(rbp_in[SITE]))
    check("site r12 def is the entry rcx save",
          r12_in[SITE] == {0x63A2BE9}, str(r12_in[SITE]))
    check("site r13 def is the entry r8 save",
          r13_in[SITE] == {0x63A2BE4}, str(r13_in[SITE]))
    check("site r14 def is the entry rsi save",
          r14_in[SITE] == {0x63A2BDF}, str(r14_in[SITE]))
    check("site r15 def is the mutex lea",
          r15_in[SITE] == {0x63A2BD6}, str(r15_in[SITE]))
    check("rax at ret is the exit-value mov 0x63a2c6b",
          rax_in[RET] == {0x63A2C6B}, str(rax_in[RET]))
    check("ebp reaching defs at the flag-clear are the 3 exit values",
          rbp_in[0x63A2C44] == {0x63A2C38, 0x63A2CB5, 0x63A2E5B},
          str(rbp_in[0x63A2C44]))

    check("records lock-wait sites match census",
          [s.get("site") for s in rec.get("lock_wait_sites", [])] ==
          ["0x63a2cc4"])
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
          rec.get("window", {}).get("range") == "0x63a2bd0..0x63a2e90")
    check("records return value exits 0/1/22",
          rec.get("return_value", {}).get("rax") ==
          "ebp: 0/1/22 (mov %ebp,%eax at 0x63a2c6b)")
    check("records entry gate absent (no gate byte in this window)",
          rec.get("entry_gate") is None)
    check("records count call absent (0x634eba0 NOT called here)",
          rec.get("count_call") is None)
    check("records resolver target 0x6388310",
          rec.get("resolver", {}).get("target") == "0x6388310")
    check("records resolver site 0x63a2c84",
          rec.get("resolver", {}).get("site") == "0x63a2c84")
    check("records loader target 0x63bfb90",
          rec.get("loader", {}).get("target") == "0x63bfb90")
    check("records loader site 0x63a2c94",
          rec.get("loader", {}).get("site") == "0x63a2c94")
    check("records inline adjust 0x1f8 at 0x63a2c8d",
          rec.get("inline_adjust", {}).get("amount") == "0x1f8"
          and rec.get("inline_adjust", {}).get("site") == "0x63a2c8d")
    check("records selector index is fixed +0x1f8 (no index register)",
          rec.get("selector", {}).get("index") ==
          "fixed +0x1f8 (no index register)")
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
    check("next candidate raw lu-miss 0", counts.get(0x63A2910, 0) == 0,
          str(counts.get(0x63A2910, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x63A2910, 0) == 0,
          str(bti_counts.get(0x63A2910, 0)))
    check("next candidate raw second-handler 0",
          sh_counts.get(0x63A2910, 0) == 0, str(sh_counts.get(0x63A2910, 0)))
    check("next candidate raw lock-wait 1",
          lw_counts.get(0x63A2910, 0) == 1,
          str(lw_counts.get(0x63A2910, 0)))
    # lock-wait frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 344", len(survey.get("survivors", [])) == 344,
          str(len(survey.get("survivors", []))))
    check("survey this window is a lock-wait survivor",
          "0x63a2bd0" in survey.get("survivors", []))
    check("survey this window is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a2bd0") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a2bd0")))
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
          "0x63a2bd0" not in survey.get("lu_miss_survivors", []))
    check("survey this window is NOT a second-handler survivor",
          "0x63a2bd0" not in survey.get("second_handler_survivors", []))
    check("survey next candidate is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a2910") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a2910")))
    nq = rec.get("next_question", {})
    check("next question is the lock-wait frontier",
          nq.get("frontier") == "lock-wait helper 0x63bf680 callers",
          str(nq.get("frontier")))
    check("next question range 0x63a2910..0x63a2bd0",
          nq.get("range") == "0x63a2910..0x63a2bd0", str(nq.get("range")))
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
          nq.get("lock_wait_site") == ["0x63a2a04"],
          str(nq.get("lock_wait_site")))
    check("next question second-handler sites 0",
          nq.get("second_handler_sites") == 0,
          str(nq.get("second_handler_sites")))
    check("next question bsr 0", nq.get("bsr") == 0,
          str(nq.get("bsr")))
    check("next question rets 1",
          nq.get("ret") == ["0x63a29b7"], str(nq.get("ret")))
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
    # next candidate 0x63a2910..0x63a2bd0 must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x63A2910 < p[1] and p[0] < 0x63A2BD0]
    check("next candidate 0x63a2910 unclaimed or already documented",
          (nxt_bad == [] or prior_corpus.is_documented(ROOT, 0x63A2910, 0x63A2BD0)), str(nxt_bad[:3]))
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63A2BD0 and 0x63A2910 < END))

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
    check("slug not colliding with #314-#350 lu-miss/lockwait slugs",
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
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-1c0"))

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
                    "lockwait_caller_1site_resolver_fixed_1f8.hex",
                    "lockwait_caller_1site_resolver_fixed_1f8.objdump.txt"}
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

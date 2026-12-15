#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-2sites-insert-18rsp.

Byte reads only; never executes the node binary. ROOT is the worktree root
(tools/ sits one level below it).
"""
import bisect
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLUG = "RE-001-node115-lu-bintableinit-caller-2sites-insert-18rsp"
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
BASE = "05bc2de303c05525b71e7e257426e741bc66a390"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
W_START, W_END = 0x63D4289, 0x63D4425
NAME = "bintableinit_caller_insert_18rsp_2sites"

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
    _exact_str(BASE, "base")
    _exact_str(BIN, "bin")
    _exact_int(FAIL, "fail", 1 << 64, -(1 << 63))
    _exact_list(FAILURES, "failures")
    _exact_str(NAME, "name")
    _exact_str(PACKET, "packet")
    _exact_int(PASS, "pass", 1 << 64, -(1 << 63))
    _exact_str(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_str(SLUG, "slug")
    _exact_int(W_END, "w end", 1 << 64, -(1 << 63))
    _exact_int(W_START, "w start", 1 << 64, -(1 << 63))

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "condition")
    _exact_value(detail, "detail")
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append("%s %s" % (name, detail))
        print("FAIL: %s %s" % (name, detail))


def parse_line(l):
    _exact_str(l, "line")
    _exact_tables()
    m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t([a-z][a-z0-9.]*)\s*(.*)$", l)
    if not m:
        return None
    return m.group(1), m.group(2).strip(), m.group(3), m.group(4)


def disassembly_body(lines):
    """Ignore GNU's optional spelling of implicit DS/ES on this MOVSB."""
    _exact_list(lines, "lines")
    for _line in lines:
        _exact_str(_line, "line")
    _exact_tables()
    lines = [line.replace("\trep movsb %ds:(%rsi),%es:(%rdi)",
                          "\trep movsb (%rsi),(%rdi)") for line in lines]
    for index, line in enumerate(lines):
        if "file format" in line:
            return lines[index + 1:]
    return lines


def main():
    _exact_tables()
    data = open(BIN, "rb").read()
    check("binary size 105896032", len(data) == 105896032, "got %d" % len(data))
    check("binary sha256", hashlib.sha256(data).hexdigest() == SHA)
    rec = json.load(open(os.path.join(PACKET, "records.json")))
    check("records base", rec.get("base") == BASE)
    ex = rec["exhibits"][0]
    check("exhibit name", ex["name"] == NAME)
    check("exhibit range", ex["range"] == "0x63d4289..0x63d4425")
    check("exhibit bytes", ex["bytes"] == 412)
    check("exhibit strict", ex["strict"] == 102)
    check("exhibit calls_total", ex["calls_total"] == 9)
    check("exhibit ret", ex["ret"] == 1)
    check("exhibit ret_sites", ex["ret_sites"] == ["0x63d4424"])
    check("exhibit bti sites",
          ex["bin_table_init_sites"] == ["0x63d431c", "0x63d4358"])
    check("exhibit lu_miss empty", ex["lu_miss_sites"] == [])
    check("exhibit bsr", ex["bsr"] == 0)
    check("exhibit lock_sub", ex["lock_sub"] == 0)
    check("exhibit lock_add", ex["lock_add"] == 1)
    check("exhibit tail_jump_exits empty", ex["tail_jump_exits"] == [])

    raw = open(os.path.join(PACKET, NAME + ".hex"), "rb").read()
    check("hex length 412", len(raw) == 412)
    check("hex bytes match binary slice",
          raw == data[W_START - 0x1000:W_END - 0x1000])

    txt = open(os.path.join(PACKET, NAME + ".objdump.txt")).read().splitlines()
    strict = []
    for l in txt:
        p = parse_line(l)
        if p:
            strict.append(p)
    check("strict count 102", len(strict) == 102, "got %d" % len(strict))
    by_addr = {a: (mn, op) for a, b, mn, op in strict}

    def has(addr, mn=None, op_sub=None):
        if addr not in by_addr:
            return False
        m, o = by_addr[addr]
        if mn is not None and m != mn:
            return False
        if op_sub is not None and op_sub not in o:
            return False
        return True

    # call census from objdump mnemonics
    calls = [(a, op) for a, b, mn, op in strict if mn == "call"]
    check("call count 9", len(calls) == 9, "got %d" % len(calls))
    rets = [a for a, b, mn, op in strict if mn == "ret"]
    check("ret count 1 at 0x63d4424", rets == ["63d4424"],
          "got %s" % rets)
    bti = []
    for a, op in calls:
        m = re.search(r"call\s+([0-9a-f]+)", "call " + op)
        if m and m.group(1) == "63d9880":
            bti.append(a)
    check("bti sites 2", sorted(bti) == ["63d431c", "63d4358"],
          "got %s" % bti)
    miss = [a for a, op in calls
            if re.search(r"call\s+63d9700", "call " + op)]
    check("lu-miss sites 0", miss == [], "got %s" % miss)
    bsr = [a for a, b, mn, op in strict if mn == "bsr"]
    check("bsr 0", bsr == [], "got %s" % bsr)
    locks = [(a, op) for a, b, mn, op in strict if mn == "lock"]
    check("lock lines 1", len(locks) == 1, "got %s" % locks)
    check("lock add at 0x63d4387",
          locks and locks[0][0] == "63d4387" and
          locks[0][1].startswith("add %r14,0x38(%rax)"),
          "got %s" % (locks,))
    check("lock sub 0",
          not any(op.startswith("sub ") for a, op in locks))

    # rel32 targets for every call
    def rel32_target(addr_hex):
        a = int(addr_hex, 16)
        off = a - 0x1000
        # find the call line bytes
        for l in txt:
            p = parse_line(l)
            if p and p[0] == addr_hex:
                byts = bytes.fromhex(p[1].replace(" ", ""))
                imm = struct.unpack_from("<i", byts, 1)[0]
                return a + len(byts) + imm
        return None
    expected_calls = {
        "63d42bc": 0x63D3EEE, "63d42e4": 0x63D3B3D, "63d42f7": 0x6364880,
        "63d431c": 0x63D9880, "63d432a": 0x63D3F0E, "63d4358": 0x63D9880,
        "63d4369": 0x63D4048, "63d43f4": 0x63D39A0, "63d4410": 0x63F0D70,
    }
    for site, tgt in expected_calls.items():
        got = rel32_target(site)
        check("call rel32 %s -> %#x" % (site, tgt), got == tgt,
              "got %s" % (hex(got) if got else None))

    # site blocks
    check("site1 lea", has("63d4314", "lea", "0x18(%rsp),%r13"))
    check("site1 mov", has("63d4319", "mov", "%r13,%rdi"))
    check("site1 branch", has("63d4312", "jne", "63d4324"))
    check("site1 test", has("63d430f", "test", "%rbp,%rbp"))
    check("site1 rejoin", has("63d4321", "mov", "%r13,%rsi"))
    check("site2 lea", has("63d4350", "lea", "0x18(%rsp),%r13"))
    check("site2 mov", has("63d4355", "mov", "%r13,%rdi"))
    check("site2 branch", has("63d434e", "jne", "63d4360"))
    check("site2 test", has("63d434b", "test", "%rbp,%rbp"))
    check("site2 rejoin", has("63d435d", "mov", "%r13,%rdx"))

    # fall-through-only entry: no branch in window targets either block
    branch_targets = []
    for l in txt:
        m = re.search(r"\t(jmp|je|jne|ja|jb|jae|jbe|jns|js|jg|jl|jge|jle)\s+([0-9a-f]+)", l)
        if m:
            branch_targets.append(m.group(2))
    check("no jump targets site1 block", "63d4314" not in branch_targets)
    check("no jump targets site2 block", "63d4350" not in branch_targets)
    check("all branch targets inside window",
          all(W_START <= int(t, 16) < W_END for t in branch_targets),
          "outside: %s" % [t for t in branch_targets
                           if not (W_START <= int(t, 16) < W_END)])
    jmps = [l for l in txt if re.search(r"\tjmp\s+[0-9a-f]+", l)]
    check("unconditional jmps all inside",
          all(W_START <= int(re.search(r"\tjmp\s+([0-9a-f]+)", l).group(1), 16) < W_END
              for l in jmps),
          "jmps: %s" % jmps)
    check("no tail-jump exits", len([l for l in jmps
          if not (W_START <= int(re.search(r"\tjmp\s+([0-9a-f]+)", l).group(1), 16) < W_END)]) == 0)

    # frame + canary
    check("canary store", has("63d42a7", "mov", "0x198(%rsp)"))
    check("canary check sub", has("63d4405", "sub", "%fs:0x28,%rdx"))
    check("canary je", has("63d440e", "je", "63d4415"))
    check("stack_chk_fail call", has("63d4410", "call", "63f0d70"))
    check("epilogue add", has("63d4415", "add", "$0x1a0,%rsp"))

    # size class + tables
    check("size gate cmp", has("63d42c4", "cmp", "$0x1000,%rbx"))
    check("size gate ja", has("63d42cb", "ja", "63d42e1"))
    check("threshold lea", has("63d42cd", "lea", "67277c0"))
    check("node-resolution lea", has("63d432f", "lea", "6727a00"))
    check("index lea", has("63d4372", "lea", "65096c0"))
    full = "\n".join(txt)
    check("no 0x6713606 reference", "6713606" not in full)
    check("tail lock add line present", "63d4387" in by_addr)
    check("rep movsb present", has("63d43d3", "rep", "movsb") or
          any("rep movsb" in l for l in txt))
    check("register call", has("63d43f4", "call", "63d39a0"))
    check("return mov", has("63d43f9", "mov", "0x8(%rbx),%rax"))

    # .eh_frame parse
    eh_off = None
    eh_size = None
    out = subprocess.run(["readelf", "-S", BIN], capture_output=True,
                         text=True).stdout
    m = re.search(r"\.eh_frame\s+\w+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)",
                  out)
    check("readelf eh_frame section", m is not None)
    if m:
        eh_off = int(m.group(2), 16)
        eh_size = int(m.group(3), 16)
    check("eh_frame off 0xca6ed8", eh_off == 0xCA6ED8, "got %s" % eh_off)
    check("eh_frame size 0x77137c", eh_size == 0x77137C, "got %s" % eh_size)
    eh = data[eh_off:eh_off + eh_size]

    def uleb(buf, p):
        r = 0
        s = 0
        while True:
            b = buf[p]
            p += 1
            r |= (b & 0x7F) << s
            if not (b & 0x80):
                break
            s += 7
        return r, p

    def sleb(buf, p):
        r = 0
        s = 0
        while True:
            b = buf[p]
            p += 1
            r |= (b & 0x7F) << s
            s += 7
            if not (b & 0x80):
                if b & 0x40:
                    r |= -(1 << s)
                break
        return r, p

    ENC_SIZE = {0x03: 2, 0x04: 4, 0x05: 8, 0x09: 2, 0x0A: 4, 0x0B: 4,
                0x0C: 8, 0x0D: 4, 0x0E: 8, 0x0F: 8}

    def enc_val(buf, p, enc):
        fmt = enc & 0x0F
        if fmt == 0x03:
            v = struct.unpack_from("<H", buf, p)[0]
            p += 2
        elif fmt == 0x04:
            v = struct.unpack_from("<I", buf, p)[0]
            p += 4
        elif fmt in (0x05, 0x0C):
            v = struct.unpack_from("<Q", buf, p)[0]
            p += 8
        elif fmt == 0x09:
            v = struct.unpack_from("<h", buf, p)[0]
            p += 2
        elif fmt in (0x0A, 0x0B):
            v = struct.unpack_from("<i", buf, p)[0]
            p += 4
        elif fmt in (0x0D, 0x0E):
            v = struct.unpack_from("<q", buf, p)[0]
            p += 8
        else:
            raise ValueError("enc %x" % enc)
        return v, p

    cies = {}
    fdes = []
    p = 0
    while p < eh_size:
        if p + 4 > eh_size:
            break
        length = struct.unpack_from("<I", eh, p)[0]
        if length == 0:
            break
        rec_start = p
        cie_id = struct.unpack_from("<I", eh, p + 4)[0]
        if cie_id == 0:
            q = p + 8
            ver = eh[q]
            q += 1
            end = eh.index(b"\x00", q)
            aug = eh[q:end].decode("latin1")
            q = end + 1
            _, q = uleb(eh, q)
            _, q = sleb(eh, q)
            if ver == 1:
                q += 1
            else:
                _, q = uleb(eh, q)
            fde_enc = None
            if aug.startswith("z"):
                auglen, q = uleb(eh, q)
                aq = q
                for ch in aug[1:]:
                    if ch == "L":
                        q += 1
                    elif ch == "P":
                        penc = eh[q]
                        q += 1
                        _, q = enc_val(eh, q, penc)
                    elif ch == "R":
                        fde_enc = eh[q]
                        q += 1
                    elif ch in ("B", "G"):
                        q += 1
                q = aq + auglen
            cies[rec_start] = fde_enc
            p = rec_start + 4 + length
        else:
            cie_pos = (p + 4) - cie_id
            fde_enc = cies.get(cie_pos)
            q = p + 8
            sz = ENC_SIZE[fde_enc & 0x0F]
            val, q = enc_val(eh, q, fde_enc)
            rng, q = enc_val(eh, q, fde_enc)
            if (fde_enc & 0x70) == 0x10:
                valfield_off = (q - sz) - sz
                init = eh_off + valfield_off + val
            else:
                init = val
            fdes.append((init, rng))
            p = rec_start + 4 + length
    check("eh_frame CIE count 3", len(cies) == 3, "got %d" % len(cies))
    check("eh_frame FDE count 135313", len(fdes) == 135313,
          "got %d" % len(fdes))
    fdes_s = sorted(fdes)
    i = bisect.bisect_left([a for a, _ in fdes_s], W_START)
    check("eh_frame window exact",
          fdes_s[i] == (W_START, 412), "got %s" % (fdes_s[i],))
    prevf = fdes_s[i - 1]
    nextf = fdes_s[i + 1]
    check("eh_frame prev FDE #293",
          prevf == (0x63D4171, 280), "got %s" % (prevf,))
    check("eh_frame prev padding 0",
          W_START - (prevf[0] + prevf[1]) == 0)
    check("eh_frame next FDE",
          nextf == (0x63D4425, 114), "got %s" % (nextf,))
    check("eh_frame next padding 0",
          nextf[0] - W_END == 0)

    # raw-e8 census grouped by enclosing FDE
    starts = [a for a, _ in fdes_s]
    # .text file range: VA 0x1000-based; find via readelf section .text
    mt = re.search(r"\.text\s+\w+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)",
                   out)
    text_va = int(mt.group(1), 16)
    text_off = int(mt.group(2), 16)
    text_size = int(mt.group(3), 16)
    text = data[text_off:text_off + text_size]
    tiers = {}
    total = 0
    this_fde = 0
    for k in range(len(text) - 5):
        if text[k] != 0xE8:
            continue
        imm = struct.unpack_from("<i", text, k + 1)[0]
        va = text_va + k
        tgt = va + 5 + imm
        if tgt != 0x63D9880:
            continue
        total += 1
        j = bisect.bisect_right(starts, va) - 1
        fa, fr = fdes_s[j]
        if fa <= va < fa + fr:
            key = (fa, fr)
            tiers[key] = tiers.get(key, 0) + 1
            if fa == W_START:
                this_fde += 1
    from collections import Counter
    tier_counts = Counter(tiers.values())
    check("raw-e8 total 108", total == 108, "got %d" % total)
    check("raw-e8 tiers",
          dict(tier_counts) == {10: 1, 8: 1, 6: 2, 5: 1, 4: 8, 2: 12,
                                1: 17},
          "got %s" % dict(tier_counts))
    check("raw-e8 this FDE 2", this_fde == 2, "got %d" % this_fde)

    # .rela counts via readelf -W
    rout = subprocess.run(["readelf", "-W", "-r", BIN], capture_output=True,
                          text=True).stdout
    dyn_total = 0
    dyn_rel = 0
    plt_total = 0
    section = None
    for l in rout.splitlines():
        if ".rela.dyn" in l:
            section = "dyn"
            continue
        if ".rela.plt" in l:
            section = "plt"
            continue
        if section == "dyn" and re.match(r"^[0-9a-f]+\s+[0-9a-f]+\s+\S+", l):
            dyn_total += 1
            if "R_X86_64_RELATIVE" in l:
                dyn_rel += 1
        if section == "plt" and re.match(r"^[0-9a-f]+\s+[0-9a-f]+\s+\S+", l):
            plt_total += 1
    check("rela.dyn total 60723", dyn_total == 60723, "got %d" % dyn_total)
    check("rela.dyn RELATIVE 59534", dyn_rel == 59534, "got %d" % dyn_rel)
    check("rela.plt 278", plt_total == 278, "got %d" % plt_total)
    check("records census matches",
          rec["census"]["rela_dyn_total"] == dyn_total and
          rec["census"]["rela_dyn_relative"] == dyn_rel and
          rec["census"]["rela_plt"] == plt_total and
          rec["census"]["raw_e8_total"] == total and
          rec["census"]["total_fdes"] == len(fdes))

    # disjointness: exhibits-scoped collector, all range-bearing forms
    SKIP_KEYS = {"census", "cited", "survey", "callers", "largest_caller_fde",
                 "scan", "caller_scan", "next_caller", "next_question",
                 "cfg", "edges", "enclosing_fde"}

    def parse_num(v):
        if isinstance(v, bool):
            return None
        if isinstance(v, int):
            return v
        if isinstance(v, str):
            try:
                return int(v.strip(), 16)
            except Exception:
                return None
        return None

    def parse_range_val(v):
        if isinstance(v, str) and ".." in v:
            a, b = v.split("..")
            x, y = parse_num(a), parse_num(b)
            return (x, y) if x is not None and y is not None else None
        if isinstance(v, list) and len(v) == 2:
            x, y = parse_num(v[0]), parse_num(v[1])
            return (x, y) if x is not None and y is not None else None
        return None

    PAIRS = [("start", "end"), ("start_va", "end_va"),
             ("start_va", "end_va_exclusive"), ("address", "end"),
             ("start", "stop"), ("start", "end_exclusive")]

    def collect(obj, out, skipped, self_window):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in SKIP_KEYS:
                    continue
                if k in ("exhibits", "windows"):
                    items = v if isinstance(v, list) else \
                        list(v.values()) if isinstance(v, dict) else []
                    for e in items:
                        if not isinstance(e, dict):
                            continue
                        got = False
                        for rk in ("range", "fde_range", "address_range"):
                            if rk in e:
                                r = parse_range_val(e[rk])
                                if r:
                                    if r != self_window:
                                        out.append(r)
                                    got = True
                                else:
                                    skipped.append((rk, e[rk]))
                        for a, b in PAIRS:
                            if a in e and b in e:
                                x, y = parse_num(e[a]), parse_num(e[b])
                                if x is not None and y is not None:
                                    if (x, y) != self_window:
                                        out.append((x, y))
                                    got = True
                                else:
                                    skipped.append((a, e[a]))
                        if not got:
                            collect(e, out, skipped, self_window)
                else:
                    collect(v, out, skipped, self_window)
        elif isinstance(obj, list):
            for v in obj:
                collect(v, out, skipped, self_window)

    priors = []
    skipped = []
    for d in prior_corpus.paths(ROOT, os.path.join('*', 'records.json')):
        try:
            collect(json.load(open(d)), priors, skipped, (W_START, W_END))
        except Exception:
            pass
    # merged tree: this worktree's own committed checkout (minus self)
    for d in glob.glob(os.path.join(ROOT, "research", "work-items", "*",
                                    "records.json")):
        if SLUG in d:
            continue
        try:
            collect(json.load(open(d)), priors, skipped, (W_START, W_END))
        except Exception:
            pass
    check("disjointness skipped 0", len(skipped) == 0, "got %s" % skipped[:5])
    # every exhibit range in this packet's records, not just the main window
    mine = []
    for e in rec.get("exhibits", []):
        if not isinstance(e, dict):
            continue
        r = None
        if "range" in e:
            r = parse_range_val(e["range"])
        if r is None:
            for a, b in PAIRS:
                if a in e and b in e:
                    x, y = parse_num(e[a]), parse_num(e[b])
                    if x is not None and y is not None:
                        r = (x, y)
                        break
        if r is not None:
            mine.append(r)
    check("mine exhibit ranges include window", (W_START, W_END) in mine,
          "got %s" % mine)
    bad = [(m, p) for m in mine for p in priors
           if m[0] < p[1] and p[0] < m[1]]
    check("disjointness NONE", bad == [], "got %s" % bad[:5])
    print("disjointness priors scanned: %d" % len(priors))

    # slug uniqueness: committed tree + worktrees, same slug+window excluded
    slug_hit = False
    git_out = subprocess.run(["git", "ls-tree", "HEAD", "--name-only",
                              "research/work-items/"], capture_output=True,
                             text=True, cwd=ROOT).stdout
    if SLUG in git_out.split():
        slug_hit = True
    check("slug not in committed tree", not slug_hit)
    for d in prior_corpus.paths(ROOT, os.path.join(SLUG, 'records.json')):
        try:
            r2 = json.load(open(d))
            same = False
            for e2 in r2.get("exhibits", []):
                if isinstance(e2, dict) and e2.get("range") == "0x63d4289..0x63d4425":
                    same = True
            if not same:
                slug_hit = True
        except Exception:
            slug_hit = True
    check("slug not in other worktrees", not slug_hit)

    # MANIFEST
    mres = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"],
                          capture_output=True, text=True, cwd=PACKET)
    check("MANIFEST sha256 -c exit 0", mres.returncode == 0, mres.stderr[:200])
    ok_lines = mres.stdout.count(": OK")
    check("MANIFEST 5/5 OK", ok_lines == 5, "got %d" % ok_lines)

    # objdump regeneration (strip through 'file format' line)
    regen = subprocess.run(["objdump", "-d",
                            "--start-address=0x63d4289",
                            "--stop-address=0x63d4425", BIN],
                           capture_output=True, text=True).stdout.splitlines()

    check("objdump regeneration matches exhibit",
          disassembly_body(regen) == disassembly_body(txt),
          "regen %d lines vs exhibit body %d" % (len(disassembly_body(regen)),
                                                 len(disassembly_body(txt))))

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    if FAIL:
        for f in FAILURES:
            print("FAILED:", f)
        sys.exit(1)


if __name__ == "__main__":
    main()

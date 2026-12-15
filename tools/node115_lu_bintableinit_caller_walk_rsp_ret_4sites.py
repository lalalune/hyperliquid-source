#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-ret.

Byte reads only; never executes the target binary. All checks are strict:
any FAIL makes the exit code non-zero. Run from the repository root.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research/work-items/RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-ret"
)
BINARY = os.path.join(ROOT, "artifacts/node/115/hl-node")
RECORDS = os.path.join(PACKET, "records.json")

WINDOW_START = 0x636BD90
WINDOW_END = 0x636C49C
BIN_SIZE = 105896032
BIN_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_TABLE_INIT = 0x63D9880
LU_MISS = 0x63D9700
SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-ret"

PASS = 0
FAIL = 0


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
    _exact_str(BINARY, "binary")
    _exact_str(BIN_SHA, "bin sha")
    _exact_int(BIN_SIZE, "bin size", 1 << 64, -(1 << 63))
    _exact_int(BIN_TABLE_INIT, "bin table init", 1 << 64, -(1 << 63))
    if type(CALL_RE).__name__ != "Pattern":
        raise ValueError("call re must be an exact pattern")
    _exact_int(FAIL, "fail", 1 << 64, -(1 << 63))
    _exact_int(LU_MISS, "lu miss", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_int(PASS, "pass", 1 << 64, -(1 << 63))
    _exact_str(RECORDS, "records")
    _exact_str(ROOT, "root")
    _exact_str(SLUG, "slug")
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")
    _exact_int(WINDOW_END, "window end", 1 << 64, -(1 << 63))
    _exact_int(WINDOW_START, "window start", 1 << 64, -(1 << 63))

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "ok")
    _exact_value(detail, "detail")
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS %s" % name)
    else:
        FAIL += 1
        print("FAIL %s %s" % (name, detail))


def text_off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def objdump_lines():
    _exact_tables()
    with open(os.path.join(PACKET, "bintableinit_caller_walk_rsp_ret_4sites.objdump.txt")) as f:
        return f.read().splitlines()


STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
CALL_RE = re.compile(r"\tcall\s")


def parse_addr(line):
    _exact_str(line, "line")
    m = re.match(r"^\s*([0-9a-f]+):", line)
    return int(m.group(1), 16) if m else None


def call_target(line):
    _exact_str(line, "line")
    m = re.search(r"call\s+([0-9a-f]+)\s", line)
    return int(m.group(1), 16) if m else None


def main():
    _exact_tables()
    global PASS, FAIL
    data = open(BINARY, "rb").read()
    check("binary-size", len(data) == BIN_SIZE, "got %d" % len(data))
    check("binary-sha256", hashlib.sha256(data).hexdigest() == BIN_SHA)

    # .eh_frame bounds via readelf (PC-relative sdata4 FDEs).
    frames = subprocess.run(
        ["readelf", "--debug-dump=frames-interp", BINARY],
        capture_output=True, text=True, check=True,
    ).stdout
    fdes = []
    for m in re.finditer(r"pc=000000000([0-9a-f]+)\.\.000000000([0-9a-f]+)", frames):
        fdes.append((int(m.group(1), 16), int(m.group(2), 16)))
    fdes.sort()
    check("eh-frame-window", (WINDOW_START, WINDOW_END) in fdes)
    prevs = [f for f in fdes if f[1] <= WINDOW_START]
    nexts = [f for f in fdes if f[0] >= WINDOW_END]
    check("gap-before-zero", prevs and max(prevs)[1] == WINDOW_START)
    check("next-fde", nexts and min(nexts)[0] == 0x636C4A0)
    pad = data[text_off(WINDOW_END):text_off(0x636C4A0)]
    check("padding-cc", pad == b"\xcc" * 4, pad.hex())

    # Exhibit bytes.
    raw = open(os.path.join(PACKET, "bintableinit_caller_walk_rsp_ret_4sites.hex"), "rb").read()
    check("hex-length", len(raw) == WINDOW_END - WINDOW_START == 1804)
    check("hex-bytes", raw == data[text_off(WINDOW_START):text_off(WINDOW_END)])

    lines = objdump_lines()
    strict = [l for l in lines if STRICT_RE.match(l)]
    check("strict-count", len(strict) == 379, "got %d" % len(strict))
    calls = [l for l in lines if CALL_RE.search(l)]
    check("call-count", len(calls) == 9, "got %d" % len(calls))
    rets = [l for l in lines if re.search(r"\tret\s*$", l)]
    check("ret-count", len(rets) == 1, "got %d" % len(rets))
    check("ret-address", rets and parse_addr(rets[0]) == 0x636BF08)
    bti = [l for l in calls if call_target(l) == BIN_TABLE_INIT]
    check("bti-count", len(bti) == 4, "got %d" % len(bti))
    check("bti-sites", [parse_addr(l) for l in bti] == [0x636BF96, 0x636BFF6, 0x636C04E, 0x636C233])
    miss = [l for l in calls if call_target(l) == LU_MISS]
    check("lu-miss-count", len(miss) == 4, "got %d" % len(miss))
    check("lu-miss-sites", [parse_addr(l) for l in miss] == [0x636C2C9, 0x636C359, 0x636C3E9, 0x636C492])
    check("stack-chk-fail-call", any(call_target(l) == 0x63F0D70 for l in calls))
    check("no-bsr", not any(re.search(r"\tbsr\s", l) for l in lines))

    # Branch shape: each bti site block is the target of exactly one je,
    # and each site sets rdi = rsp (mov rsp,reg then mov reg,rdi).
    je_targets = {}
    for l in lines:
        m = re.search(r"\tje\s+([0-9a-f]+)", l)
        if m:
            je_targets[int(m.group(1), 16)] = je_targets.get(int(m.group(1), 16), 0) + 1
    blocks = {0x636BF90: "r12", 0x636BFF0: "r15", 0x636C048: "r14", 0x636C22D: "r15"}
    for block, reg in blocks.items():
        check("je-target-%x" % block, je_targets.get(block, 0) == 1, "got %d" % je_targets.get(block, 0))
    strict_by_addr = {}
    for l in strict:
        strict_by_addr[parse_addr(l)] = l
    strict_addrs = sorted(strict_by_addr)
    for block, reg in blocks.items():
        first = strict_by_addr.get(block, "")
        nxt = strict_by_addr.get(strict_addrs[strict_addrs.index(block) + 1], "") if block in strict_addrs else ""
        check("rdi-rsp-%x" % block,
              "mov" in first and ("%%rsp,%%%s" % reg) in first
              and "mov" in nxt and ("%%%s,%%rdi" % reg) in nxt,
              (first.strip(), nxt.strip()))
    # Branch registers: site 1 from test rdi,rdi; sites 2-4 from test rbp,rbp.
    # (Match by parsed address + mnemonic, since objdump puts byte fields
    # between the address and the mnemonic.)
    def line_at(addr):
        for l in lines:
            if parse_addr(l) == addr:
                return l
        return ""
    check("branch-site1", "test" in line_at(0x636BDCA) and "%rdi,%rdi" in line_at(0x636BDCA), line_at(0x636BDCA).strip())
    check("branch-site2", "test" in line_at(0x636BE24) and "%rbp,%rbp" in line_at(0x636BE24), line_at(0x636BE24).strip())
    check("branch-site3", "test" in line_at(0x636BE7C) and "%rbp,%rbp" in line_at(0x636BE7C), line_at(0x636BE7C).strip())
    check("branch-site4", "test" in line_at(0x636BF25) and "%rbp,%rbp" in line_at(0x636BF25), line_at(0x636BF25).strip())
    # Threshold gate (value >> 0x30) vs 0x23, not a bsr block.
    check("threshold-gate", "cmp" in line_at(0x636BF14) and "$0x23" in line_at(0x636BF14), line_at(0x636BF14).strip())
    # Canary at 0x188(%rsp).
    check("canary-slot", "mov" in line_at(0x636BDAA) and "0x188(%rsp)" in line_at(0x636BDAA), line_at(0x636BDAA).strip())

    # Records consistency.
    rec = json.load(open(RECORDS))
    check("records-window", rec["window"]["range"] == "0x636bd90..0x636c49c")
    check("records-strict", rec["window"]["strict"] == 379)
    check("records-calls", rec["window"]["calls"] == 9)
    check("records-ret", rec["window"]["ret"] == 1)
    check("records-bti", rec["window"]["bin_table_init_sites"] == 4)
    check("records-miss", rec["window"]["lu_miss_sites"] == 4)
    check("records-bsr", rec["window"]["bsr"] == 0)
    check("records-gap", rec["window"]["gap_before"] == 0)
    check("records-padding", rec["window"]["padding_after"] == 4)
    check("records-pointer", rec["prior_pointer_verified"]["verified_bytes"] == 1804)
    check("records-pointer-sites", rec["prior_pointer_verified"]["verified_sites"] == 4)
    check("records-slug", rec["slug"] == SLUG)

    # .rela.dyn census (distinct from .rela.plt).
    rela = subprocess.run(["readelf", "-r", BINARY], capture_output=True, text=True, check=True).stdout
    dyn = rela.split("Relocation section '.rela.dyn'")[1].split("Relocation section")[0]
    dyn_total = len(re.findall(r"^[0-9a-f]{12} ", dyn, re.M))
    dyn_rel = dyn.count("R_X86_64_RELATIVE")
    check("rela-dyn-total", dyn_total == 60723, "got %d" % dyn_total)
    check("rela-dyn-relative", dyn_rel == 59534, "got %d" % dyn_rel)
    plt = rela.split("Relocation section '.rela.plt'")[1].split("Relocation section")[0] if ".rela.plt" in rela else ""
    check("rela-plt-separate", len(re.findall(r"^[0-9a-f]{12} ", plt, re.M)) == 278)

    # Disjointness: range-only collector over merged tree + prior worktrees.
    # Self-exclusion is by exact window equality, never by slug.
    def collect(obj, out):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("census", "cited", "survey", "callers", "largest_caller_fde", "fde"):
                    continue
                if k in ("exhibits", "windows"):
                    items = v if isinstance(v, list) else v.values() if isinstance(v, dict) else []
                    for e in items:
                        if isinstance(e, dict):
                            if "range" in e:
                                r = e["range"]
                                out.append((int(r[0], 16), int(r[1], 16)) if isinstance(r, list)
                                           else tuple(int(x, 16) for x in r.split("..")))
                            elif "start" in e and "end" in e:
                                out.append((int(e["start"], 16), int(e["end"], 16)))
                else:
                    collect(v, out)
        elif isinstance(obj, list):
            for v in obj:
                collect(v, out)

    priors = []
    for root in [os.path.join(ROOT, "research/work-items")]:
        for dirpath, _, files in os.walk(root):
            if "records.json" in files:
                try:
                    collect(json.load(open(os.path.join(dirpath, "records.json"))), priors)
                except Exception:
                    pass
    import glob as globmod
    for d in globmod.glob("/home/hatch/workspace/hl-wt-calls*/research/work-items/*/records.json"):
        try:
            collect(json.load(open(d)), priors)
        except Exception:
            pass
    mine = (WINDOW_START, WINDOW_END)
    bad = [p for p in priors if p != mine and mine[0] < p[1] and p[0] < mine[1]]
    check("disjointness", not bad, str(bad[:3]))

    # Slug collision: exactly one directory with this slug in the merged
    # tree (this packet itself), and no other dir shares the stem.
    merged = os.path.join(ROOT, "research/work-items")
    slug_dirs = [d for d in os.listdir(merged) if d == SLUG]
    check("slug-unique", slug_dirs == [SLUG], str(slug_dirs))
    others = [d for d in os.listdir(merged) if d != SLUG and "caller-4sites-walk-rsp-ret" in d]
    check("slug-stem-unique", not others, str(others))

    # Raw-e8 census grouped by enclosing .eh_frame FDE.
    sec = subprocess.run(["readelf", "-S", BINARY], capture_output=True, text=True, check=True).stdout
    m = re.search(r"\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", sec)
    taddr, toff, tsize = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
    tdata = data[toff:toff + tsize]
    from collections import Counter
    cnt = Counter()
    for i in range(len(tdata) - 5):
        if tdata[i] == 0xE8:
            rel = struct.unpack_from("<i", tdata, i + 1)[0]
            va = taddr + i
            if va + 5 + rel == BIN_TABLE_INIT:
                for s, e in fdes:
                    if s <= va < e:
                        cnt[(s, e)] += 1
                        break
    check("raw-e8-this", cnt.get((WINDOW_START, WINDOW_END), 0) == 4)
    check("raw-e8-ranking", cnt.get((0x63CBA10, 0x63CCD22), 0) == 10
          and cnt.get((0x63C9C80, 0x63CB146), 0) == 8
          and cnt.get((0x63BD8C0, 0x63BE4CE), 0) == 5)

    # MANIFEST digests.
    import hashlib as hl
    man = open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines()
    ok = True
    for line in man:
        if not line.strip():
            continue
        digest, path = line.split(None, 1)
        path = path.strip().lstrip("*")
        full = os.path.normpath(os.path.join(PACKET, path)) if not path.startswith("../../../") \
            else os.path.normpath(os.path.join(PACKET, path))
        if hl.sha256(open(full, "rb").read()).hexdigest() != digest:
            ok = False
    check("manifest-digests", ok)

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

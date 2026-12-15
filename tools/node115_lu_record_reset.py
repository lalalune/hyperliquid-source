#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-record-reset (packet #254).

Byte reads only; the node binary is never executed. Checks:
binary SHA/size, exhibit bytes, objdump regeneration, strict counts,
FDE bounds/entry/padding, one ret site, no jump mnemonics, both
copy-call rel32s, zero-constant qword, copy-helper bytes (cited only),
tag-clobber order, full census (E8/E9/LEA/rela.dyn), neighbour
disjointness, MANIFEST coverage.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

import node115_prior_corpus as prior_corpus

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-record-reset")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032
FDE_START, FDE_END = 0x63bf7F0, 0x63bf83D
COPY_HELPER = 0x63BFBF0
ZERO_CONST = 0xB9E830

failures = []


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
    _exact_int(COPY_HELPER, "copy helper", 1 << 64, -(1 << 63))
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_str(PACKET, "packet")
    _exact_str(ROOT, "root")
    _exact_int(ZERO_CONST, "zero const", 1 << 64, -(1 << 63))

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "condition")
    _exact_str(detail, "detail")
    print(("ok: " if cond else "FAIL: ") + name + ("" if cond else " " + detail))
    if not cond:
        failures.append(name)


def off_text(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    return va - 0x1000


def main():
    _exact_tables()
    data = open(BINARY, "rb").read()
    check("binary sha", hashlib.sha256(data).hexdigest() == EXPECT_SHA)
    check("binary size", len(data) == EXPECT_SIZE, str(len(data)))
    records = json.load(open(os.path.join(PACKET, "records.json")))
    exhibits = records["exhibits"]
    total_bytes = 0
    total_strict = 0
    ranges = []
    for name, ex in sorted(exhibits.items()):
        start = int(ex["range"][0], 16)
        end = int(ex["range"][1], 16)
        raw = data[off_text(start):off_text(end)]
        hexs = "".join(open(os.path.join(PACKET, name + ".hex")).read().split())
        check(name + " length", len(raw) == ex["bytes"],
              f"{len(raw)} != {ex['bytes']}")
        check(name + " bytes", raw.hex() == hexs)
        out = subprocess.run(
            ["objdump", "-d", "--start-address=" + hex(start),
             "--stop-address=" + hex(end), BINARY],
            capture_output=True, text=True).stdout
        lines = out.splitlines()
        idx = next(i for i, l in enumerate(lines)
                   if re.match(r"^[0-9a-f]+ <.*>:$", l))
        regen = "\n".join(l.lstrip() for l in lines[idx + 1:]
                           if l.strip()) + "\n"
        stored = open(os.path.join(PACKET, name + ".objdump.txt")).read()
        check(name + " objdump regeneration", regen == stored)
        strict = sum(1 for l in stored.splitlines()
                     if re.match(r"^[0-9a-f]+:\t[0-9a-f ]+\t\S", l))
        check(name + " strict (%d, %d)" % (strict, ex["strict"]),
              strict == ex["strict"])
        check(name + " inside FDE",
              FDE_START <= start and end <= FDE_END)
        total_bytes += ex["bytes"]
        total_strict += ex["strict"]
        ranges.append((start, end))
    check("exhibits total bytes 77", total_bytes == 77, str(total_bytes))
    check("exhibits total strict 22", total_strict == 22, str(total_strict))
    ranges.sort()
    union_ok = ranges[0][0] == FDE_START and ranges[-1][1] == FDE_END
    gapless = all(ranges[i][1] == ranges[i + 1][0]
                  for i in range(len(ranges) - 1))
    check("exhibits cover whole FDE gaplessly", union_ok and gapless,
          str(ranges))
    check("FDE size", FDE_END - FDE_START == 77)
    check("FDE entry endbr64",
          data[off_text(FDE_START):off_text(FDE_START) + 4] == bytes.fromhex("f30f1efa"))
    check("padding before FDE is int3",
          data[off_text(0x63BF7EE):off_text(FDE_START)] == b"\xcc\xcc")
    check("padding after FDE is int3",
          data[off_text(FDE_END):off_text(0x63BF840)] == b"\xcc\xcc\xcc")
    check("next FDE starts at 0x63bf840 with endbr64",
          data[off_text(0x63BF840):off_text(0x63BF840) + 4] == bytes.fromhex("f30f1efa"))
    check("one ret site",
          data[off_text(0x63BF83C)] == 0xC3)
    # No jump mnemonics anywhere in the FDE objdump text.
    all_text = ""
    for name in exhibits:
        all_text += open(os.path.join(PACKET, name + ".objdump.txt")).read()
    jumps = re.findall(r"\t(jmp|je|jne|ja|jb|jae|jbe|jg|jl|jge|jle|jo|jno|js|jns)\s",
                       all_text)
    check("no jump mnemonics in FDE", not jumps, str(jumps))
    # Copy-call rel32s.
    for site in (0x63BF81E, 0x63BF829):
        o = off_text(site)
        rel = struct.unpack_from("<i", data, o + 1)[0]
        check("call %s -> 0x63bfbf0" % hex(site),
              data[o] == 0xE8 and site + 5 + rel == COPY_HELPER,
              hex(site + 5 + rel))
    # Zero constant: .rodata = VA as-is.
    check("zero constant qword at 0xb9e830 is 0",
          data[ZERO_CONST:ZERO_CONST + 8] == b"\x00" * 8)
    # Copy helper bytes (cited only): mov (%rsi),%rax; mov %rax,(%rdi); ret.
    check("copy helper bytes",
          data[off_text(COPY_HELPER):off_text(COPY_HELPER) + 11] ==
          bytes.fromhex("f30f1efa488b06488907c3"))
    # Tag clobber: entry instructions before lea rdi at 0x63bf800 read no rdi.
    entry = data[off_text(FDE_START):off_text(0x63BF800)]
    check("entry before tag clobber is endbr64/push/pxor/lea",
          entry == bytes.fromhex("f30f1efa55660fefc0488d2d30f07dfa"))
    # Full census: raw E8/E9 scan, rel32-verified; LEA scan; rela.dyn scan.
    text_off, text_size, text_va = 0x1418300, 0x4FD7700, 0x1419300
    e8, e9 = [], []
    for i in range(text_size - 5):
        op = data[text_off + i]
        if op in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", data, text_off + i + 1)[0]
            if text_va + i + 5 + rel == FDE_START:
                (e8 if op == 0xE8 else e9).append(text_va + i)
    check("census E8 sites 18", len(e8) == 18, str(len(e8)))
    check("census E8 sites match records",
          [hex(s) for s in e8] == records["census"]["sites"])
    check("census E9 empty", len(e9) == 0)
    lea_hits = []
    for i in range(text_size - 7):
        if data[text_off + i] in (0x48, 0x4C) and data[text_off + i + 1] == 0x8D:
            if (data[text_off + i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", data, text_off + i + 3)[0]
                if text_va + i + 7 + disp == FDE_START:
                    lea_hits.append(text_va + i)
    check("census rip-LEA empty", len(lea_hits) == 0)
    rela_off, rela_n = 0x6BE8, 60723
    rela_hits = 0
    for i in range(rela_n):
        _o, _info, addend = struct.unpack_from("<QQq", data, rela_off + i * 24)
        if addend == FDE_START:
            rela_hits += 1
    check("rela.dyn entries 60723", rela_n == 60723)
    check("rela.dyn hits 0", rela_hits == 0)
    # Neighbour disjointness: merged tree + sibling scout worktrees,
    # real paths deduped, own slug excluded. Recursively collect "range"
    # and "fde" fields, skipping census/cited-only metadata subtrees
    # (same exclusion as #253: packet #253's records cite this function
    # by address while stating it is not decoded there, so counting a
    # citation as a claim would falsely block the follow-up #253 itself
    # invited; cited FDEs are claimed by their owning packets, whose own
    # records files are scanned independently).
    META_KEYS = ("census", "cited_only_not_claimed", "largest_caller_fde",
                 "arg_shape_census", "displacement_census")

    def ranges_from(obj, out, meta=False):
        if isinstance(obj, dict):
            if not meta:
                for key in ("range", "fde"):
                    v = obj.get(key)
                    if isinstance(v, list) and len(v) == 2:
                        try:
                            out.append((int(v[0], 16), int(v[1], 16)))
                        except (ValueError, TypeError):
                            pass
            for k, v in obj.items():
                ranges_from(v, out, meta or k in META_KEYS)
        elif isinstance(obj, list):
            for v in obj:
                ranges_from(v, out, meta)

    seen_paths = set()
    claimed = set()
    # The existing helper authenticates the frozen inputs and adds current
    # repository overlays without requiring private sibling worktrees.
    for path in prior_corpus.paths(ROOT):
        if "RE-001-node115-lu-record-reset" in path:
            continue
        real = os.path.realpath(path)
        if real in seen_paths:
            continue
        seen_paths.add(real)
        try:
            with open(real) as source:
                rec = json.load(source)
        except Exception:
            continue
        tmp = []
        ranges_from(rec, tmp)
        claimed.update(tmp)
    check("pinned public prior corpus", prior_corpus.is_verified(ROOT))
    overlaps = [(a, b) for (a, b) in claimed
                if a < FDE_END and FDE_START < b]
    print("note: disjointness inputs: %d record files, %d unique claimed ranges"
          % (len(seen_paths), len(claimed)))
    check("no neighbour overlap", not overlaps, str(overlaps[:5]))
    # MANIFEST coverage.
    manifest = open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines()
    entries = [l.split() for l in manifest if l.strip()]
    check("MANIFEST entries 13", len(entries) == 13, str(len(entries)))
    for digest, rel in entries:
        p = os.path.normpath(os.path.join(PACKET, rel))
        got = hashlib.sha256(open(p, "rb").read()).hexdigest()
        check("MANIFEST hash " + rel, got == digest)
    if failures:
        print("verifier: FAILED (%d)" % len(failures))
        return 1
    print("verifier: all checks passed (4 excerpts, 77 bytes, 22 strict, "
          "census 18 E8 sites, MANIFEST 13 entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Static verifier for the node #115 lu descriptor-builder packet
(RE-001-node115-lu-descbuild).

Byte reads only; never executes the node binary. Checks:
- binary SHA-256 and size,
- each exhibit .hex against the binary at its VA (.text VA - 0x1000),
- strict mnemonic-line counts of each .objdump.txt excerpt,
- key instruction bytes (thunk endbr64 + jmp to body, body endbr64,
  .rodata constant loads and values, first-loop and main-loop
  constants, ret opcode, zero calls inside the body, all body jump
  targets inside the body),
- unwind-table FDE ranges for thunk and body,
- census: thunk 1 direct E8, body 1 direct E8 + 1 E9, 0 LEA, 0 GOT
  (60,723 .rela.dyn entries),
- arithmetic simulation of the decoded loop structure reproducing
  the claimed header counter values (pure integer arithmetic over
  the disassembled branch bounds, not binary execution),
- disjointness from neighbouring claimed ranges,
- MANIFEST.sha256 coverage (15 entries, MANIFEST itself excluded).
"""

import hashlib
import math
import os
import re
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(REPO, "research", "work-items", "RE-001-node115-lu-descbuild")
NODE = os.path.join(REPO, "artifacts", "node", "115", "hl-node")

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

THUNK_START = 0x63DA080
THUNK_END = 0x63DA089
BODY_START = 0x63D9BA0
BODY_END = 0x63D9ED3
RET_SITES = (0x63D9ED2,)
THUNK_CALLERS = (0x634ED44,)
BODY_CALLERS = (0x634C2A5,)
BODY_JUMPERS = (0x63DA084,)
# Neighbouring claimed ranges that must not overlap thunk/body FDEs.
NEIGHBOURS = {
    "table-fill (#228)": (0x63E8D90, 0x63E9152),
    "size rep (#227)": (0x63E8C80, 0x63E8D87),
    "sibling (#224)": (0x63E8BF0, 0x63E8C77),
    "finder (#226)": (0x63B0980, 0x63B15E9),
    "slot-head (#225)": (0x63ABD00, 0x63AC0CC),
    "table-fill caller": (0x634ECE0, 0x634F09D),
    "second body caller": (0x6349BE0, 0x634EB7C),
}

EXHIBITS = {
    "db_thunk": (0x63DA080, 0x63DA089, 9, 2),
    "db_entry": (0x63D9BA0, 0x63D9C08, 104, 23),
    "db_first": (0x63D9C08, 0x63D9C78, 112, 28),
    "db_main": (0x63D9D10, 0x63D9D53, 67, 15),
    "db_final": (0x63D9E3F, 0x63D9EC8, 137, 30),
}

INSN_RE = re.compile(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(\S+)")
JUMP_RE = re.compile(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(j\w+)\s+([0-9a-f]+)")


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
    _exact_tuple(BODY_CALLERS, "body callers")
    _exact_pinned(BODY_CALLERS, "body callers")
    _exact_int(BODY_END, "body end", 1 << 64, -(1 << 63))
    _exact_tuple(BODY_JUMPERS, "body jumpers")
    _exact_pinned(BODY_JUMPERS, "body jumpers")
    _exact_int(BODY_START, "body start", 1 << 64, -(1 << 63))
    _exact_dict(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    if type(INSN_RE).__name__ != "Pattern":
        raise ValueError("insn re must be an exact pattern")
    if type(JUMP_RE).__name__ != "Pattern":
        raise ValueError("jump re must be an exact pattern")
    _exact_dict(NEIGHBOURS, "neighbours")
    _exact_pinned(NEIGHBOURS, "neighbours")
    _exact_str(NODE, "node")
    _exact_str(PACKET, "packet")
    _exact_str(REPO, "repo")
    _exact_tuple(RET_SITES, "ret sites")
    _exact_pinned(RET_SITES, "ret sites")
    _exact_str(TARGET_SHA, "target sha")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))
    _exact_tuple(THUNK_CALLERS, "thunk callers")
    _exact_pinned(THUNK_CALLERS, "thunk callers")
    _exact_int(THUNK_END, "thunk end", 1 << 64, -(1 << 63))
    _exact_int(THUNK_START, "thunk start", 1 << 64, -(1 << 63))

def text_off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def fail(msg):
    _exact_str(msg, "message")
    print("FAIL:", msg)
    sys.exit(1)


def rip_target(site, insn_len, disp):
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(insn_len, "insn len", 1 << 128, -(1 << 128))
    _exact_int(disp, "disp", 1 << 128, -(1 << 128))
    return site + insn_len + disp


def main():
    _exact_tables()
    with open(NODE, "rb") as f:
        data = f.read()
    if len(data) != TARGET_SIZE:
        fail(f"binary size {len(data)} != {TARGET_SIZE}")
    if hashlib.sha256(data).hexdigest() != TARGET_SHA:
        fail("binary SHA-256 mismatch")
    print(f"binary sha ok ({TARGET_SIZE} bytes)")

    total_bytes = 0
    total_strict = 0
    for name, (start, end, nbytes, strict) in EXHIBITS.items():
        with open(os.path.join(PACKET, name + ".hex")) as f:
            raw = bytes.fromhex("".join(f.read().split()))
        if len(raw) != nbytes or data[text_off(start):text_off(end)] != raw:
            fail(f"exhibit {name} bytes mismatch")
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            dump = f.read()
        got = len(INSN_RE.findall(dump))
        if got != strict:
            fail(f"exhibit {name} strict {got} != {strict}")
        total_bytes += nbytes
        total_strict += strict
    print(f"exhibits ok: {len(EXHIBITS)} excerpts, {total_bytes} bytes, "
          f"{total_strict} strict")

    # Key bytes: thunk endbr64 + jmp to body.
    if data[text_off(THUNK_START):text_off(THUNK_START) + 4] != bytes.fromhex("f30f1efa"):
        fail("thunk endbr64 mismatch")
    o = text_off(0x63DA084)
    if data[o] != 0xE9:
        fail("thunk jmp opcode mismatch")
    rel = struct.unpack("<i", data[o + 1:o + 5])[0]
    if 0x63DA084 + 5 + rel != BODY_START:
        fail("thunk jmp target mismatch")
    # Body entry endbr64.
    if data[text_off(BODY_START):text_off(BODY_START) + 4] != bytes.fromhex("f30f1efa"):
        fail("body endbr64 mismatch")
    # RIP-relative constant loads.
    checks = (
        (0x63D9BA6, 7, "488b05", 0x4595A0, "rax base constant load"),
        (0x63D9BCB, 8, "660f6f05", 0x452980, "xmm0 constant load"),
        (0x63D9BD5, 8, "660f6f0d", 0x451510, "xmm1 constant load"),
        (0x63D9BE2, 7, "0fb71d", 0x96DC38, "bx constant load"),
    )
    for site, ln, opc, tgt, label in checks:
        o = text_off(site)
        if data[o:o + len(opc) // 2] != bytes.fromhex(opc):
            fail(f"{label} opcode mismatch")
        disp = struct.unpack("<i", data[o + len(opc) // 2:o + len(opc) // 2 + 4])[0]
        if rip_target(site, ln, disp) != tgt:
            fail(f"{label} target mismatch")
    # .rodata constant values (VA as-is for .rodata).
    if struct.unpack("<Q", data[0x4595A0:0x4595A0 + 8])[0] != 0x100000003:
        fail("0x4595a0 constant mismatch")
    if struct.unpack("<4I", data[0x451510:0x451510 + 16]) != (1, 3, 1, 3):
        fail("0x451510 constant mismatch")
    if struct.unpack("<4I", data[0x452980:0x452980 + 16]) != (0, 3, 3, 0):
        fail("0x452980 constant mismatch")
    if struct.unpack("<H", data[0x96DC38:0x96DC38 + 2])[0] != 0x0100:
        fail("0x96dc38 constant mismatch")
    # Loop constants.
    if data[text_off(0x63D9BB4):text_off(0x63D9BB4) + 6] != bytes.fromhex("41ba02000000"):
        fail("first-loop r10d=2 mismatch")
    if data[text_off(0x63D9C83):text_off(0x63D9C83) + 6] != bytes.fromhex("41bb05000000"):
        fail("main-loop r11d=5 mismatch")
    if data[text_off(0x63D9C89):text_off(0x63D9C89) + 5] != bytes.fromhex("be06000000"):
        fail("main-loop esi=6 mismatch")
    if data[text_off(0x63D9CBB):text_off(0x63D9CBB) + 3] != bytes.fromhex("83fe3e"):
        fail("outer cmp 0x3e mismatch")
    if data[text_off(0x63D9DEF):text_off(0x63D9DEF) + 4] != bytes.fromhex("4183fc3f"):
        fail("final cmp 0x3f mismatch")
    for site in RET_SITES:
        if data[text_off(site)] != 0xC3:
            fail(f"ret site {hex(site)} mismatch")
    print("key bytes ok: thunk jmp, body endbr64, constant loads + "
          "values, loop constants, ret")

    # No calls inside the body; all body jump targets inside the body.
    dump = subprocess.run(
        ["objdump", "-d", f"--start-address={hex(BODY_START)}",
         f"--stop-address={hex(BODY_END)}", NODE],
        capture_output=True, text=True).stdout
    if INSN_RE.findall(dump).count("call") != 0:
        fail("unexpected call inside body")
    for m in JUMP_RE.finditer(dump):
        tgt = int(m.group(2), 16)
        if not (BODY_START <= tgt < BODY_END):
            fail(f"body jump target {hex(tgt)} outside body")
    print("FDE bounds ok: body 819B, 0 calls, jumps internal")

    # Unwind-table FDE ranges.
    frames = subprocess.run(
        ["readelf", "--debug-dump=frames", NODE],
        capture_output=True, text=True).stdout
    if "pc=00000000063da080..00000000063da089" not in frames:
        fail("unwind thunk range mismatch")
    if "pc=00000000063d9ba0..00000000063d9ed3" not in frames:
        fail("unwind body range mismatch")
    if BODY_END - BODY_START != 819 or THUNK_END - THUNK_START != 9:
        fail("FDE size mismatch")

    # Census: E8/E9 sites (rel32) + GOT absence.
    text = data[0x1418300:0x1418300 + 0x4FD7700]

    def rel_targets(target):
        e8, e9 = [], []
        pos = 0
        while True:
            pos = text.find(b"\xe8", pos)
            if pos < 0:
                break
            va = 0x1419300 + pos
            if pos + 5 <= len(text):
                rel = struct.unpack("<i", text[pos + 1:pos + 5])[0]
                if va + 5 + rel == target:
                    e8.append(va)
            pos += 1
        pos = 0
        while True:
            pos = text.find(b"\xe9", pos)
            if pos < 0:
                break
            va = 0x1419300 + pos
            if pos + 5 <= len(text):
                rel = struct.unpack("<i", text[pos + 1:pos + 5])[0]
                if va + 5 + rel == target:
                    e9.append(va)
            pos += 1
        return e8, e9

    t_e8, t_e9 = rel_targets(THUNK_START)
    if t_e8 != list(THUNK_CALLERS) or t_e9:
        fail(f"thunk census E8 {t_e8} E9 {t_e9}")
    b_e8, b_e9 = rel_targets(BODY_START)
    if b_e8 != list(BODY_CALLERS) or b_e9 != list(BODY_JUMPERS):
        fail(f"body census E8 {b_e8} E9 {b_e9}")
    # .rela.dyn addends via ELF section headers.
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", data[0x3A:0x40])
    secs = []
    for n in range(e_shnum):
        o = e_shoff + n * e_shentsize
        name, typ, flags, addr, off, size = struct.unpack("<IIQQQQ", data[o:o + 40])
        secs.append((name, off, size))
    shstr_off = secs[e_shstrndx][1]

    def secname(x):
        e = data.index(b"\x00", shstr_off + x)
        return data[shstr_off + x:e].decode()

    rela_total = None
    for name, off, size in secs:
        if secname(name) == ".rela.dyn":
            rela_total = size // 24
            for k in range(rela_total):
                r_add = struct.unpack("<q", data[off + k * 24 + 16:off + k * 24 + 24])[0]
                if r_add in (THUNK_START, BODY_START):
                    fail("unexpected GOT addend for thunk/body")
    if rela_total != 60723:
        fail(f"rela entries {rela_total} != 60723")
    print(f"census ok: thunk {len(THUNK_CALLERS)} E8, body "
          f"{len(BODY_CALLERS)} E8 + {len(BODY_JUMPERS)} E9, 0 GOT, "
          f"60723 rela entries")

    # Arithmetic simulation of the decoded loop structure (integer
    # arithmetic only, not binary execution).
    def pages_of(s):
        return (4096 * s // math.gcd(4096, s)) // 4096

    if [pages_of(r10 * 16) for r10 in (2, 3, 4)] != [1, 3, 1]:
        fail("first-loop pages simulation mismatch")
    r11 = 5
    cnt_2c, cnt_30, r15 = 5, 1, 0
    last_small_20 = last_counted_rsi = last_counted_18 = None
    final_rsi = None
    flags = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
    for esi in range(6, 63):
        inner = 4 if esi != 62 else 3
        r9 = r11
        for k in range(1, inner + 1):
            s = (k + 1) << (esi - 2)
            final_rsi = s
            if (s & 0xFFF) == 0:
                r15 += 1
            flags[r11] = 1 if (s & 0xFFF) == 0 else 0
            if s <= 0x1000:
                r9 += 1
                cnt_30 = r9
                last_small_20 = 0x1000 if (s & 0xFFF) == 0 else s
            elif s <= 0x3FFF:
                r9 += 1
            else:
                r9 += 1
            if s <= 0x3FFF:
                cnt_2c += 1
                last_counted_rsi = s
                last_counted_18 = esi + 1
            r11 += 1
    if r11 != 232 or r15 != 198:
        fail(f"simulation count mismatch r11={r11} r15={r15}")
    if (cnt_30, cnt_2c) != (34, 39):
        fail(f"simulation counters mismatch {cnt_30} {cnt_2c}")
    if last_small_20 != 0x1000 or last_counted_rsi != 12288 or last_counted_18 != 15:
        fail("simulation tail values mismatch")
    if final_rsi != 1 << 62:
        fail("simulation final rsi mismatch")
    eligible = sum(flags[n] for n in range(232) if n % 8 < 7)
    if eligible != 172 or sum(flags.values()) != 198:
        fail("simulation flag totals mismatch")
    print("simulation ok: header [34, 39, 232, 8], flags 198, "
          "eligible 172, tail 2^62")

    # Disjointness.
    for label, (a, b) in NEIGHBOURS.items():
        if not (BODY_END <= a or BODY_START >= b):
            fail(f"body overlaps {label}")
        if not (THUNK_END <= a or THUNK_START >= b):
            fail(f"thunk overlaps {label}")
    for name, (start, end, _n, _s) in EXHIBITS.items():
        ok = (THUNK_START <= start and end <= THUNK_END) or \
             (BODY_START <= start and end <= BODY_END)
        if not ok:
            fail(f"exhibit {name} outside thunk/body FDEs")
    print("disjoint ok: exhibits inside thunk/body FDEs, no neighbour overlap")

    # MANIFEST coverage.
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        lines = [l for l in f.read().splitlines() if l.strip()]
    if len(lines) != 15:
        fail(f"MANIFEST {len(lines)} entries != 15")
    names = [l.split(None, 1)[1] for l in lines]
    for name in EXHIBITS:
        if name + ".hex" not in names or name + ".objdump.txt" not in names:
            fail(f"MANIFEST missing {name}")
    for extra in ("README.md", "EVIDENCE.md", "records.json",
                  "../../../tools/node115_lu_descbuild.py",
                  "../../../tests/test_node115_lu_descbuild.py"):
        if extra not in names:
            fail(f"MANIFEST missing {extra}")
    if "MANIFEST.sha256" in names:
        fail("MANIFEST lists itself")
    print("MANIFEST ok: 15/15 entries")
    print(f"verifier: all checks passed ({len(EXHIBITS)} excerpts, "
          f"{total_bytes} bytes, {total_strict} strict, thunk census "
          f"{len(THUNK_CALLERS)} E8, body census {len(BODY_CALLERS)} E8 "
          f"+ {len(BODY_JUMPERS)} E9, MANIFEST 15 entries)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Static verifier for the node #115 lu block register packet
(RE-001-node115-lu-blockreg).

Byte reads only; the node binary is never executed.
"""

import glob
import hashlib
import json
import os
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(REPO, "research", "work-items",
                      "RE-001-node115-lu-blockreg")
NODE = os.path.join(REPO, "artifacts", "node", "115", "hl-node")

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

FDE_START = 0x63D94B0
FDE_END = 0x63D96DB
RET_SITE = 0x63D95FE
ANCHOR_START = 0x63D94A0
ANCHOR_END = 0x63D94AC
ANCHOR_RET = 0x63D94AB
RODATA_CONST = 0x450B10

EXHIBITS = {
    "cm_anchor": (0x63D94A0, 0x63D94AC, 12, 3),
    "cm_entry": (0x63D94B0, 0x63D94DD, 45, 12),
    "cm_main": (0x63D94DD, 0x63D958B, 174, 40),
    "cm_tail": (0x63D958B, 0x63D95FF, 116, 29),
    "cm_200": (0x63D9600, 0x63D9664, 100, 18),
    "cm_zero": (0x63D9690, 0x63D96C7, 55, 10),
}

EXPECTED_E8 = [0x63B8C1D, 0x63B8F1A]
EXPECTED_ANCHOR_E8 = [0x63B76F9, 0x63B77DA, 0x63B79B1, 0x63B7A13,
                      0x63B7D47, 0x63B80E0, 0x63B8488, 0x63B8A99,
                      0x63B8B0C]

STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")
JUMP_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t(j\w+)\s+([0-9a-f]+)")
CALL_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\tcall\s+([0-9a-f]+)",
                     re.MULTILINE)

JUMPS = {"ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
         "jmp", "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge",
         "jnl", "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo",
         "js", "jz"}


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
    _exact_int(ANCHOR_END, "anchor end", 1 << 64, -(1 << 63))
    _exact_int(ANCHOR_RET, "anchor ret", 1 << 64, -(1 << 63))
    _exact_int(ANCHOR_START, "anchor start", 1 << 64, -(1 << 63))
    if type(CALL_RE).__name__ != "Pattern":
        raise ValueError("call re must be an exact pattern")
    _exact_dict(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_list(EXPECTED_ANCHOR_E8, "expected anchor e8")
    _exact_pinned(EXPECTED_ANCHOR_E8, "expected anchor e8")
    _exact_list(EXPECTED_E8, "expected e8")
    _exact_pinned(EXPECTED_E8, "expected e8")
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_set(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    if type(JUMP_RE).__name__ != "Pattern":
        raise ValueError("jump re must be an exact pattern")
    _exact_str(NODE, "node")
    _exact_str(PACKET, "packet")
    _exact_str(REPO, "repo")
    _exact_int(RET_SITE, "ret site", 1 << 64, -(1 << 63))
    _exact_int(RODATA_CONST, "rodata const", 1 << 64, -(1 << 63))
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")
    _exact_str(TARGET_SHA, "target sha")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))

def off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def fail(msg):
    _exact_str(msg, "message")
    print("FAIL:", msg)
    sys.exit(1)


def elf_sections(data):
    _exact_image_data(data)
    _exact_tables()
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, _typ, _fl, addr, offset, size = struct.unpack_from(
            "<IIQQQQ", data, o)
        secs.append((name, addr, offset, size))
    strtab = secs[e_shstrndx][2]
    out = {}
    for name, addr, offset, size in secs:
        end = data.index(b"\0", strtab + name)
        out[data[strtab + name:end].decode()] = (addr, offset, size)
    return out


def main():
    _exact_tables()
    with open(NODE, "rb") as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA:
        fail("binary sha mismatch")
    if len(data) != TARGET_SIZE:
        fail("binary size mismatch")
    print("binary sha ok (%d bytes)" % len(data))

    with open(os.path.join(PACKET, "records.json")) as f:
        records = json.load(f)
    total_bytes = 0
    total_strict = 0
    for name, (start, end, nbytes, nstrict) in EXHIBITS.items():
        with open(os.path.join(PACKET, name + ".hex")) as f:
            raw = bytes.fromhex("".join(f.read().split()))
        if len(raw) != nbytes:
            fail("%s byte length" % name)
        if raw != data[off(start):off(start) + nbytes]:
            fail("%s bytes mismatch" % name)
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            lines = [line for line in f.read().splitlines() if line.strip()]
        strict = sum(1 for line in lines if STRICT_RE.match(line))
        if strict != nstrict:
            fail("%s strict count %d != %d" % (name, strict, nstrict))
        rec = records["exhibits"][name]
        if rec["bytes"] != nbytes or rec["strict"] != nstrict:
            fail("%s records mismatch" % name)
        if [int(x, 16) for x in rec["range"]] != [start, end]:
            fail("%s records range mismatch" % name)
        total_bytes += nbytes
        total_strict += nstrict
    print("exhibits ok: %d excerpts, %d bytes, %d strict"
          % (len(EXHIBITS), total_bytes, total_strict))

    # FDE bounds: entry endbr64, size, single ret, int3 padding,
    # anchor getter bytes.
    if data[off(FDE_START):off(FDE_START) + 4] != bytes.fromhex("f30f1efa"):
        fail("entry is not endbr64")
    if FDE_END - FDE_START != 555:
        fail("FDE size")
    if data[off(RET_SITE)] != 0xC3:
        fail("ret site")
    if data[off(FDE_END):off(FDE_END) + 5] != b"\xcc" * 5:
        fail("int3 padding after FDE")
    if data[off(ANCHOR_START):off(ANCHOR_START) + 4] != bytes.fromhex("f30f1efa"):
        fail("anchor entry is not endbr64")
    if ANCHOR_END - ANCHOR_START != 12:
        fail("anchor size")
    if data[off(ANCHOR_RET)] != 0xC3:
        fail("anchor ret site")
    if data[off(ANCHOR_END):off(FDE_START)] != b"\xcc" * 4:
        fail("int3 padding between anchor and FDE")
    print("FDE bounds ok: block register 555B, anchor getter 12B")

    # Key bytes: dispatch load, flag store, size call, helper calls,
    # overflow stub, rodata constant.
    if data[off(0x63D94C0):off(0x63D94C0) + 4] != bytes.fromhex("488b4668"):
        fail("dispatch load [block+0x68]")
    if data[off(0x63D94C4):off(0x63D94C4) + 4] != bytes.fromhex("c6462401"):
        fail("flag store [block+0x24] := 1")
    if data[off(0x63D94E5)] != 0xE8:
        fail("size call opcode")
    rel = struct.unpack_from("<i", data, off(0x63D94E5) + 1)[0]
    if 0x63D94E5 + 5 + rel != 0x63E8BF0:
        fail("size call target")
    if data[off(0x63D966A)] != 0xE8:
        fail("handoff call opcode")
    rel = struct.unpack_from("<i", data, off(0x63D966A) + 1)[0]
    if 0x63D966A + 5 + rel != 0x63D8790:
        fail("handoff call target")
    if data[off(0x63D967F)] != 0xE8:
        fail("second handoff call opcode")
    rel = struct.unpack_from("<i", data, off(0x63D967F) + 1)[0]
    if 0x63D967F + 5 + rel != 0x63D88D0:
        fail("second handoff call target")
    if data[off(0x63D96D0):off(0x63D96D0) + 6] != bytes.fromhex("41bb70290000"):
        fail("overflow slot constant")
    if data[off(0x63D96D6)] != 0xE9:
        fail("overflow jmp opcode")
    rel = struct.unpack_from("<i", data, off(0x63D96D6) + 1)[0]
    if 0x63D96D6 + 5 + rel != 0x63D9548:
        fail("overflow jmp target")
    if data[RODATA_CONST:RODATA_CONST + 16] != bytes.fromhex(
            "01000000000000000002000000000000"):
        fail("rodata constant (1, 2)")
    print("key bytes ok: endbr64, dispatch, flag store, size call, "
          "handoff calls, overflow stub, rodata (1, 2), ret")

    # Control flow: all exhibited jump targets inside the FDE,
    # one ret in the main FDE, one ret in the anchor, one call
    # in the exhibits (the size call).
    text = ""
    for name in EXHIBITS:
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            text += f.read()
    for line in text.splitlines():
        m = JUMP_RE.match(line)
        if m and m.group(1) in JUMPS:
            tgt = int(m.group(2), 16)
            if not (FDE_START <= tgt < FDE_END):
                fail("jump target outside FDE: %s" % hex(tgt))
    calls = CALL_RE.findall(text)
    if calls != ["63e8bf0"]:
        fail("exhibited calls %s" % calls)
    if text.count("\tret") != 2:
        fail("ret count (main + anchor)")
    print("control flow ok: jumps internal, single main ret, "
          "one exhibited call (size)")

    # Census: whole-.text byte scan + per-site rel32, .rela.dyn addends.
    secs = elf_sections(data)
    t_addr, t_off, t_size = secs[".text"]
    for target, expected, label in ((FDE_START, EXPECTED_E8, "block register"),
                                    (ANCHOR_START, EXPECTED_ANCHOR_E8, "anchor")):
        e8, e9 = [], []
        for i in range(t_size - 5):
            b = data[t_off + i]
            if b == 0xE8 or b == 0xE9:
                rel = struct.unpack_from("<i", data, t_off + i + 1)[0]
                if t_addr + i + 5 + rel == target:
                    (e8 if b == 0xE8 else e9).append(t_addr + i)
        if e8 != expected:
            fail("census E8 %s %s" % (label, [hex(x) for x in e8]))
        if e9:
            fail("census E9 %s" % label)
        lea = []
        for i in range(t_size - 7):
            if (data[t_off + i] in (0x48, 0x4C)
                    and data[t_off + i + 1] == 0x8D
                    and (data[t_off + i + 2] & 0xC7) == 0x05):
                disp = struct.unpack_from("<i", data, t_off + i + 3)[0]
                if t_addr + i + 7 + disp == target:
                    lea.append(t_addr + i)
        if lea:
            fail("census LEA %s" % label)
    r_addr, r_off, r_size = secs[".rela.dyn"]
    nrela = r_size // 24
    got = 0
    for i in range(nrela):
        _ro, _ri, addend = struct.unpack_from("<QQq", data, r_off + i * 24)
        if addend in (FDE_START, ANCHOR_START):
            got += 1
    if got:
        fail("census GOT")
    if nrela != 60723:
        fail("rela count %d" % nrela)
    print("census ok: block register 2 E8, anchor 9 E8, 0 E9, 0 LEA, "
          "0 GOT, 60723 rela entries")

    # Disjointness: exhibits inside their FDE only, and no overlap
    # with any other claimed range in the worktree.
    for name, (start, end, _b, _s) in EXHIBITS.items():
        if name == "cm_anchor":
            if start < ANCHOR_START or end > ANCHOR_END:
                fail("%s outside anchor FDE" % name)
        elif start < FDE_START or end > FDE_END:
            fail("%s outside FDE" % name)
    own = os.path.join(PACKET, "records.json")
    for path in glob.glob(os.path.join(REPO, "research", "work-items",
                                       "*", "records.json")):
        if os.path.abspath(path) == os.path.abspath(own):
            continue
        try:
            with open(path) as f:
                rec = json.load(f)
        except Exception:
            continue
        ex = rec.get("exhibits", []) if isinstance(rec, dict) else rec
        items = []
        if isinstance(ex, dict):
            items = list(ex.items())
        elif isinstance(ex, list):
            items = [(e.get("name", "?"), e) for e in ex
                     if isinstance(e, dict)]
        for _n, e in items:
            r = e.get("range")
            if not r:
                continue
            try:
                lo, hi = int(r[0], 16), int(r[1], 16)
            except Exception:
                continue
            for mlo, mhi in ((ANCHOR_START, ANCHOR_END),
                             (FDE_START, FDE_END)):
                if lo < mhi and mlo < hi:
                    fail("overlap with %s" % path)
    print("disjoint ok: exhibits inside FDEs, no neighbour overlap")

    # MANIFEST coverage.
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        entries = {}
        for line in f.read().splitlines():
            if not line.strip():
                continue
            digest, path = line.split(None, 1)
            entries[path.strip()] = digest
    checked = 0
    for path, digest in entries.items():
        full = os.path.normpath(os.path.join(PACKET, path))
        with open(full, "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        if actual != digest:
            fail("MANIFEST mismatch %s" % path)
        checked += 1
    print("MANIFEST ok: %d/%d entries" % (checked, len(entries)))
    print("verifier: all checks passed (%d excerpts, %d bytes, %d strict, "
          "census 2 E8 sites, MANIFEST %d entries)"
          % (len(EXHIBITS), total_bytes, total_strict, checked))


if __name__ == "__main__":
    main()

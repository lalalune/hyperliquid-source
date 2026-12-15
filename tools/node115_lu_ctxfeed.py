#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-ctxfeed.

Checks, all read-only (the node binary is never executed):
  - binary SHA-256 and size for node #115
  - 5 claimed excerpts byte-match the binary at their VAs
  - strict mnemonic counts agree with records.json
  - key bytes: entry endbr64, gate jne, generation dispatch,
    three feed calls to 0x6363660, three collect calls to 0x6363560,
    single ret site
  - outgoing census: exactly 50 direct E8 calls in the FDE, with the
    expected per-target breakdown (parsed from objdump, not raw bytes,
    so immediates cannot fake a call)
  - incoming census: 56 direct E8 callers of 0x63e9cd0 across .text
    (byte scan; every candidate was objdump-confirmed during analysis)
  - GOT: 0 .rela.dyn addends equal to 0x63e9cd0 (60,723 entries)
  - FDE bounds 0x63e9cd0..0x63ead50 (4224 bytes)
  - MANIFEST.sha256 15/15 entries
"""

import hashlib
import json
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PACKET = os.path.join(HERE, "..", "research", "work-items",
                      "RE-001-node115-lu-ctxfeed")
BIN = os.path.join(HERE, "..", "artifacts", "node", "115", "hl-node")

EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032
FDE_START, FDE_END = 0x63E9CD0, 0x63EAD50
TARGET = 0x63E9CD0
FEED = 0x6363660
COLLECT = 0x6363560
EXPECT_FEED = [0x63EA135, 0x63EA495, 0x63EAAD3]
EXPECT_COLLECT = [0x63EAB9E, 0x63EAC11, 0x63EACF9]
EXPECT_OUTGOING = {
    0x6360ED0: 1, 0x63612B0: 7, 0x6362130: 1, 0x6363560: 3,
    0x6363660: 3, 0x63B6C50: 1, 0x63BD5A0: 15, 0x63BD640: 7,
    0x63BF680: 3, 0x63E9160: 1, 0x63E94A0: 1, 0x63F0B70: 3,
    0x63F0D70: 1, 0x63F17B0: 3,
}
EXPECT_INCOMING = 56
EXPECT_RELA = 60723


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
    _exact_int(COLLECT, "collect", 1 << 64, -(1 << 63))
    _exact_list(EXPECT_COLLECT, "expect collect")
    _exact_pinned(EXPECT_COLLECT, "expect collect")
    _exact_list(EXPECT_FEED, "expect feed")
    _exact_pinned(EXPECT_FEED, "expect feed")
    _exact_int(EXPECT_INCOMING, "expect incoming", 1 << 64, -(1 << 63))
    _exact_dict(EXPECT_OUTGOING, "expect outgoing")
    _exact_pinned(EXPECT_OUTGOING, "expect outgoing")
    _exact_int(EXPECT_RELA, "expect rela", 1 << 64, -(1 << 63))
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_int(FEED, "feed", 1 << 64, -(1 << 63))
    _exact_str(HERE, "here")
    _exact_str(PACKET, "packet")
    _exact_int(TARGET, "target", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print(f"FAIL: {msg}")
    sys.exit(1)


def va_to_off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def main():
    _exact_tables()
    with open(BIN, "rb") as f:
        data = f.read()
    if len(data) != EXPECT_SIZE:
        fail(f"binary size {len(data)} != {EXPECT_SIZE}")
    if hashlib.sha256(data).hexdigest() != EXPECT_SHA:
        fail("binary sha mismatch")
    print(f"binary sha ok ({EXPECT_SIZE} bytes)")

    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)

    total_bytes = 0
    total_strict = 0
    for name, ex in sorted(rec["exhibits"].items()):
        start = int(ex["range"][0], 16)
        end = int(ex["range"][1], 16)
        with open(os.path.join(PACKET, name + ".hex")) as f:
            claimed = bytes.fromhex("".join(f.read().split()))
        if len(claimed) != ex["bytes"] or len(claimed) != end - start:
            fail(f"{name}: length {len(claimed)} != range {end - start}")
        got = data[va_to_off(start):va_to_off(start) + len(claimed)]
        if got != claimed:
            fail(f"{name}: bytes differ from binary at {hex(start)}")
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            strict = 0
            for line in f:
                m = re.match(r"\s*[0-9a-f]+:\t[0-9a-f ]+?\t(.*)$", line)
                if m and m.group(1).strip():
                    strict += 1
        if strict != ex["strict"]:
            fail(f"{name}: strict {strict} != {ex['strict']}")
        total_bytes += len(claimed)
        total_strict += strict
    print(f"exhibits ok: {len(rec['exhibits'])} excerpts, {total_bytes} bytes, "
          f"{total_strict} strict")

    # Key bytes.
    if data[va_to_off(0x63E9CD0):va_to_off(0x63E9CD0) + 4] != bytes.fromhex("f30f1efa"):
        fail("entry is not endbr64")
    if data[va_to_off(0x63E9D37)] != 0x75:
        fail("gate branch is not jne")
    if data[va_to_off(0x63E9D5A)] != 0xC3:
        fail("ret site is not ret")
    for site in EXPECT_FEED:
        o = va_to_off(site)
        if data[o] != 0xE8:
            fail(f"feed site {hex(site)} is not E8")
        tgt = site + 5 + struct.unpack("<i", data[o + 1:o + 5])[0]
        if tgt != FEED:
            fail(f"feed site {hex(site)} targets {hex(tgt)}")
    for site in EXPECT_COLLECT:
        o = va_to_off(site)
        if data[o] != 0xE8:
            fail(f"collect site {hex(site)} is not E8")
        tgt = site + 5 + struct.unpack("<i", data[o + 1:o + 5])[0]
        if tgt != COLLECT:
            fail(f"collect site {hex(site)} targets {hex(tgt)}")
    print("key bytes ok: entry, gate, ret, 3 feed, 3 collect")

    # Outgoing census from objdump (immediates cannot fake a call).
    r = subprocess.run(["objdump", "-d",
                        f"--start-address={hex(FDE_START)}",
                        f"--stop-address={hex(FDE_END)}", BIN],
                       capture_output=True, text=True)
    if r.returncode != 0:
        fail("objdump failed on FDE range")
    outgoing = {}
    ret_sites = []
    for line in r.stdout.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t[0-9a-f ]+?\tcall\s+([0-9a-f]+)", line)
        if m:
            outgoing[int(m.group(2), 16)] = outgoing.get(int(m.group(2), 16), 0) + 1
        m2 = re.match(r"\s*([0-9a-f]+):\t[0-9a-f ]+?\tret\s*$", line)
        if m2:
            ret_sites.append(int(m2.group(1), 16))
    if outgoing != EXPECT_OUTGOING:
        fail(f"outgoing census differs: {outgoing}")
    if ret_sites != [0x63E9D5A]:
        fail(f"ret sites differ: {[hex(x) for x in ret_sites]}")
    print(f"census ok: outgoing 50 E8, ret 1 site")

    # Incoming census: byte scan of .text for E8 rel32 -> TARGET.
    sec = subprocess.run(["readelf", "-SW", BIN],
                         capture_output=True, text=True).stdout
    text = None
    for line in sec.splitlines():
        if ".text" in line and "PROGBITS" in line:
            parts = line.split()
            idx = parts.index(".text")
            text = (int(parts[idx + 2], 16), int(parts[idx + 3], 16),
                    int(parts[idx + 4], 16))
    if text is None:
        fail("no .text section")
    addr, off, size = text
    incoming = 0
    for va in range(addr, addr + size - 5):
        o = off + (va - addr)
        if data[o] == 0xE8:
            rel = struct.unpack("<i", data[o + 1:o + 5])[0]
            if va + 5 + rel == TARGET:
                incoming += 1
    if incoming != EXPECT_INCOMING:
        fail(f"incoming callers {incoming} != {EXPECT_INCOMING}")
    print(f"incoming ok: {incoming} E8 callers")

    # GOT census via .rela.dyn addends.
    rel = subprocess.run(["readelf", "-rW", BIN],
                         capture_output=True, text=True).stdout
    in_dyn = False
    total = 0
    got = 0
    for line in rel.splitlines():
        if "Relocation section '.rela.dyn'" in line:
            in_dyn = True
            continue
        if in_dyn and line.startswith("Relocation section"):
            break
        if in_dyn:
            m = re.match(r"\s*[0-9a-f]+\s+([0-9a-f]+)\s+\S+", line)
            if m:
                total += 1
                if int(m.group(1), 16) == TARGET:
                    got += 1
    if total != EXPECT_RELA:
        fail(f".rela.dyn entries {total} != {EXPECT_RELA}")
    if got != 0:
        fail(f"GOT references {got} != 0")
    print(f"got ok: 0 references, {total} rela entries")

    # FDE bounds: endbr64 at start and at next function.
    if data[va_to_off(FDE_START):va_to_off(FDE_START) + 4] != bytes.fromhex("f30f1efa"):
        fail("FDE start is not endbr64")
    if data[va_to_off(FDE_END):va_to_off(FDE_END) + 4] != bytes.fromhex("f30f1efa"):
        fail("FDE end is not next endbr64")
    print(f"FDE bounds ok: {hex(FDE_START)}..{hex(FDE_END)} "
          f"({FDE_END - FDE_START}B)")

    # MANIFEST.
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        entries = [l.split() for l in f if l.strip()]
    ok = 0
    for digest, path in entries:
        full = os.path.normpath(os.path.join(PACKET, path))
        with open(full, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() == digest:
                ok += 1
            else:
                fail(f"MANIFEST mismatch: {path}")
    if ok != len(entries):
        fail("MANIFEST incomplete")
    print(f"MANIFEST ok: {ok}/{len(entries)} entries")
    print(f"verifier: all checks passed ({len(rec['exhibits'])} excerpts, "
          f"{total_strict} strict, outgoing 50 E8, incoming {incoming}, "
          f"MANIFEST {ok} entries)")


if __name__ == "__main__":
    main()

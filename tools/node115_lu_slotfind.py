#!/usr/bin/env python3
"""Static verifier for the node #115 lu slot-find packet (RE-001-node115-lu-slotfind).

Byte reads only; never executes the node binary. Checks:
- binary SHA-256 and size,
- each exhibit .hex against the binary at its VA (.text VA - 0x1000),
- strict mnemonic-line counts of each .objdump.txt excerpt,
- key instruction bytes (entry endbr64, ret opcode, internal E8 rel32
  targets, range-check bytes),
- FDE bounds (0x63b0980..0x63b15e9, 3177 bytes), 8 calls inside the
  FDE, all jump targets inside the FDE,
- census: 1 direct E8 caller, 0 E9, 0 LEA, 0 GOT (60,723 .rela.dyn entries),
- disjointness from adjacent claimed ranges (release, chain helper),
- MANIFEST.sha256 coverage (15 entries, MANIFEST itself excluded).
"""

import hashlib
import os
import re
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(REPO, "research", "work-items", "RE-001-node115-lu-slotfind")
NODE = os.path.join(REPO, "artifacts", "node", "115", "hl-node")

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

FDE_START = 0x63B0980
FDE_END = 0x63B15E9
RET_SITE = 0x63B132B
CALLER = 0x63B49A3
INTERNAL_CALLS = {
    0x63B09CB: 0x63E8C80,
    0x63B0BBB: 0x63ABCF0,
    0x63B0BC7: 0x63ABD00,
    0x63B0F62: 0x63E8C80,
    0x63B0FBC: 0x63E8C80,
    0x63B1131: 0x63ABD00,
    0x63B1490: 0x63ABD00,
    0x63B14ED: 0x63ABD00,
}
# Adjacent claimed ranges that must not overlap this FDE.
NEIGHBOURS = {
    "release (#224)": (0x63B0780, 0x63B0980),
    "chain helper (#213)": (0x63B1B60, 0x63B1D35),
}

EXHIBITS = {
    "fe_entry": (0x63B0980, 0x63B09D0, 80, 21),
    "fe_index": (0x63B09EA, 0x63B0A22, 56, 16),
    "fe_flag": (0x63B0BAC, 0x63B0BD6, 42, 12),
    "fe_scan": (0x63B0C15, 0x63B0C6E, 89, 26),
    "fe_range": (0x63B1136, 0x63B1172, 60, 16),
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
    _exact_int(CALLER, "caller", 1 << 64, -(1 << 63))
    _exact_dict(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    if type(INSN_RE).__name__ != "Pattern":
        raise ValueError("insn re must be an exact pattern")
    _exact_dict(INTERNAL_CALLS, "internal calls")
    _exact_pinned(INTERNAL_CALLS, "internal calls")
    if type(JUMP_RE).__name__ != "Pattern":
        raise ValueError("jump re must be an exact pattern")
    _exact_dict(NEIGHBOURS, "neighbours")
    _exact_pinned(NEIGHBOURS, "neighbours")
    _exact_str(NODE, "node")
    _exact_str(PACKET, "packet")
    _exact_str(REPO, "repo")
    _exact_int(RET_SITE, "ret site", 1 << 64, -(1 << 63))
    _exact_str(TARGET_SHA, "target sha")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print("FAIL:", msg)
    sys.exit(1)


def text_off(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    return va - 0x1000


def sections(data):
    _exact_image_data(data)
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", data[0x3A:0x40])
    secs = []
    for n in range(e_shnum):
        o = e_shoff + n * e_shentsize
        name, typ, flags, addr, off, size = struct.unpack("<IIQQQQ", data[o:o + 40])
        secs.append((name, typ, addr, off, size))
    shstr_off = secs[e_shstrndx][3]

    def secname(x):
        e = data.index(b"\x00", shstr_off + x)
        return data[shstr_off + x:e].decode()

    return {secname(s[0]): s for s in secs}


def main():
    _exact_tables()
    with open(NODE, "rb") as f:
        data = f.read()
    if len(data) != TARGET_SIZE:
        fail(f"binary size {len(data)} != {TARGET_SIZE}")
    sha = hashlib.sha256(data).hexdigest()
    if sha != TARGET_SHA:
        fail(f"binary sha {sha} != {TARGET_SHA}")
    print(f"binary sha ok ({len(data)} bytes)")

    total_bytes = 0
    total_strict = 0
    for name, (start, end, nbytes, strict) in EXHIBITS.items():
        with open(os.path.join(PACKET, name + ".hex")) as f:
            hexs = "".join(f.read().split())
        raw = bytes.fromhex(hexs)
        if len(raw) != nbytes:
            fail(f"{name}: hex length {len(raw)} != {nbytes}")
        got = data[text_off(start):text_off(end)]
        if got != raw:
            fail(f"{name}: binary bytes differ at {hex(start)}")
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            dump = f.read()
        found = INSN_RE.findall(dump)
        if len(found) != strict:
            fail(f"{name}: strict count {len(found)} != {strict}")
        total_bytes += nbytes
        total_strict += strict
    print(f"exhibits ok: {len(EXHIBITS)} excerpts, {total_bytes} bytes, "
          f"{total_strict} strict")

    # Key bytes.
    if data[text_off(0x63B0980):text_off(0x63B0980) + 4] != bytes.fromhex("f30f1efa"):
        fail("entry is not endbr64")
    if data[text_off(RET_SITE)] != 0xC3:
        fail("ret opcode missing at 0x63b132b")
    if data[text_off(0x63B1136):text_off(0x63B1136) + 4] != bytes.fromhex("488b0c24"):
        fail("range-check mov bytes differ at 0x63b1136")
    print("key bytes ok: endbr64, ret, range-check mov")

    # Full-FDE disassembly: 8 internal calls, all jump targets inside.
    out = subprocess.run(
        ["objdump", "-d", f"--start-address={hex(FDE_START)}",
         f"--stop-address={hex(FDE_END)}", NODE],
        capture_output=True, text=True).stdout
    mnemonics = INSN_RE.findall(out)
    if mnemonics.count("call") != 8:
        fail(f"call count {mnemonics.count('call')} != 8 inside FDE")
    for m in JUMP_RE.finditer(out):
        tgt = int(m.group(2), 16)
        if not (FDE_START <= tgt < FDE_END):
            fail(f"jump target {hex(tgt)} outside FDE")
    print("key calls ok: 8 calls inside FDE, all jumps internal")

    # Internal call rel32 targets.
    for site, tgt in INTERNAL_CALLS.items():
        o = text_off(site)
        if data[o] != 0xE8:
            fail(f"E8 opcode missing at {hex(site)}")
        rel = struct.unpack("<i", data[o + 1:o + 5])[0]
        if site + 5 + rel != tgt:
            fail(f"E8 at {hex(site)} targets {hex(site + 5 + rel)}")
    print("key calls ok: 8 internal E8 rel32 targets verified")

    # FDE bounds via readelf.
    frames = subprocess.run(
        ["readelf", "--debug-dump=frames", NODE],
        capture_output=True, text=True).stdout
    if "pc=00000000063b0980..00000000063b15e9" not in frames:
        fail("FDE bounds 0x63b0980..0x63b15e9 not found in .eh_frame")
    print(f"FDE bounds ok: finder 3177B")

    # Census: E8/E9 rel32 targets within .text, LEA, .rela.dyn addends.
    secs = sections(data)
    _, _, taddr, toff, tsize = secs[".text"]
    text = data[toff:toff + tsize]

    def va_of(off_in_text):
        return taddr + off_in_text

    e8_hits = []
    i = 0
    while True:
        j = text.find(b"\xe8", i)
        if j < 0:
            break
        if j + 5 <= len(text):
            rel = struct.unpack("<i", text[j + 1:j + 5])[0]
            va = va_of(j)
            if va + 5 + rel == FDE_START:
                e8_hits.append(va)
        i = j + 1
    if e8_hits != [CALLER]:
        fail(f"E8 census {[hex(x) for x in e8_hits]} != [0x63b49a3]")
    o = text_off(CALLER)
    if data[o] != 0xE8:
        fail("E8 opcode missing at caller 0x63b49a3")
    rel = struct.unpack("<i", data[o + 1:o + 5])[0]
    if CALLER + 5 + rel != FDE_START:
        fail("caller E8 target mismatch")
    e9_hits = []
    i = 0
    while True:
        j = text.find(b"\xe9", i)
        if j < 0:
            break
        if j + 5 <= len(text):
            rel = struct.unpack("<i", text[j + 1:j + 5])[0]
            va = va_of(j)
            if va + 5 + rel == FDE_START:
                e9_hits.append(va)
        i = j + 1
    if e9_hits:
        fail(f"E9 sites found: {[hex(x) for x in e9_hits]}")
    lea_re = re.compile(rb"\x48\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
    lea_hits = []
    for m in lea_re.finditer(text):
        k = m.start()
        disp = struct.unpack("<i", text[k + 3:k + 7])[0]
        va = va_of(k)
        if va + 7 + disp == FDE_START:
            lea_hits.append(va)
    if lea_hits:
        fail(f"LEA sites found: {[hex(x) for x in lea_hits]}")
    _, _, _, roff, rsize = secs[".rela.dyn"]
    rela_total = rsize // 24
    got_hits = 0
    for k in range(rela_total):
        r_off, r_info, r_add = struct.unpack(
            "<QQq", data[roff + k * 24:roff + k * 24 + 24])
        if r_add == FDE_START:
            got_hits += 1
    if rela_total != 60723:
        fail(f"rela entries {rela_total} != 60723")
    if got_hits:
        fail(f"GOT addend hits: {got_hits}")
    print(f"census ok: finder 1 E8, 0 E9, 0 LEA, 0 GOT, {rela_total} rela entries")

    # Disjointness from adjacent claimed ranges.
    for label, (lo, hi) in NEIGHBOURS.items():
        if FDE_START < hi and lo < FDE_END:
            fail(f"FDE overlaps {label}")
    for name, (start, end, nbytes, strict) in EXHIBITS.items():
        if not (FDE_START <= start and end <= FDE_END):
            fail(f"exhibit {name} outside FDE")
    print("disjoint ok: exhibits inside FDE, no neighbour overlap")

    # MANIFEST coverage.
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        lines = [l for l in f.read().splitlines() if l.strip()]
    if len(lines) != 15:
        fail(f"MANIFEST entries {len(lines)} != 15")
    print(f"MANIFEST ok: {len(lines)}/15 entries")

    print(f"verifier: all checks passed ({len(EXHIBITS)} excerpts, "
          f"{total_bytes} bytes, {total_strict} strict, census 1 E8 site, "
          f"MANIFEST {len(lines)} entries)")


if __name__ == "__main__":
    main()

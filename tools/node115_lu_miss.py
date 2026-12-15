#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-miss (packet #215).

Checks, against node #115 only (never executes the binary):
  - binary SHA-256 / size
  - the 5 claimed excerpts (hex bytes + objdump lines + strict counts)
  - exact key bytes for claims outside the excerpts
  - call targets for the census spot sites and key callees
  - whole-file census for the miss handler
    (E8/E9 byte scan + records.json site list, LEA forms, .rela.dyn addends)
  - FDE bounds from .eh_frame (objdump --dwarf=frames)
  - MANIFEST.sha256 coverage

Exit 0 only when every check passes.
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-miss"

EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032

# (name, start VA, end VA, strict mnemonics)
EXCERPTS = [
    ("mh_head", 0x63D9700, 0x63D9739, 18),
    ("mh_fast", 0x63D9830, 0x63D984F, 8),
    ("mh_insert", 0x63D9745, 0x63D97A1, 18),
    ("mh_lock", 0x63D97B5, 0x63D97D7, 9),
    ("mh_alloc", 0x63D97F3, 0x63D9813, 9),
]

# Exact bytes for claims outside the excerpts: (VA, hex).
KEY_BYTES = [
    (0x63D97AF, "c3"),                # handler: ret
    (0x63D97D7, "4983464001"),        # addq $1,0x40(%r14) (acquisitions)
    (0x63D97DC, "4d3b4638"),          # cmp 0x38(%r14),%r8 (last thread)
    (0x63D97E2, "4983463001"),        # addq $1,0x30(%r14) (switches)
    (0x63D97E7, "4d894638"),          # mov %r8,0x38(%r14)
    (0x63D97EB, "4d8b2f"),            # mov (%r15),%r13 (slot re-read)
    (0x63D9810, "498907"),            # mov %rax,(%r15) (slot install)
    (0x63D9813, "41c6467000"),        # movb $0x0,0x70(%r14) (success exit)
    (0x63D9848, "31c0"),              # xor %eax,%eax (strict NULL)
    (0x63D9857, "41c6467001"),        # movb $0x1,0x70(%r14) (contended)
    (0x63D9866, "41c6467000"),        # movb $0x0,0x70(%r14) (alloc-fail exit)
    (0x63D9874, "31c0"),              # xor %eax,%eax (alloc-fail NULL)
    (0x63AE248, "e9a0fdffff"),        # worker: jmp 0x63adfed (re-entry)
]

# (call site VA, expected target VA)
KEY_CALLS = [
    (0x63D9761, 0x63F0A70),   # handler -> memmove@plt
    (0x63D97C9, 0x63F17B0),   # handler -> pthread_mutex_trylock@plt
    (0x63D981C, 0x63F0B70),   # handler -> pthread_mutex_unlock@plt
    (0x63D986F, 0x63F0B70),   # handler -> pthread_mutex_unlock@plt
    (0x63D9852, 0x63BF680),   # handler -> contention helper
    (0x63D9803, 0x636B370),   # handler -> allocator
    (0x63AE239, 0x63D9700),   # worker -> miss handler
    (0x63ADE8D, 0x63D9700),   # census spot: sibling lookup
    (0x63AE627, 0x63D9700),   # census spot: alloc-mode site
    (0x634976B, 0x63D9700),   # census spot: insert-mode site
    (0x63EDEF6, 0x63D9700),   # census spot: insert-mode site
]

TARGET = 0x63D9700
EXPECT_E8 = 168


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
    _exact_path(BIN, "bin")
    _exact_list(EXCERPTS, "excerpts")
    _exact_pinned(EXCERPTS, "excerpts")
    _exact_int(EXPECT_E8, "expect e8", 1 << 64, -(1 << 63))
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_list(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_list(KEY_CALLS, "key calls")
    _exact_pinned(KEY_CALLS, "key calls")
    _exact_path(PACKET, "packet")
    _exact_path(REPO, "repo")
    _exact_int(TARGET, "target", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print(f"FAIL: {msg}")
    sys.exit(1)


def read_va(va, n):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "length", 1 << 128, -(1 << 128))
    _exact_tables()
    with open(BIN, "rb") as f:
        f.seek(va - 0x1000)
        return f.read(n)


def objdump_lines(start, stop):
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(stop, "stop", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", f"--start-address={hex(start)}",
         f"--stop-address={hex(stop)}", str(BIN)],
        capture_output=True, text=True, check=True).stdout
    lines = []
    strict = 0
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(\S.*)?$", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if not (start <= addr < stop):
            continue
        lines.append(line.strip())
        if m.group(3):
            strict += 1
    return lines, strict


def check_binary():
    _exact_tables()
    data = open(BIN, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    if sha != EXPECT_SHA:
        fail(f"binary sha {sha} != {EXPECT_SHA}")
    if len(data) != EXPECT_SIZE:
        fail(f"binary size {len(data)} != {EXPECT_SIZE}")
    print(f"binary sha ok ({EXPECT_SIZE} bytes)")
    return data


def check_excerpts():
    _exact_tables()
    total_bytes = 0
    total_strict = 0
    for name, start, stop, strict in EXCERPTS:
        raw = read_va(start, stop - start)
        claimed = bytes.fromhex(
            (PACKET / f"{name}.hex").read_text().split()[0])
        if raw != claimed:
            fail(f"{name}: binary bytes != {name}.hex")
        lines, got_strict = objdump_lines(start, stop)
        stored = (PACKET / f"{name}.objdump.txt").read_text().splitlines()
        if lines != stored:
            fail(f"{name}: objdump lines != {name}.objdump.txt")
        if got_strict != strict:
            fail(f"{name}: strict {got_strict} != {strict}")
        total_bytes += stop - start
        total_strict += strict
    print(f"exhibits ok: {len(EXCERPTS)} excerpts, {total_bytes} bytes, "
          f"{total_strict} strict")
    return total_bytes, total_strict


def check_key_bytes():
    _exact_tables()
    for va, hx in KEY_BYTES:
        got = read_va(va, len(bytes.fromhex(hx))).hex()
        if got != hx:
            fail(f"key bytes at {hex(va)}: {got} != {hx}")
    print(f"key bytes ok: {len(KEY_BYTES)} sites")


def check_key_calls():
    _exact_tables()
    for site, target in KEY_CALLS:
        raw = read_va(site, 5)
        if raw[0] != 0xE8:
            fail(f"call at {hex(site)} is not E8")
        got = site + 5 + struct.unpack("<i", raw[1:5])[0]
        if got != target:
            fail(f"call at {hex(site)} -> {hex(got)} != {hex(target)}")
    print(f"key calls ok: {len(KEY_CALLS)} calls")


def scan_targets(data, op):
    _exact_image_data(data)
    _exact_int(op, "opcode", 1 << 128, -(1 << 128))
    t_off = TARGET - 0x1000
    hits = []
    i = data.find(bytes([op]))
    while i != -1:
        rel = struct.unpack("<i", data[i + 1:i + 5])[0]
        if i + 5 + rel == t_off:
            hits.append(i + 0x1000)
        i = data.find(bytes([op]), i + 1)
    return hits


def check_census(data):
    _exact_image_data(data)
    _exact_tables()
    e8 = scan_targets(data, 0xE8)
    if len(e8) != EXPECT_E8:
        fail(f"census E8 {len(e8)} != {EXPECT_E8}")
    e9 = scan_targets(data, 0xE9)
    if e9:
        fail(f"census E9 nonzero: {[hex(h) for h in e9]}")
    # RIP-relative LEA forms: REX 48/4c, 8d, modrm 05/0d/15/1d/25/2d/35/3d.
    lea = []
    t_off = TARGET - 0x1000
    for rex in (0x48, 0x4C):
        for modrm in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D):
            pat = bytes([rex, 0x8D, modrm])
            i = data.find(pat)
            while i != -1:
                disp = struct.unpack("<i", data[i + 3:i + 7])[0]
                if i + 7 + disp == t_off:
                    lea.append(i + 0x1000)
                i = data.find(pat, i + 1)
    if lea:
        fail(f"census LEA nonzero: {[hex(h) for h in lea]}")
    # records.json site list must match the scan exactly.
    rec = json.loads((PACKET / "records.json").read_text())
    listed = sorted(int(s, 16) for s in rec["census_e8_sites"])
    if listed != sorted(e8):
        fail("records.json census_e8_sites != byte-scan sites")
    # .rela.dyn addends.
    out = subprocess.run(["readelf", "-r", str(BIN)],
                         capture_output=True, text=True, check=True).stdout
    m = re.search(r"Relocation section '\.rela\.dyn' at offset .* "
                  r"contains (\d+) entries", out)
    if not m or int(m.group(1)) != rec["census"]["rela_dyn_entries"]:
        fail(".rela.dyn entry count mismatch")
    if "63d9700" in out:
        fail(".rela.dyn mentions handler address")
    print(f"census ok: handler {EXPECT_E8} E8, 0 E9/LEA/GOT, "
          f"{rec['census']['rela_dyn_entries']} rela entries")


def check_fde():
    _exact_tables()
    out = subprocess.run(
        ["objdump", "--dwarf=frames", str(BIN)],
        capture_output=True, text=True, check=True).stdout
    if "pc=00000000063d9700..00000000063d987b" not in out:
        fail("FDE bounds 0x63d9700..0x63d987b not found")
    print("FDE bounds ok: handler 379B")


def check_manifest():
    _exact_tables()
    out = subprocess.run(
        ["sha256sum", "-c", "MANIFEST.sha256"],
        cwd=str(PACKET), capture_output=True, text=True)
    if out.returncode != 0:
        fail(f"MANIFEST check failed:\n{out.stdout}\n{out.stderr}")
    entries = [l for l in out.stdout.splitlines() if l.strip()]
    if len(entries) != 15:
        fail(f"MANIFEST entries {len(entries)} != 15")
    print("MANIFEST ok: 15/15 entries")


def main():
    _exact_tables()
    data = check_binary()
    nbytes, nstrict = check_excerpts()
    check_key_bytes()
    check_key_calls()
    check_census(data)
    check_fde()
    check_manifest()
    print(f"verifier: all checks passed ({len(EXCERPTS)} excerpts, "
          f"{nbytes} bytes, {nstrict} strict, census {EXPECT_E8} E8 sites, "
          f"MANIFEST 15 entries)")


if __name__ == "__main__":
    main()

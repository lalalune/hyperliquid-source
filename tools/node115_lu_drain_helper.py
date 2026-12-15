#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-drain-helper.

Reads only bytes from the node #115 binary; never executes it.
Checks: binary size + SHA-256, excerpt regeneration, strict
instruction counts, key bytes, whole-.text census for the drain /
accumulator / predicate, .rela.dyn GOT absence, the .rodata weight
table shape, disjointness from prior packets' exhibits, and
MANIFEST hashes. Exits 0 only if every check passes.
"""

import hashlib
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-drain-helper")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECT_SHA = ("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
EXPECT_SIZE = 105896032

# (name, start VA, end VA, strict instrs) — .text file offset = VA - 0x1000
EXHIBITS = [
    ("drain", 0x63697A0, 0x63697D2, 15),
    ("accum", 0x63A9712, 0x63A9742, 12),
    ("stub", 0x63BFB90, 0x63BFB98, 3),
]

# Prior packets' claimed ranges (must not overlap ours).
PRIOR = [
    (0x635DE30, 0x635DEC6),   # #202 fast-path exhibit
    (0x635C6D0, 0x635C886),   # #203 dispatch
    (0x635CDF8, 0x635CE47),   # #203 full
    (0x635CCE8, 0x635CD7F),   # #203 page
    (0x63EAEF0, 0x63EAF7E),   # #204 small_lock
    (0x63EB9D0, 0x63EBA48),   # #204 large_gate
    (0x63BD640, 0x63BD687),   # #204 push_large
    (0x63EC019, 0x63EC068),   # #204 large_tail
    (0x63C0340, 0x63C03E8),   # #205 push
    (0x63BD687, 0x63BD6B3),   # #205 flag_large
    (0x63612E6, 0x6361313),   # #205 flag_small
    (0x6360610, 0x636063A),   # #205 fallback_gate
    (0x635FB50, 0x635FB90),   # #206 inner_head
    (0x635FC30, 0x635FC76),   # #206 inner_branch
    (0x635FBAD, 0x635FBE5),   # #206 inner_call
    (0x636063A, 0x636066F),   # #206 gate_cont
    (0x6360680, 0x636069A),   # #206 gate_tail
    (0x635F4E0, 0x635F50B),   # #207 tail_lookup
    (0x635F523, 0x635F53E),   # #207 tail_pred
    (0x635F678, 0x635F68D),   # #207 tail_accum
    (0x635F610, 0x635F637),   # #207 tail_drain
    (0x635FBE5, 0x635FC1E),   # #207 tail_callsite
]

# (VA, expected bytes) — key-byte spot checks.
KEY_BYTES = [
    (0x63697A0, bytes.fromhex("f30f1efa")),   # drain endbr64
    (0x63697AB, bytes.fromhex("7410")),       # drain je -> signal path
    (0x63697B0, bytes.fromhex("e8db630500")),  # drain call -> stub
    (0x63697B5, bytes.fromhex("483dffe0f505")),  # cmp $0x5f5e0ff
    (0x63697BB, bytes.fromhex("7613")),       # jbe -> silent ret
    (0x63697BD, bytes.fromhex("488d7b08")),   # lea entry+8
    (0x63697C2, bytes.fromhex("e939800800")),  # jmp -> cond_signal@plt
    (0x63697D1, bytes.fromhex("c3")),         # drain ret
    (0x63A9714, bytes.fromhex("48f7f5")),     # accum div %rbp
    (0x63A9717, bytes.fromhex("483dc7000000")),  # cmp $0xc7
    (0x63A9724, bytes.fromhex("488d0d154a7ffa")),  # lea table
    (0x63A9737, bytes.fromhex("480fafc3")),   # imul %rbx,%rax
    (0x63A973B, bytes.fromhex("48c1e818")),   # shr $0x18
    (0x63BFB94, bytes.fromhex("488b07")),     # stub mov (%rdi),%rax
    (0x63BFB97, bytes.fromhex("c3")),         # stub ret
]

CENSUS = {
    0x63697A0: {"e8": [0x635F632, 0x635F645], "e9": [], "lea": []},
    0x63A96F0: {"e8": [0x635F681], "e9": [], "lea": []},
    0x6369790: {"e8": [0x635F526], "e9": [], "lea": []},
}

TABLE_VA = 0xB9E140  # .rodata: VA == file offset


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
    _exact_dict(CENSUS, "census")
    _exact_list(EXHIBITS, "exhibits")
    _exact_pinned(EXHIBITS, "exhibits")
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_list(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_str(PACKET, "packet")
    _exact_list(PRIOR, "prior")
    _exact_pinned(PRIOR, "prior")
    _exact_str(ROOT, "root")
    _exact_int(TABLE_VA, "table va", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print(f"verifier: FAIL: {msg}")
    sys.exit(1)


def text_blob():
    _exact_tables()
    out = subprocess.run(["readelf", "-SW", BINARY], capture_output=True,
                         text=True, check=True).stdout
    for line in out.splitlines():
        m = re.search(r"\.text\s+\w+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)",
                      line)
        if m:
            va, off, size = (int(x, 16) for x in m.groups())
            with open(BINARY, "rb") as f:
                f.seek(off)
                return va, f.read(size)
    fail("no .text section found")


def strict_count(objdump_lines):
    _exact_list(objdump_lines, "objdump lines")
    for _ln in objdump_lines:
        _exact_str(_ln, "line")
    # address + byte field + tab + mnemonic; byte-continuation lines out
    pat = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S+")
    return sum(1 for ln in objdump_lines if pat.match(ln))


def main():
    _exact_tables()
    if not os.path.exists(BINARY):
        fail(f"binary missing: {BINARY}")
    size = os.path.getsize(BINARY)
    if size != EXPECT_SIZE:
        fail(f"binary size {size} != {EXPECT_SIZE}")
    h = hashlib.sha256()
    with open(BINARY, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != EXPECT_SHA:
        fail("binary SHA-256 mismatch")

    text_va, blob = text_blob()

    def read(va, n):
        off = va - 0x1000
        out = subprocess.run(["od", "-An", "-tx1", "-j", str(off),
                              "-N", str(n), BINARY],
                             capture_output=True, text=True, check=True).stdout
        return bytes.fromhex(out.replace(" ", "").replace("\n", ""))

    for name, start, end, want_strict in EXHIBITS:
        with open(os.path.join(PACKET, f"{name}.hex"),
                  encoding="utf-8") as f:
            claimed = bytes.fromhex("".join(f.read().split()))
        if claimed != read(start, end - start):
            fail(f"{name}.hex does not match binary bytes")
        out = subprocess.run(
            ["objdump", "-d", f"--start-address={hex(start)}",
             f"--stop-address={hex(end)}", BINARY],
            capture_output=True, text=True, check=True).stdout
        lines = [ln for ln in out.splitlines()
                 if re.match(r"^\s*[0-9a-f]+:\t", ln)
                 and start <= int(ln.split(":")[0].strip(), 16) < end]
        with open(os.path.join(PACKET, f"{name}.objdump.txt"),
                  encoding="utf-8") as f:
            shipped = f.read().splitlines()
        if lines != shipped:
            fail(f"{name}.objdump.txt does not match objdump output")
        if strict_count(lines) != want_strict:
            fail(f"{name} strict count {strict_count(lines)} "
                 f"!= {want_strict}")

    for va, want in KEY_BYTES:
        if read(va, len(want)) != want:
            fail(f"key bytes mismatch at {hex(va)}")

    # Whole-.text census: one E8/E9 pass + one LEA pass per target set.
    targets = set(CENSUS)
    e8_found = {t: [] for t in targets}
    e9_found = {t: [] for t in targets}
    i = 0
    while True:
        i = blob.find(b"\xe8", i)
        if i < 0:
            break
        if i + 5 <= len(blob):
            disp = struct.unpack("<i", blob[i + 1:i + 5])[0]
            tgt = text_va + i + 5 + disp
            if tgt in targets:
                e8_found[tgt].append(text_va + i)
        i += 1
    i = 0
    while True:
        i = blob.find(b"\xe9", i)
        if i < 0:
            break
        if i + 5 <= len(blob):
            disp = struct.unpack("<i", blob[i + 1:i + 5])[0]
            tgt = text_va + i + 5 + disp
            if tgt in targets:
                e9_found[tgt].append(text_va + i)
        i += 1
    lea_found = {t: [] for t in targets}
    j = 0
    while True:
        j = blob.find(b"\x48\x8d", j)
        if j < 0 or j + 7 > len(blob):
            break
        if (blob[j + 2] & 0xC7) == 0x05:
            disp = struct.unpack("<i", blob[j + 3:j + 7])[0]
            if text_va + j + 7 + disp in targets:
                lea_found[text_va + j + 7 + disp].append(text_va + j)
        j += 1
    for tgt, want in CENSUS.items():
        if e8_found[tgt] != want["e8"]:
            fail(f"census E8 for {hex(tgt)}: {e8_found[tgt]} != {want['e8']}")
        if e9_found[tgt] != want["e9"]:
            fail(f"census E9 for {hex(tgt)}: {e9_found[tgt]}")
        if lea_found[tgt] != want["lea"]:
            fail(f"census LEA for {hex(tgt)}: {lea_found[tgt]}")

    # .rela.dyn: no RELATIVE addend may equal a census target.
    out = subprocess.run(["readelf", "-r", BINARY], capture_output=True,
                         text=True, check=True).stdout
    for line in out.splitlines():
        m = re.match(r"\s*[0-9a-f]+\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+"
                     r"([0-9a-f]+)", line)
        if m and int(m.group(1), 16) in targets:
            fail(f"GOT RELATIVE addend equals census target {m.group(1)}")

    # Weight table: 200 qwords, monotone, 20 -> 2**24.
    with open(BINARY, "rb") as f:
        f.seek(TABLE_VA)
        raw = f.read(200 * 8)
    vals = struct.unpack("<200q", raw)
    if len(vals) != 200 or vals[0] != 20 or vals[199] != 1 << 24:
        fail(f"table endpoints wrong: {vals[0]} .. {vals[199]}")
    if any(vals[k] > vals[k + 1] for k in range(199)):
        fail("table not monotone nondecreasing")

    # Disjointness from prior exhibits.
    for name, start, end, _ in EXHIBITS:
        for ps, pe in PRIOR:
            if start < pe and ps < end:
                fail(f"{name} range overlaps prior {hex(ps)}..{hex(pe)}")

    # MANIFEST hashes.
    man = os.path.join(PACKET, "MANIFEST.sha256")
    with open(man, encoding="utf-8") as f:
        entries = [ln.split() for ln in f.read().splitlines() if ln.strip()]
    if len(entries) != 11:
        fail(f"MANIFEST has {len(entries)} entries, want 11")
    for digest, rel in entries:
        p = os.path.normpath(os.path.join(PACKET, rel))
        with open(p, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != digest:
                fail(f"MANIFEST mismatch for {rel}")

    print("verifier: all checks passed (3 excerpts, "
          f"{sum(s for _, _, _, s in EXHIBITS)} strict, "
          "census drain 2 / accum 1 / pred 1 E8, table 200, MANIFEST 11/11)")


if __name__ == "__main__":
    main()

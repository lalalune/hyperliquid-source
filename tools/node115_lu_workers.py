#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-workers (packet #209).

Reads binary bytes only; never executes the node. Checks:
binary size + SHA-256, excerpt regeneration (hex + objdump),
strict mnemonic counts, key-byte sites, whole-.text census
(E8/E9/LEA/GOT), prior-range disjointness, MANIFEST hashes.
Exit 0 on success, 1 on any failure. No pipes are involved.
"""

import hashlib
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET_DIR = os.path.join(ROOT, "research", "work-items",
                           "RE-001-node115-lu-workers")
BIN_PATH = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECTED_SHA = ("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
EXPECTED_SIZE = 105896032

EXCERPTS = [
    ("wB_head", 0x63C1930, 0x63C195F, 16),
    ("wA_gate", 0x63C19CF, 0x63C19F2, 8),
    ("wA_mode", 0x63C1A1C, 0x63C1A32, 6),
    ("wA_call", 0x63C1A6E, 0x63C1A8E, 11),
    ("callee_gate", 0x63C1030, 0x63C106C, 22),
]

# (va, expected bytes) — address-cited claims, not shipped excerpts.
KEY_BYTES = [
    (0x63B0510, "f30f1efa488b87a8250000c3"),   # field loader body
    (0x635FBAD, "488d05041f3b00"),             # mode-2 lea .bss
    (0x635FBB4, "41b902000000"),               # mode-2 mov $0x2
    (0x635FBC2, "4129d1"),                     # mode-2 sub
    (0x635FC88, "488d0d291e3b00"),             # mode-0 lea (address only)
    (0x635FC8F, "4531c9"),                     # mode-0 xor r9d
    (0x635FC97, "e929ffffff"),                 # mode-0 jmp back to call setup
    (0x635FB6D, "807c245000"),                 # stack7 test
    (0x63C1936, "4589cf"),                     # workerB mode save
    (0x63C196E, "450fb6cf"),                   # workerB mode forward
    (0x63C1989, "e8a2f6ffff"),                 # workerB callee call
    (0x63C1AE1, "e84af5ffff"),                 # workerA ==0-path callee call
    (0x63C1AE7, "31c0"),                       # workerA ==0-path return 0
    (0x63C1A58, "4183f902"),                   # workerA mode-1 cmp $0x2
    (0x63C1A5C, "75d4"),                       # workerA mode-1 jne return
    (0x63C1A5E, "84c0"),                       # workerA mode-2 al test
    (0x63C1A60, "74d0"),                       # workerA mode-2 je return
    (0x63C1090, "e8dbfa0200"),                 # callee unlock call
    (0x63C1095, "488bbd08e40000"),             # callee ref+0xe408 load
    (0x63BFD17, "bf06000000"),                 # timestamp clock id 6
    (0x635FBD8, "e8c31d0600"),                 # inner workerA call
    (0x635FC71, "e8ba1c0600"),                 # inner workerB call
    (0x63C1A54, "c3"),                         # workerA main ret
    (0x63C199C, "c3"),                         # workerB ret
    (0x63C19F2, "488d7d70"),                   # workerA sum lea +0x70
    (0x63C19FB, "488dbd28260000"),             # workerA sum lea +0x2628
    (0x63C1948, "498d7870"),                   # workerB sum lea +0x70
    (0x63C195F, "488dbb28260000"),             # workerB sum lea +0x2628
    (0x63C1AA2, "31c0"),                       # workerA <0-path return 0
    (0x63C1068, "c6427001"),                   # callee latch set
    (0x63A9780, "ff10"),                       # compute GOT predicate call
    (0x63C1A17, "e8347dfeff"),                 # workerA compute call
    (0x63C19ED, "e8fee2ffff"),                 # workerA timestamp call
]

# (call-site va, expected target) for E8 rel32 verification.
CALL_TARGETS = [
    (0x635FBD8, 0x63C19A0), (0x6360F7C, 0x63C19A0),
    (0x63611EF, 0x63C19A0), (0x63C1BFC, 0x63C19A0),
    (0x635FC71, 0x63C1930), (0x63610A4, 0x63C1930),
    (0x63C1989, 0x63C1030), (0x63C1A89, 0x63C1030),
    (0x63C1AE1, 0x63C1030), (0x63C195A, 0x63B0510),
    (0x63C1969, 0x63B0510), (0x63C19F6, 0x63B0510),
    (0x63C1A05, 0x63B0510),
]

EXPECTED_CENSUS = {
    0x63C19A0: ([0x635FBD8, 0x6360F7C, 0x63611EF, 0x63C1BFC], [], []),
    0x63C1930: ([0x635FC71, 0x63610A4], [], []),
}

# Prior packets' claimed exhibit ranges (must not overlap ours).
PRIOR_RANGES = [
    (0x635DE30, 0x635DEC6), (0x5A8E3C0, 0x5A8E493),
    (0x5A8C9F0, 0x5A8CA2C), (0x5A8C110, 0x5A8C14C),
    (0x635C6D0, 0x635C886), (0x635CDF8, 0x635CE47),
    (0x635CCE8, 0x635CD7F), (0x63EAEF0, 0x63EAF7E),
    (0x63EB9D0, 0x63EBA48), (0x63BD640, 0x63BD687),
    (0x63EC019, 0x63EC068), (0x63C0340, 0x63C03E8),
    (0x63BD687, 0x63BD6B3), (0x63612E6, 0x6361313),
    (0x6360610, 0x636063A), (0x635FB50, 0x635FB90),
    (0x635FC30, 0x635FC76), (0x635FBAD, 0x635FBE5),
    (0x636063A, 0x636066F), (0x6360680, 0x636069A),
    (0x635F4E0, 0x635F50B), (0x635F523, 0x635F53E),
    (0x635F678, 0x635F68D), (0x635F610, 0x635F637),
    (0x635FBE5, 0x635FC1E), (0x63697A0, 0x63697D2),
    (0x63A9712, 0x63A9742), (0x63BFB90, 0x63BFB98),
]

STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")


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
    _exact_str(BIN_PATH, "bin path")
    _exact_list(CALL_TARGETS, "call targets")
    _exact_pinned(CALL_TARGETS, "call targets")
    _exact_list(EXCERPTS, "excerpts")
    _exact_pinned(EXCERPTS, "excerpts")
    _exact_dict(EXPECTED_CENSUS, "expected census")
    _exact_str(EXPECTED_SHA, "expected sha")
    _exact_int(EXPECTED_SIZE, "expected size", 1 << 64, -(1 << 63))
    _exact_list(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_str(PACKET_DIR, "packet dir")
    _exact_list(PRIOR_RANGES, "prior ranges")
    _exact_pinned(PRIOR_RANGES, "prior ranges")
    _exact_str(ROOT, "root")
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def load_binary():
    _exact_tables()
    with open(BIN_PATH, "rb") as f:
        return f.read()


def va_bytes(data, va, n):
    _exact_image_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "n", 1 << 128, -(1 << 128))
    off = va - 0x1000
    return data[off:off + n]


def objdump_body(start, end):
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    out = subprocess.run(
        ["objdump", "-d", "--start-address=%s" % hex(start),
         "--stop-address=%s" % hex(end), BIN_PATH],
        capture_output=True, text=True, check=True).stdout
    body = []
    started = False
    for line in out.splitlines():
        if not started and re.match(r"^\s*[0-9a-f]+:\t", line):
            started = True
        if started:
            body.append(line)
    return body


def section_headers(data):
    _exact_image_data(data)
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from(
            "<IIQQQQ", data, off)
        sections.append((name, typ, addr, offset, size))
    str_off = e_shoff + e_shstrndx * e_shentsize
    _, _, _, _, shstr_off, shstr_size = struct.unpack_from(
        "<IIQQQQ", data, str_off)
    shstr = data[shstr_off:shstr_off + shstr_size]

    def name_of(idx):
        end = shstr.index(b"\x00", idx)
        return shstr[idx:end].decode()

    return {name_of(n): (typ, addr, offset, size)
            for (n, typ, addr, offset, size) in sections}


def census(data):
    _exact_image_data(data)
    secs = section_headers(data)
    _, text_addr, text_off, text_size = secs[".text"]
    e8 = {t: [] for t in EXPECTED_CENSUS}
    e9 = {t: [] for t in EXPECTED_CENSUS}
    lea = {t: [] for t in EXPECTED_CENSUS}
    blob = data[text_off:text_off + text_size]
    va = text_addr
    end = text_addr + text_size
    i = 0
    while va < end:
        op = blob[i]
        if op in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", blob, i + 1)[0]
            tgt = va + 5 + rel
            if tgt in EXPECTED_CENSUS:
                (e8 if op == 0xE8 else e9)[tgt].append(va)
            va += 5
            i += 5
        elif op in (0x48, 0x4C) and blob[i + 1] == 0x8D:
            modrm = blob[i + 2]
            if (modrm & 0xC7) == 0x05:
                rel = struct.unpack_from("<i", blob, i + 3)[0]
                tgt = va + 7 + rel
                if tgt in EXPECTED_CENSUS:
                    lea[tgt].append(va)
                va += 7
                i += 7
            else:
                va += 1
                i += 1
        else:
            va += 1
            i += 1
    # .rela.dyn RELATIVE addends (type 8 on x86-64).
    _, _, rela_off, rela_size = secs[".rela.dyn"]
    got = []
    for j in range(0, rela_size, 24):
        r_offset, r_info, r_addend = struct.unpack_from(
            "<QQq", data, rela_off + j)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend in EXPECTED_CENSUS:
            got.append((hex(r_offset), hex(r_addend)))
    return e8, e9, lea, got


def check_manifest():
    manifest = os.path.join(PACKET_DIR, "MANIFEST.sha256")
    with open(manifest, encoding="utf-8") as f:
        entries = []
        for line in f:
            line = line.strip()
            if not line:
                continue
            digest, path = line.split(None, 1)
            entries.append((digest, path))
    for digest, path in entries:
        full = os.path.normpath(os.path.join(PACKET_DIR, path))
        with open(full, "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        if actual != digest:
            return False, "MANIFEST mismatch: %s" % path
    return True, "%d entries" % len(entries)


def run_checks(data):
    _exact_image_data(data)
    _exact_tables()
    failures = []
    if len(data) != EXPECTED_SIZE:
        failures.append("binary size %d != %d" % (len(data), EXPECTED_SIZE))
    if hashlib.sha256(data).hexdigest() != EXPECTED_SHA:
        failures.append("binary SHA mismatch")
    for name, start, end, strict in EXCERPTS:
        raw = va_bytes(data, start, end - start)
        with open(os.path.join(PACKET_DIR, name + ".hex"),
                  encoding="utf-8") as f:
            claimed = bytes.fromhex("".join(f.read().split()))
        if claimed != raw:
            failures.append("hex mismatch: %s" % name)
        body = objdump_body(start, end)
        with open(os.path.join(PACKET_DIR, name + ".objdump.txt"),
                  encoding="utf-8") as f:
            shipped = f.read().splitlines()
        if shipped != body:
            failures.append("objdump mismatch: %s" % name)
        got_strict = sum(1 for ln in body if STRICT_RE.match(ln))
        if got_strict != strict:
            failures.append("strict count %s: %d != %d"
                            % (name, got_strict, strict))
    for va, hexstr in KEY_BYTES:
        if va_bytes(data, va, len(bytes.fromhex(hexstr))).hex() != hexstr:
            failures.append("key bytes mismatch at %#x" % va)
    for va, tgt in CALL_TARGETS:
        raw = va_bytes(data, va, 5)
        if raw[0] != 0xE8:
            failures.append("not E8 at %#x" % va)
            continue
        got = va + 5 + struct.unpack("<i", raw[1:5])[0]
        if got != tgt:
            failures.append("call target %#x -> %#x != %#x" % (va, got, tgt))
    e8, e9, lea, got = census(data)
    for tgt, (exp_e8, exp_e9, exp_lea) in EXPECTED_CENSUS.items():
        if e8[tgt] != exp_e8 or e9[tgt] != exp_e9 or lea[tgt] != exp_lea:
            failures.append("census mismatch at %#x: E8 %s E9 %s LEA %s"
                            % (tgt, e8[tgt], e9[tgt], lea[tgt]))
    if got:
        failures.append("GOT hits: %s" % got)
    for name, start, end, _ in EXCERPTS:
        for ps, pe in PRIOR_RANGES:
            if start < pe and ps < end:
                failures.append("overlap %s with prior %#x..%#x"
                                % (name, ps, pe))
    ok, msg = check_manifest()
    if not ok:
        failures.append(msg)
    return failures, msg


def main():
    _exact_tables()
    data = load_binary()
    failures, manifest_msg = run_checks(data)
    if failures:
        for f in failures:
            print("FAIL: %s" % f)
        return 1
    total_bytes = sum(e - s for _, s, e, _ in EXCERPTS)
    total_strict = sum(s for *_, s in EXCERPTS)
    print("verifier: all checks passed (%d excerpts, %d key-byte sites, "
          "census %d E8 sites, MANIFEST %s)"
          % (len(EXCERPTS), len(KEY_BYTES),
             sum(len(v[0]) for v in EXPECTED_CENSUS.values()), manifest_msg))
    print("verifier: exhibit totals %d bytes, %d strict mnemonics"
          % (total_bytes, total_strict))
    return 0


if __name__ == "__main__":
    sys.exit(main())

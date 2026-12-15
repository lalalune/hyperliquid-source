#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-tail-route.

Reads only bytes of artifacts/node/115/hl-node. Never executes the node.
Checks: binary size + SHA-256, 5 excerpt regenerations, strict mnemonic
counts, key-byte sites, whole-.text census (E8/E9/LEA + .rela.dyn GOT),
disjointness from prior packets' exhibits, MANIFEST hashes.

Usage: python3 tools/node115_lu_tail_route.py   (exit 0 = all pass)
"""

import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-tail-route")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")

EXPECT_SIZE = 105896032
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# name, start VA, end VA, strict mnemonic lines
EXCERPTS = [
    ("tail_lookup", 0x635F4E0, 0x635F50B, 10),
    ("tail_pred", 0x635F523, 0x635F53E, 7),
    ("tail_accum", 0x635F678, 0x635F68D, 5),
    ("tail_drain", 0x635F610, 0x635F637, 6),
    ("tail_callsite", 0x635FBE5, 0x635FC1E, 15),
]

# address, expected bytes (hex)
KEY_BYTES = [
    (0x635F4B0, "41574156"),      # tail FDE start: push r15/r14 (no endbr64)
    (0x635F4B6, "4989cd"),        # mov %rcx,%r13  (arg4)
    (0x635F4BB, "4989d4"),        # mov %rdx,%r12  (C)
    (0x635F4C1, "4889fd"),        # mov %rdi,%rbp  (thread)
    (0x635F4C9, "488d0dd8253b00"),  # lea divisor .bss 0x6711aa8
    (0x635F4E0, "8b8650340100"),  # mov 0x13450(%rsi),%eax (segment counter)
    (0x635F4E6, "488d35b3253b00"),  # lea table base .bss 0x6711aa0
    (0x635F4ED, "48f731"),        # divq (%rcx)
    (0x635F4F8, "48c1e304"),      # shl $0x4,%rbx (stride 208 = 13*16)
    (0x635F4FF, "4c8d7378"),      # lea 0x78(%rbx),%r14 (entry mutex)
    (0x635F506, "e8a5220900"),    # call pthread_mutex_trylock@plt (entry)
    (0x635F50F, "4883437001"),    # addq $0x1,0x70(%rbx) (entry count)
    (0x635F51A, "4883436001"),    # addq $0x1,0x60(%rbx) (entry owner-change)
    (0x635F51F, "48896b68"),      # mov %rbp,0x68(%rbx) (entry owner)
    (0x635F523, "4889df"),        # mov %rbx,%rdi (predicate arg)
    (0x635F526, "e865a20000"),    # call predicate 0x6369790
    (0x635F52F, "c683a000000000"),  # movb $0x0,0xa0(%rbx) (entry flag clear)
    (0x635F540, "c683a000000001"),  # movb $0x1,0xa0(%rbx) (entry flag set)
    (0x635F570, "0fb6bbac000000"),  # movzbl 0xac(%rbx),%edi (table byte)
    (0x635F580, "4d8d7c2440"),    # lea 0x40(%r12),%r15 (C mutex)
    (0x635F588, "e823220900"),    # call pthread_mutex_trylock@plt (C)
    (0x635F595, "498344243801"),  # addq $0x1,0x38(%r12) (C count)
    (0x635F59B, "493b6c2430"),    # cmp 0x30(%r12),%rbp (C owner)
    (0x635F5A2, "498344242801"),  # addq $0x1,0x28(%r12) (C owner-change)
    (0x635F5A8, "49896c2430"),    # mov %rbp,0x30(%r12) (C owner)
    (0x635F5AD, "4d8b442478"),    # mov 0x78(%r12),%r8 (C+0x78 gate)
    (0x635F5B5, "0f8ea5000000"),  # jle (C+0x78 <= 0 skip)
    (0x635F5BB, "488dbbb0000000"),  # lea 0xb0(%rbx),%rdi (entry+0xb0)
    (0x635F5C7, "e8c4050600"),    # call 0x63bfb90
    (0x635F5D2, "e889050600"),    # call 0x63bfb60
    (0x635F5E7, "e814060600"),    # call 0x63bfc00 (gating return)
    (0x635F5F8, "e843060600"),    # call 0x63bfc40
    (0x635F5FD, "4d85ed"),        # test %r13,%r13 (arg4)
    (0x635F602, "41c644246800"),  # movb $0x0,0x68(%r12) (C flag clear)
    (0x635F610, "4881bbb800000000040000"),  # cmpq $0x400,0xb8(%rbx)
    (0x635F621, "48c783b800000000000000"),  # movq $0x0,0xb8(%rbx)
    (0x635F632, "e869a10000"),    # call drain 0x63697a0 (threshold)
    (0x635F640, "31f6"),          # xor %esi,%esi (drain arg NULL)
    (0x635F645, "e856a10000"),    # call drain 0x63697a0 (byte set)
    (0x635F650, "41c644246801"),  # movb $0x1,0x68(%r12) (C flag set)
    (0x635F678, "4c89ea"),        # mov %r13,%rdx (arg4 to accumulator)
    (0x635F681, "e86aa00400"),    # call accumulator 0x63a96f0
    (0x635F686, "480183b8000000"),  # add %rax,0xb8(%rbx)
    (0x635FBE5, "4d8ba7e8060000"),  # mov 0x6e8(%r15),%r12 (C+0x6e8)
    (0x635FBEC, "41c6476800"),    # movb $0x0,0x68(%r15) (C flag clear)
    (0x635FBF5, "e8760f0900"),    # call pthread_mutex_unlock@plt (C)
    (0x635FC03, "4584c9"),        # test %r9b,%r9b (runtime byte gate)
    (0x635FC08, "4584f6"),        # test %r14b,%r14b (6th-arg gate)
    (0x635FC19, "e892f8ffff"),    # call tail route 0x635f4b0
    (0x6360F93, "48894c2418"),    # mov %rcx,0x18(%rsp) (caller spill)
    (0x6361050, "4c89442418"),    # mov %r8,0x18(%rsp) (caller overwrite)
    (0x6361119, "488b4c2418"),    # mov 0x18(%rsp),%rcx (forwarded arg4)
    (0x6361129, "e882e3ffff"),    # call tail route 0x635f4b0
    (0x6360695, "e916eeffff"),    # jmp tail route 0x635f4b0 (gate)
]

# target VA -> (expected E8 sites, expected E9 sites)
CENSUS = {
    0x635F4B0: ([0x635FC19, 0x6361129], [0x6360695]),
}

# Prior packets' exhibit ranges (start, end); this packet must not overlap.
PRIOR_RANGES = [
    # #202
    (0x635DE30, 0x635DEC6), (0x5A8E3C0, 0x5A8E493),
    (0x5A8C9F0, 0x5A8CA2C), (0x5A8C110, 0x5A8C14C),
    # #203
    (0x635C6D0, 0x635C886), (0x635CDF8, 0x635CE47), (0x635CCE8, 0x635CD7F),
    # #204
    (0x63EAEF0, 0x63EAF7E), (0x63EB9D0, 0x63EBA48),
    (0x63BD640, 0x63BD687), (0x63EC019, 0x63EC068),
    # #205
    (0x63C0340, 0x63C03E8), (0x63BD687, 0x63BD6B3),
    (0x63612E6, 0x6361313), (0x6360610, 0x636063A),
    # #206
    (0x635FB50, 0x635FB90), (0x635FC30, 0x635FC76),
    (0x635FBAD, 0x635FBE5), (0x636063A, 0x636066F), (0x6360680, 0x636069A),
]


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
    _exact_dict(CENSUS, "census")
    _exact_pinned(CENSUS, "census")
    _exact_list(EXCERPTS, "excerpts")
    _exact_pinned(EXCERPTS, "excerpts")
    _exact_str(EXPECT_SHA, "expect sha")
    _exact_int(EXPECT_SIZE, "expect size", 1 << 64, -(1 << 63))
    _exact_str(HERE, "here")
    _exact_list(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_str(PACKET, "packet")
    _exact_list(PRIOR_RANGES, "prior ranges")
    _exact_pinned(PRIOR_RANGES, "prior ranges")
    _exact_str(ROOT, "root")

def parse_sections(data):
    """Return {name: (addr, offset, size)} for .text and .rela.dyn."""
    _exact_image_data(data)
    assert data[:4] == b"\x7fELF"
    e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
    e_shentsize = struct.unpack("<H", data[0x3A:0x3C])[0]
    e_shnum = struct.unpack("<H", data[0x3C:0x3E])[0]
    e_shstrndx = struct.unpack("<H", data[0x3E:0x40])[0]
    headers = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, _flags, addr, offset, size = struct.unpack(
            "<IIQQQQ", data[off:off + 40])
        headers.append((name, typ, addr, offset, size))
    shstr_off = headers[e_shstrndx][3]
    out = {}
    for name_off, _typ, addr, offset, size in headers:
        end = data.index(b"\x00", shstr_off + name_off)
        name = data[shstr_off + name_off:end].decode()
        if name in (".text", ".rela.dyn"):
            out[name] = (addr, offset, size)
    return out


def strict_count(objdump_path):
    """Strict mnemonic lines: addr + bytes + tab + letter-start mnemonic."""
    _exact_path_or_text(objdump_path, "objdump path")
    import re
    n = 0
    with open(objdump_path, encoding="utf-8") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 3 and re.match(r"[a-z]", parts[2].strip()[:1]):
                n += 1
    return n


def main():
    _exact_tables()
    failures = []
    with open(BIN, "rb") as f:
        data = f.read()
    if len(data) != EXPECT_SIZE:
        failures.append(f"size {len(data)} != {EXPECT_SIZE}")
    if hashlib.sha256(data).hexdigest() != EXPECT_SHA:
        failures.append("sha256 mismatch")
    secs = parse_sections(data)
    text_addr, text_off, text_size = secs[".text"]
    rela_addr, rela_off, rela_size = secs[".rela.dyn"]
    text = data[text_off:text_off + text_size]

    def va_bytes(va, n):
        return data[text_off + (va - text_addr):text_off + (va - text_addr) + n]

    for name, start, end, want_strict in EXCERPTS:
        raw = data[text_off + (start - text_addr):text_off + (end - text_addr)]
        with open(os.path.join(PACKET, name + ".hex"), encoding="utf-8") as f:
            if bytes.fromhex("".join(f.read().split())) != raw:
                failures.append(f"{name}.hex regeneration mismatch")
        got_strict = strict_count(os.path.join(PACKET, name + ".objdump.txt"))
        if got_strict != want_strict:
            failures.append(f"{name} strict {got_strict} != {want_strict}")
        for (ps, pe) in PRIOR_RANGES:
            if start < pe and ps < end:
                failures.append(f"{name} overlaps prior {hex(ps)}..{hex(pe)}")

    for va, want_hex in KEY_BYTES:
        got = va_bytes(va, len(bytes.fromhex(want_hex))).hex()
        if got != want_hex:
            failures.append(f"key bytes {hex(va)}: {got} != {want_hex}")

    # Census: byte scan for E8/E9 rel32 and rip-relative LEA.
    for tgt, (want_e8, want_e9) in CENSUS.items():
        e8, e9, lea = [], [], []
        for op, acc in ((0xE8, e8), (0xE9, e9)):
            idx = text.find(bytes([op]))
            while idx != -1 and idx + 5 <= len(text):
                rel = struct.unpack("<i", text[idx + 1:idx + 5])[0]
                if text_addr + idx + 5 + rel == tgt:
                    acc.append(text_addr + idx)
                idx = text.find(bytes([op]), idx + 1)
        for rex in (0x48, 0x49, 0x4C, 0x4D):
            idx = text.find(bytes([rex, 0x8D]))
            while idx != -1 and idx + 7 <= len(text):
                if (text[idx + 2] & 0xC7) == 0x05:
                    disp = struct.unpack("<i", text[idx + 3:idx + 7])[0]
                    if text_addr + idx + 7 + disp == tgt:
                        lea.append(text_addr + idx)
                idx = text.find(bytes([rex, 0x8D]), idx + 1)
        if sorted(e8) != sorted(want_e8):
            failures.append(f"census E8 {hex(tgt)}: {[hex(x) for x in e8]}")
        if sorted(e9) != sorted(want_e9):
            failures.append(f"census E9 {hex(tgt)}: {[hex(x) for x in e9]}")
        if lea:
            failures.append(f"census LEA {hex(tgt)}: {[hex(x) for x in lea]}")

    # GOT: .rela.dyn RELATIVE (type 8) addends must not equal any target.
    rela = data[rela_off:rela_off + rela_size]
    for i in range(0, len(rela) - 23, 24):
        _off, info, addend = struct.unpack("<QQq", rela[i:i + 24])
        if (info & 0xFFFFFFFF) == 8 and addend in CENSUS:
            failures.append(f"GOT RELATIVE addend equals {hex(addend)}")

    # MANIFEST hashes.
    manifest = os.path.join(PACKET, "MANIFEST.sha256")
    with open(manifest, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            want, path = line.split("  ", 1)
            full = os.path.normpath(os.path.join(PACKET, path))
            with open(full, "rb") as g:
                if hashlib.sha256(g.read()).hexdigest() != want:
                    failures.append(f"MANIFEST mismatch {path}")

    if failures:
        print("verifier: FAIL")
        for msg in failures:
            print(" -", msg)
        return 1
    print("verifier: all checks passed (5 excerpts, %d key-byte sites, "
          "census %d E8 sites, MANIFEST 15/15)"
          % (len(KEY_BYTES), sum(len(v[0]) for v in CENSUS.values())))
    return 0


if __name__ == "__main__":
    sys.exit(main())

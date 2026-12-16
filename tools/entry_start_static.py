#!/usr/bin/env python3
"""RE-001: node115 program entry point `_start` and its Rust `main` handoff, static only.

Static byte-anchored reconstruction of the authenticated node #115 entry chain:
the ELF entry `_start`, its glibc `__libc_start_main` call, and the Rust
`main` shim that tail-calls `std::rt::lang_start_internal`. No captured code is
executed; only file-backed bytes, RIP displacements and dynamic relocations are
read. Boundaries come from the authenticated FDE index, not inferred sizes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents

TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-001-node115-entry-start'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032

# Authenticated FDE-bounded entry function and the Rust main shim it names.
START = (0x1419300, 0x1419326)
START_SHA = 'cf432d50b96a11a67b03f671fe51599dd44a6b9c5a009eefba514c487d9e23bd'
MAIN = (0x2cef8f0, 0x2cef917)
MAIN_SHA = 'c0621248d6ec3fd7ae1ee2df6b09bdd79541219362b313e5567717eb8f59a5c9'

# Exact opcode bytes at each instruction boundary. A single changed byte in any
# anchored row changes the extracted relation and is rejected before output.
START_ANCHORS = [
    (0x1419300, 'f30f1efa'),    # endbr64
    (0x1419304, '31ed'),        # xor ebp,ebp
    (0x1419306, '4989d1'),      # mov r9,rdx            (r9 = rtld_fini)
    (0x1419309, '5e'),          # pop rsi               (rsi = argc)
    (0x141930a, '4889e2'),      # mov rdx,rsp           (rdx = argv)
    (0x141930d, '4883e4f0'),    # and rsp,-16
    (0x1419311, '50'),          # push rax
    (0x1419312, '54'),          # push rsp              (stack_end on stack)
    (0x1419313, '4531c0'),      # xor r8d,r8d           (r8 = fini = NULL)
    (0x1419316, '31c9'),        # xor ecx,ecx           (rcx = init = NULL)
    (0x1419318, '488d3d'),      # lea rdi,[rip+disp]    (rdi = main)
    (0x141931f, 'ff15'),        # call [rip+disp]       (__libc_start_main)
    (0x1419325, 'f4'),          # hlt
]
MAIN_ANCHORS = [
    (0x2cef8f0, '50'),          # push rax              (align + slot for &main)
    (0x2cef8f1, '4889f1'),      # mov rcx,rsi           (rcx = argv)
    (0x2cef8f4, '4863d7'),      # movsxd rdx,edi        (rdx = argc, sign-extended)
    (0x2cef8f7, '488d05'),      # lea rax,[rip+disp]    (rax = user main fn)
    (0x2cef8fe, '48890424'),    # mov [rsp],rax         (store fn ptr = &dyn Fn data)
    (0x2cef902, '488d35'),      # lea rsi,[rip+disp]    (rsi = &dyn Fn vtable)
    (0x2cef909, '4889e7'),      # mov rdi,rsp           (rdi = &dyn Fn data ptr)
    (0x2cef90c, '4531c0'),      # xor r8d,r8d           (r8 = sigpipe = 0)
    (0x2cef90f, 'ff15'),        # call [rip+disp]       (lang_start_internal)
    (0x2cef915, '59'),          # pop rcx
    (0x2cef916, 'c3'),          # ret                   (returns i32 exit code)
]

# Expected resolved RIP targets: (anchor VA, opcode length) -> resolved VA.
# Each anchor encodes a 4-byte signed displacement after its opcode; the target
# is the instruction's end VA plus that displacement.
START_RIP = {0x1419318: ('main', 0x2cef8f0), 0x141931f: ('libc_start_main_got', 0x64df458)}
MAIN_RIP = {0x2cef8f7: ('user_main', 0x2cd8370),
            0x2cef902: ('dyn_fn_vtable', 0x6440b48),
            0x2cef90f: ('lang_start_internal_got', 0x64e6c30)}

GLOB_DAT = 6
RELATIVE = 8
# __libc_start_main is an undefined dynamic symbol bound through a GLOB_DAT slot;
# lang_start_internal is an internal function bound through a RELATIVE slot.
LIBC_SLOT = 0x64df458
LANG_SLOT = 0x64e6c30
LANG_START_INTERNAL = 0x5c99970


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
        if not -(1 << 512) <= value <= (1 << 512):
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


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_int(GLOB_DAT, "glob dat", 1 << 512, -(1 << 512))
    _exact_int(LANG_SLOT, "lang slot", 1 << 512, -(1 << 512))
    _exact_int(LANG_START_INTERNAL, "lang start internal", 1 << 512, -(1 << 512))
    _exact_int(LIBC_SLOT, "libc slot", 1 << 512, -(1 << 512))
    _exact_tuple(MAIN, "main")
    _exact_pinned(MAIN, "main")
    _exact_list(MAIN_ANCHORS, "main anchors")
    _exact_pinned(MAIN_ANCHORS, "main anchors")
    _exact_dict(MAIN_RIP, "main rip")
    _exact_pinned(MAIN_RIP, "main rip")
    _exact_str(MAIN_SHA, "main sha")
    _exact_path(PACKET, "packet")
    _exact_int(RELATIVE, "relative", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_tuple(START, "start")
    _exact_pinned(START, "start")
    _exact_list(START_ANCHORS, "start anchors")
    _exact_pinned(START_ANCHORS, "start anchors")
    _exact_dict(START_RIP, "start rip")
    _exact_pinned(START_RIP, "start rip")
    _exact_str(START_SHA, "start sha")
    _exact_path(TARGET, "target")

def read(data, va, n):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + n <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError('expected unique file-backed mapping')
    s = matches[0]
    off = s['offset'] + va - s['address']
    return off, bytes(data[off:off + n])


def rip_target(data, site, opcode_len):
    """Resolve a RIP-relative displacement: end-of-instruction VA + signed disp32."""
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(opcode_len, "opcode_len", 1 << 512, -(1 << 512))
    end = site + opcode_len + 4
    disp = struct.unpack('<i', read(data, site + opcode_len, 4)[1])[0]
    return end + disp


def anchors_ok(data, anchors):
    _exact_image_data(data, "data")
    if type(anchors) not in (list, tuple):
        raise ValueError("anchors must be an exact list or tuple")
    for site, raw in anchors:
        b = bytes.fromhex(raw)
        if read(data, site, len(b))[1] != b:
            raise ValueError(f'entry opcode changed at {site:#x}')


def relocations(data):
    _exact_image_data(data, "data")
    s = next(s for s in sections(data) if s['name'] == '.rela.dyn')
    return {o: (i, v) for o, i, v in struct.iter_unpack('<QQq', data[s['offset']:s['offset'] + s['size']])}


def dynsym_name(data, index):
    _exact_image_data(data, "data")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    syms = next(s for s in sections(data) if s['name'] == '.dynsym')
    strs = next(s for s in sections(data) if s['name'] == '.dynstr')
    name_off = struct.unpack_from('<I', data, syms['offset'] + index * 24)[0]
    base = strs['offset'] + name_off
    end = data.find(b'\0', base)
    return data[base:end].decode('ascii')


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    # The ELF entry VA must name _start; it is also what loaders transfer to.
    entry = struct.unpack_from('<Q', data, 24)[0]
    if entry != START[0]:
        raise ValueError('ELF e_entry is not the mapped _start')

    anchors_ok(data, START_ANCHORS)
    anchors_ok(data, MAIN_ANCHORS)

    # RIP targets resolve to the expected function/slot addresses.
    for site, (name, expected) in START_RIP.items():
        opcode_len = 3 if name == 'main' else 2  # lea rdi vs call [rip]
        if rip_target(data, site, opcode_len) != expected:
            raise ValueError(f'_start RIP target {name} changed')
    for site, (name, expected) in MAIN_RIP.items():
        opcode_len = 2 if name == 'lang_start_internal_got' else 3
        if rip_target(data, site, opcode_len) != expected:
            raise ValueError(f'main RIP target {name} changed')

    # __libc_start_main binds through a GLOB_DAT slot to the versioned dynamic
    # symbol; lang_start_internal binds through a RELATIVE slot to its body.
    rels = relocations(data)
    libc = rels.get(LIBC_SLOT)
    if libc is None or libc[0] & 0xffffffff != GLOB_DAT or libc[1] != 0:
        raise ValueError('libc_start_main relocation changed')
    if dynsym_name(data, libc[0] >> 32) != '__libc_start_main':
        raise ValueError('libc_start_main dynamic symbol changed')
    lang = rels.get(LANG_SLOT)
    if lang is None or lang[0] != RELATIVE or lang[1] != LANG_START_INTERNAL:
        raise ValueError('lang_start_internal relocation changed')

    # Boundaries are authenticated by the FDE index, not inferred sizes.
    _, fdes, _ = fde_extents(data)
    frames = {(f['start'], f['end']) for f in fdes}
    if START not in frames:
        raise ValueError('_start FDE extent changed')

    owners = []
    for (a, b), expected_sha in ((START, START_SHA), (MAIN, MAIN_SHA)):
        off, body = read(data, a, b - a)
        got = hashlib.sha256(body).hexdigest()
        if got != expected_sha:
            raise ValueError('entry instruction bytes changed')
        owners.append({'start': hex(a), 'end': hex(b), 'bytes': b - a,
                       'file_offset': hex(off), 'sha256': got,
                       'has_fde': (a, b) in frames})

    return {
        'target_sha256': SHA,
        'entry_va': hex(entry),
        'owners': owners,
        'start_handoff': {
            'callee': '__libc_start_main@GLIBC_2.34',
            'callee_got_slot': hex(LIBC_SLOT),
            'relocation': 'R_X86_64_GLOB_DAT',
            'arguments': {
                'rdi_main': hex(START_RIP[0x1419318][1]),
                'rsi_argc': 'popped from stack at 0x1419309',
                'rdx_argv': 'rsp after argc pop (0x141930a)',
                'rcx_init': 0,
                'r8_fini': 0,
                'r9_rtld_fini': 'entry rdx (0x1419306)',
                'stack_end': 'push rsp at 0x1419312',
            },
        },
        'main_shim': {
            'role': 'Rust std::rt::lang_start lowering of fn main',
            'callee': 'std::rt::lang_start_internal',
            'callee_got_slot': hex(LANG_SLOT),
            'relocation': 'R_X86_64_RELATIVE',
            'callee_body': hex(LANG_START_INTERNAL),
            'arguments': {
                'main_dyn_fn_data': hex(MAIN_RIP[0x2cef8f7][1]),
                'main_dyn_fn_vtable': hex(MAIN_RIP[0x2cef902][1]),
                'argc_rdx': 'movsxd edi (0x2cef8f4)',
                'argv_rcx': 'mov rsi (0x2cef8f1)',
                'sigpipe_r8': 0,
            },
            'returns': 'i32 exit code in eax',
        },
        'captured_code_executed': False,
        'limits': ('Entry and main-shim control/argument relation only. The glibc '
                   '__libc_start_main body, lang_start_internal body, the user main at '
                   '0x2cd8370, runtime side effects and any Rust reconstruction gate '
                   'remain unproved. No captured code is executed.'),
    }


def generate(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = binary.read_bytes()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('expected pinned node115')
    report = analyze(data)
    output.mkdir(parents=True, exist_ok=True)
    frame_lines = []
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory) / 'node115.elf'
        snapshot.write_bytes(data)
        frames = subprocess.check_output(['readelf', '-wf', str(snapshot)], text=True)
        for a, b in (START, MAIN):
            rows = [l for l in frames.splitlines() if f'pc={a:016x}..{b:016x}' in l]
            frame_lines.extend(rows)  # MAIN may have no FDE; that is recorded, not required.
            asm = subprocess.check_output(
                ['objdump', '-d', '-M', 'intel', '--insn-width=16',
                 f'--start-address={a:#x}', f'--stop-address={b:#x}', str(snapshot)], text=True)
            (output / f'{a:x}.objdump.txt').write_bytes(
                asm.replace(str(snapshot), '<authenticated-node115>').encode('utf-8'))
        raw = subprocess.check_output(['readelf', '-rW', str(snapshot)], text=True)
        rows = [l for l in raw.splitlines()
                if l.startswith(f'{LIBC_SLOT:016x} ') or l.startswith(f'{LANG_SLOT:016x} ')]
        if len(rows) != 2:
            raise ValueError('native entry relocation disagreement')
        (output / 'selected-relocations.txt').write_bytes(('\n'.join(rows) + '\n').encode('utf-8'))
    (output / 'frames.txt').write_bytes(('\n'.join(frame_lines) + '\n').encode('utf-8'))
    (output / 'records.json').write_bytes((json.dumps(report, indent=2) + '\n').encode('utf-8'))
    return report


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary', type=Path, default=TARGET)
    ap.add_argument('--output', type=Path, default=ROOT / 'work/entry-start115')
    args = ap.parse_args()
    r = generate(args.binary, args.output)
    print(json.dumps({'functions': len(r['owners']),
                      'bytes': sum(x['bytes'] for x in r['owners']), 'executed': False}))

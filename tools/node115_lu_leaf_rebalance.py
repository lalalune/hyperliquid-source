#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-leaf-rebalance.

Checks the node #115 binary (never executed) against the packet:
binary digest/size, FDE bytes and hashes, body/tail split, ret byte,
pinned opcode sites (via the packet objdump), GOT relocations, panic
Locations, direct-caller census, and packet/records agreement.
Returns exit 0 only when every check passes.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SIZE = 105896032
FDE_START = 0x4D24790
FDE_END = 0x4D24F68
RET_ADDR = 0x4D24A46
FDE_SHA256 = "01c9a71131bfd73b82c18f003c8eaef6d6916568be522e6f8dcbb27df46349c1"
BODY_SHA256 = "e04c61b08e03affa861426c717e4fa2b59bce128e0dca02eee4c06bbff1ddc0a"
BODY_BYTES = 695
TAIL_BYTES = 1313
TOTAL_INSTRS = 467
BODY_INSTRS = 168
TAIL_INSTRS = 299
NOPS = 5

# (address, substring that must appear in the objdump line)
SPOT_CHECKS = [
    (0x4D247AE, "mov    rbp,QWORD PTR [rsi]"),
    (0x4D247B5, "movzx  ebx,WORD PTR [rbp+0xe6]"),
    (0x4D247F4, "call   r14"),
    (0x4D24829, "call   r14"),
    (0x4D24832, "mov    WORD PTR [rbp+0xe6],ax"),
    (0x4D2483E, "cmp    ax,0x4"),
    (0x4D2485C, "movzx  edx,WORD PTR [rsi+0xe4]"),
    (0x4D2486F, "mov    rsi,QWORD PTR [rax+rdx*8+0xe0]"),
    (0x4D248BB, "cmp    ebx,0xc"),
    (0x4D24967, "call   4ca2500"),
    (0x4D2497B, "call   4c93c20"),
    (0x4D249AC, "call   4c9b3b0"),
    (0x4D24A65, "call   QWORD PTR [rip+"),
    (0x4D24A6B, "movzx  eax,WORD PTR [rbx+0xe6]"),
    (0x4D24A88, "je     4d24eec"),
    (0x4D24C08, "mov    DWORD PTR [r14+r13*4+0xb8],r15d"),
    (0x4D24DAA, "dec    WORD PTR [rbx+0xe6]"),
    (0x4D24EEC, "test   rax,rax"),
    (0x4D24EFA, "mov    BYTE PTR [rax],0x1"),
    (0x4D24F36, "lea    rdi,[rip+"),
    (0x4D24F49, "call   QWORD PTR [rip+"),
    (0x4D24F62, "call   QWORD PTR [rip+"),
]

# GOT slot -> expected relocation target description
GOT_CHECKS = {
    0x64DF568: "memmove@GLIBC_2.2.5",
    0x64DF508: "memcpy@GLIBC_2.14",
    0x64DF4A0: "635de30",
    0x64DF6B8: "1680e80",
    0x64DF730: "1680e60",
}

# Location struct VA -> (file string VA, file len, line, col)
LOCATIONS = {
    0x649A510: (0x4344F8, 91, 1360, 31),
    0x649A540: (0x4344F8, 91, 1876, 5),
}

E8_CALLERS = {
    0x4D35C75: "e816ebfeff",
    0x4D35D5B: "e830eafeff",
}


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
    _exact_str(BINARY_SHA256, "binary sha256")
    _exact_int(BINARY_SIZE, "binary size", 1 << 64, -(1 << 63))
    _exact_int(BODY_BYTES, "body bytes", 1 << 64, -(1 << 63))
    _exact_int(BODY_INSTRS, "body instrs", 1 << 64, -(1 << 63))
    _exact_str(BODY_SHA256, "body sha256")
    _exact_dict(E8_CALLERS, "e8 callers")
    _exact_pinned(E8_CALLERS, "e8 callers")
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_str(FDE_SHA256, "fde sha256")
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_dict(GOT_CHECKS, "got checks")
    _exact_pinned(GOT_CHECKS, "got checks")
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_int(NOPS, "nops", 1 << 64, -(1 << 63))
    _exact_int(RET_ADDR, "ret addr", 1 << 64, -(1 << 63))
    _exact_list(SPOT_CHECKS, "spot checks")
    _exact_pinned(SPOT_CHECKS, "spot checks")
    _exact_int(TAIL_BYTES, "tail bytes", 1 << 64, -(1 << 63))
    _exact_int(TAIL_INSTRS, "tail instrs", 1 << 64, -(1 << 63))
    _exact_int(TOTAL_INSTRS, "total instrs", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    raise AssertionError(msg)


def text_range(binary_path):
    _exact_str(binary_path, "binary path")
    _exact_tables()
    out = subprocess.run(["readelf", "-S", binary_path],
                         capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r"\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s*$", line)
        if m and i + 1 < len(lines):
            size_m = re.search(r"^\s+([0-9a-f]+)\s+", lines[i + 1])
            if size_m:
                addr, off = (int(x, 16) for x in m.groups())
                return addr, off, int(size_m.group(1), 16)
    fail("no .text section found")


def relocations(binary_path):
    _exact_str(binary_path, "binary path")
    _exact_tables()
    out = subprocess.run(["readelf", "-r", binary_path],
                         capture_output=True, text=True, check=True).stdout
    relocs = {}
    for line in out.splitlines():
        m = re.match(r"([0-9a-f]+)\s+\S+\s+(\S+)\s+(?:\S+\s+)?([0-9a-f]+)?", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        typ = m.group(2)
        addend = m.group(3)
        relocs[addr] = (typ, addend, line.strip())
    return out, relocs


def verify(root, packet_dir, binary_path):
    _exact_str(root, "root")
    _exact_str(packet_dir, "packet dir")
    _exact_str(binary_path, "binary path")
    _exact_tables()
    data = open(binary_path, "rb").read()
    if len(data) != BINARY_SIZE:
        fail(f"binary size {len(data)} != {BINARY_SIZE}")
    if hashlib.sha256(data).hexdigest() != BINARY_SHA256:
        fail("binary digest mismatch")

    def va_bytes(va, n):
        # .text VA -> file offset VA - 0x1000
        return data[va - 0x1000:va - 0x1000 + n]

    fde = va_bytes(FDE_START, FDE_END - FDE_START)
    if len(fde) != 2008:
        fail("FDE length mismatch")
    if hashlib.sha256(fde).hexdigest() != FDE_SHA256:
        fail("FDE digest mismatch")
    body = va_bytes(FDE_START, BODY_BYTES)
    if hashlib.sha256(body).hexdigest() != BODY_SHA256:
        fail("body digest mismatch")
    if body[-1:] != b"\xc3":
        fail("body does not end with ret")
    if FDE_END - (RET_ADDR + 1) != TAIL_BYTES:
        fail("tail length mismatch")

    # Packet hex agreement.
    hex_text = open(os.path.join(packet_dir, "fde4790.hex")).read().strip()
    if bytes.fromhex(hex_text) != fde:
        fail("packet hex does not match binary FDE bytes")

    # Packet objdump agreement: pinned sites + counts.
    objdump_lines = open(os.path.join(packet_dir, "fde4790.objdump.txt")).read().splitlines()
    by_addr = {}
    for line in objdump_lines:
        m = re.match(r"\s+([0-9a-f]+):\t", line)
        if m:
            by_addr[int(m.group(1), 16)] = line
    for addr, needle in SPOT_CHECKS:
        line = by_addr.get(addr)
        if line is None or needle not in line:
            fail(f"spot check failed at {hex(addr)}: {line!r}")
    instrs = [l for l in objdump_lines if re.match(r"\s+[0-9a-f]+:\t", l)]
    if len(instrs) != TOTAL_INSTRS:
        fail(f"instruction count {len(instrs)} != {TOTAL_INSTRS}")
    body_instrs = [l for l in instrs
                   if int(l.split(":")[0].strip(), 16) < RET_ADDR + 1]
    if len(body_instrs) != BODY_INSTRS:
        fail(f"body instruction count {len(body_instrs)} != {BODY_INSTRS}")
    if len(instrs) - len(body_instrs) != TAIL_INSTRS:
        fail("tail instruction count mismatch")
    if sum(1 for l in instrs if "\tnop" in l or " nop " in l) != NOPS:
        fail("nop count mismatch")

    # GOT relocations.
    reloc_text, relocs = relocations(binary_path)
    for slot, want in GOT_CHECKS.items():
        typ, addend, raw = relocs.get(slot, (None, None, ""))
        if want.startswith("mem") or want.startswith("memcpy"):
            if want not in raw:
                fail(f"GOT {hex(slot)} resolution mismatch: {raw!r}")
        else:
            if addend != want:
                fail(f"GOT {hex(slot)} addend {addend} != {want}")

    # Panic Locations: inline len/line/col + file string via reloc addend.
    for loc_va, (file_va, file_len, line_no, col_no) in LOCATIONS.items():
        off = loc_va - 0x2000
        q0, ln, line, col = struct.unpack_from("<QQII", data, off)
        typ, addend, _ = relocs.get(loc_va, (None, None, ""))
        if addend != f"{file_va:x}":
            fail(f"Location {hex(loc_va)} file addend {addend} != {hex(file_va)}")
        if (ln, line, col) != (file_len, line_no, col_no):
            fail(f"Location {hex(loc_va)} fields {(ln, line, col)} != {(file_len, line_no, col_no)}")
        if data[file_va:file_va + file_len] != (
                b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
                b"/library/alloc/src/collections/btree/node.rs"):
            fail(f"Location {hex(loc_va)} file string mismatch")

    # Panic message leading literals.
    if data[0x9133DB:0x9133DB + 61] != (
            b"internal error: entered unreachable code: empty internal node"):
        fail("panic message 0x9133db mismatch")
    if data[0x913439:0x913439 + 40] != b"assertion failed: src.len() == dst.len()":
        fail("panic message 0x913439 mismatch")

    # Direct E8 caller census over all of .text.
    text_addr, text_off, text_size = text_range(binary_path)
    text = data[text_off:text_off + text_size]
    found = {}
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel = struct.unpack_from("<i", text, i + 1)[0]
            va = text_addr + i
            if va + 5 + rel == FDE_START:
                found[va] = text[i:i + 5].hex()
    if found != {k: v for k, v in E8_CALLERS.items()}:
        fail(f"E8 caller census mismatch: {found}")

    # No GOT slot resolves to the leaf op.
    for addr, (typ, addend, raw) in relocs.items():
        if addend == f"{FDE_START:x}":
            fail(f"unexpected GOT relocation to leaf op at {hex(addr)}")

    # Records agreement on the headline numbers.
    rec = json.load(open(os.path.join(packet_dir, "records.json")))
    leaf = rec["leaf_op"]
    if (leaf["bytes"], leaf["body_bytes"], leaf["tail_bytes"],
            leaf["total_instructions"], leaf["body_instructions"],
            leaf["tail_instructions"], leaf["nops"],
            leaf["full_sha256"], leaf["body_sha256"]) != (
            2008, BODY_BYTES, TAIL_BYTES, TOTAL_INSTRS, BODY_INSTRS,
            TAIL_INSTRS, NOPS, FDE_SHA256, BODY_SHA256):
        fail("records.json headline numbers mismatch")

    print(json.dumps({
        "fde": {"start": hex(FDE_START), "end": hex(FDE_END), "bytes": 2008,
                "body_bytes": BODY_BYTES, "tail_bytes": TAIL_BYTES},
        "census": {"e8_callers": len(found), "got_sites": 0},
        "flag": {"store": "0x4d24efa", "condition": "root count == 0"},
        "second_counter": {"offset": "+0xe4", "meaning": "child index in parent"},
    }, indent=2))
    return 0


def main():
    _exact_tables()
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    packet_dir = os.path.join(root, "research", "work-items",
                              "RE-001-node115-lu-leaf-rebalance")
    binary_path = os.path.join(root, "artifacts", "node", "115", "hl-node")
    try:
        return verify(root, packet_dir, binary_path)
    except AssertionError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

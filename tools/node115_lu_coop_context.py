#!/usr/bin/env python3
"""Verify the RE-001-node115-lu-coop-context packet against node #115.

Static only: reads the node binary and the packet files, never executes the
node. Exits non-zero on the first failed check.
"""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-coop-context"
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"

NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_SIZE = 105896032
COOP = (0x5CF3B90, 0x5CF3C32)
COOP_SHA = "4e1e4bdf5cc0958d8dcda1d39d881129a4e7da55b093d24049090e460c5c20ab"
PROCEED = (0x5CFC310, 0x5CFC3D3)
PROCEED_SHA = "324f8fca50735d84a2e13d3c3d667b274a06ccd412587091544846b7a3122a81"
GOT_EXPECTED = {
    0x64E0520: 0x5CF3B90,   # helper (and 51 other sites) -> coop callee
    0x64E0510: 0x5CA0D20,   # TLS init, shared with the helper
    0x64E1090: 0x1680BA0,   # coop budget panic
    0x64E12E0: 0x1680B70,   # proceed landing-pad call
    0x64DF4C0: 0x1680CAB,   # landing-pad cleanup
    0x64ECC20: 0x5CE7020,   # proceed vec grow
}
LOC_EXPECTED = [
    # (slot, file suffix, length, line, col)
    (0x64C6648, "tokio/src/task/coop/mod.rs", 0x40, 397, 13),
    (0x64C6380, "tokio/src/runtime/scheduler/multi_thread/worker.rs", 0x58, 922, 22),
    (0x64C6DE8, "tokio/src/runtime/scheduler/defer.rs", 0x4A, 16, 42),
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
    _exact_tuple(COOP, "coop")
    _exact_pinned(COOP, "coop")
    _exact_str(COOP_SHA, "coop sha")
    _exact_dict(GOT_EXPECTED, "got expected")
    _exact_pinned(GOT_EXPECTED, "got expected")
    _exact_list(LOC_EXPECTED, "loc expected")
    _exact_pinned(LOC_EXPECTED, "loc expected")
    _exact_path(NODE, "node")
    _exact_str(NODE_SHA, "node sha")
    _exact_int(NODE_SIZE, "node size", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_tuple(PROCEED, "proceed")
    _exact_pinned(PROCEED, "proceed")
    _exact_str(PROCEED_SHA, "proceed sha")
    _exact_path(ROOT, "root")

def fail(msg):
    _exact_str(msg, "message")
    raise SystemExit(f"FAIL: {msg}")


def tls_offsets(coop):
    """Decode the signed imm32 base and the observed signed disp8 operands."""
    _exact_image_data(coop, "coop")
    instruction = coop[4:11]  # 0x5cf3b94: mov rbx, sign_extend(imm32).
    if len(instruction) != 7 or instruction[:3] != bytes.fromhex('48c7c3'):
        raise ValueError('coop TLS-base instruction mismatch')
    base = struct.unpack_from('<i', instruction, 3)[0]
    result = {'base': base}
    for name, offset, prefix in (
        ('state_byte', 0x0b, '640fb643'),
        ('route_byte', 0x41, '64807b'),
        ('object_pointer', 0x48, '64488b43'),
    ):
        prefix = bytes.fromhex(prefix)
        raw = coop[offset:offset + len(prefix) + 1]
        if len(raw) != len(prefix) + 1 or raw[:-1] != prefix:
            raise ValueError(f'coop TLS operand mismatch: {name}')
        result[name] = base + struct.unpack('<b', raw[-1:])[0]
    return result


def validate_tls_record(coop, record):
    _exact_image_data(coop, "coop")
    _exact_dict(record, "record")
    _exact_value(record, "record")
    offsets = tls_offsets(coop)
    if record.get('tls_offsets') != offsets:
        raise ValueError('records.json TLS offsets do not match signed operands')
    return offsets


def main():
    _exact_tables()
    data = NODE.read_bytes()
    if len(data) != NODE_SIZE:
        fail(f"node size {len(data)} != {NODE_SIZE}")
    if hashlib.sha256(data).hexdigest() != NODE_SHA:
        fail("node digest mismatch")

    def body(va0, va1):
        off = va0 - 0x1000  # .text
        return data[off:off + (va1 - va0)]

    coop = body(*COOP)
    if len(coop) != 162 or hashlib.sha256(coop).hexdigest() != COOP_SHA:
        fail("coop body mismatch")
    pinned = bytes.fromhex((PACKET / "coop.hex").read_text().strip())
    if pinned != coop:
        fail("coop.hex does not match binary body")
    proceed = body(*PROCEED)
    if len(proceed) != 195 or hashlib.sha256(proceed).hexdigest() != PROCEED_SHA:
        fail("proceed body mismatch")
    pinned = bytes.fromhex((PACKET / "proceed.hex").read_text().strip())
    if pinned != proceed:
        fail("proceed.hex does not match binary body")

    # Coop key patterns (offsets relative to COOP[0]).
    def at(buf, va, n):
        return buf[va - COOP[0]:va - COOP[0] + n]
    if at(coop, 0x5CF3B90, 4) != bytes.fromhex("41565350"):
        fail("coop entry pushes missing")
    if at(coop, 0x5CF3B94, 7) != bytes.fromhex("48c7c3d0eeffff"):
        fail("coop TLS base -0x1130 missing")
    if at(coop, 0x5CF3B9B, 5) != bytes.fromhex("640fb64348"):
        fail("coop TLS state byte load missing")
    if at(coop, 0x5CF3C0F, 5) != bytes.fromhex("e9fc860000"):
        fail("coop tail jmp to proceed missing")
    if at(coop, 0x5CF3C22, 3) != bytes.fromhex("ff6010"):
        fail("coop tail indirect jmp [rax+0x10] missing")
    if at(coop, 0x5CF3C25, 7) != bytes.fromhex("488d3d54277d00"):
        fail("coop panic lea to worker.rs Location missing")
    if data[0x5CF3C32 - 0x1000] != 0xCC:
        fail("coop int3 padding missing after body")
    try:
        validate_tls_record(coop, json.loads((PACKET / 'records.json').read_text(encoding='utf-8')))
    except ValueError as error:
        fail(str(error))

    # Proceed key patterns (offsets relative to PROCEED[0]).
    def pat(buf, va, n):
        return buf[va - PROCEED[0]:va - PROCEED[0] + n]
    if pat(proceed, 0x5CFC318, 4) != bytes.fromhex("48833f00"):
        fail("proceed guard cmp [rdi],0 missing")
    if pat(proceed, 0x5CFC325, 7) != bytes.fromhex("48c707ffffffff"):
        fail("proceed guard set -1 missing")
    if pat(proceed, 0x5CFC344, 5) != bytes.fromhex("4839440af0"):
        fail("proceed dedup cmp last-pair[0] missing")
    if pat(proceed, 0x5CFC34B, 5) != bytes.fromhex("48397c0af8"):
        fail("proceed dedup cmp last-pair[1] missing")
    if pat(proceed, 0x5CFC35A, 2) != bytes.fromhex("ff10"):
        fail("proceed call [rax] missing")
    if pat(proceed, 0x5CFC3A5, 1) != bytes.fromhex("c3"):
        fail("proceed ret missing")
    if pat(proceed, 0x5CFC3CE, 5) != bytes.fromhex("e87d466f00"):
        fail("proceed landing-pad _Unwind_Resume call missing")

    # .rela.dyn map: offset -> (type, addend).
    rela_off, rela_size = 0x6BE8, 0x163CC8
    relamap = {}
    for i in range(rela_size // 24):
        off, info, add = struct.unpack_from("<QQq", data, rela_off + i * 24)
        relamap[off] = (info & 0xFFFFFFFF, add)

    def va_to_off(va):
        if 0x1419300 <= va < 0x1419300 + 0x4FD7700:
            return 0x1418300 + (va - 0x1419300)
        if 0x430400 <= va < 0x430400 + 0x76E640:
            return va
        if 0x63F3C20 <= va < 0x63F3C20 + 0xEB628:
            return 0x63F1C20 + (va - 0x63F3C20)
        if 0x64DF458 <= va < 0x64DF458 + 0xED00:
            return 0x64DD458 + (va - 0x64DF458)
        if 0x64EE158 <= va < 0x64EE158 + 0x8C8:
            return 0x64EC158 + (va - 0x64EE158)
        return None

    def resolve_slot(va):
        off = va_to_off(va)
        v = struct.unpack_from("<Q", data, off)[0]
        if v:
            return v
        t = relamap.get(va)
        if t and t[0] == 8:
            return t[1]
        fail(f"slot 0x{va:x} unresolvable")

    for slot_va, want in GOT_EXPECTED.items():
        got = resolve_slot(slot_va)
        if got != want:
            fail(f"GOT 0x{slot_va:x} -> 0x{got:x} != 0x{want:x}")

    for slot_va, suffix, length, line, col in LOC_EXPECTED:
        fptr = resolve_slot(slot_va)
        off = va_to_off(slot_va + 8)
        flen = struct.unpack_from("<Q", data, off)[0]
        packed = struct.unpack_from("<Q", data, va_to_off(slot_va + 16))[0]
        if flen != length:
            fail(f"Location 0x{slot_va:x} length 0x{flen:x} != 0x{length:x}")
        if (packed & 0xFFFFFFFF) != line or (packed >> 32) != col:
            fail(f"Location 0x{slot_va:x} line/col mismatch")
        end = data.index(b"\0", fptr)
        if not data[fptr:end].decode(errors="replace").endswith(suffix):
            fail(f"Location 0x{slot_va:x} file mismatch")

    # Census byte-scans over .text.
    text = data[0x1418300:0x1418300 + 0x4FD7700]
    tva = 0x1419300

    def e8_sites(target):
        hits = []
        for m in re.finditer(b"\xe8", text):
            i = m.start()
            if i + 5 > len(text):
                break
            r = struct.unpack_from("<i", text, i + 1)[0]
            if tva + i + 5 + r == target:
                hits.append(tva + i)
        return hits

    def ff15_sites(got):
        hits = []
        for m in re.finditer(b"\xff\x15", text):
            i = m.start()
            if i + 6 > len(text):
                break
            disp = struct.unpack_from("<i", text, i + 2)[0]
            if tva + i + 6 + disp == got:
                hits.append(tva + i)
        return hits

    got_sites = ff15_sites(0x64E0520)
    if len(got_sites) != 52:
        fail(f"coop GOT call sites {len(got_sites)} != 52")
    if 0x5CF2EFE not in got_sites:
        fail("helper coop call site 0x5cf2efe missing from GOT census")
    proc_sites = e8_sites(0x5CFC310)
    if proc_sites != [0x5A34BBC, 0x5A35859]:
        fail(f"proceed E8 sites { [hex(x) for x in proc_sites] } != [0x5a34bbc, 0x5a35859]")
    if e8_sites(0x5CF3B90):
        fail("coop callee has unexpected direct E8 callers")
    if e8_sites(0x15D6E00):
        fail("state machine has unexpected direct E8 callers")
    if e8_sites(0x15D5B00):
        fail("caller2 has unexpected direct E8 callers")
    rela_refs = [o for o, (ty, a) in relamap.items() if a in
                 (0x5CF3B90, 0x15D6E00, 0x15D5B00)]
    if sorted(rela_refs) != [0x6401300, 0x64014C0, 0x64E0520]:
        fail(f"RELATIVE refs mismatch: {[hex(x) for x in sorted(rela_refs)]}")

    print("Verified node #115 lu.rs coop-context packet: "
          "coop 0x5cf3b90..0x5cf3c32 (162B), proceed 0x5cfc310..0x5cfc3d3 (195B)")
    print("GOT slots: 6; Location records: 3; coop GOT sites: 52; "
          "proceed E8 sites: 2")


if __name__ == "__main__":
    main()

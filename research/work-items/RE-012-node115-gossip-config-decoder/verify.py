"""Verify the #115 gossip file loader, startup callers, and codec source provenance."""
import argparse
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys
import tarfile
import tomllib

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Each operand is a relative target, an immediate, exact registers, or pointed-to literal.
WITNESSES = {
    0x5645019: ("movups", b"ssip_config.json"), 0x5645024: ("movups", b"override_gossip_"),
    0x564502e: ("mov", 27), 0x5645036: ("call", 0x64e0950),
    0x5645052: ("je", 0x5645494), 0x56450c3: ("call", 0x57d25e0),
    0x5645c56: ("cmp", "bpl, byte ptr [rsp + 0x172]"), 0x5645c5e: ("jne", 0x5645d5c),
    0x5645d74: ("call", 0x64e74c8), 0x5645dce: ("lea", b"assertion failed: !res.read().root_node_ips.is_empty()"),
    0x57d260d: ("call", 0x64e0a10), 0x57d263d: ("call", 0x50dbcb0),
    0x57d304d: ("call", 0x50dbcb0), 0x50dbcc7: ("call", 0x64e0948),
    0x1500c37: ("cmp", 0x2f7e), 0x1500c8f: ("mov", 0x64e0918),
    0x1500c96: ("mov", "eax, dword ptr [r14 + 0x50]"), 0x1500c9c: ("jne", 0x1500cdc),
    0x1500c9e: ("mov", "qword ptr [rsp + 8], r14"), 0x1500cc5: ("lea", b"\xc0\x01/\xc0\x00"),
    0x50dbcdd: ("call", 0x64e0950), 0x1500d3d: ("call", 0x64e0930),
    0x1500dda: ("mov", 0xf000), 0x1500de3: ("cmp", 0x8000),
    0x50dbd8d: ("call", 0x64e0938), 0x50dbde0: ("lea", b"rmp"),
    0x50dbde7: ("mov", 3), 0x50dbdec: ("call", 0x159fca0), 0x50dbdf3: ("je", 0x50dbe2d),
    0x50dbe04: ("call", 0x64e09b8), 0x50dbe3c: ("call", 0x64e09c0),
    0x5ca4c25: ("call", 0x64dfca8), 0x50dbec3: ("call", 0x5257e30),
    0x5257e79: ("call", 0x5261d90), 0x5257ed7: ("movabs", 0x100002600),
    0x50dbf55: ("mov", 0), 0x50dbf5d: ("mov", 1), 0x50dbf65: ("mov", 32),
    0x50dbf7b: ("call", 0x48d0280), 0x50dbf89: ("jne", 0x50dbfb3),
    0x5262bee: ("cmp", 0), 0x5262bf6: ("mov", 0), 0x5262bfb: ("mov", 0),
    0x5262c1a: ("cmp", 2), 0x5262c1e: ("cmovne", "rcx, rdi"), 0x5262c28: ("and", 1),
    0x525e131: ("call", 0x58cb880), 0x58cb8d5: ("mov", "dword ptr [rbx + r13*4], r12d"),
    0x58cb902: ("call", 0x5ab1510), 0x525d685: ("cmp", b"Ip"), 0x525db42: ("cmp", b"Ip"),
    0x525e7bc: ("call", 0x525f3f0), 0x525e7cf: ("call", 0x51d3ca0),
    0x51d3cf3: ("bswap", "r10d"), 0x51d3cf6: ("bswap", "r11d"),
    0x51d3cf9: ("cmp", "r10d, r11d"), 0x525f4c4: ("call", 0x167ccb0),
}
# Field-error constructors place the name pointer at site and its length at site + 12.
FIELDS = {
    b"root_node_ips": (0x5262925, 0x48d1169, 0x5262fe3, 0x48d2164),
    b"try_new_peers": (0x5262a6c, 0x48d154a, 0x52630c4, 0x48d1fc3),
    b"chain": (0x5262b3c, 0x48d15b0, 0x5262f98, 0x48d20bf),
    b"reserved_peer_ips": (0x5262f32, 0x48d206b),
    b"n_gossip_peers": (0x526302e, 0x48d2113),
    b"split_client_blocks": (0x5263079, 0x48d2017),
}
SLOTS = {
    0x64e0950: 0x1500d20, 0x64e0930: 0x5c9c810, 0x64e0948: 0x1500c10,
    0x64e0a10: 0x15027d0, 0x64e0938: 0x5cab560, 0x64e09b8: 0x5ca4d50,
    0x64e09c0: 0x5ca4940, 0x64dfca8: 0x16815e0, 0x64e74c8: 0x5a5d3b7,
    0x64e0918: 0x64f06c0,
}
# Each edit changes the selected instruction's decoded meaning (or its literal).
CONTROLS = {
    0x50dbdf3: (0, 1), 0x50dbf65: (-2, 1), 0x50dbdec: (1, 8),
    0x5257ed7: (2, 1), 0x5262931: (-4, 1), 0x5645c5e: (1, 1),
    0x525e7cf: (1, 2), 0x1500c37: (-1, 1), 0x1500c8f: (-4, 8),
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
    _exact_dict(CONTROLS, "controls")
    _exact_pinned(CONTROLS, "controls")
    _exact_str(DIGEST, "digest")
    _exact_dict(FIELDS, "fields")
    _exact_pinned(FIELDS, "fields")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_dict(WITNESSES, "witnesses")
    _exact_pinned(WITNESSES, "witnesses")
    _exact_int(X86_OP_IMM, "x86 op imm", 1 << 512, -(1 << 512))
    _exact_int(X86_OP_MEM, "x86 op mem", 1 << 512, -(1 << 512))
    _exact_int(X86_REG_RIP, "x86 reg rip", 1 << 512, -(1 << 512))

def require(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def digest(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def native_report():
    _exact_tables()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == DIGEST, "wrong node digest")
    sections, header = unwind_index(data)
    by_name = {section["name"]: section for section in sections}
    header_fdes = {row["start"]: row["fde"] for row in header}
    _, records = eh_frame_records(data, sections)
    fdes = {row["start"]: row for row in records if header_fdes.get(row["start"]) == row["fde"]}
    starts = sorted(fdes)

    def read(va, count):
        hits = [sec for sec in sections if sec["type"] != 8 and sec["address"] <= va
                and va + count <= sec["address"] + sec["size"]]
        require(len(hits) == 1, f"unmapped VA {va:#x}")
        off = hits[0]["offset"] + va - hits[0]["address"]
        return data[off:off + count]

    witnesses = dict(WITNESSES)
    for field, sites in FIELDS.items():
        for va in sites:
            witnesses[va] = ("lea", field)
            witnesses[va + 12] = ("mov", len(field))
    owners = set()
    for va in witnesses:
        owner = starts[bisect.bisect_right(starts, va) - 1]
        require(va < fdes[owner]["end"], f"outside FDE {va:#x}")
        owners.add(owner)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    result = [f"node115\t{DIGEST}", f"capstone\t{capstone.__version__}\tx86-64 Intel"]
    selected = {}
    for owner in sorted(owners):
        end = fdes[owner]["end"]
        body = read(owner, end - owner)
        cursor = owner
        for ins in md.disasm(body, owner):
            require(cursor == ins.address, "noncontiguous decode")
            cursor += ins.size
            if ins.address in witnesses:
                selected[ins.address] = ins
        require(cursor == end, f"incomplete FDE decode {owner:#x}")
        result.append(f"fde\t{owner:#x}\t{end:#x}\t{digest(body)}")
    require(selected.keys() == witnesses.keys(), "witness is not an instruction boundary")

    def check(ins, observation):
        mnemonic, expected = observation
        if ins is None or ins.mnemonic != mnemonic:
            return False
        if isinstance(expected, str):
            return ins.op_str == expected
        operand = ins.operands[-1]
        if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
            target = ins.address + ins.size + operand.mem.disp
            if isinstance(expected, bytes):
                return read(target, len(expected)) == expected
            return target == expected
        return operand.type == X86_OP_IMM and operand.imm == expected

    for va, expected in sorted(witnesses.items()):
        ins = selected[va]
        require(check(ins, expected), f"decoded witness differs at {va:#x}: {ins.mnemonic} {ins.op_str}")
        result.append(f"insn\t{va:#x}\t{ins.bytes.hex()}\t{ins.mnemonic} {ins.op_str}\t{expected[1]!r}")
    rela = by_name[".rela.dyn"]
    offset = rela["offset"]
    matches = [(slot, kind, target) for slot, kind, target in struct.iter_unpack(
        "<QQq", data[offset:offset + rela["size"]]) if slot in SLOTS]
    require(sorted(matches) == sorted((s, 8, t) for s, t in SLOTS.items()), "unexpected relocations")
    result.extend(f"relative\t{slot:#x}\t{target:#x}" for slot, _, target in sorted(matches))
    for va, (index, mask) in CONTROLS.items():
        raw = bytearray(selected[va].bytes)
        raw[index] ^= mask
        ins = next(md.disasm(raw, va), None)
        require(not check(ins, witnesses[va]), f"accepted corrupted operand {va:#x}")
        result.append(f"rejected\t{va:#x}\t{raw.hex()}")
    print(f"{len(owners)} FDEs, {len(selected)} instructions, {len(matches)} relocations, {len(CONTROLS)} decoded corruption controls")
    return "\n".join(result) + "\n"


def package_report(archives):
    if archives is not None:
        _exact_path(archives, "archives")
    _exact_tables()
    reference = ROOT / "research/work-items/RE-002-node115-serde-monomorph-wave3-census/harness_main/Cargo.lock"
    packages = tomllib.loads(reference.read_text())["package"]
    hashes = {(p["name"], p["version"]): p["checksum"] for p in packages if "checksum" in p}
    lines = ["name\tversion\tlicense\tpublished_crate_sha256\tfiles"]
    count = 0
    for directory in sorted((ROOT / "src/node-runtime/vendor").iterdir()):
        package = tomllib.loads((directory / "Cargo.toml").read_text())["package"]
        name, version = package["name"], package["version"]
        checksum = json.loads((directory / ".cargo-checksum.json").read_text())
        require(checksum["package"] == hashes[name, version], f"archive checksum differs: {name}")
        actual = {p.relative_to(directory).as_posix(): digest(p.read_bytes())
                  for p in directory.rglob("*") if p.is_file() and p.name != ".cargo-checksum.json"}
        require(actual == checksum["files"], f"vendored source differs: {name}")
        if archives:
            archive = archives / f"{name}-{version}.crate"
            require(digest(archive.read_bytes()) == checksum["package"], f"wrong package archive: {name}")
            with tarfile.open(archive) as package_archive:
                original = {m.name.split("/", 1)[1]: digest(package_archive.extractfile(m).read())
                            for m in package_archive if m.isfile()}
            # cargo vendor omits source-control rules when unpacking published crates.
            omitted = original.keys() - actual.keys()
            require(all(Path(p).name in {".gitignore", ".gitattributes"} for p in omitted),
                    f"archive file missing: {name} {sorted(omitted)}")
            require(all(original.get(p) == sha for p, sha in actual.items()),
                    f"archive contents differ: {name}")
        count += len(actual)
        lines.append(f"{name}\t{version}\t{package['license']}\t{checksum['package']}\t{len(actual)}")
    print(f"{len(lines)-1} vendored packages, {count} upstream files verified")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the derived TSVs")
    parser.add_argument("--archives", type=Path, help="also verify against the original local .crate archives")
    args = parser.parse_args()
    for filename, report in [("native.tsv", native_report()), ("packages.tsv", package_report(args.archives))]:
        path = PACKET / filename
        if args.write:
            path.write_text(report)
        else:
            require(path.read_text() == report, f"retained file differs: {filename}")

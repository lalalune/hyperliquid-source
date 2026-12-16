"""Reconstruct the node #115 hash signature tracker prior-lookup and watermark bodies (abci).

Four bodies of `l1/src/abci/hash_signature_tracker.rs` are covered: the prior-hash lookups
0x2BAFCE0 / 0x2BAFF80 (height -> entry through a ring or a map, then a 32-byte hash set or
deque test, then an element iterator handed to a collector) and the watermark / cutoff
bodies 0x27605D0 / 0x27604D0 (running maximum, seal marker, saturating 50000 cutoff, helper
descriptor release). Each body's real instruction bytes run in the shared evaluator of
tools/decimal_scaled_u64.py with every callee replaced by a logging stub; the result words,
the tracker writes and the ordered callee log are compared with `lookup` and `watermark`,
independently written Python reconstructions. Every conditional jump is flipped and must be
caught, and deliberately wrong reconstructions are negative controls. The target is read,
never executed. Every number in the output comes from ELF bytes or from these runs.
"""
import argparse
import copy
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402  shared #115 evaluator (Image, decode, Machine)

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
NONE_VEC = 1 << 63
COLLECTED = 0x7300_1234
DESC_PTR = 0x7400_0000
CUTOFF = 0xC350
MEMCMP = 0x5000_0000
MEMCMP_SLOT = 0x64DFB50

LOOKUPS = {
    0x2BAFCE0: {"search": 0x1D65B20, "ring": 0x24C9200, "probe": 0x24C6B60, "collect": 0x236E750},
    0x2BAFF80: {"search": 0x1D65B20, "ring": 0x24C9200, "probe": 0x24C6B60, "collect": 0x236FF70},
}
WATERMARKS = {
    0x27605D0: {"locate": 0x2DAF740, "helper": 0x28AC490},
    0x27604D0: {"locate": 0x2DAF740, "helper": 0x28ACED0},
}
BODIES = {**LOOKUPS, **WATERMARKS}

OUT, TRACKER, HASHP = (cpu.INPUT + i * 0x1000 for i in range(3))
RING = cpu.INPUT + 0x4000          # tracker ring buffer, 80-byte entries, +8 to the entry
MAPNODE = cpu.INPUT + 0x8000       # map leaf, 72-byte slots, +0x60 to the entry
TREE = cpu.INPUT + 0x10000         # hash-set nodes, 0x500 apart
DEQUE = cpu.INPUT + 0x20000        # entry deque buffer, 96-byte elements
OBJ = cpu.INPUT + 0x30000          # watermark: fourth argument
ENTRY_SP = cpu.STACK - 0x800
STEP_LIMIT = 6000
HASH = bytes(0x40 + i for i in range(32))
HEIGHT = 0x1234_5678_9ABC


class Fail(Exception):
    pass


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
    _exact_dict(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_int(COLLECTED, "collected", 1 << 512, -(1 << 512))
    _exact_int(CUTOFF, "cutoff", 1 << 512, -(1 << 512))
    _exact_int(DEQUE, "deque", 1 << 512, -(1 << 512))
    _exact_int(DESC_PTR, "desc ptr", 1 << 512, -(1 << 512))
    _exact_int(ENTRY_SP, "entry sp", 1 << 512, -(1 << 512))
    _exact_bytes(HASH, "hash")
    _exact_int(HASHP, "hashp", 1 << 512, -(1 << 512))
    _exact_int(HEIGHT, "height", 1 << 512, -(1 << 512))
    _exact_dict(LOOKUPS, "lookups")
    _exact_pinned(LOOKUPS, "lookups")
    _exact_tuple(LOOKUP_VARIANTS, "lookup variants")
    _exact_pinned(LOOKUP_VARIANTS, "lookup variants")
    _exact_int(MAPNODE, "mapnode", 1 << 512, -(1 << 512))
    _exact_int(MEMCMP, "memcmp", 1 << 512, -(1 << 512))
    _exact_int(MEMCMP_SLOT, "memcmp slot", 1 << 512, -(1 << 512))
    _exact_int(NONE_VEC, "none vec", 1 << 512, -(1 << 512))
    _exact_int(OBJ, "obj", 1 << 512, -(1 << 512))
    _exact_int(OUT, "out", 1 << 512, -(1 << 512))
    _exact_int(RING, "ring", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(STEP_LIMIT, "step limit", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(TRACKER, "tracker", 1 << 512, -(1 << 512))
    _exact_int(TREE, "tree", 1 << 512, -(1 << 512))
    _exact_int(U64, "u64", 1 << 512, -(1 << 512))
    _exact_dict(WATERMARKS, "watermarks")
    _exact_pinned(WATERMARKS, "watermarks")
    _exact_tuple(WATERMARK_VARIANTS, "watermark variants")
    _exact_pinned(WATERMARK_VARIANTS, "watermark variants")

def load_image():
    data = TARGET.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise Fail(f"target digest {digest} != {SHA256}")
    return cpu.Image(data)


# ---------------------------------------------------------------- static facts from bytes

def body_insns(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    lo, hi = image.fde_of(start)
    if lo != start:
        raise Fail(f"{start:#x} is not an FDE start")
    out, va = [], lo
    while va < hi:
        insn = image.fetch(va)
        out.append(insn)
        if insn.key == 0xCC:
            break
        va += insn.size
    return lo, hi, out


def slot_of(image, insn):
    _exact_obj(image, "image")
    _exact_obj(insn, "insn")
    if insn.modrm is None:
        return None
    modrm = image.data[insn.modrm]
    if modrm & 0xC7 != 0x05:
        return None
    return insn.va + insn.size + struct.unpack_from("<i", image.data, insn.modrm + 1)[0]


def call_rows(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    rows = []
    for insn in body_insns(image, start)[2]:
        if insn.key == 0xE8:
            rows.append((insn.va, "call", insn.target, ""))
        elif insn.key == 0xFF and (image.data[insn.modrm] >> 3) & 7 == 2:
            slot = slot_of(image, insn)
            if slot is not None:
                rows.append((insn.va, "slot_call", image.slots.get(slot, 0), f"slot={slot:#x}"))
    return rows


def rip_leas(image, start):
    """Targets of every rip-relative lea in byte order."""
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    return [slot_of(image, i) for i in body_insns(image, start)[2]
            if i.key == 0x8D and slot_of(image, i) is not None]


def slot_calls(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    return [(i.va, slot_of(image, i)) for i in body_insns(image, start)[2]
            if i.key == 0xFF and (image.data[i.modrm] >> 3) & 7 == 2 and slot_of(image, i) is not None]


def trace_flag_address(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    for insn in body_insns(image, start)[2]:
        if insn.key == 0x8B and slot_of(image, insn) is not None:
            return slot_of(image, insn)
    raise Fail(f"no flag load in {start:#x}")


def jcc_sites(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    rows = []
    for insn in body_insns(image, start)[2]:
        if isinstance(insn.key, int) and 0x70 <= insn.key <= 0x7F:
            rows.append((insn.va, insn.off + insn.size - 2))
        elif isinstance(insn.key, tuple) and len(insn.key) == 2 and 0x80 <= insn.key[1] <= 0x8F:
            rows.append((insn.va, insn.off + insn.size - 5))
    return rows


def watermark_slots(image, start):
    """(dealloc slot target, trace slot target): the release call sits in the straight line,
    the trace call in the out-of-line block after it."""
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    calls = slot_calls(image, start)
    if len(calls) != 2 or calls[0][0] > calls[1][0]:
        raise Fail(f"unexpected slot calls in {start:#x}")
    return image.slots[calls[0][1]], image.slots[calls[1][1]]


# ---------------------------------------------------------------- evaluator with stubs

class Machine(cpu.Machine):
    def __init__(self, image, case, roles):
        if image is not None:
            _exact_obj(image, "image")
        _exact_dict(case, "case")
        if type(roles) not in (list, tuple):
            raise ValueError("roles must be an exact list or tuple")
        super().__init__(image)
        self.case, self.roles, self.log = case, roles, []
        self.by_target = {t: r for r, t in roles.items()}

    def step(self):
        insn = self.image.fetch(self.pc)
        here, data = self.pc, self.image.data
        key = insn.key
        self.seen.add(here)
        if key == 0x98 and insn.rex & 8:          # cdqe
            self.pc = here + insn.size
            v = self.get(cpu.RAX, 32)
            self.put(cpu.RAX, 64, None if v is None else (v - (1 << 32) if v >> 31 else v) & U64)
            return
        if key == 0xFF and (data[insn.modrm] >> 3) & 7 == 6:   # push r/m64
            self.pc = here + insn.size
            v = self.read(self.operand(insn), 64)
            sp = self.get(cpu.RSP, 64) - 8
            self.set_reg(cpu.RSP, sp)
            self.store(sp, 8, v)
            return
        if key == 0xFF and (data[insn.modrm] >> 3) & 7 == 2 and data[insn.modrm] >> 6 == 3:
            self.pc = here + insn.size                   # call reg
            target = self.get((data[insn.modrm] & 7) | ((insn.rex & 1) << 3), 64)
            if target is None:
                cpu.fail(f"call through unknown register at {here:#x}")
            self.call(target, here)
            return
        if key == 0xFF and (data[insn.modrm] >> 3) & 7 == 2 and slot_of(self.image, insn) == MEMCMP_SLOT:
            self.pc = here + insn.size                   # call [GLOB_DAT memcmp]
            self.call(MEMCMP, here)
            return
        super().step()

    def bytes_at(self, at, n):
        _exact_int(at, "at", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        return [self.mem.get(at + i) for i in range(n)]

    def call(self, target, where):
        _exact_int(target, "target", 1 << 512, -(1 << 512))
        _exact_int(where, "where", 1 << 512, -(1 << 512))
        role = "memcmp" if target == MEMCMP else self.by_target.get(target)
        if role is None:
            raise cpu.Done(f"unexpected call {target:#x}", where)
        a = [self.get(r, 64) for r in (cpu.RDI, cpu.RSI, cpu.RDX, cpu.RCX, cpu.R8, cpu.R9)]
        ret = getattr(self, "stub_" + role)(a)
        for reg in cpu.CALLER_SAVED:
            self.put(reg, 64, None)
        for reg, value in (ret or {}).items():
            self.set_reg(reg, value)
        self.flags = [None, None, None, None]
        self.pc = where + self.image.fetch(where).size

    # lookup callees
    def stub_memcmp(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        left, right = self.bytes_at(a[0], a[2]), self.bytes_at(a[1], a[2])
        if None in left or None in right:
            cpu.fail("memcmp of unknown bytes")
        self.log.append(("cmp", a[1]))
        for x, y in zip(left, right):
            if x != y:
                return {cpu.RAX: (x - y) & U64}
        return {cpu.RAX: 0}

    def stub_search(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        self.log.append(("search", a[1], a[2], self.load(a[3], 8)))
        found = self.case["found"]
        self.store(a[0], 4, 0 if found else 1)
        self.store(a[0] + 8, 8, MAPNODE)
        self.store(a[0] + 0x18, 8, self.case["sidx"])

    def stub_ring(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        self.log.append(("ring", a[0], self.load(a[1], 8)))
        return {cpu.RAX: self.case["rerr"], cpu.RDX: self.case["ridx"]}

    def stub_probe(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        self.log.append(("probe", a[0], bytes(self.bytes_at(a[1], 32))))
        return {cpu.RAX: self.case["probe"]}

    def stub_collect(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        words = tuple(self.load(a[1] + 8 * i, 8) for i in range(9))
        self.log.append(("collect", a[0], words))
        self.store(a[0], 8, COLLECTED)

    # watermark callees
    def stub_locate(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        self.log.append(("locate", a[0] - ENTRY_SP, a[1], a[2], a[3], a[4]))

    def stub_helper(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        sp = self.get(cpu.RSP, 64)
        self.log.append(("helper", a[0] - ENTRY_SP, a[1], a[2], a[3], a[4], self.load(sp, 8)))
        self.store(a[0], 8, self.case["count"])
        self.store(a[0] + 8, 8, DESC_PTR)

    def stub_dealloc(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        self.log.append(("dealloc", a[0], a[1], a[2]))

    def stub_trace(self, a):
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        self.log.append(("trace", a[0], a[1], a[3], a[4]))


# ---------------------------------------------------------------- memory layouts

def cmp_sign(a, b):
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    _exact_int(b, "b", 1 << 512, -(1 << 512))
    return (a > b) - (a < b)


def key_for(rel, j):
    """A 32-byte key that compares below / equal / above HASH, first differing byte j."""
    _exact_str(rel, "rel")
    _exact_int(j, "j", 1 << 512, -(1 << 512))
    k = bytearray(HASH)
    if rel == "<":
        k[j] -= 1
    elif rel == ">":
        k[j] += 1
    return bytes(k)


def lay_tree(m, nodes):
    """nodes: list of {"keys": [bytes], "kids": [index]}; node k lives at TREE + k * 0x500."""
    _exact_obj(m, "m")
    if type(nodes) not in (list, tuple):
        raise ValueError("nodes must be an exact list or tuple")
    for k, node in enumerate(nodes):
        base = TREE + k * 0x500
        m.store(base + 0x42A, 2, len(node["keys"]))
        for i, key in enumerate(node["keys"]):
            for j, b in enumerate(key):
                m.store(base + 0x2C0 + 32 * i + j, 1, b)
        for i, kid in enumerate(node["kids"]):
            m.store(base + 0x430 + 8 * i, 8, TREE + kid * 0x500)


def entry_address(case):
    _exact_dict(case, "case")
    if case["form"] == "map":
        return MAPNODE + case["sidx"] * 72 + 0x60
    return RING + (case["ridx"] + case["head"] - (case["cap"] if case["ridx"] + case["head"] >= case["cap"] else 0)) * 80 + 8


def lookup_setup(m, case):
    _exact_obj(m, "m")
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    for reg in range(16):
        m.set_reg(reg, 0x0BAD_0000 + reg * 0x100)
    m.set_reg(cpu.RDI, OUT)
    m.set_reg(cpu.RSI, TRACKER)
    m.set_reg(cpu.RDX, HEIGHT)
    m.set_reg(cpu.RCX, HASHP)
    m.set_reg(cpu.RSP, ENTRY_SP)
    m.store(ENTRY_SP, 8, cpu.RETURN_MARK)
    m.store(MEMCMP_SLOT, 8, MEMCMP)
    m.store(OUT, 8, 0xEEEE_EEEE)
    for i, b in enumerate(HASH):
        m.store(HASHP + i, 1, b)
    if case["form"] == "map":
        m.store(TRACKER + 0x18, 8, NONE_VEC)
        m.store(TRACKER + 0x20, 8, MAPNODE if case["root"] else 0)
        m.store(TRACKER + 0x28, 8, case["trh"])
    else:
        m.store(TRACKER + 0x18, 8, case["cap"])
        m.store(TRACKER + 0x20, 8, RING)
        m.store(TRACKER + 0x28, 8, case["head"])
        m.store(TRACKER + 0x30, 8, case["len"])
    e = case["entry"]
    base = entry_address(case)
    m.store(base, 8, e["w0"])
    m.store(base + 8, 8, e["w8"])
    m.store(base + 0x10, 8, e["w10"])
    m.store(base + 0x18, 8, e["w18"])
    lay_tree(m, e.get("nodes", []))


def watermark_setup(m, case, flag_address):
    _exact_obj(m, "m")
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    _exact_int(flag_address, "flag_address", 1 << 512, -(1 << 512))
    for reg in range(16):
        m.set_reg(reg, 0x0BAD_0000 + reg * 0x100)
    m.set_reg(cpu.RDI, TRACKER)
    m.set_reg(cpu.RSI, case["h"])
    m.set_reg(cpu.RDX, 0x5151_0000)
    m.set_reg(cpu.RCX, OBJ)
    m.set_reg(cpu.RSP, ENTRY_SP)
    m.store(ENTRY_SP, 8, cpu.RETURN_MARK)
    m.store(TRACKER + 0x80, 8, case["prev"])
    m.store(TRACKER + 0x90, 2, case["mark"])
    m.store(OBJ + 0x10, 8, case["h"] if case["equal"] else (case["h"] ^ 0x40) & U64)
    m.store(flag_address, 4, case["trace"])


def run_body(image, start, case, seen=None):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if type(seen) not in (list, tuple, set, frozenset):
        raise ValueError("seen must be an exact container")
    roles = dict(BODIES[start])
    flag = None
    if start in LOOKUPS:
        pass
    else:
        roles["dealloc"], roles["trace"] = watermark_slots(image, start)
        flag = trace_flag_address(image, start)
    m = Machine(image, case, roles)
    if start in LOOKUPS:
        lookup_setup(m, case)
    else:
        watermark_setup(m, case, flag)
    try:
        m.pc = start
        while True:
            m.steps += 1
            if m.steps > STEP_LIMIT:
                return ("limit",)
            m.step()
    except cpu.Done as done:
        if done.how != "ret":
            return ("stop", done.how)
    except cpu.ToolError as err:
        return ("error", str(err))
    finally:
        if seen is not None:
            seen |= m.seen
    if start in LOOKUPS:
        return ("ret", m.load(OUT, 8), m.get(cpu.RAX, 64) == OUT, tuple(m.log))
    return ("ret", m.load(TRACKER + 0x80, 8), m.load(TRACKER + 0x90, 2), tuple(m.log))


# ---------------------------------------------------------------- the reconstructions

def search_set(nodes, root, depth, variant=None):
    """Hash-set descent: linear scan of each node's keys; equal hash ends the lookup.
    Returns (found, memcmp log rows)."""
    if type(nodes) not in (dict, list, tuple):
        raise ValueError("nodes must be an exact node container")
    if type(root) is bool or type(root) is float or (isinstance(root, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(root) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("root must be exact")
    _exact_int(depth, "depth", 1 << 512, -(1 << 512))
    if variant is not None:
        _exact_str(variant, "variant")
    log, node = [], root
    while True:
        keys = nodes[node]["keys"]
        pos = len(keys)
        for i, key in enumerate(keys):
            log.append(("cmp", TREE + node * 0x500 + 0x2C0 + 32 * i))
            c = cmp_sign(HASH, key)
            if c == 0 and variant != "equal_continues":
                return True, log
            if c == 0 and variant == "equal_continues":
                pos = i
                break
            if c < 0:
                pos = i
                break
        if depth == 0:
            return False, log
        depth -= 1
        node = nodes[node]["kids"][pos]


def iterator_words(entry, variant=None):
    _exact_dict(entry, "entry")
    if variant is not None:
        _exact_str(variant, "variant")
    w0, w8, w10, w18 = entry["w0"], entry["w8"], entry["w10"], entry["w18"]
    if w0 == NONE_VEC:
        flag = 1 if w8 else 0
        count = w18 if w8 else 0
        return (flag, 0, w8, w10, flag, 0, w8, w10, count)
    cap, buf, head, length = w0, w8, w10, w18
    if length == 0:
        first = second = 0
        count = 0
        end = 0
    else:
        head -= cap if head >= cap else 0
        room = (cap - head) & U64
        if length > room:
            count, end = length - room, cap
        else:
            count, end = 0, head + length
        first = head
        second = count
    stride = 96
    return (2, buf + first * stride, buf + end * stride, buf, buf + second * stride, 0,
            buf + end * stride, buf, count)


def lookup(case, variant=None):
    """Independent reconstruction of the prior lookup. Returns what run_body returns."""
    _exact_dict(case, "case")
    if variant is not None:
        _exact_str(variant, "variant")
    log = []
    none = ("ret", NONE_VEC, True, ())

    def done(tag):
        return ("ret", NONE_VEC, True, tuple(log))

    if case["form"] == "map":
        if not case["root"] and variant != "map_skips_null_root":
            return done(None)
        log.append(("search", MAPNODE, case["trh"], HEIGHT))
        if not case["found"]:
            return done(None)
    else:
        log.append(("ring", TRACKER + 0x18, HEIGHT))
        if case["rerr"]:
            return done(None)
        if case["ridx"] >= case["len"] and variant != "ring_skips_bound":
            return done(None)
    entry = case["entry"]
    n = entry["w18"]
    if n == 0:
        return done(None)
    if n == 1 and variant != "single_skips_filter":
        if entry["w0"] == NONE_VEC:
            if entry["w8"]:
                found, rows = search_set(entry["nodes"], 0, entry["w10"], variant)
                log.extend(rows)
                if found:
                    return done(None)
        else:
            log.append(("probe", entry_address(case), HASH))
            if not case["probe"]:
                return done(None)
    words = iterator_words(entry, variant)
    log.append(("collect", OUT, words))
    return ("ret", COLLECTED, True, tuple(log))


def watermark(case, locate, trace_row, loc_helper, variant=None):
    """Independent reconstruction of the watermark / cutoff body."""
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if type(locate) is bool or type(locate) is float or (isinstance(locate, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(locate) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("locate must be exact")
    if type(trace_row) is bool or type(trace_row) is float or (isinstance(trace_row, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(trace_row) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("trace_row must be exact")
    if type(loc_helper) is bool or type(loc_helper) is float or (isinstance(loc_helper, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(loc_helper) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("loc_helper must be exact")
    if variant is not None:
        _exact_str(variant, "variant")
    h, prev = case["h"], case["prev"]
    log = []
    top = max(prev, h)
    if variant == "signed_max":
        s = lambda v: v - (1 << 64) if v >> 63 else v
        top = prev if s(prev) > s(h) else h
    if case["trace"]:
        log.append(trace_row)
    log.append(("locate", -0x40, TRACKER + 0x60, h, OBJ + 0x60, locate))
    mark = case["mark"]
    if case["equal"] if variant != "mark_always" else True:
        mark = 1
    cut = h - CUTOFF if h >= CUTOFF else 0
    if variant == "wrap_cutoff":
        cut = (h - CUTOFF) & U64
    if variant == "cutoff_off_by_one":
        cut = h - CUTOFF + 1 if h >= CUTOFF - 1 else 0
    if variant == "cutoff_from_max":
        cut = top - CUTOFF if top >= CUTOFF else 0
    helper, loc2 = loc_helper
    log.append(("helper", -0x40, TRACKER, cut, 0x5151_0000, 0, loc2))
    if case["count"] and variant != "no_release":
        log.append(("dealloc", DESC_PTR, case["count"] * 8 if variant != "bytes_not_words" else case["count"], 0))
    return ("ret", top, mark, tuple(log))


# ---------------------------------------------------------------- cases

def patterns():
    return {0: [()], 1: [("<",), ("=",), (">",)],
            2: [("<", "<"), ("<", ">"), ("<", "="), ("=", ">"), (">", ">")],
            3: [("<", "<", "<"), ("<", "<", ">"), ("<", "=", ">"), (">", ">", ">")]}


def set_entries():
    out = []
    pats = patterns()
    for n in (1, 2):
        out.append({"name": f"set/null/n{n}", "w0": NONE_VEC, "w8": 0, "w10": 0, "w18": n, "nodes": []})
    for nk, group in pats.items():
        for pat in group:
            for j in (0, 31):
                nodes = [{"keys": [key_for(r, j) for r in pat], "kids": []}]
                out.append({"name": f"set/leaf/{''.join(pat) or 'empty'}/{j}", "w0": NONE_VEC,
                            "w8": TREE, "w10": 0, "w18": 1, "nodes": nodes})
    leaf_pats = [(), ("<",), ("=",), (">",), ("<", ">")]
    for pat in ((), ("<",), ("=",), (">",), ("<", ">"), ("<", "=", ">"), (">", ">")):
        for lp in leaf_pats:
            kids = list(range(1, len(pat) + 2))
            nodes = [{"keys": [key_for(r, 5) for r in pat], "kids": kids}]
            for _ in kids:
                nodes.append({"keys": [key_for(r, 31) for r in lp], "kids": []})
            out.append({"name": f"set/inner/{''.join(pat) or 'empty'}/{''.join(lp) or 'empty'}",
                        "w0": NONE_VEC, "w8": TREE, "w10": 1, "w18": 1, "nodes": nodes})
    nodes = [{"keys": [key_for(">", 0)], "kids": [1, 2]}, {"keys": [key_for(">", 3)], "kids": [3, 4]},
             {"keys": [], "kids": []}, {"keys": [key_for("<", 9)], "kids": []}, {"keys": [], "kids": []}]
    out.append({"name": "set/depth2/walk", "w0": NONE_VEC, "w8": TREE, "w10": 2, "w18": 1, "nodes": nodes})
    for n in (2, 5):
        out.append({"name": f"set/leaf/n{n}", "w0": NONE_VEC, "w8": TREE, "w10": 0, "w18": n,
                    "nodes": [{"keys": [key_for("=", 0)], "kids": []}]})
    return out


def deque_entries():
    out = [{"name": "deque/empty", "w0": 4, "w8": DEQUE, "w10": 1, "w18": 0}]
    for cap in (4, 8):
        for head in (0, 1, 3, 4, 7, 9):
            for n in (1, 2, 3, 4, 8, 9):
                out.append({"name": f"deque/c{cap}h{head}n{n}", "w0": cap, "w8": DEQUE, "w10": head, "w18": n})
    return out


def entry_shapes():
    return [{"name": "zero/none", "w0": NONE_VEC, "w8": 0, "w10": 0, "w18": 0},
            {"name": "zero/deque", "w0": 4, "w8": DEQUE, "w10": 0, "w18": 0}] + set_entries() + deque_entries()


def tracker_shapes():
    out = []
    for cap in (3, 4):
        for head in (0, 2, 3):
            for length in (0, 1, 3):
                for ridx in (0, 1, 2, 3):
                    if length == 3 and ridx not in (0, 2):
                        continue
                    if length == 1 and ridx not in (0, 1):
                        continue
                    out.append({"form": "ring", "cap": cap, "head": head, "len": length, "ridx": ridx,
                                "rerr": 0, "root": 0, "found": 0, "sidx": 0, "trh": 0})
    out.append({"form": "ring", "cap": 4, "head": 1, "len": 3, "ridx": 1, "rerr": 1,
                "root": 0, "found": 0, "sidx": 0, "trh": 0})
    for root in (0, 1):
        for found in (0, 1):
            for sidx in (0, 2):
                out.append({"form": "map", "cap": 0, "head": 0, "len": 0, "ridx": 0, "rerr": 0,
                            "root": root, "found": found, "sidx": sidx, "trh": 3})
    return out


def lookup_cases():
    entries = entry_shapes()
    out = []
    for t in tracker_shapes():
        for e in entries:
            for probe in ((0, 1) if e["w18"] == 1 and e["w0"] != NONE_VEC else (1,)):
                c = dict(t)
                tsig = (t["form"], t["rerr"], t["ridx"] >= t["len"], t["root"], t["found"])
                c.update({"entry": e, "probe": probe, "kind": "lookup", "tsig": tsig,
                          "name": f"{t['form']}/{e['name']}"})
                out.append(c)
    return out


def watermark_cases():
    out = []
    values = (0, 1, 49_999, 50_000, 50_001, 1 << 40, 1 << 63, U64)
    prevs = (0, 5, 50_000, 1 << 63, U64)
    for h in values:
        for prev in prevs:
            for equal in (0, 1):
                for trace in (0, 1):
                    for count in (0, 3):
                        for mark in (0, 0x0201):
                            out.append({"kind": "watermark", "h": h, "prev": prev, "equal": equal,
                                        "trace": trace, "count": count, "mark": mark,
                                        "name": f"h{h:x}/p{prev:x}"})
    return out


def describe(case):
    _exact_dict(case, "case")
    if case["kind"] == "watermark":
        return "\t".join(["watermark", f"{case['h']:#x}", f"{case['prev']:#x}", str(case["equal"]),
                          str(case["trace"]), str(case["count"]), f"{case['mark']:#x}"])
    return "\t".join(["lookup", case["name"], str(case["probe"])])


def outcome(result):
    if type(result) not in (list, tuple):
        raise ValueError("result must be an exact list or tuple")
    if result[0] != "ret":
        return result[0]
    roles = ",".join(row[0] for row in result[3])
    if isinstance(result[2], bool):
        return f"{'collected' if result[1] == COLLECTED else 'none'}/{roles}"
    return f"{result[1]:#x}/{result[2]:#x}/{roles}"


def reconstruct(image, start, case, variant=None):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if variant is not None:
        _exact_str(variant, "variant")
    if start in LOOKUPS:
        return lookup(case, variant)
    leas = rip_leas(image, start)
    trace_row = ("trace", leas[3], 1, leas[4], leas[5])
    return watermark(case, leas[0], trace_row, (None, leas[1]), variant)


LOOKUP_VARIANTS = ("map_skips_null_root", "ring_skips_bound", "single_skips_filter", "equal_continues")
WATERMARK_VARIANTS = ("signed_max", "mark_always", "wrap_cutoff", "cutoff_off_by_one", "cutoff_from_max",
                      "no_release", "bytes_not_words")


def select_cases(all_cases, real):
    if type(all_cases) not in (list, tuple):
        raise ValueError("all_cases must be an exact list or tuple")
    if type(real) not in (list, tuple):
        raise ValueError("real must be an exact list or tuple")
    seen, picked = set(), []
    for i, c in enumerate(all_cases):
        k = (outcome(real[i]), c["tsig"] if c["kind"] == "lookup" else (c["h"] in (0, 1, 49_999, 50_000)), c["entry"]["name"] if c["kind"] == "lookup" else c["equal"])
        if k not in seen:
            seen.add(k)
            picked.append(i)
    return picked


def generate(out_dir):
    _exact_path_or_text(out_dir, "out_dir")
    _exact_tables()
    image = load_image()
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    groups = {"lookup": lookup_cases(), "watermark": watermark_cases()}
    summary = {"target_sha256": SHA256, "bodies": {}}
    total_cases = mismatches = 0
    reached, real_by_body, sample_lines = {}, {}, ["#\tbody\tkind\tcase\toutcome\tverdict"]
    for start in BODIES:
        kind = "lookup" if start in LOOKUPS else "watermark"
        all_cases = groups[kind]
        lo, hi, insns = body_insns(image, start)
        counts, digest, real, seen = {}, hashlib.sha256(), [], set()
        for i, case in enumerate(all_cases):
            got = run_body(image, start, case, seen)
            ok = got == reconstruct(image, start, case)
            mismatches += not ok
            total_cases += 1
            real.append(got)
            key = outcome(got)
            counts[key] = counts.get(key, 0) + 1
            digest.update(key.encode() + b"\n")
        picked = select_cases(all_cases, real)
        for i in picked[:150]:
            sample_lines.append(f"{i}\t{start:#x}\t" + describe(all_cases[i]) + "\t" + outcome(real[i]) + "\tmatch")
        real_by_body[start] = real
        reached[start] = seen
        summary["bodies"][f"{start:#x}"] = {
            "fde": [f"{lo:#x}", f"{hi:#x}"], "instructions": len(insns), "cases": len(all_cases),
            "direct_callees": {k: f"{v:#x}" for k, v in sorted(BODIES[start].items())},
            "outcomes": len(counts), "outcome_counts": dict(sorted(counts.items())),
            "result_digest": digest.hexdigest(),
            "instructions_reached": sum(1 for insn in insns if insn.va in seen)}
    summary["cases"] = total_cases
    summary["mismatches"] = mismatches
    summary["lookup_twins_agree"] = (summary["bodies"]["0x2bafce0"]["result_digest"]
                                     == summary["bodies"]["0x2baff80"]["result_digest"])
    summary["watermark_twins_agree"] = (summary["bodies"]["0x27605d0"]["result_digest"]
                                        == summary["bodies"]["0x27604d0"]["result_digest"])
    controls = detected = 0
    variant_rows = {}
    for start, names in ((0x2BAFCE0, LOOKUP_VARIANTS), (0x27605D0, WATERMARK_VARIANTS)):
        kind = "lookup" if start in LOOKUPS else "watermark"
        for name in names:
            total, first = 0, None
            for i, case in enumerate(groups[kind]):
                if reconstruct(image, start, case, name) != real_by_body[start][i]:
                    total += 1
                    first = i if first is None else first
            variant_rows[name] = {"caught_cases": total, "first_case": first}
            controls += 1
            detected += total > 0
    summary["negative_controls"] = variant_rows
    mut_lines = ["body\tjcc_va\tfile_offset_flipped\tverdict\tfirst_killing_case"]
    killed = survived = unreached = 0
    for start in BODIES:
        kind = "lookup" if start in LOOKUPS else "watermark"
        all_cases, real = groups[kind], real_by_body[start]
        sample = select_cases(all_cases, real)
        for va, op_off in jcc_sites(image, start):
            data = bytearray(image.data)
            data[op_off] ^= 1
            mutant = copy.copy(image)
            mutant.data = bytes(data)
            mutant.cache = {}
            killer = None
            for i in sample:
                if run_body(mutant, start, all_cases[i]) != real[i]:
                    killer = i
                    break
            verdict = "killed" if killer is not None else "unreached" if va not in reached[start] else "survived"
            mut_lines.append(f"{start:#x}\t{va:#x}\t{op_off:#x}\t{verdict}\t{'-' if killer is None else killer}")
            killed += verdict == "killed"
            survived += verdict == "survived"
            unreached += verdict == "unreached"
    summary["mutants"] = {"killed": killed, "survived": survived, "unreached": unreached}
    controls += killed + survived
    detected += killed
    call_lines = ["body\tsite\tkind\ttarget\tnote"]
    for start in BODIES:
        for va, kind, target, note in call_rows(image, start):
            call_lines.append(f"{start:#x}\t{va:#x}\t{kind}\t{target:#x}\t{note}")
    measure = {"cases": total_cases, "negative_controls": controls, "negative_detected": detected}
    files = {"cases.tsv": "\n".join(sample_lines) + "\n", "mutants.tsv": "\n".join(mut_lines) + "\n",
             "calls.tsv": "\n".join(call_lines) + "\n",
             "summary.json": json.dumps(summary, indent=1, sort_keys=True) + "\n",
             "measure.json": json.dumps(measure, indent=1, sort_keys=True) + "\n"}
    for name, text in files.items():
        (out_dir / name).write_text(text)
    summary["measure"] = measure
    return summary


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", required=True)
    args = p.parse_args(argv)
    try:
        s = generate(args.out)
    except Fail as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    print(json.dumps({"mismatches": s["mismatches"], "mutants": s["mutants"], "measure": s["measure"]}))
    good = (s["mismatches"] == 0 and s["mutants"]["survived"] == 0
            and s["measure"]["negative_controls"] == s["measure"]["negative_detected"])
    return 0 if good else 2


if __name__ == "__main__":
    sys.exit(main())

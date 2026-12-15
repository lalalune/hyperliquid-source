"""Reconstruct and verify six rmp-serde `newtype(VecDeque<u64>)` serializers of node #115 with their chain writers.

Each body is a `serialize_newtype_struct(out, ser, name, name_len, &VecDeque<u64>)` monomorph (three copy
families, two serializer layouts). It rejects the reserved name `_ExtStruct` with the static "expected tuple"
error, splits the ring buffer exactly like `VecDeque::as_slices` (head wrap, front slice, back slice), and writes
the elements as a MessagePack array of unsigned integers. When the element count fits in u32 the array header is
written first and the chain writer streams both slices through `write_uint` on the outer serializer. Otherwise
the body allocates a 0x80-byte buffer, builds a compound and lets the chain writer count elements in a u32
(panic on overflow) while Compound::end writes the counted header and copies the buffer.

The reconstruction is `model` (bodies) and `chain_model` (chain writers on their own). A concrete x86-64
evaluator runs the real bytes of each body, its header writer, its chain writer, both `write_uint` copies and
its Compound::end on generated cases, compares written bytes, the result record, the cursor/counter state and
the ordered event list. The binary is never executed.
"""
import itertools
import argparse
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import elf_index  # noqa: E402
import fde_extents  # noqa: E402

BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M64 = (1 << 64) - 1
M128 = (1 << 128) - 1
M256 = (1 << 256) - 1


STACK_TOP = 0x7ff0_0000_0000
RETURN_MARK = 0x7e00_dead_0000
SENTINEL = 0xa5a5a5a5a5a5a5a5
IMPORT_BASE = 0x7c00_0000_0000

class ToolError(Exception):
    pass


class Boundary(Exception):
    def __init__(self, kind, regs):
        _exact_str(kind, "kind")
        if type(regs) not in (list, tuple):
            raise ValueError("regs must be an exact list or tuple")
        _exact_value(regs, "regs")
        super().__init__(kind)
        self.kind, self.regs = kind, list(regs)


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
    _exact_int(ALLOC_ERROR_GOT, "alloc error got", 1 << 512, -(1 << 512))
    _exact_int(ARG_AT, "arg at", 1 << 512, -(1 << 512))
    _exact_path(BINARY, "binary")
    _exact_dict(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_int(BUF_AT, "buf at", 1 << 512, -(1 << 512))
    _exact_int(BUF_CAP, "buf cap", 1 << 512, -(1 << 512))
    _exact_int(BUF_SIZE, "buf size", 1 << 512, -(1 << 512))
    _exact_dict(CFG_AT, "cfg at")
    _exact_pinned(CFG_AT, "cfg at")
    _exact_tuple(CFG_BYTES, "cfg bytes")
    _exact_pinned(CFG_BYTES, "cfg bytes")
    _exact_int(CFG_MASK, "cfg mask", 1 << 512, -(1 << 512))
    _exact_dict(CHAINS, "chains")
    _exact_pinned(CHAINS, "chains")
    _exact_int(CHAIN_PER, "chain per", 1 << 512, -(1 << 512))
    _exact_int(COMP_AT, "comp at", 1 << 512, -(1 << 512))
    _exact_int(COUNT_PANIC_GOT, "count panic got", 1 << 512, -(1 << 512))
    _exact_int(DIRECT_MARK, "direct mark", 1 << 512, -(1 << 512))
    _exact_int(ELEM_AT, "elem at", 1 << 512, -(1 << 512))
    _exact_int(ELEM_WORDS, "elem words", 1 << 512, -(1 << 512))
    _exact_dict(ENDS, "ends")
    _exact_pinned(ENDS, "ends")
    _exact_int(ERR_TAG, "err tag", 1 << 512, -(1 << 512))
    _exact_bytes(EXT_NAME, "ext name")
    _exact_int(EXT_TAG, "ext tag", 1 << 512, -(1 << 512))
    _exact_bytes(EXT_TEXT, "ext text")
    _exact_tuple(FAULT, "fault")
    _exact_pinned(FAULT, "fault")
    _exact_dict(FLAG_AT, "flag at")
    _exact_pinned(FLAG_AT, "flag at")
    _exact_int(FREE_GOT, "free got", 1 << 512, -(1 << 512))
    _exact_tuple(GROWS, "grows")
    _exact_pinned(GROWS, "grows")
    _exact_int(HEAP_AT, "heap at", 1 << 512, -(1 << 512))
    _exact_int(HEAP_SIZE, "heap size", 1 << 512, -(1 << 512))
    _exact_int(IMPORT_BASE, "import base", 1 << 512, -(1 << 512))
    _exact_int(M128, "m128", 1 << 512, -(1 << 512))
    _exact_int(M256, "m256", 1 << 512, -(1 << 512))
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_int(MALLOC_GOT, "malloc got", 1 << 512, -(1 << 512))
    _exact_int(MEMCPY_GOT, "memcpy got", 1 << 512, -(1 << 512))
    _exact_tuple(MODEL_MUTANTS, "model mutants")
    _exact_pinned(MODEL_MUTANTS, "model mutants")
    _exact_int(NAME_AT, "name at", 1 << 512, -(1 << 512))
    _exact_int(OK_TRIPLE, "ok triple", 1 << 512, -(1 << 512))
    _exact_int(OUT_AT, "out at", 1 << 512, -(1 << 512))
    _exact_int(PER_BODY, "per body", 1 << 512, -(1 << 512))
    _exact_tuple(RESERVES, "reserves")
    _exact_pinned(RESERVES, "reserves")
    _exact_int(RETURN_MARK, "return mark", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_tuple(SAVED, "saved")
    _exact_pinned(SAVED, "saved")
    _exact_tuple(SAVED_REGS, "saved regs")
    _exact_pinned(SAVED_REGS, "saved regs")
    _exact_int(SENTINEL, "sentinel", 1 << 512, -(1 << 512))
    _exact_int(SER_AT, "ser at", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_int(SLICES_AT, "slices at", 1 << 512, -(1 << 512))
    _exact_int(STACK_TOP, "stack top", 1 << 512, -(1 << 512))
    _exact_int(UNWIND, "unwind", 1 << 512, -(1 << 512))
    _exact_tuple(VALS, "vals")
    _exact_pinned(VALS, "vals")
    _exact_int(VEC_AT, "vec at", 1 << 512, -(1 << 512))

def fail(message):
    _exact_str(message, "message")
    raise ToolError(message)


# ---------------------------------------------------------------- ELF image
class Image:
    def __init__(self, data, check=True):
        _exact_image_data(data, "data")
        _exact_bool(check, "check")
        if check and hashlib.sha256(data).hexdigest() != SHA256:
            fail("input binary SHA-256 does not match node #115")
        self.data = data
        self.secs = elf_index.sections(data)
        # SHT_NOBITS sections have no file bytes and are never used for VA reads.
        self.mapped = [(s["address"], s["offset"], s["size"], s["name"]) for s in self.secs
                       if s["type"] != 8 and s["address"] and s["size"]]
        rela = next(s for s in self.secs if s["name"] == ".rela.dyn")
        self.relative, self.imports = {}, {}
        for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
            where, info, addend = struct.unpack_from("<QQq", data, pos)
            if info & 0xffffffff == 8:
                self.relative[where] = addend & M64
            elif info & 0xffffffff == 6:  # GLOB_DAT import: a synthetic, distinct target per symbol
                self.relative[where] = IMPORT_BASE + 16 * (info >> 32)
                self.imports[where] = info >> 32
        self.text = next(s for s in self.secs if s["name"] == ".text")

    def import_name(self, slot):
        _exact_int(slot, "slot", 1 << 128, -(1 << 128))
        dynsym = next(s for s in self.secs if s["name"] == ".dynsym")
        dynstr = next(s for s in self.secs if s["name"] == ".dynstr")
        name_off = struct.unpack_from("<I", self.data, dynsym["offset"] + 24 * self.imports[slot])[0]
        end = self.data.index(b"\0", dynstr["offset"] + name_off)
        return self.data[dynstr["offset"] + name_off:end].decode("ascii")

    def section_of(self, va):
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        for addr, off, size, name in self.mapped:
            if addr <= va < addr + size:
                return name, va - addr + off
        return None, None

    def read(self, va, size):
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        _exact_int(size, "size", 1 << 128, -(1 << 128))
        name, off = self.section_of(va)
        if name is None:
            fail(f"read outside file-backed sections at {va:#x}")
        return self.data[off:off + size]

    def word(self, va):
        """A relocated 8-byte word: the RELATIVE addend if present, else file bytes."""
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        if va in self.relative:
            return self.relative[va]
        return struct.unpack("<Q", self.read(va, 8))[0]

    def code(self, va, size):
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        _exact_int(size, "size", 1 << 128, -(1 << 128))
        t = self.text
        if not (t["address"] <= va and va + size <= t["address"] + t["size"]):
            fail(f"code outside .text at {va:#x}")
        return self.data[va - t["address"] + t["offset"]:va - t["address"] + t["offset"] + size]


def fde_rows(image, starts):
    _exact_obj(image, "image")
    if type(starts) not in (list, tuple, set, frozenset):
        raise ValueError("starts must be an exact container")
    for _n in starts:
        _exact_int(_n, "starts entry", 1 << 128, -(1 << 128))
    _, fdes = fde_extents.eh_frame_records(image.data, image.secs)
    rows = {}
    for fde in fdes:
        if fde["start"] in starts:
            rows[fde["start"]] = (fde["start"], fde["end"])
    for start in starts:
        if start not in rows:
            fail(f"no FDE starts at {start:#x}")
    return rows


# ---------------------------------------------------------------- decoder
def decode(code, va):
    """Decode one instruction of the forms used on this path; raise on others."""
    _exact_bytes(code, "code")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    p, opsize, rex, rep, fs, f2, p66 = 0, 32, 0, False, False, False, False
    while code[p] in (0x66, 0x2e, 0xf3, 0xf2, 0x64, 0xf0):  # operand size, segments, rep/repne, lock
        if code[p] == 0x66:
            opsize, p66 = 16, True
        if code[p] == 0xf3:
            rep = True
        if code[p] == 0xf2:
            f2 = True
        if code[p] == 0x64:
            fs = True
        p += 1
    if 0x40 <= code[p] <= 0x4f:
        rex, p = code[p], p + 1
    if rex & 8:
        opsize = 64
    op = code[p]
    p += 1
    if op == 0x0f:
        op = 0x0f00 | code[p]
        p += 1
    form = {"op": op, "rex": rex, "size": opsize, "rep": rep, "fs": fs, "f2": f2, "p66": p66}

    def modrm(q):
        m = code[q]
        mod, reg, rm = m >> 6, ((m >> 3) & 7) | ((rex & 4) << 1), m & 7
        q += 1
        form["reg"] = reg
        if mod == 3:
            form["rm"] = ("r", rm | ((rex & 1) << 3))
            return q
        base, index, scale, disp = None, None, 1, 0
        if rm == 4:
            sib = code[q]
            q += 1
            scale = 1 << (sib >> 6)
            index = ((sib >> 3) & 7) | ((rex & 2) << 2)
            index = None if index == 4 else index
            base = (sib & 7) | ((rex & 1) << 3)
            if sib & 7 == 5 and mod == 0:
                base = None
                disp = struct.unpack_from("<i", code, q)[0]
                q += 4
        elif rm == 5 and mod == 0:
            base = "rip"
            disp = struct.unpack_from("<i", code, q)[0]
            q += 4
        else:
            base = rm | ((rex & 1) << 3)
        if mod == 1:
            disp = struct.unpack_from("<b", code, q)[0]
            q += 1
        elif mod == 2:
            disp = struct.unpack_from("<i", code, q)[0]
            q += 4
        form["rm"] = ("m", base, index, scale, disp)
        return q

    if 0x50 <= op <= 0x5f:
        form["r"] = (op & 7) | ((rex & 1) << 3)
    elif op in (0xc3, 0x90, 0x0f0b, 0xcc):
        pass
    elif op in (0x11, 0x13, 0x38, 0x88, 0x0f57, 0x01, 0x03, 0x08, 0x09, 0x0a, 0x0b, 0x19, 0x1b, 0x20, 0x21, 0x22, 0x23, 0x29, 0x2b, 0x31, 0x33,
                0x39, 0x3b, 0x63, 0x84, 0x85, 0x87, 0x89, 0x8b, 0x8d, 0xd1, 0xff, 0x0fb6, 0x0f10, 0x0f11, 0x0f28, 0x0f29,
                0x0f1f, 0x0f1e, 0x0f6f, 0x0f7f, 0x0f74, 0x0fdb, 0x0fd7, 0x28, 0xd3, 0x0fb7, 0x0fbc, 0x0fef,
                0x0f6e, 0x0f60, 0x0f76, 0x0ffb, 0x0fa5, 0x0fad, 0x0fbd, 0x0fa3, 0x0feb, 0x0f50, 0x0f54, 0x0f56) or 0x0f40 <= op <= 0x0f4f or 0x0f90 <= op <= 0x0f9f:
        p = modrm(p)
    elif op in (0x0f70, 0x0fc6, 0x0fa4, 0x0fac):
        p = modrm(p)
        form["imm"] = code[p]
        p += 1
    elif op == 0x69:
        p = modrm(p)
        form["imm"] = struct.unpack_from("<i", code, p)[0]
        p += 4
    elif op == 0x6b:
        p = modrm(p)
        form["imm"] = struct.unpack_from("<b", code, p)[0]
        p += 1
    elif op in (0x3d, 0x05):
        form["imm"] = struct.unpack_from("<i", code, p)[0]
        p += 4
    elif op in (0x0c, 0x1c, 0x3c, 0x24, 0x34):
        form["imm"] = code[p]
        p += 1
    elif op == 0xc6:
        p = modrm(p)
        form["imm"] = code[p]
        p += 1
    elif op == 0xf6:
        p = modrm(p)
        if form["reg"] & 7 != 0:
            fail(f"unsupported f6 form at {va:#x}")
        form["imm"] = code[p]
        p += 1
    elif 0xb0 <= op <= 0xb7:
        form["r"] = (op & 7) | ((rex & 1) << 3)
        form["imm"] = code[p]
        p += 1
    elif op in (0x83, 0xc1, 0x80, 0xc0):
        p = modrm(p)
        form["imm"] = struct.unpack_from("<b", code, p)[0] if op not in (0xc1, 0xc0) else code[p]
        p += 1
    elif op in (0x81, 0xc7):
        p = modrm(p)
        if opsize == 16:
            form["imm"] = struct.unpack_from("<h", code, p)[0]
            p += 2
        else:
            form["imm"] = struct.unpack_from("<i", code, p)[0]
            p += 4
    elif op == 0xf7:
        p = modrm(p)
        if form["reg"] & 7 in (0, 1):
            form["imm"] = struct.unpack_from("<i", code, p)[0]
            p += 4
    elif op == 0xa8:
        form["imm"] = code[p]
        p += 1
    elif 0xb8 <= op <= 0xbf:
        form["r"] = (op & 7) | ((rex & 1) << 3)
        n = 8 if rex & 8 else 4
        form["imm"] = int.from_bytes(code[p:p + n], "little")
        p += n
    elif 0x70 <= op <= 0x7f or op == 0xeb:
        form["rel"] = struct.unpack_from("<b", code, p)[0]
        p += 1
    elif 0x0f80 <= op <= 0x0f8f or op in (0xe8, 0xe9):
        form["rel"] = struct.unpack_from("<i", code, p)[0]
        p += 4
    elif 0x0fc8 <= op <= 0x0fcf:
        form["r"] = (op & 7) | ((rex & 1) << 3)
    else:
        fail(f"unsupported opcode {op:#x} at {va:#x}")
    form["len"] = p
    form["bytes"] = bytes(code[:p])
    if "rel" in form:
        form["target"] = (va + p + form["rel"]) & M64
    return form


def sweep(image, start, end):
    """Linear decode of [start, end); every byte must belong to a decoded form."""
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    rows, va = [], start
    while va < end:
        form = decode(image.code(va, min(16, end - va + 16)), va)
        rows.append((va, form))
        va += form["len"]
    if va != end:
        fail(f"linear decode overruns {end:#x}")
    return rows


# ---------------------------------------------------------------- evaluator
class Machine:
    def __init__(self, image, code_override=None):
        _exact_obj(image, "image")
        if code_override is not None:
            _exact_dict(code_override, "code_override")
            _exact_value(code_override, "code_override")
        self.image = image
        self.override = code_override or {}
        self.cache = {}
        self.reset()

    def reset(self):
        self.regs = [0] * 16
        self.xmm = [0] * 16
        self.zf = self.sf = self.cf = False
        self.regions = []
        self.stubs = {}
        self.words = {}
        self.steps = 0
        self.writes = set()
        self.stops = {}
        self.add_region(STACK_TOP - 0x10000, 0x10000)
        self.regs[4] = STACK_TOP - 0x100

    def add_region(self, base, size, content=b""):
        _exact_int(base, "base", 1 << 128, -(1 << 128))
        _exact_int(size, "size", 1 << 128, -(1 << 128))
        _exact_bytes(content, "content")
        buf = bytearray(size)
        buf[:len(content)] = content
        self.regions.append((base, base + size, buf))
        return buf

    def load(self, at, size):
        at &= M64
        if size == 8 and at in self.words:
            return self.words[at]
        for lo, hi, buf in self.regions:
            if lo <= at and at + size <= hi:
                return int.from_bytes(buf[at - lo:at - lo + size], "little")
        if size == 16 and self.image.section_of(at)[0] is not None:  # two relocated words
            return self.load(at, 8) | self.load(at + 8, 8) << 64
        if any(at <= w < at + size for w in self.words):
            fail(f"partial read of a stubbed word at {at:#x}")
        if size == 8 and at in self.image.relative:
            return self.image.relative[at]
        return int.from_bytes(self.image.read(at, size), "little")

    def store(self, at, size, value):
        at &= M64
        for lo, hi, buf in self.regions:
            if lo <= at and at + size <= hi:
                buf[at - lo:at - lo + size] = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
                self.writes.add((at, size))
                return
        fail(f"write outside writable regions at {at:#x}")

    def fetch(self, va):
        form = self.cache.get(va)
        if form is None:
            code = bytearray(self.image.code(va, 16))
            for i in range(16):
                if va + i in self.override:
                    code[i] = self.override[va + i]
            form = decode(bytes(code), va)
            self.cache[va] = form
        return form

    def ea(self, rm, form, va):
        _, base, index, scale, disp = rm
        if base == "rip":
            return (va + form["len"] + disp) & M64
        if form["fs"]:
            fail(f"fs-relative operand at {va:#x}")
        at = disp
        if base is not None:
            at += self.regs[base]
        if index is not None:
            at += self.regs[index] * scale
        return at & M64

    def get(self, rm, size, form, va):
        if rm[0] == "r":
            return self.reg(rm[1], size, form)
        return self.load(self.ea(rm, form, va), size // 8)

    def put(self, rm, size, value, form, va):
        if rm[0] == "r":
            self.set_reg(rm[1], size, value, form)
        else:
            self.store(self.ea(rm, form, va), size // 8, value)

    def reg(self, r, size, form):
        if size == 8 and not form["rex"] and 4 <= r < 8:
            fail("high-byte register form is outside the supported subset")
        return self.regs[r] & ((1 << size) - 1)

    def set_reg(self, r, size, value, form):
        mask = (1 << size) - 1
        if size == 64:
            self.regs[r] = value & M64
        elif size == 32:
            self.regs[r] = value & mask
        else:
            if size == 8 and not form["rex"] and 4 <= r < 8:
                fail("high-byte register form is outside the supported subset")
            self.regs[r] = (self.regs[r] & ~mask & M64) | (value & mask)

    def flags_logic(self, res, size):
        res &= (1 << size) - 1
        self.zf, self.sf, self.cf, self.of = res == 0, bool(res >> (size - 1)), False, None
        return res

    def flags_add(self, a, b, size):
        res = a + b
        self.cf = res >> size != 0
        res &= (1 << size) - 1
        hb = size - 1
        self.of = (a >> hb) == (b >> hb) and (res >> hb) != (a >> hb)
        self.zf, self.sf = res == 0, bool(res >> (size - 1))
        return res

    def flags_adc(self, a, b, size):
        res = a + b + (1 if self.cf else 0)
        self.cf, self.of = res >> size != 0, None
        res &= (1 << size) - 1
        self.zf, self.sf = res == 0, bool(res >> (size - 1))
        return res

    def flags_sbb(self, a, b, size):
        cin = 1 if self.cf else 0
        self.cf, self.of = a < b + cin, None
        res = (a - b - cin) & ((1 << size) - 1)
        self.zf, self.sf = res == 0, bool(res >> (size - 1))
        return res

    def flags_sub(self, a, b, size):
        self.cf = a < b
        res = (a - b) & ((1 << size) - 1)
        hb = size - 1
        self.of = (a >> hb) != (b >> hb) and (res >> hb) != (a >> hb)
        self.zf, self.sf = res == 0, bool(res >> (size - 1))
        return res

    def cond(self, code, va):
        if code in (0, 1):
            if getattr(self, "of", None) is None:
                fail(f"overflow flag read without a defining mul at {va:#x}")
            return self.of if code == 0 else not self.of
        if code == 2:
            return self.cf
        if code == 3:
            return not self.cf
        if code == 4:
            return self.zf
        if code == 5:
            return not self.zf
        if code == 6:
            return self.cf or self.zf
        if code == 7:
            return not (self.cf or self.zf)
        if code == 8:
            return self.sf
        if code == 9:
            return not self.sf
        if code in (12, 13, 14, 15):
            if getattr(self, "of", None) is None:
                fail(f"signed condition without a defined overflow flag at {va:#x}")
            less = self.sf != self.of
            if code == 12:
                return less
            if code == 13:
                return not less
            if code == 14:
                return less or self.zf
            return not (less or self.zf)
        fail(f"unsupported condition {code} at {va:#x}")

    def push(self, value):
        self.regs[4] = (self.regs[4] - 8) & M64
        self.store(self.regs[4], 8, value)

    def pop(self):
        value = self.load(self.regs[4], 8)
        self.regs[4] = (self.regs[4] + 8) & M64
        return value

    def transfer(self, target, call, va):
        _exact_int(target, "target", 1 << 128, -(1 << 128))
        _exact_bool(call, "call")
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        if target in self.stubs:
            kind = self.stubs[target]
            if callable(kind):
                kind(self)
                return self.pop() if not call else None
            raise Boundary(kind, self.regs)
        if call:
            self.push(va)
        return target

    def run(self, start, limit=200000):
        _exact_int(start, "start", 1 << 128, -(1 << 128))
        _exact_int(limit, "limit", 1 << 128, -(1 << 128))
        self.push(RETURN_MARK)
        pc = start
        while pc != RETURN_MARK:
            if pc in self.stops:
                raise Boundary(self.stops[pc], self.regs)
            self.steps += 1
            if self.steps > limit:
                fail("step limit")
            pc = self.step(pc)
        return self.steps

    def step(self, va):
        f = self.fetch(va)
        op, size, nxt = f["op"], f["size"], (va + f["len"]) & M64
        if 0x50 <= op <= 0x57:
            self.push(self.regs[f["r"]])
        elif 0x58 <= op <= 0x5f:
            self.regs[f["r"]] = self.pop()
        elif op == 0xc3:
            return self.pop()
        elif op == 0x90 or op == 0x0f1f or (op == 0x0f1e and f["rep"]):
            pass
        elif op in (0x01, 0x09, 0x21, 0x29, 0x31, 0x39, 0x85, 0x89):
            a, b = self.get(f["rm"], size, f, va), self.reg(f["reg"], size, f)
            if op == 0x89:
                self.put(f["rm"], size, b, f, va)
            elif op == 0x01:
                self.put(f["rm"], size, self.flags_add(a, b, size), f, va)
            elif op == 0x29:
                self.put(f["rm"], size, self.flags_sub(a, b, size), f, va)
            elif op == 0x39:
                self.flags_sub(a, b, size)
            elif op == 0x85:
                self.flags_logic(a & b, size)
            else:
                res = {0x09: a | b, 0x21: a & b, 0x31: a ^ b}[op]
                self.put(f["rm"], size, self.flags_logic(res, size), f, va)
        elif op in (0x03, 0x0b, 0x23, 0x2b, 0x33, 0x3b, 0x8b):
            a, b = self.reg(f["reg"], size, f), self.get(f["rm"], size, f, va)
            r = ("r", f["reg"])
            if op == 0x8b:
                self.put(r, size, b, f, va)
            elif op == 0x03:
                self.put(r, size, self.flags_add(a, b, size), f, va)
            elif op == 0x2b:
                self.put(r, size, self.flags_sub(a, b, size), f, va)
            elif op == 0x3b:
                self.flags_sub(a, b, size)
            else:
                res = {0x0b: a | b, 0x23: a & b, 0x33: a ^ b}[op]
                self.put(r, size, self.flags_logic(res, size), f, va)
        elif op == 0x87:  # xchg r/m, r
            a, b = self.get(f["rm"], size, f, va), self.reg(f["reg"], size, f)
            self.put(f["rm"], size, b, f, va)
            self.set_reg(f["reg"], size, a, f)
        elif op == 0x8d:
            if f["rm"][0] != "m":
                fail("lea with a register operand")
            self.set_reg(f["reg"], size, self.ea(f["rm"], f, va), f)
        elif op in (0x81, 0x83, 0x80):
            if op == 0x80:
                size = 8
            mask = (1 << size) - 1
            a, b, kind = self.get(f["rm"], size, f, va), f["imm"] & mask, f["reg"] & 7
            if kind == 0:
                self.put(f["rm"], size, self.flags_add(a, b, size), f, va)
            elif kind == 5:
                self.put(f["rm"], size, self.flags_sub(a, b, size), f, va)
            elif kind == 7:
                self.flags_sub(a, b, size)
            elif kind in (1, 4, 6):
                res = {1: a | b, 4: a & b, 6: a ^ b}[kind]
                self.put(f["rm"], size, self.flags_logic(res, size), f, va)
            elif kind == 3:
                self.put(f["rm"], size, self.flags_sbb(a, b, size), f, va)
            elif kind == 2:
                self.put(f["rm"], size, self.flags_adc(a, b, size), f, va)
            else:
                fail(f"unsupported group-1 form at {va:#x}")
        elif op in (0x08, 0x20, 0x84):
            a, b = self.get(f["rm"], 8, f, va), self.reg(f["reg"], 8, f)
            res = self.flags_logic({0x08: a | b, 0x20: a & b, 0x84: a & b}[op], 8)
            if op != 0x84:
                self.put(f["rm"], 8, res, f, va)
        elif op in (0x0a, 0x22):
            a, b = self.reg(f["reg"], 8, f), self.get(f["rm"], 8, f, va)
            self.set_reg(f["reg"], 8, self.flags_logic(a | b if op == 0x0a else a & b, 8), f)
        elif op == 0x19:
            a, b = self.get(f["rm"], size, f, va), self.reg(f["reg"], size, f)
            self.put(f["rm"], size, self.flags_sbb(a, b, size), f, va)
        elif op == 0x1b:
            a, b = self.reg(f["reg"], size, f), self.get(f["rm"], size, f, va)
            self.set_reg(f["reg"], size, self.flags_sbb(a, b, size), f)
        elif op == 0x63:
            if size != 64:
                fail("movsxd without REX.W")
            v = self.get(f["rm"], 32, f, va)
            self.set_reg(f["reg"], 64, v - (1 << 32) if v >> 31 else v, f)
        elif 0x0f90 <= op <= 0x0f9f:
            self.put(f["rm"], 8, 1 if self.cond(op & 15, va) else 0, f, va)
        elif op == 0xc6:
            if f["reg"] & 7:
                fail("unsupported c6 form")
            self.put(f["rm"], 8, f["imm"], f, va)
        elif op == 0xf6:
            self.flags_logic(self.get(f["rm"], 8, f, va) & f["imm"], 8)
        elif 0xb0 <= op <= 0xb7:
            self.set_reg(f["r"], 8, f["imm"], f)
        elif op == 0xa8:
            self.flags_logic(self.regs[0] & f["imm"], 8)
        elif 0xb8 <= op <= 0xbf:
            self.set_reg(f["r"], 64 if f["rex"] & 8 else 32, f["imm"], f)
        elif op == 0xc7:
            if f["reg"] & 7:
                fail("unsupported c7 form")
            self.put(f["rm"], size, f["imm"] & ((1 << size) - 1), f, va)
        elif op in (0xc1, 0xd1, 0xc0):
            if op == 0xc0:
                size = 8
            count = (f["imm"] if op != 0xd1 else 1) & (63 if size == 64 else 31)
            a, kind, mask = self.get(f["rm"], size, f, va), f["reg"] & 7, (1 << size) - 1
            if kind == 0:
                res = ((a << count) | (a >> (size - count))) & mask if count else a
            elif kind == 7:
                res = (a - (1 << size) if a >> (size - 1) else a) >> count & mask
                self.flags_logic(res, size)
            elif kind == 4:
                res = (a << count) & mask
                self.flags_logic(res, size)
            elif kind == 5:
                res = a >> count
                self.flags_logic(res, size)
            else:
                fail(f"unsupported shift form at {va:#x}")
            self.put(f["rm"], size, res, f, va)
        elif op == 0xf7:
            kind = f["reg"] & 7
            a = self.get(f["rm"], size, f, va)
            if kind == 0:
                self.flags_logic(a & (f["imm"] & ((1 << size) - 1)), size)
            elif kind == 2:
                self.put(f["rm"], size, ~a, f, va)
            elif kind == 3:
                res = self.flags_sub(0, a, size)
                self.cf = a != 0
                self.put(f["rm"], size, res, f, va)
            elif kind == 4:
                if size != 64:
                    fail("unsupported mul width")
                prod = self.regs[0] * a
                self.regs[0], self.regs[2] = prod & M64, prod >> 64
                self.cf = self.regs[2] != 0
                self.of = self.cf  # unsigned mul: OF == CF; mul defines OF as CF
            elif kind == 6:  # unsigned div of rdx:rax (or edx:eax) by r/m
                if a == 0:
                    fail(f"divide by zero at {va:#x}")
                mask = (1 << size) - 1
                num = (self.regs[2] & mask) << size | (self.regs[0] & mask)
                q, r = divmod(num, a)
                if q > mask:
                    fail(f"divide overflow at {va:#x}")
                self.set_reg(0, size, q, f)
                self.set_reg(2, size, r, f)
                self.cf = self.of = None
            else:
                fail(f"unsupported f7 form at {va:#x}")
        elif op == 0xff:
            kind = f["reg"] & 7
            if kind in (0, 1):
                a = self.get(f["rm"], size, f, va)
                cf = self.cf
                res = self.flags_add(a, 1, size) if kind == 0 else self.flags_sub(a, 1, size)
                self.cf = cf
                self.put(f["rm"], size, res, f, va)
            elif kind == 6:
                self.push(self.get(f["rm"], 64, f, va))
            elif kind in (2, 4):
                target = self.get(f["rm"], 64, f, va)
                nxt2 = self.transfer(target, kind == 2, nxt)
                return nxt if nxt2 is None else nxt2
            else:
                fail(f"unsupported ff form at {va:#x}")
        elif 0x70 <= op <= 0x7f:
            return f["target"] if self.cond(op & 15, va) else nxt
        elif 0x0f80 <= op <= 0x0f8f:
            return f["target"] if self.cond(op & 15, va) else nxt
        elif op in (0xeb, 0xe9):
            nxt2 = self.transfer(f["target"], False, nxt)
            return nxt2
        elif op == 0xe8:
            nxt2 = self.transfer(f["target"], True, nxt)
            return nxt if nxt2 is None else nxt2
        elif 0x0f40 <= op <= 0x0f4f:
            value = self.get(f["rm"], size, f, va)
            if self.cond(op & 15, va):
                self.set_reg(f["reg"], size, value, f)
            elif size == 32:
                self.set_reg(f["reg"], 32, self.regs[f["reg"]], f)
        elif op == 0x0fa3:  # bt r/m, r (register forms only)
            if f["rm"][0] != "r":
                fail(f"unsupported bt memory form at {va:#x}")
            self.cf = bool(self.get(f["rm"], size, f, va) >> (self.reg(f["reg"], size, f) % size) & 1)
        elif op == 0x0fb6:
            self.set_reg(f["reg"], size, self.get(f["rm"], 8, f, va), f)
        elif 0x0fc8 <= op <= 0x0fcf:
            v = self.reg(f["r"], size, f)
            self.set_reg(f["r"], size, int.from_bytes(v.to_bytes(size // 8, "little"), "big"), f)
        elif op == 0x11:
            a, b = self.get(f["rm"], size, f, va), self.reg(f["reg"], size, f)
            self.put(f["rm"], size, self.flags_adc(a, b, size), f, va)
        elif op == 0x13:
            a, b = self.reg(f["reg"], size, f), self.get(f["rm"], size, f, va)
            self.set_reg(f["reg"], size, self.flags_adc(a, b, size), f)
        elif op == 0x88:
            self.put(f["rm"], 8, self.reg(f["reg"], 8, f), f, va)
        elif op == 0x38:
            self.flags_sub(self.get(f["rm"], 8, f, va), self.reg(f["reg"], 8, f), 8)
        elif op == 0x0f57:
            rm = f["rm"]
            other = self.xmm[rm[1]] if rm[0] == "r" else self.load(self.ea(rm, f, va), 16)
            self.xmm[f["reg"]] ^= other
        elif op == 0x0f0b:
            fail(f"ud2 reached at {va:#x}")
        elif op == 0x0c:
            self.set_reg(0, 8, self.flags_logic((self.regs[0] | f["imm"]) & 0xff, 8), f)
        elif op == 0x24:
            self.set_reg(0, 8, self.flags_logic(self.regs[0] & f["imm"] & 0xff, 8), f)
        elif op == 0x34:
            self.set_reg(0, 8, self.flags_logic((self.regs[0] ^ f["imm"]) & 0xff, 8), f)
        elif op == 0x1c:
            self.set_reg(0, 8, self.flags_sbb(self.regs[0] & 0xff, f["imm"], 8), f)
        elif op == 0x05:
            mask = (1 << size) - 1
            self.set_reg(0, size, self.flags_add(self.regs[0] & mask, f["imm"] & mask, size), f)
        elif op == 0x3d:
            mask = (1 << size) - 1
            self.flags_sub(self.regs[0] & mask, f["imm"] & mask, size)
        elif op in (0x69, 0x6b):
            mask = (1 << size) - 1
            a = self.get(f["rm"], size, f, va)
            a = a - (1 << size) if a >> (size - 1) else a
            prod = a * f["imm"]
            self.set_reg(f["reg"], size, prod & mask, f)
            self.of = None  # flags of imul are not modelled; reading them fails
        elif op in (0x0f6f, 0x0f74, 0x0fdb):
            rm = f["rm"]
            if rm[0] == "r":
                other = self.xmm[rm[1]]
            else:
                at = self.ea(rm, f, va)
                if not f["rep"] and at % 16:  # movdqa and legacy-SSE memory operands need 16-byte alignment
                    fail(f"unaligned 16-byte operand {at:#x} at {va:#x}")
                other = self.load(at, 16)
            if op == 0x0f6f:
                self.xmm[f["reg"]] = other
            elif op == 0x0fdb:
                self.xmm[f["reg"]] &= other
            else:
                a = self.xmm[f["reg"]]
                self.xmm[f["reg"]] = sum((0xff << (8 * i)) for i in range(16)
                                         if (a >> (8 * i)) & 0xff == (other >> (8 * i)) & 0xff)
        elif op == 0x0f7f:
            rm = f["rm"]
            if rm[0] == "r":
                self.xmm[rm[1]] = self.xmm[f["reg"]]
            else:
                at = self.ea(rm, f, va)
                if not f["rep"] and at % 16:
                    fail(f"movdqa to unaligned {at:#x} at {va:#x}")
                self.store(at, 16, self.xmm[f["reg"]])
        elif op == 0x0fd7:
            if f["rm"][0] != "r":
                fail("pmovmskb with a memory operand")
            v = self.xmm[f["rm"][1]]
            self.set_reg(f["reg"], 32, sum(1 << i for i in range(16) if (v >> (8 * i + 7)) & 1), f)
        elif op == 0x0f10 and f["rep"]:
            rm = f["rm"]
            if rm[0] == "r":
                self.xmm[f["reg"]] = (self.xmm[f["reg"]] & ~0xffffffff) | (self.xmm[rm[1]] & 0xffffffff)
            else:
                self.xmm[f["reg"]] = self.load(self.ea(rm, f, va), 4)
        elif op in (0x0f10, 0x0f28):
            rm = f["rm"]
            value = self.xmm[rm[1]] if rm[0] == "r" else self.load(self.ea(rm, f, va), 16)
            self.xmm[f["reg"]] = value
        elif op in (0x0f11, 0x0f29):
            rm = f["rm"]
            at = None if rm[0] == "r" else self.ea(rm, f, va)
            if op == 0x0f29 and at is not None and at % 16:
                fail(f"movaps to unaligned {at:#x} at {va:#x}")
            if at is None:
                self.xmm[rm[1]] = self.xmm[f["reg"]]
            else:
                self.store(at, 16, self.xmm[f["reg"]])
        elif op == 0x3c:
            self.flags_sub(self.regs[0] & 0xff, f["imm"], 8)
        elif op == 0x28:
            a, b = self.get(f["rm"], 8, f, va), self.reg(f["reg"], 8, f)
            self.put(f["rm"], 8, self.flags_sub(a, b, 8), f, va)
        elif op == 0xd3:
            count = self.regs[1] & (63 if size == 64 else 31)
            a, kind, mask = self.get(f["rm"], size, f, va), f["reg"] & 7, (1 << size) - 1
            if kind == 4:
                res = (a << count) & mask
            elif kind == 5:
                res = a >> count
            elif kind == 7:
                res = (a - (1 << size) if a >> (size - 1) else a) >> count & mask
            else:
                fail(f"unsupported d3 form at {va:#x}")
            if count:
                self.flags_logic(res, size)
            self.put(f["rm"], size, res, f, va)
        elif op == 0x0fb7:
            self.set_reg(f["reg"], size, self.get(f["rm"], 16, f, va), f)
        elif op == 0x0fbc:
            if not f["rep"]:
                fail("bsf is outside the supported subset")
            a = self.get(f["rm"], size, f, va)
            res = (a & -a).bit_length() - 1 if a else size
            self.cf, self.zf = a == 0, res == 0
            self.put(("r", f["reg"]), size, res, f, va)
        elif op == 0x0fef:
            rm = f["rm"]
            if rm[0] != "r":
                fail("pxor with a memory operand")
            self.xmm[f["reg"]] ^= self.xmm[rm[1]]
        elif op == 0x0f6e:
            if not f["p66"] or f["rex"] & 8:
                fail(f"unsupported 0f6e form at {va:#x}")
            self.xmm[f["reg"]] = self.get(f["rm"], 32, f, va)
        elif op in (0x0f60, 0x0f76, 0x0ffb, 0x0f70, 0x0fc6):
            if not (f["p66"] or (op == 0x0f70 and f["f2"])):
                fail(f"unsupported SSE form {op:#x} at {va:#x}")
            rm = f["rm"]
            if rm[0] == "r":
                b = self.xmm[rm[1]]
            else:
                at = self.ea(rm, f, va)
                if at % 16:
                    fail(f"unaligned 16-byte operand {at:#x} at {va:#x}")
                b = self.load(at, 16)
            a = self.xmm[f["reg"]]
            if op == 0x0f60:  # punpcklbw
                res = 0
                for i in range(8):
                    res |= ((a >> (8 * i)) & 0xff) << (16 * i) | ((b >> (8 * i)) & 0xff) << (16 * i + 8)
            elif op == 0x0f76:  # pcmpeqd
                res = sum((0xffffffff << (32 * i)) for i in range(4)
                          if (a >> (32 * i)) & 0xffffffff == (b >> (32 * i)) & 0xffffffff)
            elif op == 0x0ffb:  # psubq
                res = (((a & M64) - (b & M64)) & M64) | ((((a >> 64) - (b >> 64)) & M64) << 64)
            elif op == 0x0f70 and f["f2"]:  # pshuflw
                imm = f["imm"]
                words = [(b >> (16 * i)) & 0xffff for i in range(4)]
                res = sum(words[(imm >> (2 * i)) & 3] << (16 * i) for i in range(4)) | (b >> 64) << 64
            elif op == 0x0f70:  # pshufd
                imm = f["imm"]
                dw = [(b >> (32 * i)) & 0xffffffff for i in range(4)]
                res = sum(dw[(imm >> (2 * i)) & 3] << (32 * i) for i in range(4))
            else:  # shufpd
                imm = f["imm"]
                lo = (a >> 64) if imm & 1 else a & M64
                hi = (b >> 64) if imm & 2 else b & M64
                res = lo | hi << 64
            self.xmm[f["reg"]] = res & M128
        elif op == 0x0fa5:  # shld r/m64, r64, cl
            if size != 64:
                fail("shld width")
            count = self.regs[1] & 63
            a, b = self.get(f["rm"], 64, f, va), self.reg(f["reg"], 64, f)
            res = ((a << count) | (b >> (64 - count))) & M64 if count else a
            if count:
                self.flags_logic(res, 64)
            self.put(f["rm"], 64, res, f, va)
        elif op in (0x0fa4, 0x0fac, 0x0fad):  # shld imm / shrd imm / shrd cl
            if size != 64:
                fail("shld/shrd width")
            count = (f["imm"] if op != 0x0fad else self.regs[1]) & 63
            a, b = self.get(f["rm"], 64, f, va), self.reg(f["reg"], 64, f)
            if op == 0x0fa4:
                res = ((a << count) | (b >> (64 - count))) & M64 if count else a
            else:
                res = ((a >> count) | (b << (64 - count))) & M64 if count else a
            if count:
                self.flags_logic(res, 64)
            self.put(f["rm"], 64, res, f, va)
        elif op == 0x0fbd:  # bsr: a zero source sets ZF and leaves the destination unchanged
            if f["rep"]:
                fail("lzcnt is outside the supported subset")
            a = self.get(f["rm"], size, f, va)
            self.zf = a == 0
            self.cf = self.of = None
            if a:
                self.set_reg(f["reg"], size, a.bit_length() - 1, f)
        elif op == 0x0feb:  # por
            if not f["p66"]:
                fail(f"unsupported 0feb form at {va:#x}")
            rm = f["rm"]
            if rm[0] == "r":
                b = self.xmm[rm[1]]
            else:
                at = self.ea(rm, f, va)
                if at % 16:
                    fail(f"unaligned 16-byte operand {at:#x} at {va:#x}")
                b = self.load(at, 16)
            self.xmm[f["reg"]] |= b
        elif op in (0x0f54, 0x0f56):  # andps / orps
            if f["p66"]:
                fail(f"unsupported {op:#x} form at {va:#x}")
            rm = f["rm"]
            if rm[0] == "r":
                b = self.xmm[rm[1]]
            else:
                at = self.ea(rm, f, va)
                if at % 16:
                    fail(f"unaligned 16-byte operand {at:#x} at {va:#x}")
                b = self.load(at, 16)
            self.xmm[f["reg"]] = self.xmm[f["reg"]] & b if op == 0x0f54 else self.xmm[f["reg"]] | b
        elif op == 0x0f50:  # movmskps
            if f["p66"] or f["rm"][0] != "r":
                fail(f"unsupported 0f50 form at {va:#x}")
            v = self.xmm[f["rm"][1]]
            self.set_reg(f["reg"], 32, sum(1 << i for i in range(4) if (v >> (32 * i + 31)) & 1), f)
        elif op == 0xcc:
            fail(f"int3 reached at {va:#x}")
        else:
            fail(f"unhandled opcode {op:#x} at {va:#x}")
        return nxt

class TraceMachine(Machine):
    """Machine that also records every executed instruction address across runs."""

    def __init__(self, image, code_override=None):
        _exact_obj(image, "image")
        if code_override is not None:
            _exact_dict(code_override, "code_override")
            _exact_value(code_override, "code_override")
        self.seen = set()
        super().__init__(image, code_override)

    def step(self, va):
        self.seen.add(va)
        return super().step(va)



# ---------------------------------------------------------------- deterministic streams
class Stream:
    def __init__(self, label):
        _exact_str(label, "label")
        self.label, self.n, self.buf = label.encode(), 0, b""

    def take(self, k):
        _exact_int(k, "k", 1 << 128, -(1 << 128))
        while len(self.buf) < k:
            self.buf += hashlib.sha512(self.label + self.n.to_bytes(8, "little")).digest()
            self.n += 1
        out, self.buf = self.buf[:k], self.buf[k:]
        return out

    def below(self, n):
        _exact_int(n, "n", 1 << 128, -(1 << 128))
        return int.from_bytes(self.take(8), "little") % n

    def pick(self, seq):
        if type(seq) not in (list, tuple):
            raise ValueError("seq must be an exact list or tuple")
        _exact_value(seq, "seq")
        return seq[self.below(len(seq))]


def put(buf, off, size, value):
    if type(buf) is not bytearray:
        raise ValueError("buf must be an exact bytearray")
    _exact_int(off, "off", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    _exact_int(value, "value", 1 << 128, -(1 << 128))
    buf[off:off + size] = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")


def u(buf, off, size):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    return int.from_bytes(buf[off:off + size], "little")



# ---------------------------------------------------------------- target constants
EXT_NAME = b"_ExtStruct"          # rmp-serde's reserved newtype name for MessagePack ext values
EXT_TEXT = b"expected tuple"      # static error text every body returns for that name
ERR_TAG = 0x8000000000000000      # result word 0 for "error carried in words 1..2" / direct-compound mark
EXT_TAG = ERR_TAG | 2             # result word 0 for a static-str error
OK_TRIPLE = ERR_TAG | 4           # result word 0 for Ok(())
DIRECT_MARK = ERR_TAG             # compound capacity word when the array header was written up front
# RawVec reserve(vec, len, additional, 1, 1): contract stub, one copy per family; finish_grow copies must not be reached
RESERVES = (0x231e050, 0x43bd910, 0x5963a10)
GROWS = (0x231dc90, 0x43bd550, 0x5963650)
UNWIND = 0x63f0a50
MALLOC_GOT = 0x64df480
FREE_GOT = 0x64df4a0              # sdallocx(ptr, size, flags)
ALLOC_ERROR_GOT = 0x64df498       # handle_alloc_error(align, size), never returns
COUNT_PANIC_GOT = 0x64df520       # panic(Location) on a u32 element-count overflow, never returns
MEMCPY_GOT = 0x64df508
BUF_CAP = 0x80
CFG_MASK = 0xff0101
CFG_AT = {"a": 0x18, "b": 0x8}
FLAG_AT = {"a": 0x1c, "b": 0xc}

# body -> (copy family, serializer layout)
BODIES = {
    0x226c0f0: ("226", "a"), 0x226bb10: ("226", "b"),
    0x41a3a60: ("419", "a"), 0x41a4c70: ("419", "b"),
    0x52f8f80: ("52f", "a"), 0x52fcf20: ("52f", "b"),
}
# Compound::end of each family and layout (owned by RE-015-rmp-seq-newtype-115 as a dependency, run here for real)
ENDS = {("226", "a"): 0x227e1b0, ("226", "b"): 0x227e2e0, ("419", "a"): 0x41acd70, ("419", "b"): 0x41acea0,
        ("52f", "a"): 0x5306d60, ("52f", "b"): 0x5306e90}
CHAINS = {0x2518da0: ("226", "a"), 0x25189c0: ("226", "b"), 0x450ce90: ("419", "a"), 0x450bb10: ("419", "b"),
          0x4ff1e80: ("52f", "a"), 0x4ff20e0: ("52f", "b")}

SER_AT = 0x7100_0000_0000
VEC_AT = 0x7180_0000_0000
BUF_AT = 0x7200_0000_0000
BUF_SIZE = 0x4000
OUT_AT = 0x7500_0000_0000
ARG_AT = 0x7580_0000_0000         # the VecDeque record {cap, ptr, head, len}
NAME_AT = 0x75c0_0000_0000
ELEM_AT = 0x7600_0000_0000        # ring buffer base: 256 u64 words
ELEM_WORDS = 256
SLICES_AT = 0x7680_0000_0000
COMP_AT = 0x76c0_0000_0000
HEAP_AT = 0x7800_0000_0000
HEAP_SIZE = 0x4000
SAVED_REGS = (3, 5, 12, 13, 14, 15)
SAVED = tuple(0x5150_0000_0000_0000 | (k << 8) for k in SAVED_REGS)
FAULT = (0x0bad_0000_0000_0007, 0x0bad_0000_0000_0011)


# ---------------------------------------------------------------- reconstruction
def mp_array(n, mut=frozenset()):
    """write_array_len(n as u32)."""
    _exact_int(n, "n", 1 << 128, -(1 << 128))
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    n &= 0xffff if "hdr-u16" in mut else 0xffffffff
    if n < (17 if "arr-fix17" in mut else 16):
        return bytes([0x90 | (n & 0xf)])
    if n < (0x10001 if "arr16-limit" in mut else 0x10000):
        return b"\xdc" + (n & 0xffff).to_bytes(2, "big")
    return b"\xdd" + (n & 0xffffffff).to_bytes(4, "big")


def is_ext(name, mut=frozenset()):
    _exact_bytes(name, "name")
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    if "ext-prefix" in mut:
        return name[:10] == EXT_NAME
    return name == EXT_NAME


def config_word(ser_cfg, mut=frozenset()):
    _exact_bytes(ser_cfg, "ser_cfg")
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    lo = int.from_bytes(ser_cfg[0:2], "little")
    mid = int.from_bytes(ser_cfg[2:4], "little") | ser_cfg[4] << 16
    mask = 0xffffff if "cfg-nomask" in mut else CFG_MASK
    return lo | (mid & mask) << 16


class VecSim:
    """Vec<u8> with the amortisation replaced by the contract stub: reserve(len, add) makes capacity len + add."""
    def __init__(self, cap, ln, events):
        _exact_int(cap, "cap", 1 << 128, -(1 << 128))
        _exact_int(ln, "ln", 1 << 128, -(1 << 128))
        if type(events) not in (list, tuple):
            raise ValueError("events must be an exact list or tuple")
        _exact_value(events, "events")
        self.cap, self.ln, self.out, self.events = cap, ln, bytearray(), events

    def ensure(self, add):
        _exact_int(add, "add", 1 << 128, -(1 << 128))
        if self.cap - self.ln < add:
            self.events.append(("res", self.ln, add))
            self.cap = self.ln + add

    def push(self, bs):
        _exact_bytes(bs, "bs")
        self.ln += len(bs)
        self.out += bs


def write_uint(vec, v, mut=frozenset()):
    """rmp::encode::write_uint: smallest MessagePack unsigned form; tag byte first, payload second."""
    _exact_obj(vec, "vec")
    _exact_int(v, "v", 1 << 128, -(1 << 128))
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    lim8 = 0x81 if "uint-80" in mut else 0x80
    lim16 = 0x101 if "uint-100" in mut else 0x100
    lim32 = 0x10001 if "uint-10000" in mut else 0x10000
    lim64 = 0x100000001 if "uint-2e32" in mut else 1 << 32
    if v < lim8:
        vec.ensure(1)
        vec.push(bytes([v & 0xff]))
    elif v < lim16:
        vec.ensure(1)
        vec.push(b"\xcc")
        vec.ensure(1)
        vec.push(bytes([v & 0xff]))
    elif v < lim32:
        vec.ensure(1)
        vec.push(b"\xcd")
        vec.ensure(2)
        vec.push((v & 0xffff).to_bytes(2, "big"))
    elif v < lim64:
        vec.ensure(1)
        vec.push(b"\xce")
        vec.ensure(4)
        vec.push((v & 0xffffffff).to_bytes(4, "big"))
    else:
        vec.ensure(1)
        vec.push(b"\xcf")
        vec.ensure(8)
        vec.push(v.to_bytes(8, "big"))


def deque_slices(cap, head, ln, mut=frozenset()):
    """VecDeque::as_slices as offsets (in elements) from the ring base: (front_start, front_end, back_end, total).
    The back slice always starts at 0."""
    _exact_int(cap, "cap", 1 << 128, -(1 << 128))
    _exact_int(head, "head", 1 << 128, -(1 << 128))
    _exact_int(ln, "ln", 1 << 128, -(1 << 128))
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    if ln == 0:
        return 0, 0, 0, 0
    sub = cap if (head >= cap and "dq-no-subcap" not in mut) else 0
    phys = (head - sub) & M64
    room = (cap - phys) & M64
    wraps = (ln >= room) if "dq-wrap-ge" in mut else (ln > room)
    if wraps:
        back = (ln - room) & M64
        if "dq-back-plus1" in mut:
            back = (back + 1) & M64
        s, e = phys, cap
    else:
        s, e, back = phys, (ln + phys) & M64, 0
    return s, e, back, (e - s + back) & M64


def walk_model(words, c1, e1, c2, e2, mode, counter, vec, fault, k, events, cfgw, mut=frozenset()):
    """chain writer: both slices front to back, each a do-while guarded by start != end. The cursor in the slice
    record is advanced before the element is written. Pointers are byte offsets from the ring base (mod 2^64).
    Returns (result, counter, cursors, panic)."""
    if type(words) not in (list, tuple):
        raise ValueError("words must be an exact list or tuple")
    for _n in words:
        _exact_int(_n, "words entry", 1 << 128, -(1 << 128))
    _exact_int(c1, "c1", 1 << 128, -(1 << 128))
    _exact_int(e1, "e1", 1 << 128, -(1 << 128))
    _exact_int(c2, "c2", 1 << 128, -(1 << 128))
    _exact_int(e2, "e2", 1 << 128, -(1 << 128))
    _exact_str(mode, "mode")
    _exact_int(counter, "counter", 1 << 128, -(1 << 128))
    _exact_obj(vec, "vec")
    if fault is not None:
        _exact_int(fault, "fault", 1 << 128, -(1 << 128))
    if type(k) not in (list, tuple):
        raise ValueError("k must be an exact list or tuple")
    _exact_value(k, "k")
    if type(events) not in (list, tuple):
        raise ValueError("events must be an exact list or tuple")
    _exact_value(events, "events")
    _exact_int(cfgw, "cfgw", 1 << 128, -(1 << 128))
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    cur = [c1, c2]
    order = [(0, e1), (1, e2)]
    if "slice-swap" in mut:
        order = [(1, e2), (0, e1)]
    for i, end in order:
        if cur[i] == end:
            continue
        while True:
            at = cur[i]
            nxt = (at + 8) & M64
            if "cursor-after" not in mut:
                cur[i] = nxt
            word = words[(at // 8) % len(words)]
            events.append(("wu", word, "ser" if mode == "direct" else "cmp", cur[0], cur[1],
                           counter if mode != "direct" else 0, cfgw if mode != "direct" else 0))
            hit = k[0] == fault
            k[0] += 1
            if hit:
                return (ERR_TAG if "chain-err-tag" not in mut else EXT_TAG, FAULT[0], FAULT[1]), counter, cur, False
            write_uint(vec, word, mut)
            if "cursor-after" in mut:
                cur[i] = nxt
            if mode != "direct":
                if counter == (0xfffffffe if "counter-limit" in mut else 0xffffffff):
                    return None, counter, cur, True
                counter = (counter + 1) & 0xffffffff
            if nxt == end:
                break
    return None, counter, cur, False


def model(c, mut=frozenset()):
    """Predicted (appended bytes, result words or None for Ok, ordered events, boundary) of one body case."""
    _exact_dict(c, "c")
    _exact_value(c, "c")
    for _f in ("body", "k", "cap", "head", "len", "room", "limit", "bufsize"):
        if _f in c:
            _exact_int(c[_f], "c " + _f, 1 << 128, -(1 << 128))
    for _f in ("name", "cfg", "prefix", "ser_tail", "hbytes"):
        if _f in c:
            _exact_bytes(c[_f], "c " + _f)
    for _f in ("kind", "mode"):
        if _f in c:
            _exact_str(c[_f], "c " + _f)
    for _f in ("oom", "big", "exhaustive"):
        if _f in c:
            _exact_bool(c[_f], "c " + _f)
    if "fault" in c and c["fault"] is not None:
        _exact_int(c["fault"], "c fault", 1 << 128, -(1 << 128))
    if "words" in c:
        if type(c["words"]) not in (list, tuple):
            raise ValueError("c words must be an exact list or tuple")
        for _n in c["words"]:
            _exact_int(_n, "c words entry", 1 << 128, -(1 << 128))
    if "msg" in c:
        _exact_tuple(c["msg"], "c msg", 2)
        _exact_int(c["msg"][0], "c msg", 1 << 128, -(1 << 128))
        _exact_int(c["msg"][1], "c msg", 1 << 128, -(1 << 128))
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    p = {"out": b"", "result": None, "events": [], "boundary": None}
    if is_ext(c["name"], mut):
        p["result"] = (EXT_TAG if "ext-tag" not in mut else ERR_TAG, c["msg"][0], c["msg"][1] + (1 if "msg-len" in mut else 0))
        return p
    ev, k = p["events"], [0]
    fault = c["fault"]
    s, e, back, total = deque_slices(c["cap"], c["head"], c["len"], mut)
    buffered = (total != 0) if "split-any" in mut else (total >> 32) != 0
    ptr_off = lambda idx: (idx * 8) & M64
    if not buffered:
        ev.append(("hdr", total & 0xffffffff))
        hit = fault == k[0]
        k[0] += 1
        if hit:
            p["result"] = (ERR_TAG if "hdr-err-tag" not in mut else EXT_TAG, FAULT[0], FAULT[1])
            return p
        vec = VecSim(len(c["prefix"]) + c["room"], len(c["prefix"]), ev)
        hdr = mp_array(total, mut)
        vec.push(hdr)
        res, _, _, _ = walk_model(c["words"], ptr_off(s), ptr_off(e), 0, ptr_off(back), "direct", 0, vec, fault, k, ev, 0, mut)
        p["out"] = bytes(vec.out)
        if res is not None:
            p["result"] = res
        return p
    ev.append(("malloc", BUF_CAP))
    if c["oom"]:
        p["boundary"] = ("alloc-error", 1, BUF_CAP)
        return p
    comp = VecSim(BUF_CAP, 0, ev)
    res, counter, _, panic = walk_model(c["words"], ptr_off(s), ptr_off(e), 0, ptr_off(back), "buffered", 0, comp, fault, k, ev, config_word(c["cfg"], mut), mut)
    if res is not None:
        if "err-no-free" not in mut:
            ev.append(("free", comp.cap))
        p["result"] = res
        return p
    cnt = (counter + (1 if "count-plus1" in mut else 0)) & 0xffffffff
    ev.append(("hdr", cnt))
    hit = fault == k[0]
    k[0] += 1
    if hit:
        p["result"] = (ERR_TAG, FAULT[0], FAULT[1])
        ev.append(("free", comp.cap))
        return p
    vec = VecSim(len(c["prefix"]) + c["room"], len(c["prefix"]), ev)
    vec.push(mp_array(cnt, mut))
    if comp.ln:
        vec.ensure(comp.ln)
    if "end-no-copy" not in mut:
        vec.push(bytes(comp.out))
    ev.append(("free", comp.cap))
    p["out"] = bytes(vec.out)
    return p


def chain_model(c, mut=frozenset()):
    """Predicted state after the chain writer run on its own."""
    _exact_dict(c, "c")
    _exact_value(c, "c")
    for _f in ("chain", "k", "c1", "e1", "c2", "e2", "counter", "ccap", "clen", "room", "panic_loc", "limit"):
        if _f in c:
            _exact_int(c[_f], "c " + _f, 1 << 128, -(1 << 128))
    for _f in ("cfg", "prefix", "ser_tail", "hbytes"):
        if _f in c:
            _exact_bytes(c[_f], "c " + _f)
    for _f in ("kind", "mode"):
        if _f in c:
            _exact_str(c[_f], "c " + _f)
    if "oom" in c:
        _exact_bool(c["oom"], "c oom")
    if "fault" in c and c["fault"] is not None:
        _exact_int(c["fault"], "c fault", 1 << 128, -(1 << 128))
    if "words" in c:
        if type(c["words"]) not in (list, tuple):
            raise ValueError("c words must be an exact list or tuple")
        for _n in c["words"]:
            _exact_int(_n, "c words entry", 1 << 128, -(1 << 128))
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    p = {"events": [], "result": None, "out": b"", "boundary": None}
    k = [0]
    mode = c["mode"]
    if mode == "direct":
        vec = VecSim(len(c["prefix"]) + c["room"], len(c["prefix"]), p["events"])
    else:
        vec = VecSim(c["ccap"], c["clen"], p["events"])
    res, counter, cur, panic = walk_model(c["words"], c["c1"], c["e1"], c["c2"], c["e2"], mode, c["counter"], vec,
                                          c["fault"], k, p["events"], config_word(c["cfg"], mut), mut)
    p["result"], p["counter"], p["cursors"] = res, counter, tuple(cur)
    p["out"], p["vcap"], p["vlen"] = bytes(vec.out), vec.cap, vec.ln
    if panic:
        p["boundary"] = ("count-overflow", c["panic_loc"])
    return p


# ---------------------------------------------------------------- evaluation
class CaseMachine(Machine):
    def transfer(self, target, call, va):
        _exact_int(target, "target", 1 << 128, -(1 << 128))
        _exact_bool(call, "call")
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        if target in self.noreturn:
            self.boundary = (self.noreturn[target], self.regs[7], self.regs[6]) if self.noreturn[target] == "alloc-error" \
                else (self.noreturn[target], self.regs[7])
            raise Boundary("noreturn", self.regs)
        if call and target in self.chains:
            self.slices_at = self.regs[6]
        if call and target in self.hdrs:
            self.events.append(("hdr", self.regs[2] & 0xffffffff))
            if self.next_fault():
                self.fail_result()
                return None
        if call and target in self.wus:
            comp = self.regs[6]
            kind = "ser" if comp == SER_AT else "cmp"
            c1 = (self.load(self.slices_at, 8) - ELEM_AT) & M64
            c2 = (self.load(self.slices_at + 0x10, 8) - ELEM_AT) & M64
            counter = self.load(comp + 0x20, 4) if kind == "cmp" else 0
            cfgw = self.load(comp + 0x18, 8) if kind == "cmp" else 0
            self.events.append(("wu", self.regs[2], kind, c1, c2, counter, cfgw))
            if self.next_fault():
                self.fail_result()
                return None
        return super().transfer(target, call, va)

    def fail_result(self):
        rdi = self.regs[7]
        if not STACK_TOP - 0x10000 <= rdi < STACK_TOP:
            fail("fault result slot is not on the stack")
        self.store(rdi, 8, FAULT[0])
        self.store(rdi + 8, 8, FAULT[1])
        for r in (0, 1, 2, 6, 7, 8, 9, 10, 11):
            self.regs[r] = 0x0dead

    def next_fault(self):
        hit = self.case["fault"] == self.k
        self.k += 1
        return hit


def install(m, image, c, roles):
    _exact_obj(m, "m")
    _exact_obj(image, "image")
    _exact_dict(c, "c")
    _exact_value(c, "c")
    _exact_dict(roles, "roles")
    _exact_value(roles, "roles")
    m.events, m.k, m.boundary = [], 0, None
    m.hdrs = set(roles["hdrs"])
    m.wus = set(roles["wus"])
    m.chains = set(roles["chains"])
    m.slices_at = 0

    def reserve(m):
        vec, ln, add = m.regs[7], m.regs[6], m.regs[2]
        ok = vec in (SER_AT, VEC_AT, COMP_AT) or STACK_TOP - 0x10000 <= vec < STACK_TOP
        if not ok:
            fail("reserve called on a foreign vector")
        cap = m.load(vec, 8)
        if ln != m.load(vec + 0x10, 8) or cap - ln >= add or m.regs[1] != 1 or m.regs[8] != 1:
            fail("reserve called outside its contract")
        if ln + add > (HEAP_SIZE if m.load(vec + 8, 8) == HEAP_AT else c.get("bufsize", BUF_SIZE)):
            fail("case output larger than its region")
        m.events.append(("res", ln, add))
        m.store(vec, 8, ln + add)

    def grow(m):
        fail("finish_grow reached; the case did not leave enough room")

    def memcpy(m):
        dst, src, n = m.regs[7], m.regs[6], m.regs[2]
        for i in range(n):
            m.store(dst + i, 1, m.load(src + i, 1))
        m.regs[0] = dst

    def malloc(m):
        m.events.append(("malloc", m.regs[7]))
        m.regs[0] = 0 if c.get("oom") else HEAP_AT

    def free(m):
        if m.regs[7] != HEAP_AT or m.regs[2] & 0xffffffff:
            fail("free of a foreign pointer or with flags")
        m.events.append(("free", m.regs[6]))

    for va_ in RESERVES:
        m.stubs[va_] = reserve
    for va_ in GROWS:
        m.stubs[va_] = grow
    m.stubs[image.word(MEMCPY_GOT)] = memcpy
    m.stubs[image.word(MALLOC_GOT)] = malloc
    m.stubs[image.word(FREE_GOT)] = free
    m.noreturn = {image.word(ALLOC_ERROR_GOT): "alloc-error", image.word(COUNT_PANIC_GOT): "count-overflow"}


def serializer_regions(m, c, layout):
    _exact_obj(m, "m")
    _exact_dict(c, "c")
    _exact_value(c, "c")
    _exact_str(layout, "layout")
    vec = bytearray(0x18)
    put(vec, 0, 8, len(c["prefix"]) + c["room"])
    put(vec, 8, 8, BUF_AT)
    put(vec, 0x10, 8, len(c["prefix"]))
    if layout == "a":
        sreg = m.add_region(SER_AT, 0x20, bytes(vec) + c["cfg"] + c["ser_tail"][:3])
    else:
        sreg = m.add_region(SER_AT, 0x10, VEC_AT.to_bytes(8, "little") + c["cfg"] + c["ser_tail"][:3])
        m.add_region(VEC_AT, 0x18, bytes(vec))
    bsz = c.get("bufsize", BUF_SIZE)
    buf = m.add_region(BUF_AT, bsz, c["prefix"] + bytes(bsz - len(c["prefix"])))
    ring = m.add_region(ELEM_AT, len(c["words"]) * 8, b"".join(w.to_bytes(8, "little") for w in c["words"]))
    return sreg, buf, ring


def run_case(m, c, rows):
    _exact_obj(m, "m")
    _exact_dict(c, "c")
    _exact_value(c, "c")
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    m.reset()
    m.case = c
    roles = rows[c["body"]] if c["kind"] == "body" else rows[c["chain"]]
    install(m, m.image, c, roles)
    m.slices_at = SLICES_AT
    fam, layout = BODIES[c["body"]] if c["kind"] == "body" else CHAINS[c["chain"]]
    sreg, buf, ring = serializer_regions(m, c, layout)
    out = m.add_region(OUT_AT, 0x18, b"\x5a" * 0x18)
    for kk, v in zip(SAVED_REGS, SAVED):
        m.regs[kk] = v
    heap = m.add_region(HEAP_AT, HEAP_SIZE, c.get("hbytes", b""))
    extra = {}
    if c["kind"] == "body":
        arg = bytearray(0x20)
        put(arg, 0, 8, c["cap"])
        put(arg, 8, 8, ELEM_AT)
        put(arg, 0x10, 8, c["head"])
        put(arg, 0x18, 8, c["len"])
        areg = m.add_region(ARG_AT, 0x20, bytes(arg))
        name = m.add_region(NAME_AT, 0x40, c["name"] + bytes(0x40 - len(c["name"])))
        m.regs[7], m.regs[6], m.regs[2], m.regs[1], m.regs[8] = OUT_AT, SER_AT, NAME_AT, len(c["name"]), ARG_AT
        va = c["body"]
        extra["inputs_same"] = lambda: bytes(areg) == bytes(arg) and bytes(name[:len(c["name"])]) == c["name"]
    else:
        sl = bytearray(0x20)
        for i, key in enumerate(("c1", "e1", "c2", "e2")):
            put(sl, 8 * i, 8, ELEM_AT + c[key])
        slreg = m.add_region(SLICES_AT, 0x20, bytes(sl))
        comp = bytearray(0x30)
        if c["mode"] == "direct":
            put(comp, 0, 8, DIRECT_MARK)
            put(comp, 8, 8, 2)
        else:
            put(comp, 0, 8, c["ccap"])
            put(comp, 8, 8, HEAP_AT)
            put(comp, 0x10, 8, c["clen"])
            put(comp, 0x18, 8, config_word(c["cfg"]))
            put(comp, 0x20, 4, c["counter"])
        put(comp, 0x28, 8, SER_AT)
        creg = m.add_region(COMP_AT, 0x30, bytes(comp))
        m.regs[7], m.regs[6], m.regs[2] = OUT_AT, SLICES_AT, COMP_AT
        va = c["chain"]
        extra["slices"] = lambda: tuple(u(slreg, 8 * i, 8) for i in (0, 2))
        extra["comp"] = lambda: (u(creg, 0, 8), u(creg, 0x10, 8), u(creg, 0x20, 4), bytes(creg[8:0x10]), bytes(creg[0x18:0x20]), bytes(creg[0x28:]))
        extra["comp0"] = bytes(comp)
    try:
        m.run(va, limit=c.get("limit", 1_000_000))
    except Boundary:
        pass
    vbase = SER_AT if layout == "a" else VEC_AT
    ln = m.load(vbase + 0x10, 8)
    got = {"boundary": m.boundary, "out": bytes(buf[:ln]) if ln <= len(buf) else None,
           "tail_clean": ln <= len(buf) and (not any(buf[ln:]) or ln < len(c["prefix"])),
           "ptr": m.load(vbase + 8, 8), "cap": m.load(vbase, 8),
           "ser_rest": bytes(sreg[0x18:] if layout == "a" else sreg[8:]),
           "result": bytes(out), "ring_same": u(ring, 0, 8) == c["words"][0] and u(ring, len(ring) - 8, 8) == c["words"][-1],
           "regs_ok": [m.regs[kk] for kk in SAVED_REGS] == list(SAVED) and m.regs[4] == STACK_TOP - 0x100,
           "events": list(m.events)}
    if c["kind"] == "body":
        got["inputs_same"] = extra["inputs_same"]()
    else:
        got["slices"] = extra["slices"]()
        cap, clen, counter, w8, cfgw, serp = extra["comp"]()
        got["comp"] = (cap, clen, counter)
        got["comp_rest_same"] = (w8 == extra["comp0"][8:0x10] and cfgw == extra["comp0"][0x18:0x20] and serp == extra["comp0"][0x28:])
        got["heap"] = bytes(heap[c["clen"]:cap]) if c["mode"] != "direct" and cap <= HEAP_SIZE else b""
        got["heap_head"] = bytes(heap[:c["clen"]]) if c["mode"] != "direct" else b""
    return got


def compare(c, want, got):
    _exact_dict(c, "c")
    _exact_value(c, "c")
    _exact_dict(want, "want")
    _exact_value(want, "want")
    if got is not None:
        _exact_dict(got, "got")
        _exact_value(got, "got")
    if want["boundary"] is not None or got["boundary"] is not None:
        if got["boundary"] != want["boundary"] or got["events"] != want["events"]:
            return "boundary"
        return None
    if not got["regs_ok"] or not got["ring_same"] or not got["tail_clean"] or got["out"] is None:
        return "machine"
    if got["ser_rest"] != c["cfg"] + c["ser_tail"][:3] or got["ptr"] != BUF_AT or got["cap"] < len(got["out"]):
        return "serializer"
    if got["events"] != want["events"]:
        return "events"
    if c["kind"] == "body":
        if not got["inputs_same"]:
            return "machine"
        if got["out"] != c["prefix"] + want["out"]:
            return "bytes"
        res = want["result"]
        expect = OK_TRIPLE.to_bytes(8, "little") + b"\x5a" * 0x10 if res is None else b"".join(x.to_bytes(8, "little") for x in res)
        return None if got["result"] == expect else "result"
    # chain writer on its own
    if not got["comp_rest_same"]:
        return "machine"
    res = want["result"]
    if res is None:
        expect = (ERR_TAG | 4).to_bytes(8, "little") + b"\x5a" * 0x10
    else:
        expect = b"".join(x.to_bytes(8, "little") for x in res)
    if got["result"] != expect:
        return "result"
    if got["slices"] != (ELEM_AT + want["cursors"][0], ELEM_AT + want["cursors"][1]):
        return "cursors"
    if c["mode"] == "direct":
        if got["out"] != c["prefix"] + want["out"]:
            return "bytes"
    else:
        if got["comp"] != (want["vcap"], want["vlen"], want["counter"]) or got["heap"][:len(want["out"])] != want["out"]:
            return "compound"
    return None


# ---------------------------------------------------------------- cases
PER_BODY = 1400
CHAIN_PER = 450
VALS = (0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000, 0xffffffff, 0x100000000, M64, 0x7fffffffffffffff,
        0x12345678, 0x80000000, 0xfffe)
CFG_BYTES = (b"\x00\x00\x00\x00\x00", b"\x01\x01\x01\x01\x01", b"\xff\xff\xff\xff\xff", b"\x00\x01\x00\x01\x02",
             b"\x02\x00\x02\x00\x00", b"\x5a\xa5\x5a\xa5\x5a")


def ring_words(stream):
    _exact_obj(stream, "stream")
    out = []
    for _ in range(ELEM_WORDS):
        r = stream.below(8)
        out.append(stream.pick(VALS) if r < 5 else (int.from_bytes(stream.take(8), "little") >> stream.below(64)))
    return out


def names(stream, k):
    _exact_obj(stream, "stream")
    _exact_int(k, "k", 1 << 128, -(1 << 128))
    sel = k % 8
    if sel == 0:
        return EXT_NAME
    if sel == 1:
        b = bytearray(EXT_NAME)
        b[(k // 8) % 10] ^= 1 << ((k // 80) % 8)
        return bytes(b)
    if sel == 2:
        return EXT_NAME[:9] if (k // 8) % 2 else EXT_NAME + stream.take(1)
    return stream.take(stream.below(24))


def deque_shape(stream, k):
    """(cap, head, len): ordinary, head >= cap, wrapped, empty, inconsistent, and the 2^61-wrap lengths that make
    the walk finite while the u32 test sees len >= 2^32."""
    _exact_obj(stream, "stream")
    _exact_int(k, "k", 1 << 128, -(1 << 128))
    sel = (k // 8) % 12
    cap = 1 + stream.below(24)
    if sel in (0, 1):
        return cap, stream.below(cap), stream.below(cap + 1)
    if sel == 2:
        return cap, cap + stream.below(cap), stream.below(cap + 1)
    if sel == 3:
        head = stream.below(cap)
        return cap, head, min(cap, cap - head + 1 + stream.below(cap))
    if sel == 4:
        return cap, stream.below(2 * cap + 4), 0
    if sel == 5:
        return cap, 2 * cap + stream.below(6), stream.below(8)
    if sel == 6:
        return cap, stream.below(cap), cap + stream.below(4)
    if sel == 7:
        cap = 2 + stream.below(14)
        phys = 1 + stream.below(cap - 1)
        return cap, phys + (cap if k % 3 == 0 else 0), (cap - phys) + ((1 + stream.below(6)) << 61) + stream.below(10)
    if sel == 8:
        phys, m_ = stream.below(20), stream.below(14)
        ln = ((1 + stream.below(6)) << 61) + m_
        return phys + ln + stream.below(3), phys, ln
    if sel == 9:
        return cap, stream.below(cap), cap - 0 if k % 2 else stream.below(cap + 1)
    if sel == 10:
        return cap, 0, cap
    return 0, stream.below(5), stream.below(3) if k % 2 else 0


def hdr_len(n):
    _exact_int(n, "n", 1 << 128, -(1 << 128))
    return 1 if n < 16 else (3 if n < 0x10000 else 5)


def make_body_case(stream, va, k):
    _exact_obj(stream, "stream")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(k, "k", 1 << 128, -(1 << 128))
    c = {"kind": "body", "body": va, "k": k, "prefix": stream.take(stream.below(6)), "ser_tail": stream.take(8),
         "cfg": CFG_BYTES[(k // 3) % len(CFG_BYTES)] if k % 5 else stream.take(5), "fault": None, "oom": False,
         "name": names(stream, k), "words": ring_words(stream), "msg": (0, 0)}
    c["cap"], c["head"], c["len"] = deque_shape(stream, k)
    if c["cap"] == 0:  # base pointer only matters for len 0 here
        c["len"] = 0
    s, e, back, total = deque_slices(c["cap"], c["head"], c["len"])
    c["oom"] = total >> 32 != 0 and (k // 96) % 3 == 0
    walked = ((e - s) + back) & M64
    walked = walked if walked < 300 else 300
    need = hdr_len(total) + 9 * walked + 9
    # layout b writes unsigned ints through the inlined `finish_grow` path (0x231dc90), which has no contract stub
    # here: its cases keep the output Vec large enough that the grow arm is never reached (see Limits).
    scarce = k % 2 and BODIES[va][1] == "a"
    c["room"] = hdr_len(total) + (stream.below(need) if scarce else need)
    if total >> 32:
        c["room"] += 9 * 4
    c["limit"] = 2_000_000
    if not is_ext(c["name"]) and (k // 4) % 3 == 1:
        n = sum(1 for e_ in model(c)["events"] if e_[0] in ("hdr", "wu"))
        c["fault"] = stream.below(n + 1) if n else None
    return c


def make_chain_case(stream, va, k, loc):
    _exact_obj(stream, "stream")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(k, "k", 1 << 128, -(1 << 128))
    _exact_int(loc, "loc", 1 << 128, -(1 << 128))
    fam, layout = CHAINS[va]
    mode = "direct" if k % 2 == 0 else "buffered"
    i1, j1 = sorted((stream.below(40), stream.below(40)))
    i2, j2 = sorted((stream.below(40), stream.below(40)))
    c = {"kind": "chain", "chain": va, "k": k, "mode": mode, "prefix": stream.take(stream.below(6)),
         "ser_tail": stream.take(8), "cfg": CFG_BYTES[(k // 3) % len(CFG_BYTES)], "fault": None, "oom": False,
         "words": ring_words(stream), "c1": 8 * i1, "e1": 8 * j1, "c2": 8 * (100 + i2), "e2": 8 * (100 + j2),
         "counter": 0, "panic_loc": loc, "limit": 1_000_000}
    if (k // 4) % 5 == 0:
        c["c1"], c["e1"] = c["c1"], c["c1"]
    if (k // 4) % 7 == 0:
        c["c2"], c["e2"] = c["c2"], c["c2"]
    c["room"] = stream.below(60) if (k % 3 and layout == "a") else 800
    c["ccap"] = BUF_CAP if k % 4 else stream.below(40)
    c["clen"] = stream.below(c["ccap"] + 1)
    c["hbytes"] = stream.take(c["clen"])
    if mode == "buffered":
        c["counter"] = (0xffffffff - stream.below(3)) if (k // 6) % 4 == 0 else stream.below(20)
    ck = chain_model(c)
    n = sum(1 for e_ in ck["events"] if e_[0] == "wu")
    if (k // 8) % 3 == 1 and n:
        c["fault"] = stream.below(n)
    return c


def big_case(va, n, stream):
    """A walk of n elements (n = 0xffff or 0x10000) that straddles the 0x90 / 0xdc / 0xdd header boundary."""
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "n", 1 << 128, -(1 << 128))
    _exact_obj(stream, "stream")
    words = [(i * 13 + 5) % 0x80 if i % 997 else 0x1234 + i % 7 for i in range(n + 5)]
    size = sum(1 if w < 0x80 else 3 for w in words[5:5 + n])
    hl = hdr_len(n)
    return {"kind": "body", "body": va, "k": 100000 + n % 7, "prefix": b"", "ser_tail": stream.take(8),
            "cfg": stream.take(5), "fault": None, "oom": False, "name": b"Vec", "words": words, "msg": (0, 0),
            "cap": n + 5, "head": 5, "len": n, "room": hl + size + 4, "bufsize": hl + size + 64, "big": True,
            "limit": 40_000_000}


def exhaustive_cases():
    """Every ring state with cap 1..7, head 0..2*cap-1 (the fold-by-one-cap range) and len 0..cap, for every body.
    The output Vec is large enough that no reserve happens, the names are not reserved, no fault is injected."""
    _exact_tables()
    out = []
    for va in sorted(BODIES):
        stream = Stream(f"rmp-vecdeque-u64/exhaustive/{va:#x}")
        k = 0
        for cap in range(1, 8):
            for head in range(2 * cap):
                for ln in range(cap + 1):
                    out.append({"kind": "body", "body": va, "k": 200000 + k, "prefix": stream.take(stream.below(3)),
                                "ser_tail": stream.take(8), "cfg": stream.take(5), "fault": None, "oom": False,
                                "name": b"Vec", "words": ring_words(stream), "msg": (0, 0), "cap": cap, "head": head,
                                "len": ln, "room": 1 + 9 * ln + 9, "limit": 2_000_000, "exhaustive": True})
                    k += 1
    return out


def all_cases(per_body=PER_BODY, per_chain=CHAIN_PER, locs=None):
    _exact_int(per_body, "per_body", 1 << 128, -(1 << 128))
    _exact_int(per_chain, "per_chain", 1 << 128, -(1 << 128))
    if locs is not None:
        _exact_dict(locs, "locs")
        _exact_value(locs, "locs")
    out = []
    for va in sorted(BODIES):
        stream = Stream(f"rmp-vecdeque-u64/{va:#x}")
        for k in range(per_body):
            out.append(make_body_case(stream, va, k))
        out.append(big_case(va, 0x10000, stream))
        if BODIES[va][1] == "a":
            out.append(big_case(va, 0xffff, stream))
    for va in sorted(CHAINS):
        stream = Stream(f"rmp-vecdeque-u64/chain/{va:#x}")
        for k in range(per_chain):
            out.append(make_chain_case(stream, va, k, (locs or {}).get(va, 0)))
    out.extend(exhaustive_cases())
    return out


# ---------------------------------------------------------------- static checks
def extents(image):
    _exact_obj(image, "image")
    _, ordered, _ = fde_extents.fde_extents(image.data)
    ext = {f["start"]: f["end"] for f in ordered}
    for va in list(BODIES) + list(CHAINS) + list(ENDS.values()):
        if va not in ext:
            fail(f"no FDE starts at {va:#x}")
    return ext


def facts(image, ext, va):
    """Body: the three direct calls (header writer, chain writer, Compound::end), GOT calls, constants."""
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    fam, layout = BODIES[va]
    insns = sweep(image, va, ext[va])
    calls = [f["target"] for _, f in insns if f["op"] == 0xe8 and f["target"] != UNWIND]
    gots = sorted({(v + f["len"] + f["rm"][4]) & M64 for v, f in insns
                   if f["op"] == 0xff and f["reg"] & 7 == 2 and f["rm"][0] == "m" and f["rm"][1] == "rip"})
    if len(calls) != 3:
        fail(f"body {va:#x} has {len(calls)} direct calls, expected 3")
    hdr, chain, end = calls
    if CHAINS.get(chain) != (fam, layout):
        fail(f"body {va:#x} chain writer {chain:#x} is not the {fam}/{layout} writer")
    if end != ENDS[(fam, layout)]:
        fail(f"body {va:#x} ends with {end:#x}, expected {ENDS[(fam, layout)]:#x}")
    if gots != [MALLOC_GOT, ALLOC_ERROR_GOT, FREE_GOT]:
        fail(f"body {va:#x} .got calls {[hex(g) for g in gots]}")
    imms = [f.get("imm") for _, f in insns if f.get("imm") is not None]
    if CFG_MASK not in imms or BUF_CAP not in imms or (1 << 63) not in [i & M64 for i in imms]:
        fail(f"body {va:#x} lacks the compound constants")
    name_lo = int.from_bytes(EXT_NAME[:8], "little")
    if name_lo not in [i & M64 for i in imms] or int.from_bytes(EXT_NAME[8:], "little") not in imms or 10 not in imms:
        fail(f"body {va:#x} does not compare the name with {EXT_NAME!r}")
    msg = None
    for i, (v, f) in enumerate(insns):
        if f["op"] == 0x8d and f["rm"][0] == "m" and f["rm"][1] == "rip":
            nxt = [g for _, g in insns[i + 1:i + 4] if g["op"] == 0xc7 and g["rm"][0] == "m"]
            if nxt:
                msg = ((v + f["len"] + f["rm"][4]) & M64, nxt[0]["imm"])
    if msg is None or image.read(msg[0], msg[1]) != EXT_TEXT:
        fail(f"body {va:#x} ext-arm message is not {EXT_TEXT!r}")
    # the shr-by-32 u32 test, the ja after the wrap subtraction, and the unsigned head >= cap cmovae
    ops = [f["op"] for _, f in insns]
    if ops.count(0x77) != 1 or ops.count(0x0f43) != 1:
        fail(f"body {va:#x} deque gates: ja x{ops.count(0x77)}, cmovae x{ops.count(0x0f43)}")
    return {"va": va, "end": ext[va], "insns": len(insns), "hdr": hdr, "chain": chain, "end_fn": end, "msg": msg}


def chain_facts(image, ext, va):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    fam, layout = CHAINS[va]
    insns = sweep(image, va, ext[va])
    calls = [f["target"] for _, f in insns if f["op"] == 0xe8]
    gots = sorted({(v + f["len"] + f["rm"][4]) & M64 for v, f in insns
                   if f["op"] == 0xff and f["reg"] & 7 == 2 and f["rm"][0] == "m" and f["rm"][1] == "rip"})
    if len(calls) != 6 or gots != [COUNT_PANIC_GOT]:
        fail(f"chain {va:#x} has {len(calls)} calls, GOTs {[hex(g) for g in gots]}")
    if layout == "a":
        ok = len(set(calls)) == 1
    else:
        ok = calls[0] == calls[1] == calls[2] == calls[4] != calls[3] == calls[5]
    if not ok:
        fail(f"chain {va:#x} call pattern {[hex(x) for x in calls]}")
    loc = None
    for i, (v, f) in enumerate(insns):
        if f["op"] == 0x8d and f["rm"][0] == "m" and f["rm"][1] == "rip" and f["reg"] == 7:
            loc = (v + f["len"] + f["rm"][4]) & M64
    if loc is None:
        fail(f"chain {va:#x} has no panic location")
    return {"va": va, "end": ext[va], "insns": len(insns), "wu_direct": calls[0], "wu_buffered": calls[3], "loc": loc}


def static_rows(image, ext):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    rows = {}
    for va in sorted(BODIES):
        r = facts(image, ext, va)
        rows[va] = r
    crows = {va: chain_facts(image, ext, va) for va in sorted(CHAINS)}
    for va, r in rows.items():
        if r["chain"] not in crows:
            fail("body chain missing")
    return rows, crows


def roles_for(rows, crows):
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    _exact_dict(crows, "crows")
    _exact_value(crows, "crows")
    roles = {}
    for va, r in rows.items():
        ch = crows[r["chain"]]
        roles[va] = {"hdrs": {r["hdr"], rows[va]["hdr"]}, "chains": {r["chain"]},
                     "wus": {ch["wu_direct"], ch["wu_buffered"]}}
    for va, ch in crows.items():
        roles[va] = {"hdrs": set(), "chains": {va}, "wus": {ch["wu_direct"], ch["wu_buffered"]}}
    return roles


# ---------------------------------------------------------------- evaluation and controls
def machine(image, ext, override=None):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    if override is not None:
        _exact_dict(override, "override")
        _exact_value(override, "override")
    m = CaseMachine(image, override)
    m.extents = ext
    return m


def with_msg(c, rows):
    _exact_dict(c, "c")
    _exact_value(c, "c")
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    return dict(c, msg=rows[c["body"]]["msg"]) if c["kind"] == "body" else c


def expected(c, rows, mut):
    _exact_dict(c, "c")
    _exact_value(c, "c")
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    cm = with_msg(c, rows)
    return model(cm, mut) if c["kind"] == "body" else chain_model(c, mut)


def evaluate(image, ext, rows, roles, cases, mut=frozenset(), override=None, stop_on_first=False):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    _exact_dict(roles, "roles")
    _exact_value(roles, "roles")
    if type(cases) not in (list, tuple):
        raise ValueError("cases must be an exact list or tuple")
    _exact_value(cases, "cases")
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    if override is not None:
        _exact_dict(override, "override")
        _exact_value(override, "override")
    _exact_bool(stop_on_first, "stop_on_first")
    m = machine(image, ext, override)
    results, bad = [], []
    for c in cases:
        try:
            got = run_case(m, c, roles)
        except ToolError:
            if override is None:
                raise
            got = None
        why = compare(c, expected(c, rows, mut), got) if got is not None else "tool-error"
        results.append((c, got, why))
        if why:
            bad.append((c, why))
            if stop_on_first:
                break
    return results, bad


MODEL_MUTANTS = ("arr-fix17", "arr16-limit", "hdr-u16", "ext-prefix", "ext-tag", "msg-len", "cfg-nomask", "split-any",
                 "dq-no-subcap", "dq-back-plus1", "slice-swap", "cursor-after", "counter-limit",
                 "chain-err-tag", "hdr-err-tag", "err-no-free", "count-plus1", "end-no-copy",
                 "uint-80", "uint-100", "uint-10000", "uint-2e32")


def byte_sites(image, ext):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    sites = []
    for va in sorted(BODIES):
        picked = {}
        for v, f in sweep(image, va, ext[va]):
            imm = f.get("imm")
            if f["op"] == 0x83 and imm == 10 and "cmp10" not in picked:
                picked["cmp10"] = (v + f["len"] - 1, 0x01)
            elif f["op"] == 0xc1 and imm == 0x20 and "shr32" not in picked:
                picked["shr32"] = (v + f["len"] - 1, 0x20)
            elif imm == BUF_CAP and f["op"] == 0xbf and "bufcap" not in picked:
                picked["bufcap"] = (v + 1, 0x40)
            elif imm == CFG_MASK and "cfgmask" not in picked:
                picked["cfgmask"] = (v + f["len"] - 4, 0x01)
            elif f["op"] == 0xc7 and f["rm"][0] == "m" and imm == len(EXT_TEXT):
                picked["msglen"] = (v + f["len"] - 4, 0x01)
            elif f["op"] == 0x77 and "ja-wrap" not in picked:
                picked["ja-wrap"] = (v, 0x01)
            elif f["op"] == 0x0f43 and "cmovae-head" not in picked:
                picked["cmovae-head"] = (v + 1, 0x01)
        for label in sorted(picked):
            sites.append((va, label) + picked[label])
    for va in sorted(CHAINS):
        picked = {}
        for v, f in sweep(image, va, ext[va]):
            imm = f.get("imm")
            if f["op"] == 0x83 and imm in (-1, 0xff, 0xffffffff) and "counter-cmp" not in picked:
                picked["counter-cmp"] = (v + f["len"] - 1, 0x01)
            elif f["op"] == 0x83 and f["reg"] & 7 == 7 and imm == 2 and "wu-ok-cmp" not in picked:
                picked["wu-ok-cmp"] = (v + f["len"] - 1, 0x01)
            elif f["op"] == 0xff and f["reg"] & 7 == 0 and "inc-counter" not in picked and f["rm"][0] == "r":
                picked["inc-counter"] = (v + 1, 0x08)
        for label in sorted(picked):
            sites.append((va, label) + picked[label])
    return sites


def range_controls(image, ext):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    out = []
    saved = dict(BODIES)
    try:
        BODIES[0x226c0f1] = ("226", "a")
        try:
            extents(image)
            out.append(("range", "body-not-fde-start", None))
        except ToolError:
            out.append(("range", "body-not-fde-start", 0))
        del BODIES[0x226c0f1]
        BODIES[0x226c0f0] = ("419", "a")
        try:
            facts(image, ext, 0x226c0f0)
            out.append(("range", "declared-family-wrong", None))
        except ToolError:
            out.append(("range", "declared-family-wrong", 0))
        BODIES[0x226c0f0] = ("226", "b")
        try:
            facts(image, ext, 0x226c0f0)
            out.append(("range", "declared-layout-wrong", None))
        except ToolError:
            out.append(("range", "declared-layout-wrong", 0))
    finally:
        BODIES.clear()
        BODIES.update(saved)
    try:
        Image(image.data[:-1] + bytes([image.data[-1] ^ 1]))
        out.append(("range", "binary-digest", None))
    except ToolError:
        out.append(("range", "binary-digest", 0))
    try:
        chain_facts(image, ext, 0x2518da1)
        out.append(("range", "chain-not-fde-start", None))
    except (ToolError, KeyError):
        out.append(("range", "chain-not-fde-start", 0))
    return out


def controls(image, ext, rows, roles, results, sites, stride=5):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    _exact_dict(roles, "roles")
    _exact_value(roles, "roles")
    if type(results) not in (list, tuple):
        raise ValueError("results must be an exact list or tuple")
    _exact_value(results, "results")
    if type(sites) not in (list, tuple):
        raise ValueError("sites must be an exact list or tuple")
    _exact_value(sites, "sites")
    _exact_int(stride, "stride", 1 << 128, -(1 << 128))
    out = []
    gots = [(c, got) for c, got, _ in results]

    def first_hit(mut):
        for i, (c, got) in enumerate(gots):
            if compare(c, expected(c, rows, frozenset(mut)), got):
                return i
        return None

    for name in MODEL_MUTANTS:
        out.append(("model", name, first_hit({name})))
    for va, label, at, bit in sites:
        every = [c for c, _, _ in results if (c.get("body") or c.get("chain")) == va and not c.get("big")]
        cases = every[::stride] + [c for c in every if c.get("counter", 0) >= 0xfffffffd][:12]
        _, bad = evaluate(image, ext, rows, roles, cases, override={at: image.code(at, 1)[0] ^ bit}, stop_on_first=True)
        out.append(("bytes", f"{label}@{at:#x}", cases.index(bad[0][0]) if bad else None))
    out.extend(range_controls(image, ext))
    return out


def coverage(image, ext, rows, crows, roles, cases):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    _exact_dict(crows, "crows")
    _exact_value(crows, "crows")
    _exact_dict(roles, "roles")
    _exact_value(roles, "roles")
    if type(cases) not in (list, tuple):
        raise ValueError("cases must be an exact list or tuple")
    _exact_value(cases, "cases")
    m = machine(image, ext)
    seen = set()
    orig = m.step

    def step(va):
        seen.add(va)
        return orig(va)

    m.step = step
    for c in cases:
        run_case(m, c, roles)
    fns = set(BODIES) | set(CHAINS) | {r["hdr"] for r in rows.values()} | {r["end_fn"] for r in rows.values()}
    fns |= {ch["wu_direct"] for ch in crows.values()} | {ch["wu_buffered"] for ch in crows.values()}
    table = []
    for va in sorted(fns):
        end = ext[va]
        insns = [v for v, _ in sweep(image, va, end)]
        table.append((va, len(insns), sum(1 for v in insns if v in seen)))
    return table


def hexs(b):
    _exact_bytes(b, "b")
    return b.hex() if b else "-"


def generate(out, per_body=PER_BODY, per_chain=CHAIN_PER):
    _exact_path_or_text(out, "out")
    _exact_int(per_body, "per_body", 1 << 128, -(1 << 128))
    _exact_int(per_chain, "per_chain", 1 << 128, -(1 << 128))
    _exact_tables()
    image = Image(BINARY.read_bytes())
    ext = extents(image)
    rows, crows = static_rows(image, ext)
    roles = roles_for(rows, crows)
    locs = {va: ch["loc"] for va, ch in crows.items()}
    sites = byte_sites(image, ext)
    cases = all_cases(per_body, per_chain, locs)
    results, bad = evaluate(image, ext, rows, roles, cases)
    if bad:
        c, why = bad[0]
        fail(f"{len(bad)} mismatches; first {c['kind']} {c.get('body') or c.get('chain'):#x} case {c['k']} ({why})")
    ctrl = controls(image, ext, rows, roles, results, sites)
    cov = coverage(image, ext, rows, crows, roles, [c for c in cases[::7]])
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)

    lines = ["body\tfde_end\tinstructions\tcopy_family\tlayout\theader_writer\tchain_writer\tcompound_end\text_message_at\text_message_len"]
    for va, r in sorted(rows.items()):
        fam, layout = BODIES[va]
        lines.append(f"{va:#x}\t{r['end']:#x}\t{r['insns']}\t{fam}\t{layout}\t{r['hdr']:#x}\t{r['chain']:#x}\t"
                     f"{r['end_fn']:#x}\t{r['msg'][0]:#x}\t{r['msg'][1]}")
    (out / "bodies.tsv").write_text("\n".join(lines) + "\n")

    lines = ["chain_writer\tfde_end\tinstructions\tcopy_family\tlayout\tuint_writer_direct\tuint_writer_buffered\tpanic_location"]
    for va, r in sorted(crows.items()):
        fam, layout = CHAINS[va]
        lines.append(f"{va:#x}\t{r['end']:#x}\t{r['insns']}\t{fam}\t{layout}\t{r['wu_direct']:#x}\t{r['wu_buffered']:#x}\t{r['loc']:#x}")
    (out / "chains.tsv").write_text("\n".join(lines) + "\n")

    lines = ["body\tcase\tname_hex\tcap\thead\tlen\tconfig\tfault_event\toom\troom\tprefix\tout_len\tout_sha256\tresult\tevents"]
    clines = ["chain_writer\tcase\tmode\tslice1\tslice2\tcounter\tcap\tlen\tfault_event\tout_len\tout_sha256\tresult\tcursors\tevents"]
    digest = hashlib.sha256()
    kinds = {}
    by = rows
    for c, got, _ in results:
        digest.update(got["out"] or b"")
        digest.update(got["result"])
        if c["kind"] == "body":
            p = model(with_msg(c, by))
            s, e, back, total = deque_slices(c["cap"], c["head"], c["len"])
            if is_ext(c["name"]):
                kind = "ext_error"
            elif p["boundary"]:
                kind = "alloc_error"
            elif total >> 32:
                kind = "buffered_fault" if p["result"] else "buffered_ok"
            else:
                kind = "direct_fault" if p["result"] else "direct_ok"
        else:
            p = chain_model(c)
            kind = "chain_panic" if p["boundary"] else ("chain_fault" if p["result"] else "chain_ok_" + c["mode"])
        kinds[kind] = kinds.get(kind, 0) + 1
        evs = got["events"]
        short = ",".join(e_[0][0] for e_ in evs[:12]) + ("+" + str(len(evs) - 12) if len(evs) > 12 else "")
        if c["kind"] == "body" and c["k"] % 12 in (0, 3, 5, 8) and (not c.get("exhaustive") or c["k"] % 12 == 8):
            lines.append("\t".join([f"{c['body']:#x}", str(c["k"]), hexs(c["name"]), f"{c['cap']:#x}", f"{c['head']:#x}",
                                    f"{c['len']:#x}", c["cfg"].hex(), "-" if c["fault"] is None else str(c["fault"]),
                                    "1" if c["oom"] else "0", str(c["room"]), hexs(c["prefix"]), str(len(got["out"] or b"")),
                                    hashlib.sha256(got["out"] or b"").hexdigest()[:16], got["result"].hex(), short or "-"]))
        elif c["kind"] == "chain" and c["k"] % 6 == 1:
            clines.append("\t".join([f"{c['chain']:#x}", str(c["k"]), c["mode"], f"{c['c1']:#x}-{c['e1']:#x}",
                                     f"{c['c2']:#x}-{c['e2']:#x}", f"{c['counter']:#x}", f"{c['ccap']:#x}", f"{c['clen']:#x}",
                                     "-" if c["fault"] is None else str(c["fault"]), str(len(got["out"] or b"")),
                                     hashlib.sha256(got["out"] or b"").hexdigest()[:16], got["result"].hex(),
                                     ",".join(f"{x:#x}" for x in got["slices"]), short or "-"]))
    (out / "cases-sample.tsv").write_text("\n".join(lines) + "\n")
    (out / "chain-cases-sample.tsv").write_text("\n".join(clines) + "\n")

    lines = ["family\tcontrol\tdetected\tfirst_failing_case_index"]
    for fam, name, hit in ctrl:
        lines.append(f"{fam}\t{name}\t{'yes' if hit is not None else 'NO'}\t{'-' if hit is None else hit}")
    (out / "controls.tsv").write_text("\n".join(lines) + "\n")

    lines = ["function\trole\tinstructions\texecuted"]
    for va, n, hit in cov:
        role = "body" if va in BODIES else ("chain-writer" if va in CHAINS else "real-callee")
        lines.append(f"{va:#x}\t{role}\t{n}\t{hit}")
    (out / "coverage.tsv").write_text("\n".join(lines) + "\n")

    detected = sum(1 for _, _, h in ctrl if h is not None)
    summary = {
        "binary_sha256": SHA256,
        "bodies": len(BODIES),
        "chain_writers": len(CHAINS),
        "body_instructions": sum(r["insns"] for r in rows.values()),
        "chain_instructions": sum(r["insns"] for r in crows.values()),
        "cases": len(results),
        "case_kinds": dict(sorted(kinds.items())),
        "mismatches": 0,
        "outputs_sha256": digest.hexdigest(),
        "controls": len(ctrl),
        "controls_detected": detected,
    }
    if detected != len(ctrl):
        missed = [n for _, n, h in ctrl if h is None]
        fail(f"negative controls not detected: {missed}")
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out / "measure.json").write_text(json.dumps({"cases": len(results), "negative_controls": len(ctrl),
                                                  "negative_detected": detected}, indent=2, sort_keys=True) + "\n")
    return summary


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--per-body", type=int, default=PER_BODY)
    ap.add_argument("--per-chain", type=int, default=CHAIN_PER)
    args = ap.parse_args(argv)
    try:
        summary = generate(args.out, args.per_body, args.per_chain)
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Reconstruct the node #115 snapshot member queries: the key stored for an address, the address stored for a key, and the ring key search.

The queries 0x36ca5b0 (address to key) and 0x36ca940 (key to address), the ring key search 0x4559a60, the ring epoch search 0x4551810,
the B-tree iterator step 0x37c5530 and the status drop 0x36dae30 run as real bytes in an interpreter inside this tool. The memcmp GOT slot
and the allocator and panic slots are checked stubs. A separately written rule list predicts the status word, the payload and every
status drop. No disassembler output is parsed and the binary is never executed. Standard library only.

    python3 tools/staking_snapshot_members115.py --out <dir>
"""
import argparse
import bisect
import collections
import hashlib
import itertools
import json
import multiprocessing
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)
VOLATILE = (RCX, RSI, RDI, R8, R9, R10, R11)
CALLEE_SAVED = (RBX, RBP, R12, R13, R14, R15)
MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: 0xFFFFFFFFFFFFFFFF}
SIGN = {1: 0x80, 2: 0x8000, 4: 0x80000000, 8: 0x8000000000000000}
STACK_MARK = 0xA5
STACK_TOP = 0x7FF000000
STACK_SIZE = 0x10000
HEAP_BASE = 0x600000000
HEAP_SIZE = 0x400000
RETURN_SENTINEL = 0xDEAD0000
POISON = 0xA5A5A5A5A5A5A5A5
STEP_LIMIT = 200000
MUTANT_STEP_LIMIT = 120000


class EvidenceError(Exception):
    pass


class Halt(Exception):
    pass


class Panicked(Exception):
    pass


class Image:
    """Section, relocation and FDE views of one ELF byte string, through the shared parsers."""

    def __init__(self, blob):
        _exact_image_data(blob, "blob")
        self.blob = blob
        self.relative_map = None
        self.sections = sections(blob)
        # SHT_NOBITS sections have no file bytes, so they never resolve an address.
        self.mapped = sorted((s for s in self.sections if s["type"] != 8 and s["address"] and s["size"]),
                             key=lambda s: s["address"])
        self.named = {s["name"]: s for s in self.sections}
        _, fdes = eh_frame_records(blob, self.sections)
        ends = {}
        for row in fdes:
            ends[row["start"]] = max(ends.get(row["start"], 0), row["end"])
        self.fde_ends = ends
        self.starts = sorted(ends)

    def offset(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        for section in self.mapped:
            if section["address"] <= va < section["address"] + section["size"]:
                return va - section["address"] + section["offset"]
        raise EvidenceError("address outside file-backed sections: %#x" % va)

    def fde(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        index = bisect.bisect_right(self.starts, va) - 1
        if index < 0 or va >= self.fde_ends[self.starts[index]]:
            raise EvidenceError("address outside every FDE: %#x" % va)
        return self.starts[index], self.fde_ends[self.starts[index]]

    def exact_fde(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        start, end = self.fde(va)
        if start != va:
            raise EvidenceError("not an FDE start: %#x" % va)
        return start, end

    def text_bytes(self):
        text = self.named[".text"]
        return text["address"], bytes(self.blob[text["offset"]:text["offset"] + text["size"]])

    def relocations(self):
        """Yield (slot, type, addend, symbol index) for .rela.dyn."""
        rela = self.named[".rela.dyn"]
        for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", self.blob, at)
            yield slot, info & 0xFFFFFFFF, addend, info >> 32

    def relative(self):
        if self.relative_map is None:
            self.relative_map = {slot: addend for slot, kind, addend, _ in self.relocations() if kind == 8}
        return self.relative_map

    def location(self, slot, relative):
        """Decode one Location record; the path is kept only below the crate or std root."""
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        _exact_dict(relative, "relative")
        size, line, column = struct.unpack_from("<QII", self.blob, self.offset(slot) + 8)
        start = self.offset(relative[slot])
        path = bytes(self.blob[start:start + size]).decode()
        for marker in ("/l1/", "/library/"):
            if marker in path:
                path = path[path.rindex(marker) + 1:]
                break
        return path, line, column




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
    _exact_int(ARENA_AT, "arena at", 1 << 512, -(1 << 512))
    _exact_int(ARENA_END_AT, "arena end at", 1 << 512, -(1 << 512))
    _exact_path(BINARY, "binary")
    _exact_int(BY_ADDRESS, "by address", 1 << 512, -(1 << 512))
    _exact_int(BY_KEY, "by key", 1 << 512, -(1 << 512))
    _exact_tuple(CALLEE_SAVED, "callee saved")
    _exact_pinned(CALLEE_SAVED, "callee saved")
    _exact_tuple(CAUGHT, "caught")
    _exact_int(DEQUE_SEARCH, "deque search", 1 << 512, -(1 << 512))
    _exact_int(DROP_EXIT, "drop exit", 1 << 512, -(1 << 512))
    _exact_dict(DROP_LADDER, "drop ladder")
    _exact_pinned(DROP_LADDER, "drop ladder")
    _exact_tuple(DROP_TABLES, "drop tables")
    _exact_pinned(DROP_TABLES, "drop tables")
    _exact_int(EPOCH_AT, "epoch at", 1 << 512, -(1 << 512))
    _exact_int(FILL, "fill", 1 << 512, -(1 << 512))
    _exact_tuple(FLAWS, "flaws")
    _exact_pinned(FLAWS, "flaws")
    _exact_int(FREE_SLOT, "free slot", 1 << 512, -(1 << 512))
    _exact_tuple(GROUP1, "group1")
    _exact_pinned(GROUP1, "group1")
    _exact_int(HEAP_BASE, "heap base", 1 << 512, -(1 << 512))
    _exact_int(HEAP_SIZE, "heap size", 1 << 512, -(1 << 512))
    _exact_int(HEAP_USED, "heap used", 1 << 512, -(1 << 512))
    _exact_dict(INNER, "inner")
    _exact_pinned(INNER, "inner")
    _exact_int(ITER_AT, "iter at", 1 << 512, -(1 << 512))
    _exact_int(ITER_NEXT, "iter next", 1 << 512, -(1 << 512))
    _exact_int(KEY_AT, "key at", 1 << 512, -(1 << 512))
    _exact_int(KEY_SEARCH, "key search", 1 << 512, -(1 << 512))
    _exact_tuple(KIND_SETS, "kind sets")
    _exact_pinned(KIND_SETS, "kind sets")
    _exact_tuple(LAYOUT_ROWS, "layout rows")
    _exact_pinned(LAYOUT_ROWS, "layout rows")
    _exact_int(MARK_BASE, "mark base", 1 << 512, -(1 << 512))
    _exact_dict(MASK, "mask")
    _exact_pinned(MASK, "mask")
    _exact_int(MEMCMP_SLOT, "memcmp slot", 1 << 512, -(1 << 512))
    _exact_int(MUTANT_CASES, "mutant cases", 1 << 512, -(1 << 512))
    _exact_int(MUTANT_STEP_LIMIT, "mutant step limit", 1 << 512, -(1 << 512))
    _exact_int(NICHE, "niche", 1 << 512, -(1 << 512))
    _exact_dict(OUTER, "outer")
    _exact_pinned(OUTER, "outer")
    _exact_int(OUT_AT, "out at", 1 << 512, -(1 << 512))
    _exact_int(OUT_SIZE, "out size", 1 << 512, -(1 << 512))
    _exact_int(OVERLAY_LOW, "overlay low", 1 << 512, -(1 << 512))
    _exact_int(OWNED_AT, "owned at", 1 << 512, -(1 << 512))
    _exact_tuple(PANIC_SLOTS, "panic slots")
    _exact_pinned(PANIC_SLOTS, "panic slots")
    _exact_int(POISON, "poison", 1 << 512, -(1 << 512))
    _exact_tuple(PROBES, "probes")
    _exact_pinned(PROBES, "probes")
    _exact_int(R10, "r10", 1 << 512, -(1 << 512))
    _exact_int(R11, "r11", 1 << 512, -(1 << 512))
    _exact_int(R12, "r12", 1 << 512, -(1 << 512))
    _exact_int(R13, "r13", 1 << 512, -(1 << 512))
    _exact_int(R14, "r14", 1 << 512, -(1 << 512))
    _exact_int(R15, "r15", 1 << 512, -(1 << 512))
    _exact_int(R8, "r8", 1 << 512, -(1 << 512))
    _exact_int(R9, "r9", 1 << 512, -(1 << 512))
    _exact_int(RAX, "rax", 1 << 512, -(1 << 512))
    _exact_int(RBP, "rbp", 1 << 512, -(1 << 512))
    _exact_int(RBX, "rbx", 1 << 512, -(1 << 512))
    _exact_int(RCX, "rcx", 1 << 512, -(1 << 512))
    _exact_int(RDI, "rdi", 1 << 512, -(1 << 512))
    _exact_int(RDX, "rdx", 1 << 512, -(1 << 512))
    _exact_int(RETURN_SENTINEL, "return sentinel", 1 << 512, -(1 << 512))
    _exact_int(RING_ELEMENT, "ring element", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_int(RSI, "rsi", 1 << 512, -(1 << 512))
    _exact_int(RSP, "rsp", 1 << 512, -(1 << 512))
    _exact_int(SAMPLE_EVERY, "sample every", 1 << 512, -(1 << 512))
    _exact_dict(SCOPE, "scope")
    _exact_pinned(SCOPE, "scope")
    _exact_tuple(SEARCH_FLAWS, "search flaws")
    _exact_pinned(SEARCH_FLAWS, "search flaws")
    _exact_str(SHA256, "sha256")
    _exact_dict(SHIFTS, "shifts")
    _exact_pinned(SHIFTS, "shifts")
    _exact_dict(SIGN, "sign")
    _exact_pinned(SIGN, "sign")
    _exact_int(SIGNER_AT, "signer at", 1 << 512, -(1 << 512))
    _exact_tuple(SIZES_LARGE, "sizes large")
    _exact_pinned(SIZES_LARGE, "sizes large")
    _exact_tuple(SIZES_SMALL, "sizes small")
    _exact_pinned(SIZES_SMALL, "sizes small")
    _exact_tuple(SNAP_COUNTS, "snap counts")
    _exact_pinned(SNAP_COUNTS, "snap counts")
    _exact_int(STACK_MARK, "stack mark", 1 << 512, -(1 << 512))
    _exact_int(STACK_SIZE, "stack size", 1 << 512, -(1 << 512))
    _exact_int(STACK_TOP, "stack top", 1 << 512, -(1 << 512))
    _exact_dict(STATE, "state")
    _exact_int(STATUS_AT, "status at", 1 << 512, -(1 << 512))
    _exact_int(STATUS_DROP, "status drop", 1 << 512, -(1 << 512))
    _exact_int(STATUS_HIT, "status hit", 1 << 512, -(1 << 512))
    _exact_int(STATUS_KEY_MISS, "status key miss", 1 << 512, -(1 << 512))
    _exact_int(STATUS_NOT_MEMBER, "status not member", 1 << 512, -(1 << 512))
    _exact_int(STATUS_NO_SNAPSHOT, "status no snapshot", 1 << 512, -(1 << 512))
    _exact_int(STEP_LIMIT, "step limit", 1 << 512, -(1 << 512))
    _exact_int(S_AT, "s at", 1 << 512, -(1 << 512))
    _exact_tuple(TARGETS, "targets")
    _exact_pinned(TARGETS, "targets")
    _exact_int(TREE_ADDRESS_AT, "tree address at", 1 << 512, -(1 << 512))
    _exact_int(VALIDATOR, "validator", 1 << 512, -(1 << 512))
    _exact_int(VEC_ADDRESS_AT, "vec address at", 1 << 512, -(1 << 512))
    _exact_int(VEC_ELEMENT, "vec element", 1 << 512, -(1 << 512))
    _exact_tuple(VOLATILE, "volatile")
    _exact_pinned(VOLATILE, "volatile")
    _exact_int(WORKERS, "workers", 1 << 512, -(1 << 512))

def load_image(path=BINARY, expected=SHA256):
    _exact_path_or_text(path, "path")
    _exact_str(expected, "expected")
    blob = pathlib.Path(path).read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != expected:
        raise EvidenceError("binary SHA-256 mismatch: %s" % digest)
    return Image(blob)


def fdiv(left, right):
    _exact_float(left, "left")
    _exact_float(right, "right")
    return left / right


def to_float(bits):
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    return struct.unpack("<d", struct.pack("<Q", bits & MASK[8]))[0]


def to_bits(value):
    _exact_float(value, "value")
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Insn:
    __slots__ = ("va", "size", "op", "a", "b", "width", "cc", "target", "next", "imm_at", "imm_size", "rip_at", "data")

    def __init__(self, va, size, op, a=None, b=None, width=8, cc=None, target=None, imm=None, rip_at=None):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_str(op, "op")
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        if type(b) is bool or type(b) is float or (isinstance(b, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("b must be exact")
        _exact_int(width, "width", 1 << 512, -(1 << 512))
        if cc is not None:
            _exact_int(cc, "cc", 1 << 512, -(1 << 512))
        if target is not None:
            _exact_int(target, "target", 1 << 512, -(1 << 512))
        if type(imm) is bool or type(imm) is float or (isinstance(imm, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(imm) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("imm must be exact")
        if rip_at is not None:
            _exact_int(rip_at, "rip_at", 1 << 512, -(1 << 512))
        self.va, self.size, self.op, self.a, self.b = va, size, op, a, b
        self.width, self.cc, self.target = width, cc, target
        self.next = va + size
        self.imm_at, self.imm_size = imm if imm else (None, None)
        self.rip_at = rip_at


GROUP1 = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")
SHIFTS = {0: "rol", 1: "ror", 4: "shl", 5: "shr", 7: "sar"}


def decode(read, va):
    """Decode one instruction at va; read(va, n) returns n code bytes."""
    _exact_callable(read, "read")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    window = read(va, 16)
    pos, rex, opsize, rep, repne = 0, 0, False, False, False
    while True:
        byte = window[pos]
        if byte == 0x66:
            opsize = True
        elif byte == 0xF3:
            rep = True
        elif byte == 0xF2:
            repne = True
        elif byte == 0xF0:
            pass
        elif byte != 0x2E:
            break
        pos += 1
    if 0x40 <= window[pos] <= 0x4F:
        rex = window[pos]
        pos += 1
    wide = bool(rex & 8)
    width = 8 if wide else (2 if opsize else 4)
    byte = window[pos]
    pos += 1
    imm = None
    rip_at = None

    def modrm(vector=False):
        nonlocal pos, rip_at
        mod_rm = window[pos]
        pos += 1
        mod, reg, rm = mod_rm >> 6, ((mod_rm >> 3) & 7) | ((rex & 4) << 1), mod_rm & 7
        if mod == 3:
            return reg, ("x" if vector else "r", rm | ((rex & 1) << 3))
        base, index, scale, rip = None, None, 1, False
        if rm == 4:
            sib = window[pos]
            pos += 1
            scale = 1 << (sib >> 6)
            index = ((sib >> 3) & 7) | ((rex & 2) << 2)
            if index == 4:
                index = None
            base = (sib & 7) | ((rex & 1) << 3)
            if sib & 7 == 5 and mod == 0:
                base = None
                disp = struct.unpack_from("<i", window, pos)[0]
                pos += 4
                return reg, ("m", base, index, scale, disp, False)
        elif rm == 5 and mod == 0:
            rip = True
        else:
            base = rm | ((rex & 1) << 3)
        disp = 0
        if mod == 1:
            disp = struct.unpack_from("<b", window, pos)[0]
            pos += 1
        elif mod == 2 or rip:
            if rip:
                rip_at = pos
            disp = struct.unpack_from("<i", window, pos)[0]
            pos += 4
        return reg, ("m", base, index, scale, disp, rip)

    def immediate(size):
        nonlocal pos, imm
        value = struct.unpack_from({1: "<b", 2: "<h", 4: "<i", 8: "<q"}[size], window, pos)[0]
        imm = (pos, size)
        pos += size
        return value

    def finish(op, a=None, b=None, w=None, cc=None, target=None):
        size = pos
        if (width if w is None else w) == 1 and not rex:
            if op != "mov" and any(operand and operand[0] == "r" and 4 <= operand[1] <= 7 for operand in (a, b)):
                raise EvidenceError("high byte register at %#x" % va)
            if a and a[0] == "r" and 4 <= a[1] <= 7:
                a = ("h", a[1] - 4)
            if b and b[0] == "r" and 4 <= b[1] <= 7:
                b = ("h", b[1] - 4)

        def fix(operand):
            if operand and operand[0] == "m" and operand[5]:
                return ("m", None, None, 1, va + size + operand[4], False)
            return operand
        return Insn(va, size, op, fix(a), fix(b), width if w is None else w, cc, target, imm, rip_at)

    if 0x50 <= byte <= 0x57:
        return finish("push", ("r", (byte & 7) | ((rex & 1) << 3)), w=8)
    if 0x58 <= byte <= 0x5F:
        return finish("pop", ("r", (byte & 7) | ((rex & 1) << 3)), w=8)
    if byte < 0x40 and byte & 7 < 4:
        name = GROUP1[byte >> 3]
        w = 1 if not byte & 1 else width
        reg, rm = modrm()
        if byte & 2:
            return finish(name, ("r", reg), rm, w)
        return finish(name, rm, ("r", reg), w)
    if byte < 0x40 and byte & 7 in (4, 5):
        w = 1 if byte & 7 == 4 else width
        value = immediate(1 if w == 1 else 2 if w == 2 else 4)
        return finish(GROUP1[byte >> 3], ("r", RAX), ("i", value), w)
    if byte == 0x63 and wide:
        reg, rm = modrm()
        return finish("movsxd", ("r", reg), rm, 8)
    if 0x70 <= byte <= 0x7F:
        rel = immediate(1)
        return finish("jcc", cc=byte & 15, target=va + pos + rel)
    if byte in (0x80, 0x81, 0x83):
        reg, rm = modrm()
        w = 1 if byte == 0x80 else width
        value = immediate(4 if byte == 0x81 and w != 2 else 2 if byte == 0x81 else 1)
        return finish(GROUP1[reg & 7], rm, ("i", value), w)
    if byte in (0x84, 0x85):
        reg, rm = modrm()
        return finish("test", rm, ("r", reg), 1 if byte == 0x84 else width)
    if byte in (0x88, 0x89, 0x8A, 0x8B):
        reg, rm = modrm()
        w = 1 if not byte & 1 else width
        if byte & 2:
            return finish("mov", ("r", reg), rm, w)
        return finish("mov", rm, ("r", reg), w)
    if byte == 0x8D:
        reg, rm = modrm()
        return finish("lea", ("r", reg), rm, width)
    if byte == 0x90:
        return finish("nop")
    if byte == 0x6A:
        value = immediate(1)
        return finish("pushi", ("i", value), w=8)
    if byte == 0x98:
        return finish("cdqe" if wide else "cwde")
    if byte == 0xA9:
        value = immediate(4)
        return finish("test", ("r", RAX), ("i", value), width)
    if byte == 0xA8:
        value = immediate(1)
        return finish("test", ("r", RAX), ("i", value), 1)
    if 0xB0 <= byte <= 0xB7:
        reg = (byte & 7) | ((rex & 1) << 3)
        value = immediate(1)
        return finish("mov", ("r", reg), ("i", value & 0xFF), 1)
    if 0xB8 <= byte <= 0xBF:
        reg = (byte & 7) | ((rex & 1) << 3)
        value = immediate(8 if wide else 2 if opsize else 4)
        return finish("mov", ("r", reg), ("i", value & MASK[width]), width)
    if byte == 0x69:
        reg, rm = modrm()
        value = immediate(4)
        return finish("imul3", ("r", reg), rm, width, target=value)
    if byte == 0x6B:
        reg, rm = modrm()
        value = immediate(1)
        return finish("imul3", ("r", reg), rm, width, target=value)
    if byte == 0xD3:
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        return finish(SHIFTS[reg & 7], rm, ("r", RCX), width)
    if byte in (0xD1, 0xD0):
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        return finish(SHIFTS[reg & 7], rm, ("i", 1), 1 if byte == 0xD0 else width)
    if byte in (0xC1, 0xC0):
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        value = immediate(1) & 0xFF
        return finish(SHIFTS[reg & 7], rm, ("i", value), 1 if byte == 0xC0 else width)
    if byte == 0xC3:
        return finish("ret")
    if byte == 0xCC:
        return finish("int3")
    if byte in (0xC6, 0xC7):
        reg, rm = modrm()
        w = 1 if byte == 0xC6 else width
        value = immediate(1 if w == 1 else 2 if w == 2 else 4)
        return finish("mov", rm, ("i", value & MASK[w]), w)
    if byte == 0xE8:
        rel = immediate(4)
        return finish("call", target=va + pos + rel)
    if byte == 0xE9:
        rel = immediate(4)
        return finish("jmp", target=va + pos + rel)
    if byte == 0xEB:
        rel = immediate(1)
        return finish("jmp", target=va + pos + rel)
    if byte in (0xF6, 0xF7):
        reg, rm = modrm()
        w = 1 if byte == 0xF6 else width
        kind = reg & 7
        if kind == 0:
            value = immediate(1 if w == 1 else 4)
            return finish("test", rm, ("i", value), w)
        if kind in (2, 3, 4, 5, 6):
            return finish({2: "not", 3: "neg", 4: "mul", 5: "imul1", 6: "div"}[kind], rm, w=w)
        raise EvidenceError("unsupported group 3 opcode at %#x" % va)
    if byte in (0xFE, 0xFF):
        reg, rm = modrm()
        kind = reg & 7
        w = 1 if byte == 0xFE else width
        if kind in (0, 1):
            return finish("inc" if kind == 0 else "dec", rm, w=w)
        if byte == 0xFF and kind == 2:
            return finish("calli", rm, w=8)
        if byte == 0xFF and kind == 4:
            return finish("jmpi", rm, w=8)
        if byte == 0xFF and kind == 6:
            return finish("pushm", rm, w=8)
        raise EvidenceError("unsupported group 5 opcode at %#x" % va)
    if byte == 0x87:
        reg, rm = modrm()
        return finish("xchg", rm, ("r", reg), width)
    if byte == 0x0F:
        two = window[pos]
        pos += 1
        if two == 0x0B:
            return finish("ud2")
        if 0xC8 <= two <= 0xCF:
            return finish("bswap", ("r", (two & 7) | ((rex & 1) << 3)), w=width)
        if two == 0xC6 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("shufpd", ("x", reg), rm, 16, target=value)
        if two == 0xC2 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("cmppd", ("x", reg), rm, 16, target=value)
        if two == 0x50 and opsize:
            reg, rm = modrm(True)
            return finish("movmskpd", ("r", reg), rm, 4)
        if two == 0x72 and opsize:
            reg, rm = modrm(True)
            if reg & 7 not in (4, 6):
                raise EvidenceError("unsupported vector shift at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("psrad" if reg & 7 == 4 else "pslld", rm, ("i", value), 16)
        if two == 0x73 and opsize:
            reg, rm = modrm(True)
            if reg & 7 != 2:
                raise EvidenceError("unsupported vector shift at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("psrlq", rm, ("i", value), 16)
        if two == 0xAB:
            reg, rm = modrm()
            return finish("btsr", rm, ("r", reg), width)
        if two == 0xA3:
            reg, rm = modrm()
            return finish("btr", rm, ("r", reg), width)
        if two in (0xBE, 0xBF):
            reg, rm = modrm()
            return finish("movsx", ("r", reg), rm, width, cc=1 if two == 0xBE else 2)
        if two == 0xBA:
            reg, rm = modrm()
            if reg & 7 != 4:
                raise EvidenceError("unsupported bit test at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("bt", rm, ("i", value), width)
        if two == 0x1F:
            modrm()
            return finish("nop")
        if two == 0x13:
            reg, rm = modrm(True)
            return finish("movq", rm, ("x", reg), 8)
        if two in (0x10, 0x11) and repne:
            reg, rm = modrm(True)
            if two == 0x10:
                return finish("movsd", ("x", reg), rm, 8)
            return finish("movsd", rm, ("x", reg), 8)
        if two in (0x10, 0x11) and rep:
            reg, rm = modrm(True)
            if rm[0] == "x":
                raise EvidenceError("movss between registers at %#x" % va)
            if two == 0x10:
                return finish("movss", ("x", reg), rm, 4)
            return finish("movss", rm, ("x", reg), 4)
        if two in (0x10, 0x11, 0x28, 0x29, 0x6F, 0x7F):
            reg, rm = modrm(True)
            if two in (0x10, 0x28, 0x6F):
                return finish("movx", ("x", reg), rm, 16)
            return finish("movx", rm, ("x", reg), 16)
        vector = {(0x57, False): "xorps", (0x57, True): "xorps", (0xEF, True): "xorps", (0x15, True): "unpckhpd", (0x5C, True): "subpd",
                  (0x54, True): "andpd", (0xDF, True): "pandn", (0x56, True): "orpd", (0x62, True): "punpckldq", (0x60, True): "punpcklbw",
                  (0x74, True): "pcmpeqb", (0x76, True): "pcmpeqd", (0x14, False): "punpckldq", (0x6C, True): "punpcklqdq",
                  (0xDB, True): "andpd", (0xEB, True): "orpd", (0x58, True): "addpd", (0x5E, True): "divpd"}
        if (two, opsize) in vector:
            reg, rm = modrm(True)
            return finish(vector[(two, opsize)], ("x", reg), rm, 16)
        if two in (0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F) and repne:
            reg, rm = modrm(True)
            return finish({0x58: "addsd", 0x59: "mulsd", 0x5C: "subsd", 0x5D: "minsd", 0x5E: "divsd", 0x5F: "maxsd"}[two], ("x", reg), rm, 8)
        if two == 0x2C and repne:
            reg, rm = modrm(True)
            return finish("cvttsd2si", ("r", reg), rm, 8)
        if two == 0x2A and repne:
            reg, rm = modrm()
            return finish("cvtsi2sd", ("x", reg), rm, 8)
        if two == 0x2E and opsize:
            reg, rm = modrm(True)
            return finish("ucomisd", ("x", reg), rm, 8)
        if two == 0x6E and opsize and not wide:
            reg, rm = modrm()
            return finish("movd", ("x", reg), rm, 4)
        if two == 0x70 and (opsize or repne):
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("pshufd" if opsize else "pshuflw", ("x", reg), rm, 16, target=value)
        if two == 0xD7 and opsize:
            reg, rm = modrm(True)
            return finish("pmovmskb", ("r", reg), rm, 4)
        if two == 0xBC and rep:
            reg, rm = modrm()
            return finish("tzcnt", ("r", reg), rm, width)
        if two == 0xD6 and opsize:
            reg, rm = modrm(True)
            return finish("movq", rm, ("x", reg), 8)
        if two == 0x16 and not opsize:
            reg, rm = modrm(True)
            return finish("movhps", ("x", reg), rm, 8)
        if two == 0x12 and not opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish("movlps", ("x", reg), rm, 8)
        if two == 0x7E and opsize and not wide:
            reg, rm = modrm()
            return finish("movdout", rm, ("x", reg), 4)
        if two == 0x7E and rep:
            reg, rm = modrm(True)
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x6E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x7E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", rm, ("x", reg), 8)
        if 0x40 <= two <= 0x4F:
            reg, rm = modrm()
            return finish("cmov", ("r", reg), rm, width, cc=two & 15)
        if 0x80 <= two <= 0x8F:
            rel = immediate(4)
            return finish("jcc", cc=two & 15, target=va + pos + rel)
        if 0x90 <= two <= 0x9F:
            _, rm = modrm()
            return finish("set", rm, w=1, cc=two & 15)
        if two == 0xAF:
            reg, rm = modrm()
            return finish("imul2", ("r", reg), rm, width)
        if two == 0xBD:
            reg, rm = modrm()
            return finish("bsr", ("r", reg), rm, width)
        if two == 0xA4:
            reg, rm = modrm()
            value = immediate(1) & 0xFF
            return finish("shld", rm, ("r", reg), width, target=value)
        if two == 0xAC:
            reg, rm = modrm()
            value = immediate(1) & 0xFF
            return finish("shrd", rm, ("r", reg), width, target=value)
        if two == 0xB1:
            reg, rm = modrm()
            return finish("cmpxchg", rm, ("r", reg), width)
        if two == 0xAD:
            reg, rm = modrm()
            return finish("shrd", rm, ("r", reg), width)
        if two in (0xB6, 0xB7):
            reg, rm = modrm()
            return finish("movzx", ("r", reg), rm, width, cc=1 if two == 0xB6 else 2)
    raise EvidenceError("undecodable opcode %#x at %#x" % (byte, va))


def decode_range(image, start, end):
    """Decode [start, end) linearly; the last instruction must end exactly at end."""
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    base = image.offset(start)
    code = image.blob[base:base + (end - start) + 16]

    def read(va, count):
        return code[va - start:va - start + count]

    rows = []
    va = start
    while va < end:
        row = decode(read, va)
        row.data = bytes(read(va, row.size))
        rows.append(row)
        va = row.next
    if va != end:
        raise EvidenceError("decoder overran FDE end at %#x" % end)
    return rows


class Memory:
    def __init__(self, image):
        _exact_obj(image, "image")
        self.image = image
        self.stack = bytearray(STACK_SIZE)
        self.heap = bytearray(HEAP_SIZE)
        self.stack_base = STACK_TOP - STACK_SIZE
        self.fresh = (bytes([STACK_MARK]) * STACK_SIZE, bytes([STACK_MARK]) * HEAP_SIZE)
        self.statics = {}
        self.overlay = None

    def reset(self, used=HEAP_SIZE):
        """Refill the stack and the first `used` heap bytes; the rest must still be untouched."""
        _exact_int(used, "used", 1 << 512, -(1 << 512))
        self.stack[:] = self.fresh[0]
        self.heap[:used] = memoryview(self.fresh[1])[:used]

    def locate(self, addr, count):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        if self.stack_base <= addr and addr + count <= STACK_TOP:
            return self.stack, addr - self.stack_base
        if HEAP_BASE <= addr and addr + count <= HEAP_BASE + HEAP_SIZE:
            return self.heap, addr - HEAP_BASE
        if self.overlay is not None and OVERLAY_LOW <= addr and addr + count <= OVERLAY_LOW + 0x60:
            return self.overlay, addr - OVERLAY_LOW
        return None, 0

    def read(self, addr, count):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        return int.from_bytes(self.bytes_at(addr, count), "little")

    def write(self, addr, count, value):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        buffer, at = self.locate(addr, count)
        if buffer is None:
            raise Halt("write outside stack and heap: %#x" % addr)
        buffer[at:at + count] = (value & MASK.get(count, (1 << (8 * count)) - 1)).to_bytes(count, "little")

    def put_bytes(self, addr, data):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_image_data(data, "data")
        buffer, at = self.locate(addr, len(data))
        if buffer is None:
            raise Halt("write outside stack and heap: %#x" % addr)
        buffer[at:at + len(data)] = data

    def bytes_at(self, addr, count):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        buffer, at = self.locate(addr, count)
        if buffer is not None:
            return bytes(buffer[at:at + count])
        if addr in self.statics:
            return self.statics[addr].to_bytes(count, "little")
        try:
            offset = self.image.offset(addr)
        except EvidenceError:
            raise Halt("read outside every mapping: %#x" % addr)
        return bytes(self.image.blob[offset:offset + count])

    def copy(self, dst, src, count):
        _exact_int(dst, "dst", 1 << 512, -(1 << 512))
        _exact_int(src, "src", 1 << 512, -(1 << 512))
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        self.put_bytes(dst, self.bytes_at(src, count))

class Machine:
    def __init__(self, image, patches=None):
        _exact_obj(image, "image")
        if patches is not None:
            _exact_dict(patches, "patches")
        self.image = image
        self.patches = patches or {}
        self.memory = Memory(image)
        self.cache = {}
        self.calls = {}
        self.real = frozenset()
        self.slots = {}
        self.regs = [0] * 16
        self.xmm = [POISON | POISON << 64] * 16
        self.cf = self.zf = self.sf = self.of = self.pf = False
        self.seen = set()
        self.steps = 0
        self.keep_rdx = False
        self.step_limit = STEP_LIMIT
        self.xmm_result = None

    def read_code(self, va, count):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        offset = self.image.offset(va)
        data = bytearray(self.image.blob[offset:offset + count])
        for index in range(count):
            if va + index in self.patches:
                data[index] = self.patches[va + index]
        return data

    def address(self, operand):
        if type(operand) not in (list, tuple):
            raise ValueError("operand must be an exact list or tuple")
        _, base, index, scale, disp, _ = operand
        value = disp
        if base is not None:
            value += self.regs[base]
        if index is not None:
            value += self.regs[index] * scale
        return value & MASK[8]

    def get(self, operand, width):
        if type(operand) not in (list, tuple):
            raise ValueError("operand must be an exact list or tuple")
        _exact_int(width, "width", 1 << 512, -(1 << 512))
        kind = operand[0]
        if kind == "r":
            return self.regs[operand[1]] & MASK[width]
        if kind == "h":
            return self.regs[operand[1]] >> 8 & 0xFF
        if kind == "i":
            return operand[1] & MASK[width]
        return self.memory.read(self.address(operand), width)

    def put(self, operand, width, value):
        if type(operand) not in (list, tuple):
            raise ValueError("operand must be an exact list or tuple")
        _exact_int(width, "width", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        value &= MASK[width]
        if operand[0] == "h":
            self.regs[operand[1]] = (self.regs[operand[1]] & ~0xFF00) | value << 8
            return
        if operand[0] == "r":
            reg = operand[1]
            if width >= 4:
                self.regs[reg] = value
            else:
                self.regs[reg] = (self.regs[reg] & ~MASK[width]) | value
        else:
            self.memory.write(self.address(operand), width, value)

    def condition(self, code):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        result = {
            0: self.of, 1: self.cf, 2: self.zf, 3: self.cf or self.zf, 4: self.sf,
            5: self.pf, 6: self.sf != self.of, 7: self.zf or self.sf != self.of,
        }[code >> 1]
        return bool(result) != bool(code & 1)

    def set_logic(self, result, width):
        _exact_int(result, "result", 1 << 512, -(1 << 512))
        _exact_int(width, "width", 1 << 512, -(1 << 512))
        self.cf = self.of = False
        self.zf = result & MASK[width] == 0
        self.sf = bool(result & SIGN[width])

    def add_sub(self, left, right, carry, width, subtract):
        _exact_int(left, "left", 1 << 512, -(1 << 512))
        _exact_int(right, "right", 1 << 512, -(1 << 512))
        _exact_int(carry, "carry", 1 << 512, -(1 << 512))
        _exact_int(width, "width", 1 << 512, -(1 << 512))
        _exact_bool(subtract, "subtract")
        mask = MASK[width]
        if subtract:
            result = (left - right - carry) & mask
            self.cf = left < right + carry
            self.of = bool((left ^ right) & (left ^ result) & SIGN[width])
        else:
            total = left + right + carry
            result = total & mask
            self.cf = total > mask
            self.of = bool(~(left ^ right) & (left ^ result) & SIGN[width])
        self.zf = result == 0
        self.sf = bool(result & SIGN[width])
        return result

    def push(self, value):
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self.regs[RSP] -= 8
        self.memory.write(self.regs[RSP], 8, value)

    def pop(self):
        value = self.memory.read(self.regs[RSP], 8)
        self.regs[RSP] += 8
        return value

    def stub(self, hook):
        _exact_callable(hook, "hook")
        self.keep_rdx = False
        hook(self)
        for reg in VOLATILE:
            self.regs[reg] = POISON
        if not self.keep_rdx:
            self.regs[RDX] = POISON
        self.xmm = [POISON | POISON << 64] * 16

    def run(self, entry, args, stack=()):
        _exact_int(entry, "entry", 1 << 512, -(1 << 512))
        _exact_dict(args, "args")
        if type(stack) not in (list, tuple):
            raise ValueError("stack must be an exact list or tuple")
        self.regs = [POISON] * 16
        for reg in CALLEE_SAVED:
            self.regs[reg] = 0x1111111111111100 + reg
        for reg, value in args.items():
            self.regs[reg] = value
        self.regs[RSP] = STACK_TOP - 0x100
        for value in reversed(stack):
            self.push(value)
        self.push(RETURN_SENTINEL)
        saved = {reg: self.regs[reg] for reg in CALLEE_SAVED}
        top = self.regs[RSP]
        pc = entry
        limit = self.step_limit
        cache = self.cache
        while pc != RETURN_SENTINEL:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            row = cache.get(pc)
            if row is None:
                row = decode(self.read_code, pc)
                cache[pc] = row
            self.seen.add(pc)
            self.steps += 1
            pc = self.step(row)
        if self.regs[RSP] != top + 8:
            raise Halt("unbalanced stack")
        for reg, value in saved.items():
            if self.regs[reg] != value:
                raise Halt("callee-saved register changed")
        return self.regs[RAX]

    def step(self, row):
        _exact_obj(row, "row")
        op = row.op
        width = row.width
        if op == "mov":
            self.put(row.a, width, self.get(row.b, width))
        elif op == "jcc":
            return row.target if self.condition(row.cc) else row.next
        elif op == "lea":
            self.put(row.a, width, self.address(row.b))
        elif op == "push":
            self.push(self.regs[row.a[1]])
        elif op == "pop":
            self.regs[row.a[1]] = self.pop()
        elif op in ("add", "adc", "sub", "sbb", "cmp"):
            carry = int(self.cf) if op in ("adc", "sbb") else 0
            result = self.add_sub(self.get(row.a, width), self.get(row.b, width), carry, width, op not in ("add", "adc"))
            if op != "cmp":
                self.put(row.a, width, result)
        elif op in ("and", "or", "xor", "test"):
            left, right = self.get(row.a, width), self.get(row.b, width)
            result = left & right if op in ("and", "test") else left | right if op == "or" else left ^ right
            self.set_logic(result, width)
            if op != "test":
                self.put(row.a, width, result)
        elif op == "cmpxchg":
            current = self.get(row.a, width)
            wanted = self.regs[RAX] & MASK[width]
            self.add_sub(wanted, current, 0, width, True)
            if wanted == current:
                self.put(row.a, width, self.get(row.b, width))
            else:
                self.put(("r", RAX), width, current)
        elif op == "xchg":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, second)
            self.put(row.b, width, first)
        elif op == "call":
            self.push(row.next)
            if row.target in self.real:
                return row.target
            hook = self.calls.get(row.target)
            if not hook:
                raise Halt("unmodelled call to %#x at %#x" % (row.target, row.va))
            self.stub(hook)
            return self.pop()
        elif op == "jmp":
            return row.target
        elif op == "jmpi":
            target = self.get(row.a, 8)
            hook = self.slots.get(target)
            if hook:
                self.stub(hook)
                return self.pop()
            return target
        elif op == "pushm":
            self.push(self.get(row.a, 8))
        elif op == "pushi":
            self.push(row.a[1] & MASK[8])
        elif op == "btsr":
            bit = self.get(row.b, width) & (8 * width - 1)
            value = self.get(row.a, width)
            self.cf = bool(value >> bit & 1)
            self.put(row.a, width, value | 1 << bit)
        elif op == "btr":
            self.cf = bool(self.get(row.a, width) >> (self.get(row.b, width) & (8 * width - 1)) & 1)
        elif op == "movsx":
            value = self.get(row.b, row.cc)
            self.put(row.a, width, value - (1 << (8 * row.cc)) if value & SIGN[row.cc] else value)
        elif op == "ror":
            bits = 8 * width
            count = row.b[1] % bits
            value = self.get(row.a, width)
            self.put(row.a, width, (value >> count | value << (bits - count)) & MASK[width])
        elif op == "rol":
            bits = 8 * width
            count = row.b[1] % bits
            value = self.get(row.a, width)
            self.put(row.a, width, (value << count | value >> (bits - count)) & MASK[width])
        elif op == "bt":
            self.cf = bool(self.get(row.a, width) >> (row.b[1] & (8 * width - 1)) & 1)
        elif op == "calli":
            target = self.get(row.a, 8)
            if target in self.real:
                self.push(row.next)
                return target
            hook = self.slots.get(target)
            if not hook:
                raise Halt("unmodelled indirect call at %#x" % row.va)
            self.xmm_result = None
            self.stub(hook)
            if self.xmm_result is not None:
                self.xmm[0] = self.xmm_result
        elif op == "ret":
            return self.pop()
        elif op == "movzx":
            self.put(row.a, width, self.get(row.b, row.cc))
        elif op == "set":
            self.put(row.a, 1, int(self.condition(row.cc)))
        elif op == "cmov":
            value = self.get(row.b, width)
            self.put(row.a, width, value if self.condition(row.cc) else self.get(row.a, width))
        elif op in ("inc", "dec"):
            carry = self.cf
            value = self.add_sub(self.get(row.a, width), 1, 0, width, op == "dec")
            self.cf = carry
            self.put(row.a, width, value)
        elif op == "neg":
            value = self.add_sub(0, self.get(row.a, width), 0, width, True)
            self.put(row.a, width, value)
        elif op == "not":
            self.put(row.a, width, ~self.get(row.a, width))
        elif op == "imul1":
            left, right = self.regs[RAX], self.get(row.a, 8)
            left -= (left >> 63) << 64
            right -= (right >> 63) << 64
            product = left * right
            self.regs[RAX] = product & MASK[8]
            self.regs[RDX] = (product >> 64) & MASK[8]
            self.cf = self.of = not -(1 << 63) <= product < 1 << 63
        elif op == "mul":
            product = self.regs[RAX] * self.get(row.a, 8)
            self.regs[RAX] = product & MASK[8]
            self.regs[RDX] = product >> 64
            self.cf = self.of = self.regs[RDX] != 0
        elif op == "imul3":
            bits = 8 * width
            left, right = self.get(row.b, width), row.target & MASK[width]
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.put(row.a, width, product)
        elif op in ("shl", "shr", "sar"):
            count = (self.regs[RCX] if row.b[0] == "r" else row.b[1]) & (63 if width == 8 else 31)
            value = self.get(row.a, width)
            if op == "shl":
                result = value << count
            elif op == "shr":
                result = value >> count
            else:
                result = (value - (1 << (8 * width)) if value & SIGN[width] else value) >> count
            if count:
                self.set_logic(result, width)
            self.put(row.a, width, result)
        elif op == "movx":
            if row.a[0] == "x":
                self.xmm[row.a[1]] = self.vector(row.b)
            elif row.b[0] == "x":
                self.memory.write(self.address(row.a), 16, self.xmm[row.b[1]])
            else:
                raise Halt("unmodelled vector move")
        elif op == "xorps":
            self.xmm[row.a[1]] ^= self.vector(row.b)
        elif op == "int3":
            raise Halt("int3 at %#x" % row.va)
        elif op == "cwde":
            self.regs[RAX] = ((self.regs[RAX] & 0xFFFF) ^ 0x8000) - 0x8000 & MASK[4]
        elif op == "cdqe":
            self.regs[RAX] = (self.regs[RAX] & MASK[4]) | (MASK[8] ^ MASK[4] if self.regs[RAX] & SIGN[4] else 0)
        elif op == "imul2":
            bits = 8 * width
            left, right = self.get(row.a, width), self.get(row.b, width)
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.put(row.a, width, product)
        elif op == "nop":
            pass
        elif op == "bswap":
            self.put(row.a, width, int.from_bytes(self.get(row.a, width).to_bytes(width, "little"), "big"))
        elif op == "bsr":
            source = self.get(row.b, width)
            if source == 0:
                raise Halt("bsr of zero at %#x" % row.va)
            self.put(row.a, width, source.bit_length() - 1)
        elif op in ("shld", "shrd"):
            count = (row.target if row.target is not None else self.regs[RCX]) & 63
            high, low = self.get(row.a, 8), self.get(row.b, 8)
            if op == "shld":
                value = (high << count | low >> (64 - count)) if count else high
            else:
                value = (high >> count | low << (64 - count)) if count else high
            self.put(row.a, 8, value)
        elif op == "div":
            divisor = self.get(row.a, width)
            if divisor == 0:
                raise Halt("division by zero at %#x" % row.va)
            dividend = (self.regs[RDX] & MASK[width]) << (8 * width) | (self.regs[RAX] & MASK[width])
            quotient, remainder = divmod(dividend, divisor)
            if quotient > MASK[width]:
                raise Halt("division overflow at %#x" % row.va)
            self.regs[RAX], self.regs[RDX] = quotient, remainder
        elif op == "movsxd":
            value = self.get(row.b, 4)
            self.put(row.a, 8, value - (1 << 32) if value & SIGN[4] else value)
        else:
            self.step_vector(row, op)
        return row.next

    def low(self, operand):
        if type(operand) not in (list, tuple):
            raise ValueError("operand must be an exact list or tuple")
        if operand[0] == "x":
            return self.xmm[operand[1]] & MASK[8]
        return self.memory.read(self.address(operand), 8)

    def set_low(self, register, bits):
        _exact_int(register, "register", 1 << 512, -(1 << 512))
        _exact_int(bits, "bits", 1 << 512, -(1 << 512))
        self.xmm[register] = (self.xmm[register] & ~MASK[8]) | bits

    def step_vector(self, row, op):
        _exact_obj(row, "row")
        _exact_str(op, "op")
        if op == "movss":
            if row.a[0] == "x":
                self.xmm[row.a[1]] = self.memory.read(self.address(row.b), 4)
            else:
                self.memory.write(self.address(row.a), 4, self.xmm[row.b[1]] & MASK[4])
            return
        if op == "movsd":
            if row.a[0] == "x":
                if row.b[0] == "x":
                    self.set_low(row.a[1], self.low(row.b))
                else:
                    self.xmm[row.a[1]] = self.low(row.b)
            else:
                self.memory.write(self.address(row.a), 8, self.xmm[row.b[1]] & MASK[8])
        elif op == "movq":
            if row.a[0] == "x":
                self.xmm[row.a[1]] = self.get(row.b, 8)
            else:
                self.put(row.a, 8, self.xmm[row.b[1]] & MASK[8])
        elif op in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd"):
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            if op == "addsd":
                result = left + right
            elif op == "divsd":
                result = fdiv(left, right)
            elif op == "subsd":
                result = left - right
            elif op == "mulsd":
                result = left * right
            elif op == "minsd":
                result = left if left < right else right
            else:
                result = left if left > right else right
            self.set_low(row.a[1], to_bits(result))
        elif op == "ucomisd":
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            unordered = left != left or right != right
            self.of = self.sf = False
            self.pf = unordered
            self.zf = unordered or left == right
            self.cf = unordered or left < right
        elif op == "cvttsd2si":
            value = to_float(self.low(row.b))
            if value != value or not -9223372036854775808.0 <= value < 9223372036854775808.0:
                self.put(row.a, 8, 1 << 63)
            else:
                self.put(row.a, 8, int(value))
        elif op == "cvtsi2sd":
            value = self.get(row.b, 8)
            self.set_low(row.a[1], to_bits(float(value - (1 << 64) if value & SIGN[8] else value)))
        elif op == "andpd":
            self.xmm[row.a[1]] &= self.vector(row.b)
        elif op == "orpd":
            self.xmm[row.a[1]] |= self.vector(row.b)
        elif op == "subpd":
            right = self.vector(row.b)
            left = self.xmm[row.a[1]]
            low = to_float(left & MASK[8]) - to_float(right & MASK[8])
            high = to_float(left >> 64) - to_float(right >> 64)
            self.xmm[row.a[1]] = to_bits(low) | to_bits(high) << 64
        elif op == "unpckhpd":
            self.xmm[row.a[1]] = self.xmm[row.a[1]] >> 64 | (self.vector(row.b) >> 64) << 64
        elif op == "punpckldq":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            self.xmm[row.a[1]] = (left & MASK[4]) | (right & MASK[4]) << 32 | ((left >> 32) & MASK[4]) << 64 | ((right >> 32) & MASK[4]) << 96
        elif op == "movd":
            self.xmm[row.a[1]] = self.get(row.b, 4)
        elif op == "punpcklbw":
            left, right = self.xmm[row.a[1]].to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            self.xmm[row.a[1]] = int.from_bytes(bytes(byte for pair in zip(left[:8], right[:8]) for byte in pair), "little")
        elif op == "pshuflw":
            source = self.vector(row.b)
            words = [(source >> (16 * index)) & 0xFFFF for index in range(4)]
            low = sum(words[(row.target >> (2 * index)) & 3] << (16 * index) for index in range(4))
            self.xmm[row.a[1]] = source >> 64 << 64 | low
        elif op == "pshufd":
            source = self.vector(row.b)
            words = [(source >> (32 * index)) & MASK[4] for index in range(4)]
            self.xmm[row.a[1]] = sum(words[(row.target >> (2 * index)) & 3] << (32 * index) for index in range(4))
        elif op in ("pcmpeqb", "pcmpeqd"):
            size = 1 if op == "pcmpeqb" else 4
            left, right = self.xmm[row.a[1]].to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            lanes = (b"\xff" * size if left[at:at + size] == right[at:at + size] else bytes(size) for at in range(0, 16, size))
            self.xmm[row.a[1]] = int.from_bytes(b"".join(lanes), "little")
        elif op == "pmovmskb":
            data = self.xmm[row.b[1]].to_bytes(16, "little")
            self.put(row.a, 4, sum((byte >> 7) << index for index, byte in enumerate(data)))
        elif op == "tzcnt":
            source = self.get(row.b, row.width)
            count = (source & -source).bit_length() - 1 if source else row.width * 8
            self.cf = source == 0
            self.zf = count == 0
            self.put(row.a, row.width, count)
        elif op == "movhps":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & MASK[8]) | self.get(row.b, 8) << 64
        elif op == "movlps":
            self.xmm[row.a[1]] = self.xmm[row.a[1]] >> 64 << 64 | self.get(row.b, 8)
        elif op == "movdout":
            self.put(row.a, 4, self.xmm[row.b[1]] & MASK[4])
        elif op == "punpcklqdq":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] & MASK[8]) | (self.vector(row.b) & MASK[8]) << 64
        elif op in ("pslld", "psrad"):
            value, lanes = self.xmm[row.a[1]], 0
            for shift in (0, 32, 64, 96):
                lane = (value >> shift) & MASK[4]
                if op == "pslld":
                    lane = (lane << row.b[1]) & MASK[4]
                else:
                    lane = ((lane - (1 << 32) if lane & SIGN[4] else lane) >> row.b[1]) & MASK[4]
                lanes |= lane << shift
            self.xmm[row.a[1]] = lanes
        elif op == "pandn":
            self.xmm[row.a[1]] = (self.xmm[row.a[1]] ^ ((1 << 128) - 1)) & self.vector(row.b)
        elif op == "psrlq":
            value = self.xmm[row.a[1]]
            self.xmm[row.a[1]] = ((value & MASK[8]) >> row.b[1]) | (((value >> 64) >> row.b[1]) << 64)
        elif op in ("addpd", "divpd"):
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            lanes = []
            for shift in (0, 64):
                one, two = to_float((left >> shift) & MASK[8]), to_float((right >> shift) & MASK[8])
                lanes.append(to_bits(one + two if op == "addpd" else fdiv(one, two)))
            self.xmm[row.a[1]] = lanes[0] | lanes[1] << 64
        elif op == "shufpd":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            first = (left >> (64 * (row.target & 1))) & MASK[8]
            second = (right >> (64 * ((row.target >> 1) & 1))) & MASK[8]
            self.xmm[row.a[1]] = first | second << 64
        elif op == "cmppd":
            if row.target != 5:
                raise Halt("unmodelled compare predicate at %#x" % row.va)
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            value = 0
            for shift in (0, 64):
                if not to_float((left >> shift) & MASK[8]) < to_float((right >> shift) & MASK[8]):
                    value |= MASK[8] << shift
            self.xmm[row.a[1]] = value
        elif op == "movmskpd":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, int(bool(value >> 63 & 1)) | int(bool(value >> 127 & 1)) << 1)
        else:
            raise Halt("unmodelled operation %s at %#x" % (op, row.va))

    def vector(self, operand):
        if type(operand) not in (list, tuple):
            raise ValueError("operand must be an exact list or tuple")
        if operand[0] == "x":
            return self.xmm[operand[1]]
        return int.from_bytes(self.memory.bytes_at(self.address(operand), 16), "little")



class Real:
    """Every code address runs for real, but for the skipped stub targets."""

    def __init__(self, low, high):
        _exact_int(low, "low", 1 << 512, -(1 << 512))
        _exact_int(high, "high", 1 << 512, -(1 << 512))
        self.low, self.high, self.skip = low, high, set()

    def __contains__(self, va):
        return self.low <= va < self.high and va not in self.skip


OVERLAY_LOW = 0x64EFC80
MARK_BASE = 0x7700000000

# ---------------------------------------------------------------------------------------------
# Node #115 validator snapshot lookup: fixture, rule list, cases, byte edits.
# ---------------------------------------------------------------------------------------------

VALIDATOR = 0x36C8430
DEQUE_SEARCH = 0x4551810
ITER_NEXT = 0x37C5530
STATUS_DROP = 0x36DAE30
PANIC_SLOTS = (0x64DF620, 0x64DF4C0, 0x64DF830)
FREE_SLOT = 0x64DF4A0
DROP_TABLES = ((0x79B9C0, 0x3D, 0x9B), (0x79BC30, 0xF0, 0x19))
DROP_LADDER = {0x160: 0x36DAFCC, 0x16F: 0x36DAF09, 0x17D: 0x36DAF09, 0x188: 0x36DAEF5}
DROP_EXIT = 0x36DAFEA
STATUS_AT = HEAP_BASE + 0x3500
OWNED_AT = HEAP_BASE + 0x100000
NICHE = 1 << 63
S_AT = HEAP_BASE + 0x3000
SIGNER_AT = HEAP_BASE + 0x3200
EPOCH_AT = HEAP_BASE + 0x3300
ITER_AT = HEAP_BASE + 0x3400
ARENA_AT = HEAP_BASE + 0x30000
ARENA_END_AT = HEAP_BASE + 0x3F0000
HEAP_USED = 0x3F0000
STATUS_NO_SNAPSHOT = 0x9B
STATUS_NOT_MEMBER = 0x2B
INNER = dict(ksz=32, vsz=0x48, koff=0, voff=0x168, parent=0x160, pidx=0x480, length=0x482, edges=0x488, leaf=0x488, internal=0x4E8)
OUTER = dict(ksz=8, vsz=0x30, koff=0x218, voff=0, parent=0x210, pidx=0x270, length=0x272, edges=0x278, leaf=0x278, internal=0x2D8)
VEC_ELEMENT = 0x68
VEC_ADDRESS_AT = 0x40
TREE_ADDRESS_AT = 0x20
RING_ELEMENT = 0x38
FILL = 0xA5


def capacity(height):
    _exact_int(height, "height", 1 << 512, -(1 << 512))
    return 11 if height == 0 else 12 * capacity(height - 1) + 11


def minimum(height):
    _exact_int(height, "height", 1 << 512, -(1 << 512))
    return 1 if height == 0 else 1 + 2 * minimum(height - 1)


def tree_height(count):
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    height = 0
    while count > capacity(height):
        height += 1
    return height


def address(seed):
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    return bytes([0x30 + (seed * 7 & 0x3F)]) + bytes(15) +bytes([seed >> 8 & 255, seed & 255, (seed * 5 + 1) & 255, seed % 251 + 1])


class Watch:
    """Every code address runs for real; entering the status drop is reported to a callback."""

    def __init__(self, low, high, enter):
        _exact_int(low, "low", 1 << 512, -(1 << 512))
        _exact_int(high, "high", 1 << 512, -(1 << 512))
        _exact_callable(enter, "enter")
        self.low, self.high, self.enter = low, high, enter

    def __contains__(self, va):
        if va == STATUS_DROP:
            self.enter()
        return self.low <= va < self.high


class Lookup:
    """Machine plus the fixture of one lookup; the status drop is a recording stub, everything else runs as bytes."""

    def __init__(self, image, patches=None, cache=None):
        _exact_obj(image, "image")
        if patches is not None:
            _exact_dict(patches, "patches")
        if cache is not None:
            _exact_dict(cache, "cache")
        self.image = image
        machine = self.machine = Machine(image, patches)
        text = image.named[".text"]
        machine.real = Watch(text["address"], text["address"] + text["size"], self.on_drop)
        machine.step_limit = 600000
        machine.memory.statics = dict(image.relative())
        fake = MARK_BASE + FREE_SLOT
        machine.memory.statics[FREE_SLOT] = fake
        machine.slots[fake] = self.on_free
        for slot in PANIC_SLOTS:
            fake = MARK_BASE + slot
            machine.memory.statics[slot] = fake
            machine.slots[fake] = self.on_panic
        if cache:
            machine.cache = dict(cache)
            for va in (patches or {}):
                for back in range(16):
                    machine.cache.pop(va - back, None)
        self.log, self.top, self.stream, self.info = [], ARENA_AT, Stream(5), None

    def on_panic(self, machine):
        _exact_obj(machine, "machine")
        raise Panicked("panic path reached")

    def on_free(self, machine):
        _exact_obj(machine, "machine")
        self.log.append(("free", machine.regs[RDI], machine.regs[RSI], machine.regs[RDX]))

    def on_drop(self):
        machine = self.machine
        word = self.read(machine.regs[RDI], 2)
        if word == STATUS_NO_SNAPSHOT:
            self.log.append(("drop", word, self.read(machine.regs[RDI] + 8)))
        else:
            self.log.append(("drop", word))

    def read(self, at, size=8):
        _exact_int(at, "at", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        return self.machine.memory.read(at, size)

    def write(self, at, value, size=8):
        _exact_int(at, "at", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        self.machine.memory.write(at, size, value)

    def data(self, at, size):
        _exact_int(at, "at", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        return self.machine.memory.bytes_at(at, size)

    def put(self, at, data):
        _exact_int(at, "at", 1 << 512, -(1 << 512))
        _exact_image_data(data, "data")
        self.machine.memory.put_bytes(at, data)

    def alloc(self, size):
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        at = self.top
        self.top += (size + 15) & ~15
        if self.top > ARENA_END_AT:
            raise Halt("fixture arena full")
        self.put(at, bytes([FILL]) * ((size + 15) & ~15))
        return at

    # ---- fixtures ---------------------------------------------------------------------------
    def build_tree(self, entries, geom, height=None):
        """B-tree of (key bytes, value bytes) pairs in the node layout `geom`; returns (root, height)."""
        if type(entries) not in (list, tuple):
            raise ValueError("entries must be an exact list or tuple")
        _exact_dict(geom, "geom")
        if height is not None:
            _exact_int(height, "height", 1 << 512, -(1 << 512))
        count = len(entries)
        if count == 0:
            return 0, 0
        height = tree_height(count) if height is None else height

        def node(items, level):
            at = self.alloc(geom["leaf"] if level == 0 else geom["internal"])
            self.put(at + geom["koff"], bytes(geom["ksz"] * 11))
            if level == 0:
                chosen = items
                kids = []
            else:
                smallest = max(2, -(-(len(items) + 1) // (capacity(level - 1) + 1)))
                largest = min(12, (len(items) + 1) // (minimum(level - 1) + 1))
                fan = smallest + self.stream.next(largest - smallest + 1)
                room = len(items) - (fan - 1)
                sizes = [room // fan + (1 if index < room % fan else 0) for index in range(fan)]
                chosen, kids, cursor = [], [], 0
                for index, size in enumerate(sizes):
                    kids.append(node(items[cursor:cursor + size], level - 1))
                    cursor += size
                    if index < fan - 1:
                        chosen.append(items[cursor])
                        cursor += 1
            for index, (key, value) in enumerate(chosen):
                self.put(at + geom["koff"] + geom["ksz"] * index, key)
                self.put(at + geom["voff"] + geom["vsz"] * index, value)
            self.write(at + geom["length"], len(chosen), 2)
            for index, kid in enumerate(kids):
                self.write(at + geom["edges"] + 8 * index, kid)
                self.write(kid + geom["parent"], at)
                self.write(kid + geom["pidx"], index, 2)
            return at
        return node(entries, height), height

    def build_ring(self, elements, size, head, spare):
        """Ring buffer of equal sized elements starting at physical slot `head`; returns (cap, buf, head, len)."""
        if type(elements) not in (list, tuple):
            raise ValueError("elements must be an exact list or tuple")
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_int(head, "head", 1 << 512, -(1 << 512))
        _exact_int(spare, "spare", 1 << 512, -(1 << 512))
        count = len(elements)
        cap = count + spare
        buf = self.alloc(max(1, cap) * size)
        for index, element in enumerate(elements):
            self.put(buf + ((head + index) % cap) * size, element)
        return cap, buf, (head % cap if cap else 0), count

    def vec_value(self, snap):
        _exact_dict(snap, "snap")
        addrs = snap["addrs"]
        elements = [bytes([0x11 + n % 7]) * VEC_ADDRESS_AT + a + bytes([0x22]) * (VEC_ELEMENT - VEC_ADDRESS_AT - 20) for n, a in enumerate(addrs)]
        cap, buf, head, length = self.build_ring(elements, VEC_ELEMENT, snap["head"], snap["spare"])
        if cap == 0:
            cap = snap["spare"] or 0
        return struct.pack("<QQQQQQ", cap, buf, head, length, FILL * 0x0101010101010101, FILL * 0x0101010101010101)

    def tree_value(self, snap):
        _exact_dict(snap, "snap")
        addrs = snap["addrs"]
        entries = []
        for n, a in enumerate(addrs):
            key = (n + 1).to_bytes(4, "big") + bytes([0x44]) * 28
            value = bytes([0x55 + n % 3]) * TREE_ADDRESS_AT + a + bytes([0x66]) * (0x48 - TREE_ADDRESS_AT - 20)
            entries.append((key, value))
        root, height = self.build_tree(entries, INNER)
        return struct.pack("<QQQQQQ", NICHE, root, height, len(addrs), FILL * 0x0101010101010101, FILL * 0x0101010101010101)

    def snapshot_value(self, snap):
        _exact_dict(snap, "snap")
        return self.vec_value(snap) if snap["kind"] == "vec" else self.tree_value(snap)

    def prepare(self, world):
        _exact_dict(world, "world")
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.log, self.top, self.stream = [], ARENA_AT, Stream(world["shape"])
        self.put(S_AT, bytes([FILL]) * 0x100)
        snaps = world["snaps"]
        values = [(struct.pack("<Q", snap["epoch"]), self.snapshot_value(snap)) for snap in snaps]
        if world["outer"] == "tree":
            root, height = self.build_tree([(k, v) for k, v in values], OUTER)
            self.write(S_AT, NICHE)
            self.write(S_AT + 8, root)
            self.write(S_AT + 0x10, height)
            self.write(S_AT + 0x18, len(snaps))
        else:
            elements = [k + v for k, v in values]
            cap, buf, head, length = self.build_ring(elements, RING_ELEMENT, world["head"], world["spare"])
            for offset, value in zip((0, 8, 0x10, 0x18), (cap, buf, head, length)):
                self.write(S_AT + offset, value)
        self.write(S_AT + 0x58, world["epoch"])
        self.put(SIGNER_AT, world["signer"])
        self.put(EPOCH_AT, struct.pack("<Q", world["epoch"]))
        return self.data(S_AT, 0x100)

    def run(self, world):
        _exact_dict(world, "world")
        before = self.prepare(world)
        got = self.machine.run(VALIDATOR, {RDI: S_AT, RSI: SIGNER_AT}) & 0xFF
        if self.data(S_AT, 0x100) != before:
            raise Halt("the lookup wrote into its argument")
        return got, tuple(self.log)

    def run_search(self, world):
        """The ring binary search called directly; returns (rax, rdx)."""
        _exact_dict(world, "world")
        self.prepare(dict(world, outer="ring"))
        got = self.machine.run(DEQUE_SEARCH, {RDI: S_AT, RSI: EPOCH_AT})
        return ("search", got, self.machine.regs[RDX])

    def run_status(self, word, mode):
        """The status drop called directly on a record of this word; returns whether the arm of the jump tables was entered."""
        _exact_int(word, "word", 1 << 512, -(1 << 512))
        _exact_str(mode, "mode")
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.log = []
        self.put(OWNED_AT, struct.pack("<Q", OWNED_AT + 0x800) * 0x100)
        owned = struct.pack("<Q", OWNED_AT + 0x800)
        if mode == "zero":
            payload = bytes(0x30)
        elif mode == "owned":
            payload = owned * 6
        else:
            tag = int(mode[1:])
            payload = struct.pack("<QQ", tag, tag * 3 + 1) + owned * 4
        self.put(STATUS_AT, struct.pack("<Q", word) + payload)
        machine.seen = set()
        machine.step_limit = 30000
        try:
            machine.run(STATUS_DROP, {RDI: STATUS_AT})
            outcome = "returned"
        except Panicked:
            outcome = "panic"
        except Halt as error:
            outcome = "halt"
            if str(error).startswith("fixture") or "unmodelled" in str(error):
                raise
        self.info = (outcome, tuple(self.log))
        return ("status", drop_arm(self.image, word) in machine.seen)

    def check_tree(self, root, height, geom, keys):
        """Walk a fixture B-tree through its own fields: lengths, parent and parent-index words must agree; returns the in-order keys."""
        _exact_int(root, "root", 1 << 512, -(1 << 512))
        _exact_int(height, "height", 1 << 512, -(1 << 512))
        _exact_dict(geom, "geom")
        if type(keys) not in (list, tuple):
            raise ValueError("keys must be an exact list or tuple")
        out = []

        def walk(node, level, parent, index):
            if parent is not None and (self.read(node + geom["parent"]) != parent or self.read(node + geom["pidx"], 2) != index):
                raise EvidenceError("parent link of node %#x" % node)
            length = self.read(node + geom["length"], 2)
            if length > 11 or (level and length == 0):
                raise EvidenceError("node length %d" % length)
            for slot in range(length + 1 if level else length):
                if level:
                    walk(self.read(node + geom["edges"] + 8 * slot), level - 1, node, slot)
                if slot < length:
                    out.append(self.data(node + geom["koff"] + geom["ksz"] * slot, geom["ksz"]))
        if root:
            walk(root, height, None, 0)
        if out != list(keys):
            raise EvidenceError("tree keys are not the sorted input")
        return out

    def run_iter(self, world):
        """The B-tree iterator called len+1 times; returns the key and value bytes it yields."""
        _exact_dict(world, "world")
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.top, self.log, self.stream = ARENA_AT, [], Stream(world["shape"])
        entries = world["entries"]
        root, height = self.build_tree(entries, INNER, world.get("height"))
        self.check_tree(root, height, INNER, [key for key, _ in entries])
        tag = 1 if root else 0
        state = struct.pack("<QQQQQQQQQ", tag, 0, root, height, tag, 0, root, height, len(entries))
        self.put(ITER_AT, state)
        out = []
        for _ in range(len(entries) + 1 + world.get("extra", 0)):
            got = machine.run(ITER_NEXT, {RDI: ITER_AT})
            if got == 0:
                out.append(None)
                continue
            out.append((self.data(got, 32), self.data(machine.regs[RDX], 0x48)))
        return ("iter", tuple(out), self.read(ITER_AT + 0x40))



# ---------------------------------------------------------------------------------------------
# Node #115 snapshot member queries: by address (0x36ca5b0), by key (0x36ca940), key search (0x4559a60).
# ---------------------------------------------------------------------------------------------

BY_ADDRESS = 0x36CA5B0
BY_KEY = 0x36CA940
KEY_SEARCH = 0x4559A60
MEMCMP_SLOT = 0x64DFB50
OUT_AT = HEAP_BASE + 0x3600
KEY_AT = HEAP_BASE + 0x3280
STATUS_HIT = 0x1A2
STATUS_KEY_MISS = 0x98
OUT_SIZE = 0x40


class Stream:
    """xorshift64: the same numbers on every Python version."""

    def __init__(self, seed):
        _exact_int(seed, "seed", 1 << 512, -(1 << 512))
        self.state = (seed * 0x9E3779B97F4A7C15 + 0x1234567) & MASK[8] or 1

    def next(self, bound):
        _exact_int(bound, "bound", 1 << 512, -(1 << 512))
        x = self.state
        x ^= x << 13 & MASK[8]
        x ^= x >> 7
        x ^= x << 17 & MASK[8]
        self.state = x
        return x % bound


def entry_key(serial, rank):
    """32 byte key; the rank sits in bytes 12..15 so byte order is rank order."""
    _exact_int(serial, "serial", 1 << 512, -(1 << 512))
    _exact_int(rank, "rank", 1 << 512, -(1 << 512))
    return bytes([0x20 + serial % 5]) * 12 + rank.to_bytes(4, "big") + bytes([0x31 + serial % 7]) * 16


def memcmp_stub(machine):
    _exact_obj(machine, "machine")
    left = machine.memory.bytes_at(machine.regs[RDI], machine.regs[RDX])
    right = machine.memory.bytes_at(machine.regs[RSI], machine.regs[RDX])
    result = 0
    for a, b in zip(left, right):
        if a != b:
            result = a - b
            break
    machine.regs[RAX] = result & MASK[8]


class Members(Lookup):
    """Lookup fixture with keyed snapshot values and a memcmp stub in its GOT slot."""

    def __init__(self, image, patches=None, cache=None):
        _exact_obj(image, "image")
        if patches is not None:
            _exact_dict(patches, "patches")
        if cache is not None:
            _exact_dict(cache, "cache")
        super().__init__(image, patches, cache)
        fake = MARK_BASE + MEMCMP_SLOT
        self.machine.memory.statics[MEMCMP_SLOT] = fake
        self.machine.slots[fake] = memcmp_stub

    def vec_value(self, snap):
        _exact_dict(snap, "snap")
        elements = [key + bytes([0x11 + n % 7]) * (VEC_ADDRESS_AT - 32) + a + bytes([0x22]) * (VEC_ELEMENT - VEC_ADDRESS_AT - 20)
                    for n, (key, a) in enumerate(snap["entries"])]
        cap, buf, head, length = self.build_ring(elements, VEC_ELEMENT, snap["head"], snap["spare"])
        if cap == 0:
            cap = snap["spare"] or 0
        return struct.pack("<QQQQQQ", cap, buf, head, length, FILL * 0x0101010101010101, FILL * 0x0101010101010101)

    def tree_value(self, snap):
        _exact_dict(snap, "snap")
        entries = [(key, bytes([0x55 + n % 3]) * TREE_ADDRESS_AT + a + bytes([0x66]) * (0x48 - TREE_ADDRESS_AT - 20))
                   for n, (key, a) in enumerate(snap["entries"])]
        root, height = self.build_tree(entries, INNER)
        return struct.pack("<QQQQQQ", NICHE, root, height, len(entries), FILL * 0x0101010101010101, FILL * 0x0101010101010101)

    def start(self, world):
        _exact_dict(world, "world")
        before = self.prepare(world)
        self.put(KEY_AT, world["key"])
        self.put(OUT_AT, bytes([FILL]) * OUT_SIZE)
        return before

    def finish(self, before, got, args):
        _exact_image_data(before, "before")
        if type(got) is bool or type(got) is float or (isinstance(got, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(got) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("got must be exact")
        if type(args) not in (list, tuple):
            raise ValueError("args must be an exact list or tuple")
        if self.data(S_AT, 0x100) != before:
            raise Halt("the query wrote into its store")
        if self.machine.regs[RAX] != OUT_AT:
            raise Halt("the query did not return its output pointer")
        return got

    def read_out(self):
        word = self.read(OUT_AT, 2)
        out = bytearray(bytes([FILL]) * OUT_SIZE)
        out[0:2] = struct.pack("<H", word)
        if word == STATUS_NO_SNAPSHOT:
            payload = self.read(OUT_AT + 8)
            out[8:16] = bytes(8)
        elif word == STATUS_HIT:
            width = 32 if self.width == 32 else 20
            payload = self.data(OUT_AT + 2, width)
            out[2:2 + width] = payload
        else:
            payload = None
        if self.data(OUT_AT, OUT_SIZE) != bytes(out):
            raise Halt("the query wrote outside the fields of its status")
        return word, payload

    def run_by_address(self, world):
        _exact_dict(world, "world")
        before = self.start(world)
        self.width = 32
        self.machine.run(BY_ADDRESS, {RDI: OUT_AT, RSI: S_AT, RDX: SIGNER_AT, RCX: world["epoch"]})
        return self.finish(before, ("query",) + self.read_out() + (tuple(self.log),), None)

    def run_by_key(self, world):
        _exact_dict(world, "world")
        before = self.start(world)
        self.width = 20
        self.machine.run(BY_KEY, {RDI: OUT_AT, RSI: S_AT, RDX: KEY_AT, RCX: world["epoch"]})
        return self.finish(before, ("query",) + self.read_out() + (tuple(self.log),), None)

    def run_key_search(self, world):
        """The key search called directly on one ring of 0x68 byte elements; returns (al, rdx)."""
        _exact_dict(world, "world")
        machine = self.machine
        machine.memory.reset(HEAP_USED)
        self.log, self.top, self.stream = [], ARENA_AT, Stream(world["shape"])
        elements = [key + bytes([0x11]) * 32 + bytes([0x22]) * 0x28 for key in world["keys"]]
        cap, buf, head, length = self.build_ring(elements, VEC_ELEMENT, world["head"], world["spare"])
        if cap == 0:
            cap = world["spare"]
        for offset, value in zip((0, 8, 0x10, 0x18), (cap, buf, head, length)):
            self.write(S_AT + offset, value)
        self.put(KEY_AT, world["key"])
        got = machine.run(KEY_SEARCH, {RDI: S_AT, RSI: KEY_AT})
        return ("key_search", got & 0xFF, machine.regs[RDX])


# ---------------------------------------------------------------------------------------------
# The separately written rule list.
# ---------------------------------------------------------------------------------------------

def snapshot_of(world):
    _exact_dict(world, "world")
    return next((s for s in world["snaps"] if s["epoch"] == world["epoch"]), None)


def spec_by_address(world):
    """No snapshot of this epoch: 0x9b with a zero word. Else the key of the LAST entry (in key order) whose address equals the signer."""
    _exact_dict(world, "world")
    snap = snapshot_of(world)
    if snap is None:
        return ("query", STATUS_NO_SNAPSHOT, 0, ())
    hits = [key for key, addr in snap["entries"] if addr == world["signer"]]
    if not hits:
        return ("query", STATUS_NOT_MEMBER, None, ())
    return ("query", STATUS_HIT, hits[-1], ())


def spec_by_key(world):
    """No snapshot of this epoch: 0x9b. Else the address stored under the exact key, with one drop of a 0x98 record; a missing key is 0x98 alone."""
    _exact_dict(world, "world")
    snap = snapshot_of(world)
    if snap is None:
        return ("query", STATUS_NO_SNAPSHOT, 0, ())
    for key, addr in snap["entries"]:
        if key == world["key"]:
            return ("query", STATUS_HIT, addr, (("drop", STATUS_KEY_MISS),))
    return ("query", STATUS_KEY_MISS, None, ())


def spec_key_search(world):
    _exact_dict(world, "world")
    keys = list(world["keys"])
    if world["key"] in keys:
        return ("key_search", 0, keys.index(world["key"]))
    return ("key_search", 1, sum(1 for k in keys if k < world["key"]))


# ---------------------------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------------------------

def make_member_snaps(stream, count, kinds, serial, sizes):
    _exact_obj(stream, "stream")
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    if type(kinds) not in (list, tuple):
        raise ValueError("kinds must be an exact list or tuple")
    _exact_int(serial, "serial", 1 << 512, -(1 << 512))
    if type(sizes) not in (list, tuple):
        raise ValueError("sizes must be an exact list or tuple")
    snaps, epoch = [], (1 << 40 if serial % 3 == 0 else 100) + stream.next(50)
    for index in range(count):
        epoch += 1 + stream.next(9)
        kind = kinds[stream.next(len(kinds))]
        size = sizes[stream.next(len(sizes))]
        base = serial * 1000 + index * 300
        addrs = [address(base + n) for n in range(size)]
        if size >= 3 and stream.next(4) == 0:
            addrs[2] = addrs[0]
        entries = tuple((entry_key(serial, 2 * (n + 1)), addrs[n]) for n in range(size))
        snaps.append(dict(epoch=epoch, kind=kind, head=stream.next(7), spare=stream.next(4), entries=entries))
    return snaps


def member_world(shape, outer, snap_count, kinds, sizes, target, probe):
    _exact_int(shape, "shape", 1 << 512, -(1 << 512))
    _exact_str(outer, "outer")
    _exact_int(snap_count, "snap_count", 1 << 512, -(1 << 512))
    if type(kinds) not in (list, tuple):
        raise ValueError("kinds must be an exact list or tuple")
    if type(sizes) not in (list, tuple):
        raise ValueError("sizes must be an exact list or tuple")
    _exact_str(target, "target")
    _exact_str(probe, "probe")
    stream = Stream(shape)
    snaps = make_member_snaps(stream, snap_count, kinds, shape, sizes)
    if snaps:
        epoch = snaps[{"first": 0, "middle": len(snaps) // 2, "last": len(snaps) - 1}.get(target, 0)]["epoch"]
    else:
        epoch = 150
    if target == "below":
        epoch = snaps[0]["epoch"] - 1 if snaps else 99
    elif target == "above":
        epoch = snaps[-1]["epoch"] + 1 if snaps else 9999
    elif target == "between" and len(snaps) > 1:
        epoch = snaps[0]["epoch"] + 1 if snaps[1]["epoch"] - snaps[0]["epoch"] > 1 else snaps[0]["epoch"]
    elif target == "alias":
        epoch = (snaps[0]["epoch"] + (1 << 32)) if snaps else (1 << 32)
    snap = next((s for s in snaps if s["epoch"] == epoch), None)
    members = list(snap["entries"]) if snap else []
    others = [e for s in snaps if s is not snap for e in s["entries"]]
    key = entry_key(shape, 4 * 1000 + 1)
    signer = address(60000 + shape)
    if probe in ("first", "middle", "last") and members:
        key, signer = members[{"first": 0, "middle": len(members) // 2, "last": -1}[probe]]
    elif probe == "dup" and members:
        key, signer = members[0]
    elif probe == "other" and others:
        key, signer = others[stream.next(len(others))]
    elif probe in ("gap_low", "gap_mid", "gap_high") and members:
        rank = {"gap_low": 1, "gap_mid": 2 * (len(members) // 2) + 1, "gap_high": 2 * len(members) + 1}[probe]
        key = entry_key(shape, rank)
        signer = members[stream.next(len(members))][1]
    elif probe.startswith("near") and members:
        pick = members[stream.next(len(members))]
        key = bytearray(pick[0])
        signer = bytearray(pick[1])
        key[{"near_first": 0, "near_mid": 14, "near_16": 16, "near_last": 31}[probe]] ^= 1
        signer[{"near_first": 0, "near_mid": 15, "near_16": 16, "near_last": 19}[probe]] ^= 1
        key, signer = bytes(key), bytes(signer)
    return dict(shape=shape, outer=outer, snaps=snaps, epoch=epoch, signer=signer, key=key, head=stream.next(5), spare=stream.next(4),
                target=target, probe=probe, kinds="".join(kind[0] for kind in kinds))


def swapped_world(world):
    """The same logical world in the other store forms: ring <-> tree outside, vec <-> tree inside."""
    _exact_dict(world, "world")
    snaps = [dict(snap, kind="tree" if snap["kind"] == "vec" else "vec") for snap in world["snaps"]]
    return dict(world, outer="tree" if world["outer"] == "ring" else "ring", snaps=snaps,
                kinds="".join("t" if kind == "v" else "v" for kind in world["kinds"]))


TARGETS = ("first", "middle", "last", "below", "between", "above", "alias")
PROBES = ("first", "middle", "last", "dup", "other", "absent", "gap_low", "gap_mid", "gap_high", "near_first", "near_mid", "near_16", "near_last")
SNAP_COUNTS = (0, 1, 2, 3, 6, 11, 12, 25)
SIZES_SMALL = (0, 1, 2, 3, 5, 10, 11, 12, 13, 20, 40, 143, 144)
SIZES_LARGE = (0, 1, 11, 12, 20)
KIND_SETS = (("vec",), ("tree",), ("vec", "tree"))


def key_search_world(serial, count, spare, head, pick):
    _exact_int(serial, "serial", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    _exact_int(spare, "spare", 1 << 512, -(1 << 512))
    _exact_int(head, "head", 1 << 512, -(1 << 512))
    _exact_int(pick, "pick", 1 << 512, -(1 << 512))
    keys = tuple(entry_key(serial, 2 * (n + 1)) for n in range(count))
    if pick < 2 * count + 1:
        key = entry_key(serial, pick)
    else:
        probe = bytearray(keys[pick % count])
        probe[(pick * 5) % 32] ^= 1 << (pick % 8)
        key = bytes(probe)
    return dict(shape=serial, keys=keys, key=key, head=head, spare=spare)


def all_cases():
    serial = 0
    for entry in (BY_ADDRESS, BY_KEY):
        for outer in ("ring", "tree"):
            for snap_count in SNAP_COUNTS:
                for kinds in KIND_SETS:
                    for target in TARGETS:
                        for probe in PROBES:
                            serial += 1
                            sizes = SIZES_SMALL if snap_count <= 6 else SIZES_LARGE
                            yield ("by_address" if entry == BY_ADDRESS else "by_key", entry,
                                   member_world(serial, outer, snap_count, kinds, sizes, target, probe))
    for serial in range(1, 1 + 3000):
        stream = Stream(serial + 30000)
        count = SNAP_COUNTS[stream.next(len(SNAP_COUNTS))]
        base = member_world(serial + 30000, ("ring", "tree")[stream.next(2)], count, ("vec", "tree"), SIZES_LARGE + (2, 3, 10),
                            TARGETS[stream.next(len(TARGETS))], PROBES[stream.next(len(PROBES))])
        entry = (BY_ADDRESS, BY_KEY)[stream.next(2)]
        label = "form_pair_address" if entry == BY_ADDRESS else "form_pair_key"
        yield (label, entry, base)
        yield (label, entry, swapped_world(base))
    exhaustive = 0
    for count in range(1, 8):
        for spare in range(0, 3):
            for head in range(0, count + spare):
                for pick in range(0, 2 * count + 1 + count):
                    exhaustive += 1
                    yield ("key_search_exhaustive", KEY_SEARCH, key_search_world(50000 + exhaustive, count, spare, head, pick))
    for serial in range(1, 1 + 1500):
        stream = Stream(serial + 9000)
        count = (8, 12, 13, 24, 40, 100)[stream.next(6)]
        spare = stream.next(4)
        head = stream.next(count + spare)
        yield ("key_search", KEY_SEARCH, key_search_world(70000 + serial, count, spare, head, stream.next(3 * count + 1)))
    for level in range(1, 4):
        for hit in range(2):
            serial += 1
            size = (12, 144, 300)[level - 1]
            base = member_world(80000 + level * 2 + hit, "tree", 2, ("tree",), (size,), "last", "last" if hit else "absent")
            yield ("tree_height", BY_KEY, base)
            yield ("tree_height", BY_ADDRESS, base)


# ---------------------------------------------------------------------------------------------
# Runner, byte edits and controls
# ---------------------------------------------------------------------------------------------

SCOPE = {
    BY_ADDRESS: ("snapshot_key_by_address", "real"), BY_KEY: ("snapshot_address_by_key", "real"),
    KEY_SEARCH: ("ring_key_search", "real"), DEQUE_SEARCH: ("ring_epoch_search", "real"),
    ITER_NEXT: ("btree_iter_next", "real"), STATUS_DROP: ("status_drop", "real"),
}
STATE = {}
MUTANT_CASES = 64
WORKERS = 4
SAMPLE_EVERY = 61


def run_case(lookup, entry, world):
    _exact_obj(lookup, "lookup")
    _exact_int(entry, "entry", 1 << 512, -(1 << 512))
    _exact_dict(world, "world")
    if entry == KEY_SEARCH:
        return lookup.run_key_search(world), spec_key_search(world)
    try:
        if entry == BY_ADDRESS:
            return lookup.run_by_address(world), spec_by_address(world)
        return lookup.run_by_key(world), spec_by_key(world)
    except Panicked:
        return ("panic",), (entry,)


def case_label(entry, got):
    _exact_int(entry, "entry", 1 << 512, -(1 << 512))
    if type(got) is bool or type(got) is float or (isinstance(got, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(got) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("got must be exact")
    if entry == KEY_SEARCH:
        return "found" if got[1] == 0 else "absent"
    if got[0] == "panic":
        return "panic"
    return "status %#x" % got[1]


def edits_for(image, rows):
    _exact_obj(image, "image")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    edits = []
    for row in rows:
        data = bytes(image.blob[image.offset(row.va):image.offset(row.va) + row.size])
        if row.op == "jcc":
            at = row.size - 5 if row.size >= 6 else 0
            edits.append((row.va, "condition", {row.va + at: data[at] ^ 1}))
        elif row.op in ("cmov", "set"):
            at = next(i for i in range(row.size) if data[i] == 0x0F) + 1
            edits.append((row.va, "condition", {row.va + at: data[at] ^ 1}))
        elif row.imm_at is not None and row.op not in ("call", "jmp"):
            edits.append((row.va, "immediate", {row.va + row.imm_at: data[row.imm_at] ^ 1}))
    return edits


def round_robin(by_kind):
    _exact_dict(by_kind, "by_kind")
    queues = [list(by_kind[kind]) for kind in sorted(by_kind, key=lambda kind: hashlib.sha256(str(kind).encode()).hexdigest())]
    picked = []
    while queues and len(picked) < MUTANT_CASES:
        for queue in list(queues):
            picked.append(queue.pop(0))
            if not queue:
                queues.remove(queue)
            if len(picked) == MUTANT_CASES:
                break
    return picked


CAUGHT = (Halt, EvidenceError, Panicked, KeyError, IndexError, ValueError, OverflowError, struct.error, TypeError)


def mutant_task(job):
    if type(job) not in (list, tuple):
        raise ValueError("job must be an exact list or tuple")
    va, kind, patch = job
    state = STATE
    picked = state["reach"].get(va, [])
    lookup = Members(state["image"], patch, state["cache"])
    lookup.machine.step_limit = 80000
    for index in picked:
        case_kind, entry, world = state["cases"][index]
        try:
            got, want = run_case(lookup, entry, world)
        except CAUGHT:
            return va, kind, "killed", "%s:%d" % (case_kind, index)
        if got != want:
            return va, kind, "killed", "%s:%d" % (case_kind, index)
    return va, kind, "survived", "equal on %d picked cases" % len(picked)


def flawed(world, entry, flaw):
    """The rule list with one deliberate mistake; it must disagree with the bytes somewhere."""
    _exact_dict(world, "world")
    _exact_int(entry, "entry", 1 << 512, -(1 << 512))
    _exact_str(flaw, "flaw")
    good = spec_by_address(world) if entry == BY_ADDRESS else spec_by_key(world)
    snaps = world["snaps"]
    epoch, signer, key = world["epoch"], world["signer"], world["key"]
    snap = snapshot_of(world)
    if flaw == "nearest_lower_epoch":
        lower = [s for s in snaps if s["epoch"] <= epoch]
        return spec_for(dict(world, epoch=lower[-1]["epoch"]), entry) if lower else good
    if flaw == "epoch_low_32_bits":
        near = next((s for s in snaps if s["epoch"] & MASK[4] == epoch & MASK[4]), None)
        return spec_for(dict(world, epoch=near["epoch"]), entry) if near else good
    if flaw == "swapped_missing_codes":
        swap = {STATUS_NO_SNAPSHOT: STATUS_NOT_MEMBER if entry == BY_ADDRESS else STATUS_KEY_MISS,
                (STATUS_NOT_MEMBER if entry == BY_ADDRESS else STATUS_KEY_MISS): STATUS_NO_SNAPSHOT}
        return ("query", swap.get(good[1], good[1])) + good[2:] if good[1] != STATUS_HIT else good
    if flaw == "first_snapshot_only" and snaps and snaps[0]["epoch"] != epoch:
        return ("query", STATUS_NO_SNAPSHOT, 0, ())
    if entry == BY_ADDRESS:
        if snap is None:
            return good
        hits = [k for k, a in snap["entries"] if a == signer]
        if flaw == "first_match" and hits:
            return ("query", STATUS_HIT, hits[0], ())
        if flaw == "address_prefix_16" and any(a[:16] == signer[:16] for _, a in snap["entries"]) and not hits:
            return ("query", STATUS_HIT, next(k for k, a in snap["entries"] if a[:16] == signer[:16]), ())
        if flaw == "address_suffix_16" and any(a[4:] == signer[4:] for _, a in snap["entries"]) and not hits:
            return ("query", STATUS_HIT, next(k for k, a in snap["entries"] if a[4:] == signer[4:]), ())
        if flaw == "any_snapshot":
            every = [k for s in snaps for k, a in s["entries"] if a == signer]
            return ("query", STATUS_HIT, every[-1], ()) if every and not hits else good
        if flaw == "skip_last_entry":
            hits = [k for k, a in snap["entries"][:-1] if a == signer]
            return ("query", STATUS_HIT, hits[-1], ()) if hits else ("query", STATUS_NOT_MEMBER, None, ())
        if flaw == "address_returned" and hits:
            return ("query", STATUS_HIT, signer, ())
        if flaw == "empty_snapshot_member" and not snap["entries"]:
            return ("query", STATUS_HIT, bytes(32), ())
        return good
    if snap is None:
        return good
    exact = [a for k, a in snap["entries"] if k == key]
    if flaw == "key_prefix_16":
        loose = [a for k, a in snap["entries"] if k[:16] == key[:16]]
        return ("query", STATUS_HIT, loose[0], (("drop", STATUS_KEY_MISS),)) if loose and not exact else good
    if flaw == "key_suffix_16":
        loose = [a for k, a in snap["entries"] if k[16:] == key[16:]]
        return ("query", STATUS_HIT, loose[0], (("drop", STATUS_KEY_MISS),)) if loose and not exact else good
    if flaw == "nearest_lower_key":
        lower = [a for k, a in snap["entries"] if k <= key]
        return ("query", STATUS_HIT, lower[-1], (("drop", STATUS_KEY_MISS),)) if lower and not exact else good
    if flaw == "no_drop_on_hit" and exact:
        return ("query", STATUS_HIT, exact[0], ())
    if flaw == "drop_on_miss" and not exact:
        return ("query", STATUS_KEY_MISS, None, (("drop", STATUS_KEY_MISS),))
    if flaw == "key_returned" and exact:
        return ("query", STATUS_HIT, key, (("drop", STATUS_KEY_MISS),))
    if flaw == "any_snapshot":
        every = [a for s in snaps for k, a in s["entries"] if k == key]
        return ("query", STATUS_HIT, every[0], (("drop", STATUS_KEY_MISS),)) if every and not exact else good
    return good


def spec_for(world, entry):
    _exact_dict(world, "world")
    _exact_int(entry, "entry", 1 << 512, -(1 << 512))
    return spec_by_address(world) if entry == BY_ADDRESS else spec_by_key(world)


FLAWS = (
    ("nearest_lower_epoch", (BY_ADDRESS, BY_KEY)), ("epoch_low_32_bits", (BY_ADDRESS, BY_KEY)), ("swapped_missing_codes", (BY_ADDRESS, BY_KEY)),
    ("first_snapshot_only", (BY_ADDRESS, BY_KEY)), ("any_snapshot", (BY_ADDRESS, BY_KEY)),
    ("first_match", (BY_ADDRESS,)), ("address_prefix_16", (BY_ADDRESS,)), ("address_suffix_16", (BY_ADDRESS,)),
    ("skip_last_entry", (BY_ADDRESS,)), ("address_returned", (BY_ADDRESS,)), ("empty_snapshot_member", (BY_ADDRESS,)),
    ("key_prefix_16", (BY_KEY,)), ("key_suffix_16", (BY_KEY,)), ("nearest_lower_key", (BY_KEY,)),
    ("no_drop_on_hit", (BY_KEY,)), ("drop_on_miss", (BY_KEY,)), ("key_returned", (BY_KEY,)),
)


def flawed_search(world, flaw):
    _exact_dict(world, "world")
    _exact_str(flaw, "flaw")
    keys, key = list(world["keys"]), world["key"]
    if flaw == "insertion_after_equal":
        return ("key_search", 1, sum(1 for k in keys if k <= key)) if key in keys else spec_key_search(world)
    if flaw == "prefix_16_equal":
        near = [i for i, k in enumerate(keys) if k[:16] == key[:16]]
        return ("key_search", 0, near[0]) if near and key not in keys else spec_key_search(world)
    return spec_key_search(world)


SEARCH_FLAWS = ("insertion_after_equal", "prefix_16_equal")


def damaged_geometry():
    rows = []
    for name in ("inner", "outer"):
        for field in ("length", "edges", "voff", "koff", "parent", "pidx"):
            if name == "outer" and field == "pidx":
                continue
            rows.append((name, field))
    rows += [("element", "address"), ("element", "key")]
    return rows


def geometry_task(job):
    if type(job) not in (list, tuple):
        raise ValueError("job must be an exact list or tuple")
    name, key = job
    state = STATE
    saved = dict(INNER if name == "inner" else OUTER)
    global VEC_ADDRESS_AT, VEC_ELEMENT
    saved_vec = (VEC_ADDRESS_AT, VEC_ELEMENT)
    try:
        if name == "element":
            if key == "address":
                VEC_ADDRESS_AT += 8
            else:
                VEC_ELEMENT += 8
        else:
            geom = INNER if name == "inner" else OUTER
            geom[key] = geom[key] + 8
        lookup = Members(state["image"])
        lookup.machine.step_limit = 80000
        for index in state["geometry_cases"]:
            case_kind, entry, world = state["cases"][index]
            try:
                got, want = run_case(lookup, entry, world)
            except CAUGHT:
                return name, key, True
            if got != want:
                return name, key, True
        return name, key, False
    finally:
        (INNER if name == "inner" else OUTER).update(saved)
        VEC_ADDRESS_AT, VEC_ELEMENT = saved_vec


def range_controls(image):
    """Inputs outside the claimed domain; each must be refused or contradicted."""
    _exact_obj(image, "image")
    rows = []

    def attempt(name, action):
        try:
            action()
        except (EvidenceError, Halt, Panicked, IndexError, KeyError, ValueError, struct.error):
            rows.append((name, True))
        else:
            rows.append((name, False))
    attempt("digest of the wrong file", lambda: load_image(BINARY, "0" * 64))
    attempt("by-address entry inside a function, not an FDE start", lambda: image.exact_fde(BY_ADDRESS + 1))
    attempt("by-key entry inside a function, not an FDE start", lambda: image.exact_fde(BY_KEY + 1))
    attempt("address outside every FDE", lambda: image.fde(0x100))
    attempt("address outside every file-backed section", lambda: image.offset(0x10))
    lookup = Members(image)

    def fixture_overflow():
        global ARENA_END_AT
        world = member_world(3, "ring", 3, ("tree",), (143,), "first", "absent")
        old = ARENA_END_AT
        ARENA_END_AT = ARENA_AT + 0x100
        try:
            lookup.run_by_key(world)
        finally:
            ARENA_END_AT = old
    attempt("fixture arena too small", fixture_overflow)

    def stuck_step_limit():
        small = Members(image)
        small.machine.step_limit = 20
        small.run_by_address(member_world(5, "ring", 6, ("vec",), (3,), "last", "first"))
    attempt("step limit of 20 instructions", stuck_step_limit)

    def other_signer():
        world = member_world(9, "ring", 6, ("vec",), (3,), "last", "first")
        got, want = run_case(lookup, BY_ADDRESS, world)
        if got != spec_by_address(dict(world, signer=address(1))):
            raise EvidenceError("different signer gives a different result")
    attempt("rule list asked about a different signer", other_signer)

    def other_key():
        world = member_world(9, "tree", 6, ("tree",), (5,), "last", "first")
        got, want = run_case(lookup, BY_KEY, world)
        if got != spec_by_key(dict(world, key=entry_key(9, 4001))):
            raise EvidenceError("different key gives a different result")
    attempt("rule list asked about a different key", other_key)

    def unsorted_ring():
        # a ring whose keys are not in order is outside the claimed domain: the search must contradict the rank rule
        world = key_search_world(1, 6, 0, 0, 5)
        world["keys"] = tuple(reversed(world["keys"]))
        got = lookup.run_key_search(world)
        if got != spec_key_search(world):
            raise EvidenceError("unsorted ring contradicts the rank rule")
    attempt("ring keys in descending order", unsorted_ring)
    return rows


def function_rows(image, reached):
    _exact_obj(image, "image")
    if type(reached) not in (list, tuple, set, frozenset):
        raise ValueError("reached must be an exact container")
    table = {}
    for target in sorted(SCOPE):
        low, high = image.exact_fde(target)
        rows = [row for row in decode_range(image, low, high) if row.va in reached]
        for row in rows:
            row.data = bytes(image.blob[image.offset(row.va):image.offset(row.va) + row.size])
        table[target] = rows
    return table


def analyse(image, workers=WORKERS):
    _exact_obj(image, "image")
    _exact_int(workers, "workers", 1 << 512, -(1 << 512))
    cases = list(all_cases())
    STATE.update(image=image, cases=cases)
    result = dict(case_count=len(cases))
    scenarios, reached, groups = [], set(), collections.Counter()
    lookup = Members(image)
    seen_count, kept = collections.Counter(), collections.defaultdict(lambda: collections.defaultdict(list))
    geometry_cases = []
    for index, (kind, entry, world) in enumerate(cases):
        lookup.machine.seen = set()
        got, want = run_case(lookup, entry, world)
        if got != want:
            raise EvidenceError("case %d (%s): %r against %r" % (index, kind, got, want))
        label = case_label(entry, got)
        groups[(kind, label)] += 1
        if entry == KEY_SEARCH:
            shape = (kind, label, len(world["keys"]) > 7)
        else:
            shape = (kind, label, world["outer"], world["kinds"], world["target"])
        for va in lookup.machine.seen:
            seen_count[(va, shape)] += 1
            if seen_count[(va, shape)] <= 3:
                kept[va][shape].append(index)
        reached |= lookup.machine.seen
        if entry != KEY_SEARCH and index % 13 == 0 and len(geometry_cases) < 400:
            geometry_cases.append(index)
        if entry == KEY_SEARCH and index % 97 == 0 and len(geometry_cases) < 450:
            geometry_cases.append(index)
        if index % SAMPLE_EVERY == 0:
            if entry == KEY_SEARCH:
                scenarios.append((index, kind, "ring", len(world["keys"]), "-", label, 0, lookup.machine.steps))
            else:
                scenarios.append((index, kind, world["outer"], len(world["snaps"]), "%#x" % world["epoch"], label, len(got[3]), lookup.machine.steps))
    result["scenarios"], result["groups"] = scenarios, groups
    STATE["reach"] = {va: round_robin(by_kind) for va, by_kind in kept.items()}
    STATE["cache"] = lookup.machine.cache
    STATE["geometry_cases"] = geometry_cases
    result["reached"] = reached
    result["table_rows"] = function_rows(image, reached)
    edit_jobs = []
    for target, rows in sorted(result["table_rows"].items()):
        edit_jobs += edits_for(image, rows)
    geometry_jobs = damaged_geometry()
    with multiprocessing.get_context("fork").Pool(workers) as pool:
        mutants = pool.map(mutant_task, edit_jobs, 4)
        geometry = pool.map(geometry_task, geometry_jobs)
    flaw_rows = []
    for flaw, entries in FLAWS:
        for entry in entries:
            detected, where = False, ""
            for index, (kind, ent, world) in enumerate(cases):
                if ent != entry:
                    continue
                if flawed(world, entry, flaw) != spec_for(world, entry):
                    detected, where = True, "%s:%d" % (kind, index)
                    break
            flaw_rows.append(("%s/%s" % (SCOPE[entry][0], flaw), detected, where))
    for flaw in SEARCH_FLAWS:
        detected, where = False, ""
        for index, (kind, ent, world) in enumerate(cases):
            if ent == KEY_SEARCH and flawed_search(world, flaw) != spec_key_search(world):
                detected, where = True, "%s:%d" % (kind, index)
                break
        flaw_rows.append(("ring_key_search/%s" % flaw, detected, where))
    result["mutants"], result["geometry"], result["flaws"] = mutants, geometry, flaw_rows
    result["ranges"] = range_controls(image)
    result["edit_count"] = len(edit_jobs)
    return result


def render(result, image):
    _exact_dict(result, "result")
    _exact_obj(image, "image")
    files = {}

    def tsv(name, header, rows):
        files[name] = "\n".join(["\t".join(header)] + ["\t".join(str(cell) for cell in row) for row in rows]) + "\n"

    sizes = {target: image.exact_fde(target)[1] - target for target in SCOPE}
    reached_rows = result["table_rows"]
    tsv("path.tsv", ("name", "address", "role", "body_bytes", "reached_rows", "reached_bytes"),
        [(SCOPE[target][0], "%#x" % target, SCOPE[target][1], sizes[target], len(reached_rows.get(target, ())), sum(row.size for row in reached_rows.get(target, ()))) for target in sorted(SCOPE)])
    tsv("function-rows.tsv", ("function", "address", "size", "bytes", "operation"),
        [(SCOPE[target][0], "%#x" % row.va, row.size, bytes(row.data).hex(), row.op) for target in sorted(reached_rows) for row in reached_rows[target]])
    constants = []
    for target in sorted(reached_rows):
        for row in reached_rows[target]:
            if row.op in ("call", "jmp", "jcc", "push", "pop", "ret"):
                continue
            for operand in (row.a, row.b):
                if operand is not None and operand[0] == "i":
                    constants.append((SCOPE[target][0], "%#x" % row.va, bytes(row.data).hex(), row.op, "%#x" % operand[1]))
    tsv("constants.tsv", ("function", "address", "bytes", "operation", "immediate"), constants)
    tsv("layouts.tsv", ("structure", "field", "offset", "meaning"), LAYOUT_ROWS)
    tsv("scenarios.tsv", ("case", "group", "outer", "count", "epoch", "result", "drops", "steps"), result["scenarios"])
    tsv("mutations.tsv", ("address", "kind", "outcome", "detail"), [("%#x" % va, kind, outcome, detail) for va, kind, outcome, detail in result["mutants"]])
    controls = []
    for name, field, detected in result["geometry"]:
        controls.append(("layout_field_moved", "%s %s +8" % (name, field), detected, ""))
    for flaw, detected, where in result["flaws"]:
        controls.append(("rule_list_flaw", flaw, detected, where))
    for va, kind, outcome, detail in result["mutants"]:
        if outcome == "killed":
            controls.append(("byte_edit", "%#x %s" % (va, kind), True, detail))
    for name, detected in result["ranges"]:
        controls.append(("out_of_range", name, detected, ""))
    tsv("controls.tsv", ("control", "what", "detected", "first_witness"), controls)
    survivors = [item for item in result["mutants"] if item[2] == "survived"]
    detected = sum(1 for item in controls if item[2])
    summary = {
        "binary": "artifacts/node/115/hl-node", "sha256": SHA256,
        "functions_real": len(SCOPE), "cases": result["case_count"],
        "case_groups": {"%s/%s" % key[:2]: count for key, count in sorted(result["groups"].items())},
        "instructions_reached": sum(len(rows) for rows in reached_rows.values()),
        "byte_edits_possible": result["edit_count"], "byte_edits_killed": sum(1 for item in result["mutants"] if item[2] == "killed"), "byte_edits_survived": len(survivors),
        "controls": len(controls), "controls_detected": detected,
    }
    files["evidence.json"] = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    files["measure.json"] = json.dumps({"cases": result["case_count"], "negative_controls": len(controls), "negative_detected": detected,
                                        "byte_edits_survived": len(survivors)}, indent=1, sort_keys=True) + "\n"
    return files


LAYOUT_ROWS = (
    ("store argument", "cap or niche", "+0x00", "0x8000000000000000 selects the B-tree form, any other value is the ring capacity"),
    ("store argument", "buf or root", "+0x08", "ring buffer pointer, or B-tree root"),
    ("store argument", "head or height", "+0x10", "ring head slot, or B-tree height"),
    ("store argument", "length", "+0x18", "number of snapshots"),
    ("ring element", "size", "0x38", "u64 epoch then a 0x30 byte snapshot value"),
    ("snapshot value", "cap or niche", "+0x00", "niche selects a key B-tree, else a ring of 0x68 byte elements"),
    ("snapshot value", "buf or root / head or height / length", "+0x08 / +0x10 / +0x18", ""),
    ("vec element", "key", "+0x00", "32 bytes, ascending, compared with memcmp (GOT slot 0x64dfb50)"),
    ("vec element", "address", "+0x40", "20 bytes"),
    ("tree node", "key / value", "+0x00 stride 0x20 / +0x168 stride 0x48", "address at value +0x20"),
    ("output record", "status word", "+0x00", "0x1a2 hit, 0x2b address not a member, 0x98 key absent, 0x9b no snapshot of the epoch"),
    ("output record", "payload", "+0x02", "32 byte key (by address) or 20 byte address (by key); 0x9b stores a zero qword at +0x08"),
)


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)
    image = load_image()
    files = render(analyse(image), image)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (args.out / name).write_text(text, encoding="ascii", newline="\n")
    print(json.dumps({"files": sorted(files)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

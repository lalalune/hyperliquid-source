"""Decimal-to-u64 amount scaler of node #115, recovered from bytes.

Function 0x421e9d0 multiplies a 96-bit decimal by 10^digits, optionally snaps
the product to an integer (two modes) and converts it to a u64 that must stay
below 0x7fffffffffffffff.  It calls five decimal helpers that this tool also
runs from the binary bytes: the checked multiply 0x5c457a0, the round-to-integer
body 0x5c442f0, the fractional-part body 0x5c448a0 (with its subtraction
0x5c46bb0, also called directly) and the comparison 0x5c456c0.  Every case runs
the real bytes of all six bodies in the shared evaluator, compares the result and
the touch of the lazy global with an independent Python specification, and
compares what each helper received and returned with its own Python model.
"""
import argparse
import copy
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import fde_extents as fe  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SCALER, MUL, ROUND, FRACT, SUB, CMP = 0x421e9d0, 0x5c457a0, 0x5c442f0, 0x5c448a0, 0x5c46bb0, 0x5c456c0
FUNCTIONS = (SCALER, MUL, ROUND, FRACT, SUB, CMP)
TOUCH_SITE = 0x421eb74
OK_TAG, ERR_TAG = 0x1a2, 0xac
LIMIT = 0x7ffffffffffffffe
M96 = 1 << 96
IN = cpu.INPUT
OUT = IN + 0x1000
SP = cpu.STACK + 0x10000
MARK = cpu.RETURN_MARK
U64 = cpu.U64
# call site -> helper kind; sites inside the fractional-part body use the subtraction
SITES = {0x421ea8d: "mul", 0x421eae7: "round", 0x421eafd: "sub", 0x421eb47: "cmp", 0x421eb88: "round",
         0x421eba4: "fract", 0x5c4497b: "sub"}
KINDS = ("mul", "round", "sub", "cmp", "fract")


class Machine(cpu.Machine):
    """Shared evaluator plus pand, pshufd, movd and the helper taps."""

    def two_byte(self, insn, key, bits, rexr, here):
        if type(insn) is bool or type(insn) is float or (isinstance(insn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(insn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("insn must be exact")
        if type(key) is bool or type(key) is float or (isinstance(key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("key must be exact")
        if type(bits) is bool or type(bits) is float or (isinstance(bits, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(bits) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("bits must be exact")
        if type(rexr) is bool or type(rexr) is float or (isinstance(rexr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rexr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("rexr must be exact")
        if type(here) is bool or type(here) is float or (isinstance(here, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(here) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("here must be exact")
        if len(key) == 2 and key[1] in (0xdb, 0x70, 0x7e) and insn.wide16 and not (key[1] == 0x7e and bits == 64):
            reg = ((self.image.data[insn.modrm] >> 3) & 7) | rexr
            operand = self.operand(insn)
            if key[1] == 0x7e:
                self.write(operand, 32, struct.unpack("<I", self.xmm[reg][:4])[0])
                return
            if operand[0] == "r":
                src = self.xmm[operand[1]]
            else:
                at = self.address(operand)
                src = struct.pack("<QQ", self.load(at, 8), self.load(at + 8, 8))
            if key[1] == 0xdb:
                self.xmm[reg] = bytes(a & b for a, b in zip(self.xmm[reg], src))
            else:
                imm = self.image.data[insn.off + insn.size - 1]
                words = struct.unpack("<4I", src)
                self.xmm[reg] = struct.pack("<4I", *[words[(imm >> (2 * i)) & 3] for i in range(4)])
            return
        super().two_byte(insn, key, bits, rexr, here)

    def call(self, target, where):
        if type(target) is bool or type(target) is float or (isinstance(target, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(target) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("target must be exact")
        if type(where) is bool or type(where) is float or (isinstance(where, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(where) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("where must be exact")
        kind = SITES.get(where)
        if kind is not None:
            g = lambda r: self.get(r, 64)  # noqa: E731
            at = {"mul": (g(cpu.RSI), g(cpu.RDX)), "sub": (g(cpu.RSI), g(cpu.RDX)), "round": (g(cpu.RSI),),
                  "cmp": (g(cpu.RDI), g(cpu.RSI)), "fract": (g(cpu.RSI),)}[kind]
            self.pending[where + self.image.fetch(where).size] = (kind, g(cpu.RDI), [rd(self, a, 16) for a in at])
        if where == TOUCH_SITE:  # the lazy-global getter: only its occurrence matters
            self.touches += 1
            for reg in cpu.CALLER_SAVED:
                self.put(reg, 64, None)
            self.xmm = [None] * 16
            self.flags = [None, None, None, None]
            return
        return super().call(target, where)

    def step(self):
        due = self.pending.pop(self.pc, None)
        if due is not None:
            self.tap(due)
        return super().step()

    def tap(self, due):
        if type(due) is bool or type(due) is float or (isinstance(due, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(due) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("due must be exact")
        kind, out, ins = due
        stat = self.stats[kind]
        stat[0] += 1
        if kind == "cmp":
            got = self.get(cpu.RAX, 8)
            want = model_cmp(*ins) & 0xff
        elif kind in ("round", "fract"):
            got = canon(rd(self, out, 16))
            want = canon(model_round(ins[0]) if kind == "round" else model_fract(ins[0]))
        else:
            tag = struct.unpack("<I", rd(self, out, 4))[0]
            res = model_mul(*ins) if kind == "mul" else model_sub(*ins)
            got = (tag, canon(rd(self, out + 4, 16)) if tag == 0 else None)
            want = (0, canon(res)) if res is not None else (tag, None)
            if res is None and tag == 0:
                want = (-1, None)
        if got != want:
            stat[1] += 1
            if self.first_bad.get(kind) is None:
                self.first_bad[kind] = (ins, got, want)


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
    _exact_int(CMP, "cmp", 1 << 512, -(1 << 512))
    _exact_tuple(DIRECTED, "directed")
    _exact_pinned(DIRECTED, "directed")
    _exact_int(ERR_TAG, "err tag", 1 << 512, -(1 << 512))
    _exact_int(FRACT, "fract", 1 << 512, -(1 << 512))
    _exact_tuple(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_int(IN, "in", 1 << 512, -(1 << 512))
    _exact_tuple(KINDS, "kinds")
    _exact_pinned(KINDS, "kinds")
    _exact_int(LIMIT, "limit", 1 << 512, -(1 << 512))
    _exact_int(M96, "m96", 1 << 512, -(1 << 512))
    _exact_int(MARK, "mark", 1 << 512, -(1 << 512))
    _exact_int(MUL, "mul", 1 << 512, -(1 << 512))
    _exact_tuple(MUTANTS, "mutants")
    _exact_pinned(MUTANTS, "mutants")
    _exact_int(OK_TAG, "ok tag", 1 << 512, -(1 << 512))
    _exact_int(OUT, "out", 1 << 512, -(1 << 512))
    _exact_tuple(PATCHES, "patches")
    _exact_pinned(PATCHES, "patches")
    _exact_tuple(PLAN, "plan")
    _exact_pinned(PLAN, "plan")
    _exact_path(ROOT, "root")
    _exact_int(ROUND, "round", 1 << 512, -(1 << 512))
    _exact_int(SCALER, "scaler", 1 << 512, -(1 << 512))
    _exact_str(SHA, "sha")
    _exact_dict(SITES, "sites")
    _exact_pinned(SITES, "sites")
    _exact_int(SP, "sp", 1 << 512, -(1 << 512))
    _exact_int(SUB, "sub", 1 << 512, -(1 << 512))
    _exact_list(SURVIVORS, "survivors")
    _exact_path(TARGET, "target")
    _exact_int(TOUCH_SITE, "touch site", 1 << 512, -(1 << 512))
    _exact_int(U64, "u64", 1 << 512, -(1 << 512))

def wr(m, at, data):
    _exact_obj(m, "m")
    _exact_int(at, "at", 1 << 512, -(1 << 512))
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("data must be an exact byte buffer")
    for i, b in enumerate(data):
        m.mem[at + i] = b


def rd(m, at, n):
    _exact_obj(m, "m")
    _exact_int(at, "at", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    return bytes(m.mem[at + i] for i in range(n))


def finish(m, limit=400_000):
    _exact_obj(m, "m")
    _exact_int(limit, "limit", 1 << 512, -(1 << 512))
    try:
        for _ in range(limit):
            m.step()
    except cpu.Done as done:
        return done
    raise cpu.ToolError("step bound")


def load_image(data):
    _exact_image_data(data, "data")
    if hashlib.sha256(data).hexdigest() != SHA:
        raise cpu.ToolError("input binary digest differs from node #115")
    return cpu.Image(data)


def run_scaler(image, flags, hi, lo, mid, mode, digits, stats=None, first_bad=None):
    """Execute 0x421e9d0 once: returns (outcome, touches, steps, reached addresses)."""
    _exact_obj(image, "image")
    _exact_int(flags, "flags", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(mid, "mid", 1 << 512, -(1 << 512))
    _exact_int(mode, "mode", 1 << 512, -(1 << 512))
    _exact_int(digits, "digits", 1 << 512, -(1 << 512))
    if stats is not None:
        if type(stats) is bool or type(stats) is float or (isinstance(stats, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(stats) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("stats must be exact")
    if first_bad is not None:
        if type(first_bad) is bool or type(first_bad) is float or (isinstance(first_bad, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(first_bad) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("first_bad must be exact")
    m = Machine(image)
    m.pending, m.touches, m.first_bad = {}, 0, first_bad if first_bad is not None else {}
    m.stats = stats if stats is not None else {k: [0, 0] for k in KINDS}
    wr(m, IN, struct.pack("<IIII", flags, hi, lo, mid))
    wr(m, OUT, bytes(0x20))
    wr(m, SP, struct.pack("<Q", MARK))
    for reg, val in ((cpu.RSP, SP), (cpu.RDI, OUT), (cpu.RSI, IN), (cpu.RDX, mode), (cpu.RCX, digits)):
        m.set_reg(reg, val)
    m.pc = SCALER
    done = finish(m)
    if done.how != "ret":
        raise cpu.ToolError("scaler stopped by %s" % done.how)
    tag = struct.unpack("<H", rd(m, OUT, 2))[0]
    if tag == OK_TAG:
        outcome = ("ok", struct.unpack("<Q", rd(m, OUT + 8, 8))[0])
    elif tag == ERR_TAG:
        outcome = ("err",)
    else:
        raise cpu.ToolError("unknown result tag %#x" % tag)
    return outcome, m.touches, m.steps, m.seen


# ---------------------------------------------------------------------------
# Decimal helpers and the models of the five helper bodies.
# ---------------------------------------------------------------------------
def parts(raw):
    _exact_bytes(raw, "raw")
    flags, hi, lo, mid = struct.unpack("<IIII", raw)
    return flags >> 31, flags >> 16 & 0xff, hi << 64 | mid << 32 | lo


def canon(raw):
    _exact_bytes(raw, "raw")
    neg, scale, mag = parts(raw)
    return (neg if mag else 0, scale, mag)


def pack(neg, scale, mag):
    _exact_int(neg, "neg", 1 << 512, -(1 << 512))
    _exact_int(scale, "scale", 1 << 512, -(1 << 512))
    _exact_int(mag, "mag", 1 << 512, -(1 << 512))
    return struct.pack("<IIII", neg << 31 | scale << 16, mag >> 64, mag & 0xffffffff, mag >> 32 & 0xffffffff)


def half_even(q, r, t):
    _exact_int(q, "q", 1 << 512, -(1 << 512))
    _exact_int(r, "r", 1 << 512, -(1 << 512))
    _exact_int(t, "t", 1 << 512, -(1 << 512))
    return q + (1 if 2 * r > t or (2 * r == t and q & 1) else 0)


def model_mul(a, b):
    """Checked multiply of a by an integer-scale operand; None when the product cannot be represented."""
    _exact_bytes(a, "a")
    _exact_bytes(b, "b")
    na, sa, ma = parts(a)
    nb, sb, mb = parts(b)
    if sb:
        raise cpu.ToolError("multiply model covers integer multipliers only")
    p, s = ma * mb, sa
    if p == 0:
        return pack(0, 0, 0)
    if p >= M96:
        k, q = 0, p
        while q >= M96 and k < s:
            q //= 10
            k += 1
        if q >= M96:
            return None
        q, r = divmod(p, 10 ** k)
        if r:
            raise cpu.ToolError("multiply model covers exact scale reductions only")
        p, s = q, s - k
    return pack(na ^ nb, s, p)


def model_round(a):
    _exact_bytes(a, "a")
    na, sa, ma = parts(a)
    t = 10 ** sa
    q = half_even(*divmod(ma, t), t)
    return pack(na if q else 0, 0, q)


def model_fract(a):
    _exact_bytes(a, "a")
    na, sa, ma = parts(a)
    return pack(na, sa, ma % 10 ** sa)


def model_sub(a, b):
    _exact_bytes(a, "a")
    _exact_bytes(b, "b")
    na, sa, ma = parts(a)
    nb, sb, mb = parts(b)
    s = max(sa, sb)
    x = (-ma if na else ma) * 10 ** (s - sa) - (-mb if nb else mb) * 10 ** (s - sb)
    if abs(x) >= M96:
        return None
    return pack(1 if x < 0 else 0, s, abs(x))


def model_cmp(a, b):
    _exact_bytes(a, "a")
    _exact_bytes(b, "b")
    na, sa, ma = parts(a)
    nb, sb, mb = parts(b)
    x = (-ma if na else ma) * 10 ** sb
    y = (-mb if nb else mb) * 10 ** sa
    return (x > y) - (x < y)


# ---------------------------------------------------------------------------
# Independent specification of the scaler itself.
# ---------------------------------------------------------------------------
def spec_scaler(flags, hi, lo, mid, mode, digits, mut=()):
    """Return (outcome, touches)."""
    _exact_int(flags, "flags", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(mid, "mid", 1 << 512, -(1 << 512))
    _exact_int(mode, "mode", 1 << 512, -(1 << 512))
    _exact_int(digits, "digits", 1 << 512, -(1 << 512))
    if type(mut) not in (list, tuple):
        raise ValueError("mut must be an exact list or tuple")
    _exact_tables()
    max_digits = 20 if "digits_20" in mut else 18 if "digits_18" in mut else 19
    if digits > max_digits:
        return ("err",), 0
    mag = hi << 64 | mid << 32 | lo
    s, neg = flags >> 16 & 0xff, flags >> 31
    p = mag * 10 ** digits
    if p == 0 and "mul_zero_keeps_sign" not in mut:
        neg, s = 0, 0
    if p >= M96:
        if "no_mul_reduce" in mut:
            return ("err",), 0
        k, q = 0, p
        while q >= M96 and k < s:
            q //= 10
            k += 1
        if q >= M96:
            return ("err",), 0
        p, s = p // 10 ** k, s - k
    touches = 0
    eff = 2 if "mode1_as_2" in mut and mode == 1 else 0 if "mode_ge2_none" in mut and mode >= 2 else mode
    if "mode0_rounds" in mut and mode == 0:
        eff = 2
    if eff >= 1:
        t = 10 ** s
        q, r = divmod(p, t)
        if "round_half_up" in mut:
            rr = q + (1 if 2 * r >= t else 0)
        elif "round_floor" in mut:
            rr = q
        elif "round_ceil" in mut:
            rr = q + (1 if r else 0)
        else:
            rr = half_even(q, r, t)
        tol = {"tol_1e2": 100, "tol_1e4": 10000}.get(next((x for x in mut if x.startswith("tol_")), ""), 1000)
        if eff == 1:
            diff = abs(p - rr * t)
            lim = diff * tol <= t if "tol_inclusive" in mut else diff * tol < t
            if lim:
                if diff and "never_touch" not in mut or "always_touch" in mut:
                    touches = 1
                p, s = rr, 0
        else:
            p, s = rr, 0
        if p == 0 and "zero_keeps_sign" not in mut:
            neg = 0
    t = 10 ** s
    if p % t and "truncate_fraction" not in mut:
        return ("err",), touches
    if neg and "negative_ok" not in mut:
        return ("err",), touches
    v = p // t
    top = LIMIT + 1 if "limit_plus1" in mut else LIMIT - 1 if "limit_minus1" in mut else (1 << 64) - 1 if "limit_u64" in mut else LIMIT
    if v > top:
        return ("err",), touches
    return ("ok", v), touches


# ---------------------------------------------------------------------------
# Deterministic case generation
# ---------------------------------------------------------------------------
def scaled(rng, value, scale):
    _exact_obj(rng, "rng")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(scale, "scale", 1 << 512, -(1 << 512))
    return (value * 10 ** scale) % M96


def make_case(rng, kind):
    _exact_obj(rng, "rng")
    _exact_str(kind, "kind")
    scale = rng.choice((0, 0, 1, 2, 3, 4, 6, 8, 10, 18, 20, 24))
    mode = rng.choice((0, 1, 2, 2, 255))
    digits = rng.choice((0, 1, 2, 3, 6, 8, 9, 10, 18, 19))
    neg = 1 if rng.random() < 0.2 else 0
    half = 5 * 10 ** max(scale - 1, 0)
    if kind == "small":
        mag = rng.getrandbits(rng.choice((8, 20, 40, 64)))
    elif kind == "wide":
        mag = rng.getrandbits(96)
    elif kind == "decimal_places":
        mag = rng.getrandbits(rng.choice((8, 20, 40, 64))) * 10 ** rng.randint(0, 6)
    elif kind == "near_integer":
        digits = rng.choice((0, 0, 0, 0, 1, 2))
        scale = max(scale, 4 + digits)
        mag = rng.randint(0, 3000) * 10 ** (scale - digits) + rng.choice((0, 1, -1, 2, -2, 3, -3)) * 10 ** (scale - 4 - digits) + rng.choice((0, 1, -1)) * (digits == 0)
        mode = rng.choice((1, 1, 1, 2, 0))
    elif kind == "tie":
        digits = rng.choice((0, 0, 0, 1, 2))
        scale = max(scale, digits + 1)
        mag = (rng.randint(0, 3000) * 10 + 5) * 10 ** (scale - 1 - digits) + (rng.choice((0, 0, 0, 1, -1)) if digits == 0 else 0)
        mode = rng.choice((1, 2, 2, 0, 255))
    elif kind == "tolerance_edge":
        digits = rng.choice((0, 0, 1, 2))
        scale = rng.choice((3, 4, 5, 6, 8, 12)) + digits
        delta = rng.choice((-1, 0, 0, 1)) if digits == 0 else 0
        mag = (rng.randint(0, 500) * 10 ** scale + rng.choice((-1, 1)) * (10 ** (scale - 3) + delta)) // 10 ** digits
        mode = rng.choice((1, 1, 2))
    elif kind == "limit_edge":
        digits = rng.choice((0, 0, 0, 1, 2))
        scale += digits
        mag = ((LIMIT + rng.randint(-3, 3)) * 10 ** scale) // 10 ** digits
        mode = rng.choice((0, 2, 1))
        neg = 0
    elif kind == "overflow_reduce":
        digits = rng.choice((9, 10, 18, 19, 19, 12))
        scale = rng.choice((1, 2, 5, 10, 18, 20, 28))
        mag = rng.getrandbits(rng.randint(70, 96))
    elif kind == "digits_edge":
        digits = rng.choice((0, 1, 15, 16, 17, 18, 19, 19, 20, 20, 21, 31, 32, 33, 64, 127, 255))
        mag = rng.getrandbits(rng.choice((4, 16, 30)))
        scale = rng.choice((0, 0, 2, 5))
    elif kind == "negative":
        neg = 1
        mag = rng.randint(0, 5) * 10 ** scale + rng.choice((0, 0, 1, half, half - 1, half + 1, rng.getrandbits(20)))
    else:  # zero
        mag = 0
        neg = rng.getrandbits(1)
    mag %= M96
    return (neg << 31 | scale << 16, mag >> 64, mag & 0xffffffff, mag >> 32 & 0xffffffff, mode, digits)


PLAN = (("small", 1100), ("wide", 1100), ("decimal_places", 1000), ("near_integer", 1400), ("tie", 1200),
        ("tolerance_edge", 1200), ("limit_edge", 900), ("overflow_reduce", 1000), ("digits_edge", 700),
        ("negative", 500), ("zero", 200))
MUTANTS = ("digits_20", "digits_18", "no_mul_reduce", "mode1_as_2", "mode_ge2_none",
           "mode0_rounds", "round_half_up", "round_floor", "round_ceil", "tol_1e2", "tol_1e4", "tol_inclusive",
           "never_touch", "always_touch", "zero_keeps_sign", "mul_zero_keeps_sign", "truncate_fraction", "negative_ok", "limit_plus1",
           "limit_minus1", "limit_u64")


def program_extents(image, data):
    _exact_obj(image, "image")
    _exact_image_data(data, "data")
    ends = {row["start"]: row["end"] for row in fe.fde_extents(data)[1]}
    out = {}
    for start in FUNCTIONS:
        va, rows = start, []
        while va < ends[start]:
            rows.append(va)
            va += image.fetch(va).size
        if va != ends[start]:
            raise cpu.ToolError("instruction stream overruns the extent")
        out[start] = (ends[start], rows)
    return out


def branch_rows(image, extents):
    """(va, conditional-branch opcode offset) for every conditional jump of the six bodies."""
    _exact_obj(image, "image")
    if type(extents) not in (list, tuple):
        raise ValueError("extents must be an exact list or tuple")
    rows = []
    for start, (end, vas) in extents.items():
        for va in vas:
            raw = image.data[image.file_offset(va):image.file_offset(va) + image.fetch(va).size]
            if 0x70 <= raw[0] <= 0x7f:
                rows.append((start, va, 0))
            elif raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f:
                rows.append((start, va, 1))
    return rows


def call_rows(image, extents):
    _exact_obj(image, "image")
    if type(extents) not in (list, tuple):
        raise ValueError("extents must be an exact list or tuple")
    rows = []
    for start, (end, vas) in extents.items():
        for va in vas:
            raw = image.data[image.file_offset(va):image.file_offset(va) + image.fetch(va).size]
            if raw[0] == 0xe8:
                rows.append((start, va, "direct", image.fetch(va).target))
            elif raw[:2] == b"\xff\x15":
                rows.append((start, va, "slot", image.slots[va + len(raw) + struct.unpack("<i", raw[2:6])[0]]))
            elif raw[0] == 0xff and raw[1] & 0x38 == 0x10:
                rows.append((start, va, "register", 0))
            elif raw[0] == 0xe9:
                rows.append((start, va, "tail", image.fetch(va).target))
    return rows


def patched(image, va, at, old, new):
    _exact_obj(image, "image")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(at, "at", 1 << 512, -(1 << 512))
    _exact_int(old, "old", 1 << 512, -(1 << 512))
    _exact_int(new, "new", 1 << 512, -(1 << 512))
    off = image.file_offset(va) + at
    if image.data[off] != old:
        raise cpu.ToolError("unexpected byte at %#x" % (va + at))
    blob = bytearray(image.data)
    blob[off] = new
    clone = copy.copy(image)
    clone.data = bytes(blob)
    clone.cache = {}
    return clone


# (address, offset in instruction, old, new, meaning)
PATCHES = (
    (0x421ebd7, 1, 0x88, 0x89, "negative-value refusal js -> jns"),
    (0x421e9e8, 0, 0x74, 0x75, "zero-digits shortcut je -> jne"),
    (0x421eca1, 1, 0x87, 0x83, "u64 bound ja -> jae"),
    (0x421ec94, 2, 0xfe, 0xfd, "u64 bound immediate 0x7ffffffffffffffe -> ...fd"),
    (0x421eaca, 2, 0x01, 0x02, "mode test 1 -> 2"),
    (0x421eb4e, 0, 0x79, 0x78, "tolerance test jns -> js"),
    (0x421eb2b, 7, 0x03, 0x02, "tolerance 0.001 -> 0.01"),
    (0x421eb34, 5, 0x01, 0x02, "tolerance digit 1 -> 2"),
    (0x421eb72, 0, 0x74, 0x75, "touch only when deviation is non-zero: je -> jne"),
    (0x421ea5c, 3, 0x10, 0x20, "digit group test 16 -> 32"),
    (0x421ea55, 1, 0x90, 0x91, "multiply overflow flag seto -> setno"),
    (0x421ebb3, 1, 0x85, 0x84, "non-integer refusal jne -> je"),
)


DIRECTED = (  # negative zero before and after the multiply, the exact bound, snapping to zero
    (1 << 31 | 3 << 16, 0, 0, 0, 0, 2), (1 << 31, 0, 0, 0, 1, 0), (1 << 31 | 5 << 16, 0, 0, 0, 2, 3),
    (1 << 31 | 1 << 16, 0, 3, 0, 2, 0), (1 << 31 | 4 << 16, 0, 3, 0, 1, 0), (1 << 31 | 1 << 16, 0, 5, 0, 2, 0),
    (0, 0, 0xffffffff, 0x7fffffff, 0, 0), (0, 0, 0xfffffffe, 0x7fffffff, 0, 0), (0, 0, 0xfffffffd, 0x7fffffff, 0, 0),
    (0, 0, 0xffffffff, 0xffffffff, 0, 0), (2 << 16, 0, 5, 0, 2, 0), (2 << 16, 0, 15, 0, 2, 0), (3 << 16, 0, 999, 0, 1, 0),
    (3 << 16, 0, 1001, 0, 1, 0), (4 << 16, 0, 10005, 0, 1, 0), (4 << 16, 0, 10010, 0, 1, 0),
)


def battery(image, seed=77):
    """Fixed mix of inputs with their real outcomes, used by every negative control."""
    _exact_obj(image, "image")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    rng = random.Random(seed)
    cases = [(args, run_scaler(image, *args)[:2]) for args in DIRECTED]
    for kind, n in (("small", 14), ("wide", 10), ("decimal_places", 10), ("near_integer", 24), ("tie", 36),
                    ("tolerance_edge", 24), ("limit_edge", 24), ("overflow_reduce", 40), ("digits_edge", 30),
                    ("negative", 40), ("zero", 16)):
        for _ in range(n):
            args = make_case(rng, kind)
            real = run_scaler(image, *args)
            cases.append((args, (real[0], real[1])))
    return cases


def control_results(image, data):
    """Yield (name, kind, detected) for every negative control."""
    _exact_obj(image, "image")
    _exact_image_data(data, "data")
    bat = battery(image)
    for mut in MUTANTS:
        yield "spec_" + mut, "wrong specification", any(spec_scaler(*args, mut=(mut,)) != real for args, real in bat)
    for va, at, old, new, what in PATCHES:
        bad = patched(image, va, at, old, new)
        yield "bytes_%x_%d" % (va, at), "byte corruption: " + what, byte_detected(bad, bat)
    extents = program_extents(image, data)
    flips = [row for row in branch_rows(image, extents) if row[0] != SCALER][::5]
    for start, va, at in flips:
        old = image.data[image.file_offset(va) + at]
        bad = patched(image, va, at, old, old ^ 1)
        survived = not byte_detected(bad, bat)
        if survived:  # reported as a survivor in flip_survivors.tsv, not counted as a control
            SURVIVORS.append((va, start))
        else:
            yield "flip_%x" % va, "condition flip in %#x" % start, True
    bad_args = ((1 << 32, 0, 0, 0, 0, 0), (0, 1 << 32, 0, 0, 0, 0), (0, 0, -1, 0, 0, 0), (0, 0, 0, 1 << 32, 0, 0),
                (0, 0, 0, 0, 256, 0), (0, 0, 0, 0, 0, 256))
    for n, args in enumerate(bad_args):
        try:
            check_args(*args)
            detected = False
        except cpu.ToolError:
            detected = True
        yield "range_%d" % n, "out-of-range input %r" % (args,), detected
    for name, blob in (("digest_flip", bytes([data[0] ^ 1]) + data[1:4096]), ("digest_short", data[:4096])):
        try:
            load_image(blob)
            detected = False
        except cpu.ToolError:
            detected = True
        yield name, "damaged input binary", detected


SURVIVORS = []


def byte_detected(bad, bat):
    if type(bad) is bool or type(bad) is float or (isinstance(bad, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(bad) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("bad must be exact")
    if type(bat) is bool or type(bat) is float or (isinstance(bat, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(bat) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("bat must be exact")
    try:
        for args, real in bat:
            got = run_scaler(bad, *args)
            if (got[0], got[1]) != real:
                return True
    except (cpu.ToolError, cpu.Done, struct.error, KeyError, IndexError, TypeError):
        return True
    return False


def check_args(flags, hi, lo, mid, mode, digits):
    _exact_int(flags, "flags", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(mid, "mid", 1 << 512, -(1 << 512))
    _exact_int(mode, "mode", 1 << 512, -(1 << 512))
    _exact_int(digits, "digits", 1 << 512, -(1 << 512))
    for word in (flags, hi, lo, mid):
        if not 0 <= word < 1 << 32:
            raise cpu.ToolError("decimal word outside u32")
    for byte in (mode, digits):
        if not 0 <= byte < 256:
            raise cpu.ToolError("byte argument outside u8")
    if flags & 0x7f00ffff or flags >> 16 & 0xff > 28:
        raise cpu.ToolError("decimal flags outside the valid layout")


def write_evidence(out, image, data):
    _exact_path_or_text(out, "out")
    _exact_obj(image, "image")
    _exact_image_data(data, "data")
    out.mkdir(parents=True, exist_ok=True)
    summary = {"cases": 0, "mismatch": 0, "ok": 0, "err": 0, "touched": 0}
    seen = set()
    per_class = {}
    stats = {k: [0, 0] for k in KINDS}
    first_bad = {}
    with open(out / "scaler_cases.tsv", "w", newline="\n") as cf:
        cf.write("class\tflags\thi\tlo\tmid\tmode\tdigits\tresult\tvalue\ttouched\n")
        rng = random.Random(115)
        for kind, count in PLAN:
            for i in range(count):
                args = make_case(rng, kind)
                check_args(*args)
                outcome, touches, steps, reached = run_scaler(image, *args, stats=stats, first_bad=first_bad)
                seen |= reached
                want = spec_scaler(*args)
                summary["cases"] += 1
                if (outcome, touches) != want:
                    summary["mismatch"] += 1
                    first_bad.setdefault("scaler", (args, outcome, touches, want))
                summary[outcome[0]] += 1
                summary["touched"] += touches
                per_class[kind] = per_class.get(kind, 0) + 1
                if i % 9 == 0:
                    cf.write("\t".join(map(str, (kind, "%#010x" % args[0]) + args[1:] + (outcome[0], outcome[1] if len(outcome) > 1 else "", touches))) + "\n")
    extents = program_extents(image, data)
    with open(out / "coverage.tsv", "w", newline="\n") as vf:
        vf.write("function\tinstructions\treached\tunreached_addresses\n")
        for start, (end, vas) in extents.items():
            missing = [va for va in vas if va not in seen]
            vf.write("%#x\t%d\t%d\t%s\n" % (start, len(vas), len(vas) - len(missing), ",".join("%#x" % v for v in missing)))
    with open(out / "helper_taps.tsv", "w", newline="\n") as hf:
        hf.write("helper\tcall_sites\tcalls_compared\tmodel_mismatches\n")
        for kind in KINDS:
            sites = ",".join("%#x" % s for s, k in sorted(SITES.items()) if k == kind)
            hf.write("%s\t%s\t%d\t%d\n" % (kind, sites, stats[kind][0], stats[kind][1]))
    with open(out / "calls.tsv", "w", newline="\n") as lf:
        lf.write("function\tcall_site\tkind\ttarget\n")
        for start, va, kind, target in call_rows(image, extents):
            lf.write("%#x\t%#x\t%s\t%#x\n" % (start, va, kind, target))
    controls = detected = 0
    with open(out / "controls.tsv", "w", newline="\n") as tf:
        tf.write("name\tkind\tdetected\n")
        for name, kind, ok in control_results(image, data):
            controls += 1
            detected += ok
            tf.write("%s\t%s\t%d\n" % (name, kind, ok))
    with open(out / "flip_survivors.tsv", "w", newline="\n") as sf:
        sf.write("branch\tfunction\n")
        for va, start in SURVIVORS:
            sf.write("%#x\t%#x\n" % (va, start))
    if summary["mismatch"] or any(stats[k][1] for k in KINDS):
        raise cpu.ToolError("model differs from the binary: %r %r %r" % (summary, stats, first_bad))
    with open(out / "measure.json", "w", newline="\n") as mf:
        json.dump({"cases": summary["cases"], "negative_controls": controls, "negative_detected": detected,
                   "accepted": summary["ok"], "refused": summary["err"], "touched": summary["touched"], "flip_survivors": len(SURVIVORS),
                   "helper_calls": sum(stats[k][0] for k in KINDS), "class_counts": per_class,
                   "binary_sha256": SHA}, mf, indent=1, sort_keys=True)
        mf.write("\n")
    return summary, controls, detected


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    data = TARGET.read_bytes()
    image = load_image(data)
    summary, controls, detected = write_evidence(Path(args.out), image, data)
    print("cases", summary, "controls", detected, "/", controls)


if __name__ == "__main__":
    main()

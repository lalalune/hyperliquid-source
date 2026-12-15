"""Extend the rmp-serde `newtype(Vec<T>)` reconstruction of node #115 to the bodies the first packet left out.

`RE-015-rmp-seq-newtype-115` modelled 54 six-call bodies and listed 66 further `_ExtStruct` family members as
"other-shape" without testing them. This tool re-derives the six-call shape (header writer, element, element,
Compound::end, element, compound element), the single element stride, the four `.got` calls and the ext-arm text from
the bytes of every one of those members, keeps the ones that pass `body_facts` (33 of 66; the rest are listed with the
reason), and runs the same reconstruction on them with recording element stubs (part A).

Six of the new bodies walk 8-byte elements through the in-binary MessagePack unsigned writers. For those the tool also
runs the real writers (part B), so the whole array is checked byte for byte: header, smallest-form unsigned tags,
payload byte order, the compound counter, the buffered copy and the error hand-back.

The binary is never executed; the reconstruction is `seq.model` (part A) and `model_b` (part B).
"""
import argparse
import hashlib
import itertools
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re015_rmp_seq_newtype_115 as seq  # noqa: E402
import re015_rmp_vecdeque_u64_115 as vd  # noqa: E402

BINARY = seq.BINARY
SHA256 = seq.SHA256
M64 = seq.M64
ERRORS = (seq.ToolError, vd.ToolError)

# the in-binary rmp `write_uint` copies that the stride-8 bodies call: layout a, layout b direct (finish_grow inlined)
UINT_WRITERS = (0x25e9f10, 0x25e9c70, 0x3d51450, 0x3d517e0, 0x57cfd20, 0x57d00b0)
PER_BODY = 400
PER_UINT = 600
SMALL_N = seq.SMALL_N
EDGE_N = seq.EDGE_N
# the 0xdc/0xdd array-header bound is reached with a fault at element 1..3, so no 64 Ki-element walk is needed
EDGE_B = (0xffff, 0x10000, 0x10001) + tuple(EDGE_N)
VALS = vd.VALS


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
    _exact_path(BINARY, "binary")
    _exact_tuple(B_MUTANTS, "b mutants")
    _exact_pinned(B_MUTANTS, "b mutants")
    _exact_tuple(EDGE_B, "edge b")
    _exact_pinned(EDGE_B, "edge b")
    _exact_tuple(EDGE_N, "edge n")
    _exact_pinned(EDGE_N, "edge n")
    _exact_tuple(ERRORS, "errors")
    _exact_tuple(IMM32_OPS, "imm32 ops")
    _exact_pinned(IMM32_OPS, "imm32 ops")
    _exact_tuple(IMM8_OPS, "imm8 ops")
    _exact_pinned(IMM8_OPS, "imm8 ops")
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_int(PER_BODY, "per body", 1 << 512, -(1 << 512))
    _exact_int(PER_UINT, "per uint", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_tuple(SITE_IMMS, "site imms")
    _exact_pinned(SITE_IMMS, "site imms")
    _exact_tuple(SMALL_N, "small n")
    _exact_pinned(SMALL_N, "small n")
    _exact_tuple(UINT_WRITERS, "uint writers")
    _exact_pinned(UINT_WRITERS, "uint writers")
    _exact_tuple(VALS, "vals")
    _exact_pinned(VALS, "vals")

def fail(message):
    _exact_str(message, "message")
    raise seq.ToolError(message)


# ---------------------------------------------------------------- discovery from bytes
def discover(image, ext):
    """Split the first packet's other-shape members into bodies that pass `body_facts` and the rest."""
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    merged = dict(seq.BODIES)
    scan = seq.family_scan(image, ext)
    wide, skipped, order = {}, {}, []
    for va, size, fl, ncalls, status in scan:
        order.append((va, size, fl, ncalls, status))
        if status != "other-shape":
            continue
        if "," in fl:
            skipped[va] = "members of two copy families"
            continue
        fam, layout = fl.split("/")
        insns = seq.sweep(image, va, ext[va])
        adds = {f["imm"] for _, f in insns if f["op"] in (0x81, 0x83) and f["reg"] & 7 == 0 and f["rm"][0] == "r"}
        strides = sorted(a for a in adds if a > 0 and -a in adds)
        if len(strides) != 1:
            skipped[va] = f"{len(strides)} candidate strides"
            continue
        seq.BODIES[va] = (fam, layout, strides[0])
        try:
            seq.body_facts(image, ext, va)
            wide[va] = (fam, layout, strides[0])
        except seq.ToolError as exc:
            skipped[va] = str(exc).split(" ", 2)[2]
        finally:
            del seq.BODIES[va]
    return merged, wide, skipped, order


def split_abi(image, ext, wide, by, ub):
    """A body whose element callee does not take (slot, &element, serializer) cannot run on the recording stubs:
    twelve probe cases per body, the stub contract check raising is the reason to leave the body out."""
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_dict(wide, "wide")
    _exact_value(wide, "wide")
    _exact_dict(by, "by")
    _exact_value(by, "by")
    _exact_dict(ub, "ub")
    _exact_value(ub, "ub")
    abi = {}
    saved = dict(seq.BODIES)
    try:
        for va in sorted(wide):
            if va in ub:
                continue
            seq.BODIES.clear()
            seq.BODIES[va] = wide[va]
            try:
                seq.evaluate(image, ext, [by[va]], seq.all_cases(12))
            except seq.ToolError as exc:
                abi[va] = str(exc).split(" with ")[0].split(" called")[0] + " ABI differs"
    finally:
        seq.BODIES.clear()
        seq.BODIES.update(saved)
    return abi


# ---------------------------------------------------------------- part B: real unsigned-integer element writers
class BMachine(vd.CaseMachine):
    """Logs every call of an element writer (value, serializer kind, compound state) before the real bytes run."""

    def transfer(self, target, call, va):
        _exact_int(target, "target", 1 << 128, -(1 << 128))
        _exact_bool(call, "call")
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        if call and target in self.uints:
            comp = self.regs[6]
            if comp == vd.SER_AT:
                self.events.append(("wu", self.regs[2], "ser"))
            elif vd.STACK_TOP - 0x10000 <= comp < vd.STACK_TOP:
                self.events.append(("wu", self.regs[2], "cmp", self.load(comp + 0x20, 4), self.load(comp + 0x10, 8),
                                    self.load(comp + 0x18, 8)))
            else:
                fail("element writer called with a foreign serializer")
            if self.next_fault():
                self.fail_result()
                return None
        return super().transfer(target, call, va)


def model_b(c, row, mut=frozenset()):
    """Predicted (appended bytes, result words or None for Ok, ordered events, boundary) of one stride-8 body case."""
    _exact_dict(c, "c")
    _exact_value(c, "c")
    for _f in ("body", "k", "n", "vcap", "room", "errw", "limit"):
        if _f in c:
            _exact_int(c[_f], "c " + _f, 1 << 128, -(1 << 128))
    for _f in ("name", "cfg", "prefix", "ser_tail"):
        if _f in c:
            _exact_bytes(c[_f], "c " + _f)
    for _f in ("layout", "kind"):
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
    _exact_dict(row, "row")
    _exact_value(row, "row")
    if "msg" in row:
        _exact_tuple(row["msg"], "row msg", 2)
        _exact_int(row["msg"][0], "row msg", 1 << 128, -(1 << 128))
        _exact_int(row["msg"][1], "row msg", 1 << 128, -(1 << 128))
    if type(mut) not in (set, frozenset):
        raise ValueError("mut must be an exact set or frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    p = {"out": b"", "result": None, "events": [], "boundary": None}
    if vd.is_ext(c["name"], mut):
        p["result"] = (vd.EXT_TAG if "ext-tag" not in mut else vd.ERR_TAG, row["msg"][0],
                       row["msg"][1] + (1 if "msg-len" in mut else 0))
        return p
    n, words, ev, k = c["n"], c["words"], p["events"], [0]

    def hit():
        h = c["fault"] == k[0]
        k[0] += 1
        return h

    def word(i):
        if i >= len(words):
            fail("case reads past its element words")
        return words[i]

    count = seq.iterations(n, 8, mut)
    walk = range(count) if count is not None else itertools.count()
    err = (vd.ERR_TAG if "wu-err-tag" not in mut else vd.EXT_TAG, vd.FAULT[0], vd.FAULT[1])
    if not seq.buffered(n, mut):
        ev.append(("hdr", n & 0xffffffff))
        if hit():
            p["result"] = (vd.ERR_TAG if "hdr-err-tag" not in mut else vd.EXT_TAG, vd.FAULT[0], vd.FAULT[1])
            return p
        vec = vd.VecSim(len(c["prefix"]) + c["room"], len(c["prefix"]), ev)
        vec.push(seq.mp_array(n, mut))
        for i in walk:
            w = word(i)
            ev.append(("wu", w, "ser"))
            if hit():
                p["result"] = err
                p["out"] = bytes(vec.out)
                return p
            vd.write_uint(vec, w, mut)
        p["out"] = bytes(vec.out)
        return p
    ev.append(("malloc", vd.BUF_CAP))
    if c["oom"]:
        p["boundary"] = ("alloc-error", 1, vd.BUF_CAP)
        return p
    cfg = vd.config_word(c["cfg"], mut)
    comp = vd.VecSim(vd.BUF_CAP, 0, ev)
    for i in walk:
        w = word(i)
        ev.append(("wu", w, "cmp", i, comp.ln, cfg))
        if hit():
            if "err-no-free" not in mut:
                ev.append(("free", comp.cap))
            p["result"] = err
            return p
        vd.write_uint(comp, w, mut)
    cnt = count + (1 if "count-plus1" in mut else 0)
    ev.append(("hdr", cnt))
    if hit():
        p["result"] = (vd.ERR_TAG, vd.FAULT[0], vd.FAULT[1])
        ev.append(("free", comp.cap))
        return p
    vec = vd.VecSim(len(c["prefix"]) + c["room"], len(c["prefix"]), ev)
    vec.push(seq.mp_array(cnt, mut))
    if comp.ln:
        vec.ensure(comp.ln)
    if "end-no-copy" not in mut:
        vec.push(bytes(comp.out))
    ev.append(("free", comp.cap))
    p["out"] = bytes(vec.out)
    return p


def machine_b(image, ext, override=None):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    if override is not None:
        _exact_dict(override, "override")
        _exact_value(override, "override")
    m = BMachine(image, override)
    m.extents = ext
    return m


def run_case_b(m, c, row):
    _exact_obj(m, "m")
    _exact_dict(c, "c")
    _exact_value(c, "c")
    _exact_dict(row, "row")
    _exact_value(row, "row")
    m.reset()
    m.case = c
    layout = c["layout"]
    roles = {"hdrs": [row["hdr"]], "wus": [], "chains": []}
    vd.install(m, m.image, c, roles)
    m.uints = {row["direct"], row["compound"]}
    sreg, buf, ring = vd.serializer_regions(m, c, layout)
    out = m.add_region(vd.OUT_AT, 0x18, b"\x5a" * 0x18)
    for kk, v in zip(vd.SAVED_REGS, vd.SAVED):
        m.regs[kk] = v
    heap = m.add_region(vd.HEAP_AT, vd.HEAP_SIZE, b"")
    arg = bytearray(0x18)
    vd.put(arg, 0, 8, c["vcap"])
    vd.put(arg, 8, 8, vd.ELEM_AT)
    vd.put(arg, 0x10, 8, c["n"])
    areg = m.add_region(vd.ARG_AT, 0x18, bytes(arg))
    name = m.add_region(vd.NAME_AT, 0x40, c["name"] + bytes(0x40 - len(c["name"])))
    m.regs[7], m.regs[6], m.regs[2], m.regs[1], m.regs[8] = vd.OUT_AT, vd.SER_AT, vd.NAME_AT, len(c["name"]), vd.ARG_AT
    try:
        m.run(c["body"], limit=c.get("limit", 4_000_000))
    except vd.Boundary:
        pass
    vbase = vd.SER_AT if layout == "a" else vd.VEC_AT
    ln = m.load(vbase + 0x10, 8)
    return {"boundary": m.boundary, "out": bytes(buf[:ln]) if ln <= len(buf) else None,
            "tail_clean": ln <= len(buf) and (not any(buf[ln:]) or ln < len(c["prefix"])),
            "ptr": m.load(vbase + 8, 8), "cap": m.load(vbase, 8),
            "ser_rest": bytes(sreg[0x18:] if layout == "a" else sreg[8:]), "result": bytes(out),
            "ring_same": bytes(ring) == b"".join(w.to_bytes(8, "little") for w in c["words"]),
            "inputs_same": bytes(areg) == bytes(arg) and bytes(name[:len(c["name"])]) == c["name"],
            "regs_ok": [m.regs[kk] for kk in vd.SAVED_REGS] == list(vd.SAVED) and m.regs[4] == vd.STACK_TOP - 0x100,
            "events": list(m.events)}


def compare_b(c, want, got):
    _exact_dict(c, "c")
    _exact_value(c, "c")
    _exact_dict(want, "want")
    _exact_value(want, "want")
    if got is not None:
        _exact_dict(got, "got")
        _exact_value(got, "got")
    if want["boundary"] is not None or got["boundary"] is not None:
        return None if got["boundary"] == want["boundary"] and got["events"] == want["events"] else "boundary"
    if not got["regs_ok"] or not got["ring_same"] or not got["tail_clean"] or got["out"] is None \
            or not got["inputs_same"]:
        return "machine"
    if got["ser_rest"] != c["cfg"] + c["ser_tail"][:3] or got["ptr"] != vd.BUF_AT or got["cap"] < len(got["out"]):
        return "serializer"
    if got["events"] != want["events"]:
        return "events"
    if got["out"] != c["prefix"] + want["out"]:
        return "bytes"
    res = want["result"]
    expect = vd.OK_TRIPLE.to_bytes(8, "little") + b"\x5a" * 0x10 if res is None \
        else b"".join(x.to_bytes(8, "little") for x in res)
    return None if got["result"] == expect else "result"


def evaluate_b(image, ext, rows, cases, mut=frozenset(), override=None, stop_on_first=False):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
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
    m = machine_b(image, ext, override)
    results, bad = [], []
    for c in cases:
        row = rows[c["body"]]
        try:
            got = run_case_b(m, c, row)
        except ERRORS:
            if override is None:
                raise
            got = None
        why = compare_b(c, model_b(c, row, mut), got) if got is not None else "tool-error"
        results.append((c, got, why))
        if why:
            bad.append((c, why))
            if stop_on_first:
                break
    return results, bad


def word_pool(stream, k, count):
    _exact_obj(stream, "stream")
    _exact_int(k, "k", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    out = []
    for i in range(count):
        sel = (k + i) % 4
        if sel == 0:
            out.append(VALS[stream.below(len(VALS))])
        elif sel == 1:
            out.append(int.from_bytes(stream.take(8), "little") >> stream.below(64))
        elif sel == 2:
            out.append(((1 << stream.below(65)) - 1 + stream.below(3) - 1) & M64)
        else:
            out.append(int.from_bytes(stream.take(8), "little"))
    return out


def make_case_b(stream, va, layout, k, row):
    _exact_obj(stream, "stream")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_str(layout, "layout")
    _exact_int(k, "k", 1 << 128, -(1 << 128))
    _exact_dict(row, "row")
    _exact_value(row, "row")
    c = {"body": va, "layout": layout, "k": k, "kind": "body", "prefix": stream.take(stream.below(6)),
         "ser_tail": stream.take(8), "cfg": seq.CFG_BYTES[(k // 3) % len(seq.CFG_BYTES)] if k % 5 else stream.take(5),
         "fault": None, "oom": False, "name": seq.names(stream, k), "vcap": int.from_bytes(stream.take(8), "little")}
    sel = (k // 8) % 10
    if sel < 5:
        c["n"] = SMALL_N[(k // 2) % len(SMALL_N)]
    elif sel < 7:
        c["n"] = seq.wrap_len(8, 1 + stream.below(40), k)
    elif sel == 7:
        c["n"] = EDGE_B[((k // 80) * 8 + k % 80 - 56) % len(EDGE_B)]
        c["fault"] = 1 + stream.below(3) if c["n"] >> 32 == 0 else stream.below(3)
    elif sel == 8:
        c["n"] = seq.wrap_len(8, 1 + stream.below(3), k)
        c["oom"] = (k // 80) % 2 == 0
    else:
        c["n"] = stream.below(70)
    count = seq.iterations(c["n"], 8)
    have = 8 if (count is None or count > 400) else max(count, 1)
    c["words"] = word_pool(stream, k, have)
    c["room"] = 16 + 9 * have + stream.below(48)
    c["errw"] = 0
    if c["fault"] is None and (k // 4) % 3 == 1:
        events = model_b(dict(c, fault=None), row)["events"]
        nf = sum(1 for e in events if e[0] in ("hdr", "wu"))
        if nf:
            c["fault"] = stream.below(nf)
    return c


def all_cases_b(rows, layouts, per_body=PER_UINT):
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    _exact_dict(layouts, "layouts")
    _exact_value(layouts, "layouts")
    _exact_int(per_body, "per_body", 1 << 128, -(1 << 128))
    out = []
    for va in sorted(rows):
        stream = vd.Stream(f"rmp-seq-wide/uint/{va:#x}")
        for k in range(per_body):
            out.append(make_case_b(stream, va, layouts[va], k, rows[va]))
    return out


IMM8_OPS = (0x80, 0x83, 0xc6, 0x3c)
IMM32_OPS = (0x81, 0xc7, 0x3d)
SITE_IMMS = (0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000, 0xcc, 0xcd, 0xce, 0xcf)


def writer_sites(image, ext, writers):
    """Flip-able immediates (width thresholds, tag bytes) in the real element writers, low byte of each."""
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    if type(writers) not in (list, tuple):
        raise ValueError("writers must be an exact list or tuple")
    for _n in writers:
        _exact_int(_n, "writers entry", 1 << 128, -(1 << 128))
    sites = []
    for va in sorted(writers):
        prev = None
        for v, f in vd.sweep(image, va, ext[va]):
            before, prev = prev, f
            imm = f.get("imm")
            if imm is None or (imm & 0xffffffff) not in SITE_IMMS and (imm & 0xff) not in (0xcc, 0xcd, 0xce, 0xcf):
                continue
            size = 1 if f["op"] in IMM8_OPS else 4 if f["op"] in IMM32_OPS else None
            if size is None:
                continue
            raw = image.code(v, f["len"])
            if int.from_bytes(raw[-size:], "little") != imm & ((1 << (8 * size)) - 1):
                continue
            # `mov [slot+8], 0xcc..0xcf` stores the Ok(Marker) result byte (word 0 = 2 is the Ok tag) that the
            # bodies discard
            marker = (f["op"] in (0xc6, 0xc7) and f["rm"][0] == "m" and f["rm"][4] == 8
                      and (imm & 0xffffffff) in (0xcc, 0xcd, 0xce, 0xcf))
            sites.append((va, f"imm{imm & 0xffffffff:#x}" + ("-ok-marker" if marker else ""), v + f["len"] - size,
                          0x01))
    return sites


B_MUTANTS = ("arr-fix17", "arr16-limit", "hdr-u16", "ext-prefix", "ext-tag", "msg-len", "cfg-nomask", "split-31",
             "count-plus1", "end-no-copy", "err-no-free", "hdr-err-tag", "wu-err-tag", "uint-80", "uint-100",
             "uint-10000", "uint-2e32")


def controls_b(image, ext, rows, results, writers):
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_dict(rows, "rows")
    _exact_value(rows, "rows")
    if type(results) not in (list, tuple):
        raise ValueError("results must be an exact list or tuple")
    _exact_value(results, "results")
    if type(writers) not in (list, tuple):
        raise ValueError("writers must be an exact list or tuple")
    for _n in writers:
        _exact_int(_n, "writers entry", 1 << 128, -(1 << 128))
    by = rows
    gots = [(c, got) for c, got, _ in results]
    out, undetected = [], []
    for name in B_MUTANTS:
        hit = None
        for i, (c, got) in enumerate(gots):
            if compare_b(c, model_b(c, by[c["body"]], frozenset({name})), got):
                hit = i
                break
        out.append(("uint-model", name, hit))
    for va, label, at, bit in writer_sites(image, ext, writers):
        cases = [c for c, _, _ in results if rows[c["body"]]["direct"] == va or rows[c["body"]]["compound"] == va]
        _, bad = evaluate_b(image, ext, rows, cases[::2], override={at: image.code(at, 1)[0] ^ bit}, stop_on_first=True)
        hit = cases[::2].index(bad[0][0]) if bad else None
        (out if hit is not None else undetected).append(("uint-bytes", f"{label}@{at:#x}", hit))
    for _, name, _ in undetected:  # only the returned Marker byte may be unobservable from the body
        if "-ok-marker@" not in name:
            fail(f"writer byte flip {name} is not detected")
    return out, undetected


# ---------------------------------------------------------------- generation
def hexs(b):
    _exact_bytes(b, "b")
    return b.hex() if b else "-"


def generate(out, per_body=PER_BODY, per_uint=PER_UINT):
    _exact_path_or_text(out, "out")
    _exact_int(per_body, "per_body", 1 << 128, -(1 << 128))
    _exact_int(per_uint, "per_uint", 1 << 128, -(1 << 128))
    _exact_tables()
    data = BINARY.read_bytes()
    image = seq.Image(data)
    vimage = vd.Image(data)
    ext = seq.extents(image)
    merged, wide, skipped, scan = discover(image, ext)
    if set(wide) & set(merged):
        fail("a body is in both sets")
    # part A ---------------------------------------------------------------
    seq.BODIES.clear()
    seq.BODIES.update(wide)
    rows_all = seq.static_rows(image, ext)
    by = {r["va"]: r for r in rows_all}
    # stride-8 bodies that load their elements and call the unsigned writers are checked in part B only: the
    # recording stubs never give the elements memory
    ub = {va: by[va] for va in sorted(wide) if wide[va][2] == 8 and by[va]["direct"] in UINT_WRITERS
          and by[va]["compound"] in UINT_WRITERS}
    abi = split_abi(image, ext, wide, by, ub)
    for va in abi:
        skipped[va] = abi[va]
        del wide[va]
    rows_all = [r for r in rows_all if r["va"] in wide]
    seq.BODIES.clear()
    seq.BODIES.update({va: d for va, d in wide.items() if va not in ub})
    try:
        rows = [r for r in rows_all if r["va"] not in ub]
        sites = seq.byte_sites(image, ext)
        cases = seq.all_cases(per_body)
        results, bad = seq.evaluate(image, ext, rows, cases)
        if bad:
            c, why = bad[0]
            fail(f"{len(bad)} mismatches; first body {c['body']:#x} case {c['k']} ({why})")
        ctrl_a = seq.controls(image, ext, rows, results, sites)
        cov_a = seq.coverage(image, ext, rows, [c for c in cases[::3] if c.get("limit") is None])
        kinds = {}
        digest = hashlib.sha256()
        for c, got, _ in results:
            digest.update(got["out"] + got["result"])
            cm = seq.with_msg(c, by)
            p = seq.model(cm)
            if seq.is_ext(c["name"]):
                kind = "ext_error"
            elif p["boundary"]:
                kind = "alloc_error"
            elif seq.buffered(c["n"]):
                kind = "buffered_fault" if p["result"] else "buffered_ok"
            else:
                kind = "direct_fault" if p["result"] else "direct_ok"
            kinds[kind] = kinds.get(kind, 0) + 1
    finally:
        seq.BODIES.clear()
        seq.BODIES.update(merged)
    # part B ---------------------------------------------------------------
    layouts = {va: wide[va][1] for va in ub}
    writers = sorted({by[va]["direct"] for va in ub} | {by[va]["compound"] for va in ub})
    cases_b = all_cases_b(ub, layouts, per_uint)
    results_b, bad_b = evaluate_b(vimage, ext, ub, cases_b)
    if bad_b:
        c, why = bad_b[0]
        fail(f"{len(bad_b)} unsigned-writer mismatches; first body {c['body']:#x} case {c['k']} ({why})")
    ctrl_b, undet_b = controls_b(vimage, ext, ub, results_b, writers)
    # range controls -------------------------------------------------------
    ctrl_r = range_controls(image, ext, wide, merged)
    ctrl = [("wide-stub", n.replace("@", ":"), h) for _, n, h in ctrl_a] \
        + [("uint-real", n.replace("@", ":"), h) for _, n, h in ctrl_b] + ctrl_r
    # B coverage
    mm = machine_b(vimage, ext)
    seen = set()
    orig = mm.step

    def step(va):
        seen.add(va)
        return orig(va)

    mm.step = step
    for c in cases_b[::3]:
        run_case_b(mm, c, ub[c["body"]])
    cov_b = []
    for va in sorted(ub) + writers + sorted({ub[v]["hdr"] for v in ub}):
        insns = [v for v, _ in vd.sweep(vimage, va, ext[va])]
        cov_b.append((va, len(insns), sum(1 for v in insns if v in seen)))

    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    lines = ["body\tfde_end\tinstructions\tcopy_family\tlayout\tstride\tflag_offset\tconfig_offsets\theader_writer\t"
             "direct_element\tcompound_element\tcompound_end\text_message_at\text_message_len\telement_kind"]
    for r in rows_all:
        fam, layout, stride = wide[r["va"]]
        lines.append(f"{r['va']:#x}\t{r['end']:#x}\t{r['insns']}\t{fam}\t{layout}\t{stride:#x}\t{r['flag']:#x}\t"
                     f"{','.join(f'{o:#x}' for o in r['cfg_offsets']) or '-'}\t{r['hdr']:#x}\t{r['direct']:#x}\t"
                     f"{r['compound']:#x}\t{r['end_fn']:#x}\t{r['msg'][0]:#x}\t{r['msg'][1]}\t"
                     f"{'uint-real' if r['va'] in ub else 'stub'}")
    (out / "bodies.tsv").write_text("\n".join(lines) + "\n")

    lines = ["body\tfde_size\tcopy_family_layout\tcompound_end_calls\tstatus"]
    for va, size, fl, ncalls, status in scan:
        st = "first-packet" if va in merged else "wide" if va in wide else "excluded" if status.startswith("excluded") \
            else "skipped: " + skipped[va]
        lines.append(f"{va:#x}\t{size}\t{fl}\t{ncalls}\t{st}")
    (out / "scan.tsv").write_text("\n".join(lines) + "\n")

    lines = ["body\tcase\tname_hex\tlength\tconfig\tfault_event\toom\troom\tprefix\tout_len\tout_sha256\tresult\tevents\treserves"]
    for c, got, _ in results:
        if c["k"] % 8 not in (0, 3, 5, 6):
            continue
        evs = got["events"]
        short = ",".join(e[0][0] for e in evs[:12]) + ("+" + str(len(evs) - 12) if len(evs) > 12 else "")
        lines.append("\t".join([f"{c['body']:#x}", str(c["k"]), hexs(c["name"]), f"{c['n']:#x}", c["cfg"].hex(),
                                "-" if c["fault"] is None else str(c["fault"]), "1" if c["oom"] else "0",
                                str(c["room"]), hexs(c["prefix"]), str(len(got["out"])),
                                hashlib.sha256(got["out"]).hexdigest()[:16], got["result"].hex(), short or "-",
                                str(len(got["reserves"]))]))
    (out / "cases-sample.tsv").write_text("\n".join(lines) + "\n")

    lines = ["body\tcase\tname_hex\tlength\tconfig\tfault_event\toom\tout_len\tout_sha256\tresult\twu_calls\tfirst_values"]
    for c, got, _ in results_b:
        if c["k"] % 8 not in (0, 3, 5):
            continue
        wus = [e for e in got["events"] if e[0] == "wu"]
        lines.append("\t".join([f"{c['body']:#x}", str(c["k"]), hexs(c["name"]), f"{c['n']:#x}", c["cfg"].hex(),
                                "-" if c["fault"] is None else str(c["fault"]), "1" if c["oom"] else "0",
                                str(len(got["out"])), hashlib.sha256(got["out"]).hexdigest()[:16], got["result"].hex(),
                                str(len(wus)), ",".join(f"{e[1]:#x}" for e in wus[:4]) or "-"]))
    (out / "uint-cases-sample.tsv").write_text("\n".join(lines) + "\n")

    lines = ["family\tcontrol\tdetected\tfirst_failing_case_index"]
    for fam, name, hit in ctrl:
        lines.append(f"{fam}\t{name}\t{'yes' if hit is not None else 'NO'}\t{'-' if hit is None else hit}")
    (out / "controls.tsv").write_text("\n".join(lines) + "\n")

    lines = ["writer\tcontrol\tnote"]
    for fam, name, hit in undet_b:
        lines.append(f"{name.split('@')[1]}\t{name.split('@')[0]}\tOk(Marker) result byte of write_uint; every body drops it")
    (out / "undetected-sites.tsv").write_text("\n".join(lines) + "\n")

    lines = ["function\trole\tinstructions\texecuted"]
    for va, n, hit in cov_a:
        lines.append(f"{va:#x}\t{'body' if va in wide else 'real-callee'}\t{n}\t{hit}")
    for va, n, hit in cov_b:
        role = "uint-body" if va in ub else "uint-writer" if va in writers else "real-callee"
        lines.append(f"{va:#x}\t{role}\t{n}\t{hit}")
    (out / "coverage.tsv").write_text("\n".join(lines) + "\n")

    digest_b = hashlib.sha256()
    kinds_b = {}
    for c, got, _ in results_b:
        digest_b.update(got["out"] + got["result"])
        p = model_b(c, ub[c["body"]])
        if vd.is_ext(c["name"]):
            kind = "ext_error"
        elif p["boundary"]:
            kind = "alloc_error"
        elif seq.buffered(c["n"]):
            kind = "buffered_fault" if p["result"] else "buffered_ok"
        else:
            kind = "direct_fault" if p["result"] else "direct_ok"
        kinds_b[kind] = kinds_b.get(kind, 0) + 1
    ncases = len(results) + len(results_b)
    summary = {
        "binary_sha256": SHA256,
        "first_packet_bodies": len(merged),
        "scan_members": len(scan),
        "wide_bodies": len(wide),
        "skipped_members": len(skipped),
        "uint_real_bodies": len(ub),
        "uint_writers": [f"{w:#x}" for w in writers],
        "body_instructions": sum(r["insns"] for r in rows),
        "body_instructions_executed": sum(h for v, _, h in cov_a if v in wide),
        "stub_cases": len(results),
        "uint_cases": len(results_b),
        "case_kinds_stub": dict(sorted(kinds.items())),
        "case_kinds_uint": dict(sorted(kinds_b.items())),
        "mismatches": 0,
        "outputs_sha256_stub": digest.hexdigest(),
        "outputs_sha256_uint": digest_b.hexdigest(),
        "controls": len(ctrl),
        "controls_detected": sum(1 for _, _, h in ctrl if h is not None),
        "uint_flip_sites_undetected": len(undet_b),
    }
    if summary["controls_detected"] != summary["controls"]:
        missed = [n for _, n, h in ctrl if h is None]
        fail(f"negative controls not detected: {missed}")
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out / "measure.json").write_text(json.dumps(
        {"cases": ncases, "negative_controls": summary["controls"], "negative_detected": summary["controls_detected"]},
        indent=2, sort_keys=True) + "\n")
    return summary


def range_controls(image, ext, wide, merged):
    """Bad declarations and a damaged binary must be refused."""
    _exact_obj(image, "image")
    _exact_dict(ext, "ext")
    _exact_value(ext, "ext")
    _exact_dict(wide, "wide")
    _exact_value(wide, "wide")
    _exact_dict(merged, "merged")
    _exact_value(merged, "merged")
    out = []
    va = sorted(wide)[0]
    fam, layout, stride = wide[va]
    other_layout = "a" if layout == "b" else "b"
    other_fam = "419" if fam != "419" else "226"
    for label, decl in (("stride-wrong", (fam, layout, stride + 0x10)), ("layout-wrong", (fam, other_layout, stride)),
                        ("family-wrong", (other_fam, layout, stride))):
        seq.BODIES[va] = decl
        try:
            seq.body_facts(image, ext, va)
            out.append(("range", f"declared-{label}", None))
        except seq.ToolError:
            out.append(("range", f"declared-{label}", 0))
        finally:
            del seq.BODIES[va]
    seq.BODIES[va + 1] = (fam, layout, stride)
    try:
        seq.extents(image)
        out.append(("range", "body-not-fde-start", None))
    except seq.ToolError:
        out.append(("range", "body-not-fde-start", 0))
    finally:
        del seq.BODIES[va + 1]
    try:
        seq.Image(image.data[:-1] + bytes([image.data[-1] ^ 1]))
        out.append(("range", "binary-digest", None))
    except seq.ToolError:
        out.append(("range", "binary-digest", 0))
    # a first-packet body must never be re-listed as wide
    out.append(("range", "first-packet-body-relisted", 0 if not set(wide) & set(merged) else None))
    return out


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--per-body", type=int, default=PER_BODY)
    ap.add_argument("--per-uint", type=int, default=PER_UINT)
    args = ap.parse_args(argv)
    try:
        summary = generate(args.out, args.per_body, args.per_uint)
    except ERRORS as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

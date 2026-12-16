#!/usr/bin/env python3
"""Digest-bound static evidence for node115 TC reduction; never executes target code."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elf_index import sections
from fde_extents import eh_frame_records
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-tc-parallel-abort-115'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CORE = (0x5b37b70, 0x5b3bd10, 0x564c120, 0x564c4b0, 0x564b510, 0x5aac2c0, 0x5b3dde0)
CONTEXT = (0x5942cc0, 0x5960390, 0x59defb0, 0x59eedf0, 0x59ee480,
           0x5bbd780, 0x5bbc210, 0x56365d0, 0x5b12050, 0x6355830, 0x635de30,
           0x595e5c0, 0x4dffc40, 0x595bc40, 0x595fd20, 0x4da8e80, 0x57e8bd0)
ANCHORS = {
    'inline-cancel-read':0x5b37ba0, 'pointer-cancel-read':0x5b3bd40,
    'inline-success-store':0x5b37ba8, 'pointer-success-store':0x5b3bd48,
    'inline-half':0x5b37bb8, 'pointer-half':0x5b3bd58,
    'inline-minimum-branch':0x5b37bbe, 'pointer-minimum-branch':0x5b3bd5e,
    'inline-worker-count':0x5b37d8c, 'pointer-worker-count':0x5b3bea3,
    'inline-worker-maximum':0x5b37d9c, 'pointer-worker-maximum':0x5b3beb3,
    'inline-underflow':0x5b37db6, 'pointer-underflow':0x5b3becd,
    'inline-stride':0x564c183, 'pointer-stride':0x564c503,
    'inline-value-offset':0x564c18c, 'pointer-value-pointer':0x564c50f,
    'inline-stop':0x564c1ad, 'pointer-stop':0x564c52d,
    'inline-flag-write':0x564c3a2, 'pointer-flag-write':0x564c722,
    'inline-post-read':0x564c435, 'pointer-post-read':0x564c7b5,
    'closure-allocation':0x5942cf6, 'closure-round-offset':0x5942cef,
    'closure-key-tail':0x5942d2a, 'closure-message-tag':0x5942d38,
    'closure-failure-tag':0x5942d5d, 'closure-success-tag':0x5942d58,
    'caller-maximum':0x5960624, 'caller-round-branch':0x5960700,
    'caller-quorum-branch':0x5960720, 'caller-nested-check':0x5960730,
    'entry-clear-flag':0x564b51b, 'entry-representation':0x564b550,
    'flat-capacity-branch':0x5b3de29, 'flat-minimum':0x5b3de61,
    'flat-count-size':0x5b3de97, 'outer-tls-offset':0x5aac31b,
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
    _exact_dict(ANCHORS, "anchors")
    _exact_pinned(ANCHORS, "anchors")
    _exact_tuple(CONTEXT, "context")
    _exact_pinned(CONTEXT, "context")
    _exact_tuple(CORE, "core")
    _exact_pinned(CORE, "core")
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 512, -(1 << 512))
    _exact_int(CS_GRP_CALL, "cs grp call", 1 << 512, -(1 << 512))
    _exact_int(CS_GRP_JUMP, "cs grp jump", 1 << 512, -(1 << 512))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(X86_OP_IMM, "x86 op imm", 1 << 512, -(1 << 512))
    _exact_int(X86_OP_MEM, "x86 op mem", 1 << 512, -(1 << 512))
    _exact_int(X86_REG_RIP, "x86 reg rip", 1 << 512, -(1 << 512))

def digest(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


class Elf:
    def __init__(self, data):
        if data is not None:
            _exact_image_data(data, "data")
        self.data = data
        self.sections = sections(data)
        self.cies, self.fdes = eh_frame_records(data, self.sections)
        self.relas = []
        self.symbols = {}
        shoff = struct.unpack_from('<Q', data, 40)[0]
        stride, count = struct.unpack_from('<HH', data, 58)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * stride)
                   for i in range(count)]
        for sec in self.sections:
            if sec['type'] != 4:
                continue
            h = headers[self.sections.index(sec)]
            symbols = headers[h[6]]
            names = headers[symbols[6]]
            for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
                address, info, addend = struct.unpack_from('<QQq', data, off)
                symbol = info >> 32
                name = None
                if symbol:
                    symoff = symbols[4] + symbol * symbols[9]
                    noff = struct.unpack_from('<I', data, symoff)[0]
                    begin = names[4] + noff
                    name = data[begin:data.index(b'\0', begin)].decode('ascii')
                self.relas.append(dict(address=address, kind=info & 0xffffffff,
                                       addend=addend, symbol=name, file_offset=off))

    def section(self, va, size=1):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        found = [s for s in self.sections
                 if s['address'] <= va and va + size <= s['address'] + s['size']]
        if len(found) != 1:
            raise ValueError(f'ambiguous/unmapped span {va:#x}+{size}')
        return found[0]

    def read(self, va, size):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        if size is not None:
            _exact_int(size, "size", 1 << 512, -(1 << 512))
        sec = self.section(va, size)
        if sec['type'] == 8:
            return bytes(size)
        off = sec['offset'] + va - sec['address']
        return self.data[off:off + size]

    def fde(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        found = [f for f in self.fdes if f['start'] == va]
        if len(found) != 1:
            raise ValueError(f'nonunique FDE start {va:#x}')
        return found[0]

    def record(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        length = struct.unpack('<I', self.read(va, 4))[0]
        return self.read(va, length + 4).hex()

    def relas_at(self, start, size):
        _exact_int(start, "start", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        return [r for r in self.relas if r['address'] < start + size
                and start < r['address'] + 8]


def decoder():
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return md


def body(elf, fde):
    _exact_obj(elf, "elf")
    _exact_dict(fde, "fde")
    raw = elf.read(fde['start'], fde['end'] - fde['start'])
    insns = list(decoder().disasm(raw, fde['start']))
    if sum(i.size for i in insns) != len(raw):
        raise ValueError('incomplete decoding')
    starts = {i.address for i in insns}
    rows, edges, reads = [], [], {}
    for i in insns:
        rows.append([i.address, i.bytes.hex(), i.mnemonic, i.op_str])
        if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
            item = dict(site=i.address, kind=i.mnemonic, operand=i.op_str)
            if i.operands[0].type == X86_OP_IMM:
                dest = i.operands[0].imm
                item['target'] = dest
                if fde['start'] <= dest < fde['end'] and dest not in starts:
                    raise ValueError('branch enters instruction interior')
            edges.append(item)
        for op in i.operands:
            if op.type != X86_OP_MEM or op.mem.base != X86_REG_RIP:
                continue
            address = i.address + i.size + op.mem.disp
            size = op.size if i.mnemonic != 'lea' else 1
            sec = elf.section(address, size)
            row = dict(address=address, size=size, section=sec['name'],
                       hex=elf.read(address, size).hex(),
                       relocations=elf.relas_at(address, size))
            reads[(address, size)] = row
            if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
                edges[-1]['slot'] = address
                edges[-1]['slot_word'] = int.from_bytes(elf.read(address, 8), 'little')
                edges[-1]['relocations'] = elf.relas_at(address, 8)
                relative = [r for r in edges[-1]['relocations'] if r['address'] == address and r['kind'] == 8]
                if len(relative) == 1:
                    # The file's zero-filled GOT word is not the relocated value.
                    # This is a linked VA addend, not an observed runtime pointer.
                    edges[-1]['linked_target'] = relative[0]['addend']
    return dict(**fde, length=len(raw), sha256=digest(raw), hex=raw.hex(),
                fde_hex=elf.record(fde['fde']), cie_hex=elf.record(fde['cie']),
                instructions=rows, edges=edges, rip_operands=list(reads.values()))


def incoming(elf, targets):
    """Raw opcode candidates are admitted only after full containing-FDE decode."""
    _exact_obj(elf, "elf")
    if type(targets) not in (list, tuple, set, frozenset):
        raise ValueError("targets must be an exact container")
    targets = set(targets)
    slots = {r['address'] for r in elf.relas
             if r['kind'] == 8 and r['addend'] in targets}
    candidates = set()
    for sec in elf.sections:
        if not sec['flags'] & 4 or sec['type'] == 8:
            continue
        raw = elf.read(sec['address'], sec['size'])
        for opcode, width, wanted in ((b'\xe8', 5, targets), (b'\xe9', 5, targets),
                                      (b'\xff\x15', 6, slots), (b'\xff\x25', 6, slots)):
            pos = raw.find(opcode)
            while pos >= 0:
                if pos + width <= len(raw):
                    dest = sec['address'] + pos + width + struct.unpack_from('<i', raw, pos + len(opcode))[0]
                    if dest in wanted:
                        candidates.add(sec['address'] + pos)
                pos = raw.find(opcode, pos + 1)
    admitted, covered = [], set()
    for f in elf.fdes:
        if not any(f['start'] <= a < f['end'] for a in candidates):
            continue
        b = body(elf, f)
        sites = [e for e in b['edges'] if e.get('target') in targets or e.get('slot') in slots]
        if sites:
            admitted.append(dict(start=f['start'], sites=sites, body=b))
            covered.update(e['site'] for e in sites)
    return dict(callers=admitted, rejected_raw_candidates=sorted(candidates - covered),
                scope='E8/E9 and FF15/FF25 only; no complete indirect reachability claim')


def anchor_facts(elf):
    _exact_obj(elf, "elf")
    facts={}
    for name,address in ANCHORS.items():
        i=next(decoder().disasm(elf.read(address,15),address))
        facts[name]=dict(address=address,hex=i.bytes.hex(),mnemonic=i.mnemonic,
                         immediates=[o.imm for o in i.operands if o.type==X86_OP_IMM],
                         memory_displacements=[o.mem.disp for o in i.operands if o.type==X86_OP_MEM])
    return facts


def capture(data):
    _exact_image_data(data, "data")
    elf = Elf(data)
    bodies = [body(elf, elf.fde(a)) for a in CORE + CONTEXT]
    inc = incoming(elf, CORE + (0x5942cc0,))
    # First-order outgoing targets remain boundaries. Binding a complete callee
    # does not assign its semantics or recursively close its runtime.
    destinations = {e.get('linked_target', e.get('target'))
                    for b in bodies for e in b['edges']
                    if e['kind'] == 'call' or (e['kind'] == 'jmp' and
                       not b['start'] <= e.get('target', b['start']) < b['end'])}
    tls_writers=[r for r in elf.relas_at(0x64b7070,8) if r['address']==0x64b7070 and r['kind']==8]
    if len(tls_writers)!=1: raise ValueError('no-TLS adapter data writer')
    destinations.add(tls_writers[0]['addend'])
    boundaries = []
    for address in sorted(d for d in destinations if d is not None):
        exact = [f for f in elf.fdes if f['start'] == address]
        if len(exact) == 1:
            f = exact[0]
            raw = elf.read(address, f['end'] - address)
            boundaries.append(dict(address=address, fde=f, hex=raw.hex(), sha256=digest(raw),
                                   fde_hex=elf.record(f['fde']), cie_hex=elf.record(f['cie'])))
        else:
            # PLT stubs are 16-byte linked slots, not invented FDEs.
            sec = elf.section(address)
            n = min(16, sec['address'] + sec['size'] - address)
            raw = elf.read(address, n)
            ins = list(decoder().disasm(raw, address))
            refs = []
            for i in ins:
                for op in i.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                        a = i.address + i.size + op.mem.disp
                        refs.append(dict(address=a, relocations=elf.relas_at(a, op.size)))
            boundaries.append(dict(address=address, section=sec['name'], exact_fdes=len(exact),
                                   hex=raw.hex(), sha256=digest(raw), rip_operands=refs))
    # Bind full panic descriptors and the selected embedded vendored source path;
    # read actual RELATIVE addends, never treat on-disk zero words as pointers.
    data_spans = []
    for address, length in ((0x64bcbd8,24),(0x64bcbf0,24),(0x64bcb00,24),
                            (0x93ebae,19),(0x93ed0f,47),(0x443234,64),(0x64b7070,8)):
        data_spans.append(dict(address=address, length=length, hex=elf.read(address,length).hex(),
                               relocations=elf.relas_at(address,length)))
    for descriptor in (0x64bcbd8, 0x64bcbf0, 0x64bcb00):
        writers = [r for r in elf.relas_at(descriptor,8) if r['address']==descriptor and r['kind']==8]
        if len(writers)!=1:
            raise ValueError('panic source descriptor writer')
        address=writers[0]['addend'];length=int.from_bytes(elf.read(descriptor+8,8),'little')
        data_spans.append(dict(address=address,length=length,hex=elf.read(address,length).hex(),
                               relocations=elf.relas_at(address,length)))
    all_lsda=sorted({f['lsda'] for f in elf.fdes if f['lsda'] is not None})
    lsda_ranges=[]
    for address in sorted({b['lsda'] for b in bodies if b['lsda'] is not None}):
        sec=elf.section(address)
        next_addresses=[a for a in all_lsda if address<a<sec['address']+sec['size']]
        end=min(next_addresses) if next_addresses else sec['address']+sec['size']
        raw=elf.read(address,end-address)
        lsda_ranges.append(dict(address=address,end=end,hex=raw.hex(),sha256=digest(raw),
                                boundary='next referenced LSDA or section end; unwind semantics unclaimed'))
    return dict(schema=1, target_sha256=digest(data), target_size=len(data),
                fde_count=len(elf.fdes), cie_count=len(elf.cies), relocation_count=len(elf.relas),
                bodies=bodies, incoming=inc, outgoing_boundaries=boundaries,
                naming_relocations=[r for r in elf.relas if r['kind'] == 8 and r['addend'] in CORE + CONTEXT],
                data_spans=data_spans, lsda_ranges=lsda_ranges,
                data_indirect_edge=dict(data_slot=0x64b7070,consumer_site=0x4f0c248,
                                         writer=tls_writers[0],scope='actual adapter call [rsi]; TLS initializer semantics remain opaque'),
                anchor_facts=anchor_facts(elf),
                fde_overlaps={str(b['start']):[f for f in elf.fdes if f['start']<b['end'] and b['start']<f['end']]
                              for b in bodies})


def verify(data, expected):
    _exact_image_data(data, "data")
    _exact_dict(expected, "expected")
    if digest(data) != SHA256:
        raise ValueError('wrong complete target digest')
    actual = capture(data)
    if actual != expected:
        raise ValueError('bytes/FDE/CIE/CFG/relocations/data/caller bindings differ')
    return dict(target_sha256=SHA256, core_fdes=len(CORE),
                core_bytes=sum(b['length'] for b in actual['bodies'] if b['start'] in CORE),
                context_fdes=len(CONTEXT), incoming_fdes=len(actual['incoming']['callers']),
                incoming_sites=sum(len(c['sites']) for c in actual['incoming']['callers']),
                opaque_boundary_count=len(actual['outgoing_boundaries']))


def main():
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target', type=Path, default=TARGET)
    args = p.parse_args()
    with gzip.open(PACKET / 'bindings.json.gz', 'rt') as f:
        expected = json.load(f)
    print(json.dumps(verify(args.target.read_bytes(), expected), indent=2))


if __name__ == '__main__':
    main()

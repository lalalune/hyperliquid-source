#!/usr/bin/env python3
'''Node #115 .eh_frame CIE identity and FDE start/extent census checker.

The checker reads artifacts/node/115/hl-node in place. The captured target is
never copied, executed, emulated or reached over a network. After the size and
SHA-256 authenticate, it re-derives the CIE records, the per-CIE FDE counts,
the terminator offset and the FDE start-address/extent census directly from
the pinned .eh_frame bytes and compares every derived value with the recorded
packet research/work-items/RE-001-node115-ehframe-cie-census/evidence.json.

Usage:
  python3 tools/foundation_ehframe_cie_census.py            verify the packet
  python3 tools/foundation_ehframe_cie_census.py --derive   print derived values

Exit 0 means every recorded value matched the target bytes. A mismatch, a
missing packet or a corrupted input exits 1 with a reason on stderr.
'''

import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
EVIDENCE = (ROOT / 'research' / 'work-items'
            / 'RE-001-node115-ehframe-cie-census' / 'evidence.json')
TARGET_SIZE = 105896032
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EH_FRAME_VA = 0xca6ed8
EH_FRAME_SIZE = 7803772
TEXT_VA = 0x1419300
TEXT_SIZE = 83719936
MASK64 = (1 << 64) - 1
NUL = bytes([0])
ELF_MAGIC = bytes([0x7f, 0x45, 0x4c, 0x46])


class CheckError(Exception):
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
    _exact_int(EH_FRAME_SIZE, "eh frame size", 1 << 512, -(1 << 512))
    _exact_int(EH_FRAME_VA, "eh frame va", 1 << 512, -(1 << 512))
    _exact_bytes(ELF_MAGIC, "elf magic")
    _exact_path(EVIDENCE, "evidence")
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_bytes(NUL, "nul")
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_int(TEXT_SIZE, "text size", 1 << 512, -(1 << 512))
    _exact_int(TEXT_VA, "text va", 1 << 512, -(1 << 512))

def uleb(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    result = 0
    shift = 0
    while True:
        if off >= len(buf):
            raise CheckError('truncated ULEB128 at 0x%x' % off)
        byte = buf[off]
        off += 1
        result |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return result, off
        shift += 7
        if shift > 63:
            raise CheckError('oversized ULEB128 ending at 0x%x' % off)


def sleb(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    result = 0
    shift = 0
    while True:
        if off >= len(buf):
            raise CheckError('truncated SLEB128 at 0x%x' % off)
        byte = buf[off]
        off += 1
        result |= (byte & 0x7f) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, off
        if shift > 63:
            raise CheckError('oversized SLEB128 ending at 0x%x' % off)


def read_encoded(buf, off, enc, field_va):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    _exact_int(enc, "enc", 1 << 512, -(1 << 512))
    _exact_int(field_va, "field_va", 1 << 512, -(1 << 512))
    fmt = enc & 0x0f
    app = enc & 0x70
    if fmt == 0x01:
        val = struct.unpack_from('<Q', buf, off)[0]
        off += 8
    elif fmt == 0x02:
        val = struct.unpack_from('<H', buf, off)[0]
        off += 2
    elif fmt == 0x03:
        val = struct.unpack_from('<I', buf, off)[0]
        off += 4
    elif fmt == 0x04:
        val = struct.unpack_from('<Q', buf, off)[0]
        off += 8
    elif fmt == 0x09:
        val, off = sleb(buf, off)
    elif fmt == 0x0a:
        val = struct.unpack_from('<h', buf, off)[0]
        off += 2
    elif fmt == 0x0b:
        val = struct.unpack_from('<i', buf, off)[0]
        off += 4
    elif fmt == 0x0c:
        val = struct.unpack_from('<q', buf, off)[0]
        off += 8
    else:
        raise CheckError('unsupported DW_EH_PE format 0x%02x at 0x%x' % (fmt, off))
    if app == 0x10:
        val = (val + field_va) & MASK64
    elif app != 0x00:
        raise CheckError('unsupported DW_EH_PE application 0x%02x' % app)
    return val, off


def elf_sections(data):
    _exact_image_data(data, "data")
    if data[:4] != ELF_MAGIC:
        raise CheckError('target is not an ELF file')
    if data[4] != 2 or data[5] != 1:
        raise CheckError('target is not ELF64 little-endian')
    shoff = struct.unpack_from('<Q', data, 0x28)[0]
    shentsize = struct.unpack_from('<H', data, 0x3a)[0]
    shnum = struct.unpack_from('<H', data, 0x3c)[0]
    shstrndx = struct.unpack_from('<H', data, 0x3e)[0]
    if shentsize != 64:
        raise CheckError('unexpected section header size %d' % shentsize)
    if shnum <= 0 or shstrndx >= shnum:
        raise CheckError('invalid section header table')
    headers = []
    for index in range(shnum):
        base = shoff + index * shentsize
        name, stype, flags, addr, offset, size = struct.unpack_from(
            '<IIQQQQ', data, base)
        headers.append({'name_offset': name, 'type': stype, 'flags': flags,
                        'addr': addr, 'offset': offset, 'size': size})
    strtab = headers[shstrndx]
    sections = {}
    for header in headers:
        start = strtab['offset'] + header['name_offset']
        try:
            stop = data.index(NUL, start)
        except ValueError:
            raise CheckError('unterminated section name at 0x%x' % start)
        header['name'] = data[start:stop].decode('latin-1')
        sections.setdefault(header['name'], header)
    return sections


def parse_eh_frame(buf, eh_va):
    _exact_image_data(buf, "buf")
    _exact_int(eh_va, "eh_va", 1 << 512, -(1 << 512))
    cies = []
    by_offset = {}
    fdes = []
    pos = 0
    terminator = None
    total = len(buf)
    while pos + 4 <= total:
        length = struct.unpack_from('<I', buf, pos)[0]
        if length == 0:
            terminator = pos
            break
        if length == 0xffffffff:
            raise CheckError('64-bit .eh_frame record at 0x%x' % pos)
        body = pos + 4
        end = body + length
        if end > total:
            raise CheckError('record at 0x%x overruns .eh_frame' % pos)
        raw = buf[pos:end]
        ident = struct.unpack_from('<I', buf, body)[0]
        if ident == 0:
            cur = body + 4
            version = buf[cur]
            cur += 1
            try:
                stop = buf.index(NUL, cur)
            except ValueError:
                raise CheckError('unterminated CIE augmentation at 0x%x' % cur)
            augmentation = buf[cur:stop].decode('latin-1')
            cur = stop + 1
            code_align, cur = uleb(buf, cur)
            data_align, cur = sleb(buf, cur)
            ra_register, cur = uleb(buf, cur)
            fde_encoding = None
            lsda_encoding = None
            personality_encoding = None
            personality_va = None
            if augmentation[:1] == 'z':
                _, cur = uleb(buf, cur)
                cursor = cur
                for char in augmentation[1:]:
                    if char == 'R':
                        fde_encoding = buf[cursor]
                        cursor += 1
                    elif char == 'L':
                        lsda_encoding = buf[cursor]
                        cursor += 1
                    elif char == 'P':
                        personality_encoding = buf[cursor]
                        cursor += 1
                        personality_va, cursor = read_encoded(
                            buf, cursor, personality_encoding, eh_va + cursor)
                    elif char == 'S':
                        continue
                    else:
                        break
            entry = {
                'section_offset': '0x%x' % pos,
                'version': version,
                'augmentation': augmentation,
                'code_align': code_align,
                'data_align': data_align,
                'ra_register': ra_register,
                'fde_encoding': ('0x%02x' % fde_encoding
                                 if fde_encoding is not None else None),
                'lsda_encoding': ('0x%02x' % lsda_encoding
                                  if lsda_encoding is not None else None),
                'personality_encoding': ('0x%02x' % personality_encoding
                                         if personality_encoding is not None else None),
                'personality_va': ('0x%x' % personality_va
                                   if personality_va is not None else None),
                'record_hex': raw.hex(),
                'record_sha256': hashlib.sha256(raw).hexdigest(),
                'fde_count': 0,
            }
            cies.append(entry)
            by_offset[pos] = entry
        else:
            cie_offset = body - ident
            cie = by_offset.get(cie_offset)
            if cie is None:
                raise CheckError('FDE at 0x%x references unparsed CIE at 0x%x'
                                 % (pos, cie_offset))
            cursor = body + 4
            enc = int(cie['fde_encoding'], 16) if cie['fde_encoding'] else 0
            start_va, cursor = read_encoded(buf, cursor, enc, eh_va + cursor)
            fmt = enc & 0x0f
            if fmt == 0:
                fmt = 0x03
            size, cursor = read_encoded(buf, cursor, fmt, 0)
            if cie['augmentation'][:1] == 'z':
                aug_len, cursor = uleb(buf, cursor)
                cursor += aug_len
            cie['fde_count'] += 1
            fdes.append({'cie_offset': '0x%x' % cie_offset,
                         'start_va': start_va, 'size': size})
        pos = end
    return cies, fdes, terminator


def derive(data):
    _exact_image_data(data, "data")
    _exact_tables()
    sections = elf_sections(data)
    if '.eh_frame' not in sections:
        raise CheckError('target has no .eh_frame section')
    if '.text' not in sections:
        raise CheckError('target has no .text section')
    eh = sections['.eh_frame']
    text = sections['.text']
    if eh['addr'] != EH_FRAME_VA:
        raise CheckError('.eh_frame VA 0x%x != pinned 0x%x' % (eh['addr'], EH_FRAME_VA))
    if eh['size'] != EH_FRAME_SIZE:
        raise CheckError('.eh_frame size %d != pinned %d' % (eh['size'], EH_FRAME_SIZE))
    if eh['offset'] + eh['size'] > len(data):
        raise CheckError('.eh_frame extent overruns the target file')
    if text['addr'] != TEXT_VA or text['size'] != TEXT_SIZE:
        raise CheckError('.text bounds differ from the pinned 0x%x/0x%x'
                         % (TEXT_VA, TEXT_SIZE))
    eh_bytes = data[eh['offset']:eh['offset'] + eh['size']]
    cies, fdes, terminator = parse_eh_frame(eh_bytes, eh['addr'])
    if not cies:
        raise CheckError('no CIE records derived from .eh_frame')
    if not fdes:
        raise CheckError('no FDE records derived from .eh_frame')
    counted = sum(cie['fde_count'] for cie in cies)
    if counted != len(fdes):
        raise CheckError('per-CIE FDE counts total %d, records %d'
                         % (counted, len(fdes)))

    starts = [fde['start_va'] for fde in fdes]
    counts = Counter(starts)
    distinct = sorted(counts)
    duplicates = sorted(va for va, count in counts.items() if count > 1)
    text_lo = text['addr']
    text_hi = text['addr'] + text['size']
    in_text = sum(1 for va in starts if text_lo <= va < text_hi)
    ordered = sorted((fde['start_va'], fde['size']) for fde in fdes)
    overlaps = 0
    covered = 0
    previous_end = -1
    for start, size in ordered:
        if start < previous_end:
            overlaps += 1
        covered += size
        if start + size > previous_end:
            previous_end = start + size

    identities = {}
    for cie in cies:
        key = (cie['version'], cie['augmentation'], cie['code_align'],
               cie['data_align'], cie['ra_register'], cie['fde_encoding'],
               cie['lsda_encoding'], cie['personality_encoding'],
               cie['personality_va'])
        slot = identities.setdefault(key, {
            'version': key[0], 'augmentation': key[1], 'code_align': key[2],
            'data_align': key[3], 'ra_register': key[4],
            'fde_encoding': key[5], 'lsda_encoding': key[6],
            'personality_encoding': key[7], 'personality_va': key[8],
            'cie_records': 0, 'fdes': 0})
        slot['cie_records'] += 1
        slot['fdes'] += cie['fde_count']

    return {
        'task': 'RE-001',
        'question': ('Which CIE records support the node #115 .eh_frame, and what '
                     'start-address and extent census do their FDEs give?'),
        'target_sha256': TARGET_SHA256,
        'target_size': TARGET_SIZE,
        'eh_frame': {
            'va': '0x%x' % eh['addr'],
            'file_offset': '0x%x' % eh['offset'],
            'size': eh['size'],
            'cie_records': len(cies),
            'fde_records': len(fdes),
            'terminator_offset': ('0x%x' % terminator
                                  if terminator is not None else None),
        },
        'text': {'va': '0x%x' % text['addr'], 'size': text['size']},
        'cies': cies,
        'cie_identities': [identities[key] for key in sorted(identities, key=str)],
        'fde_census': {
            'record_count': len(fdes),
            'distinct_start_va': len(distinct),
            'duplicate_start_count': len(duplicates),
            'duplicate_starts_sample': ['0x%x' % va for va in duplicates[:10]],
            'starts_in_text': in_text,
            'starts_outside_text': len(fdes) - in_text,
            'extent_bytes_total': covered,
            'overlapping_extent_count': overlaps,
            'lowest_start_va': '0x%x' % distinct[0],
            'highest_start_va': '0x%x' % distinct[-1],
            'distinct_start_sha256': hashlib.sha256(
                chr(10).join('%x' % va for va in distinct).encode('ascii')).hexdigest(),
        },
    }


def compare(derived, recorded, path):
    if type(derived) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("derived must be exact")
    if type(recorded) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("recorded must be exact")
    _exact_str(path, "path")
    if isinstance(derived, dict):
        if not isinstance(recorded, dict):
            raise CheckError('recorded %s is not an object' % path)
        for key, value in derived.items():
            if key not in recorded:
                raise CheckError('recorded %s is missing field %r' % (path, key))
            compare(value, recorded[key], path + key + '.')
    elif isinstance(derived, list):
        if not isinstance(recorded, list):
            raise CheckError('recorded %s is not a list' % path)
        if len(recorded) != len(derived):
            raise CheckError('recorded %s has %d entries, derived %d'
                             % (path, len(recorded), len(derived)))
        for index, value in enumerate(derived):
            compare(value, recorded[index], path + str(index) + '.')
    elif recorded != derived:
        raise CheckError('recorded %s = %r, derived %r' % (path, recorded, derived))


def negative_controls(report):
    _exact_dict(report, "report")
    def cie_digest(candidate):
        candidate['cies'][0]['record_sha256'] = '0' * 64

    def cie_count(candidate):
        candidate['cies'][1]['fde_count'] += 1

    def extent_total(candidate):
        candidate['fde_census']['extent_bytes_total'] += 1

    def terminator(candidate):
        candidate['eh_frame']['terminator_offset'] = '0x0'

    def lowest_start(candidate):
        candidate['fde_census']['lowest_start_va'] = '0x1400000'

    controls = [('cie record digest', cie_digest),
                ('per-cie fde count', cie_count),
                ('extent total', extent_total),
                ('terminator offset', terminator),
                ('lowest start va', lowest_start)]
    for name, mutate in controls:
        candidate = json.loads(json.dumps(report))
        mutate(candidate)
        try:
            compare(report, candidate, '')
        except CheckError:
            continue
        raise CheckError('corruption control %r was not rejected' % name)
    try:
        authenticate(TARGET_SIZE + 1, TARGET_SHA256)
    except CheckError:
        pass
    else:
        raise CheckError('corruption control for the target size was not rejected')
    try:
        authenticate(TARGET_SIZE, '0' * 64)
    except CheckError:
        pass
    else:
        raise CheckError('corruption control for the target digest was not rejected')


def authenticate(size, digest):
    if size is not None:
        _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_str(digest, "digest")
    if size != TARGET_SIZE:
        raise CheckError('target size %d != pinned %d' % (size, TARGET_SIZE))
    if digest != TARGET_SHA256:
        raise CheckError('target digest %s != pinned %s' % (digest, TARGET_SHA256))


def main(argv):
    _exact_argv(argv)
    _exact_tables()
    derive_only = '--derive' in argv
    if not TARGET.is_file():
        raise CheckError('missing pinned target %s' % TARGET)
    data = TARGET.read_bytes()
    authenticate(len(data), hashlib.sha256(data).hexdigest())
    report = derive(data)
    if derive_only:
        print(json.dumps(report, indent=2))
        return 0
    if not EVIDENCE.is_file():
        raise CheckError('missing recorded packet %s' % EVIDENCE)
    recorded = json.loads(EVIDENCE.read_text(encoding='utf-8'))
    compare(report, recorded, '')
    negative_controls(report)
    print('PACKET OK: %s matches the derived .eh_frame census'
          % EVIDENCE.parent.name)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except CheckError as error:
        sys.stderr.write('CHECK FAILED: ' + str(error) + chr(10))
        sys.exit(1)

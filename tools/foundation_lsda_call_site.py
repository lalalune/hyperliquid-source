'''RE-001 node #115: one FDE-bound LSDA header and its call-site table.

Static read-only analysis of the pinned Linux x86-64 node #115 image. The
module authenticates artifacts/node/115/hl-node against its required SHA-256
and size, parses the ELF section table, walks .eh_frame CIEs and FDEs, selects
a concrete FDE whose CIE declares an LSDA pointer encoding, then decodes the
referenced .gcc_except_table LSDA header and the complete call-site table.

The target binary is never executed, copied or emulated.
'''

import hashlib
import json
import os
import struct
import sys

TARGET = os.path.join('artifacts', 'node', '115', 'hl-node')
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
NUL = bytes([0])
ELF_MAGIC = bytes([0x7F, 0x45, 0x4C, 0x46])
PE_OMIT = 0xFF
FORMAT_SIZE = {0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}
SIGNED_FORMATS = (0x0A, 0x0B, 0x0C)
REQUIRED_SECTIONS = ('.text', '.eh_frame', '.gcc_except_table')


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
    _exact_bytes(ELF_MAGIC, "elf magic")
    _exact_dict(FORMAT_SIZE, "format size")
    _exact_pinned(FORMAT_SIZE, "format size")
    _exact_bytes(NUL, "nul")
    _exact_int(PE_OMIT, "pe omit", 1 << 512, -(1 << 512))
    _exact_tuple(REQUIRED_SECTIONS, "required sections")
    _exact_pinned(REQUIRED_SECTIONS, "required sections")
    _exact_tuple(SIGNED_FORMATS, "signed formats")
    _exact_pinned(SIGNED_FORMATS, "signed formats")
    _exact_str(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def read_uleb(blob, pos):
    _exact_image_data(blob, "blob")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    value = 0
    shift = 0
    while True:
        if pos >= len(blob):
            raise ValueError('truncated uleb128 at offset %d' % pos)
        byte = blob[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, pos
        shift += 7
        if shift > 63:
            raise ValueError('uleb128 wider than 64 bits')


def read_sleb(blob, pos):
    _exact_image_data(blob, "blob")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    value = 0
    shift = 0
    while True:
        if pos >= len(blob):
            raise ValueError('truncated sleb128 at offset %d' % pos)
        byte = blob[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte & 0x80 == 0:
            if byte & 0x40:
                value -= 1 << shift
            return value, pos
        if shift > 63:
            raise ValueError('sleb128 wider than 64 bits')


def read_encoded(blob, pos, encoding, field_va, datarel_va=0, func_va=0):
    '''Decode one DW_EH_PE pointer; returns (value, next_pos, indirect).'''
    _exact_image_data(blob, "blob")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(encoding, "encoding", 1 << 512, -(1 << 512))
    _exact_int(field_va, "field_va", 1 << 512, -(1 << 512))
    _exact_int(datarel_va, "datarel_va", 1 << 512, -(1 << 512))
    _exact_int(func_va, "func_va", 1 << 512, -(1 << 512))
    if encoding == PE_OMIT:
        return None, pos, False
    fmt = encoding & 0x0F
    app = encoding & 0x70
    indirect = bool(encoding & 0x80)
    if fmt == 0x00:
        if pos + 8 > len(blob):
            raise ValueError('truncated absptr at offset %d' % pos)
        raw = int.from_bytes(blob[pos:pos + 8], 'little')
        pos += 8
    elif fmt == 0x01:
        raw, pos = read_uleb(blob, pos)
    elif fmt == 0x09:
        raw, pos = read_sleb(blob, pos)
    elif fmt in FORMAT_SIZE:
        size = FORMAT_SIZE[fmt]
        if pos + size > len(blob):
            raise ValueError('truncated encoded pointer at offset %d' % pos)
        raw = int.from_bytes(blob[pos:pos + size], 'little',
                             signed=fmt in SIGNED_FORMATS)
        pos += size
    else:
        raise ValueError('unsupported pointer encoding 0x%02x' % encoding)
    if app == 0x00:
        value = raw
    elif app == 0x10:
        value = field_va + raw
    elif app == 0x30:
        value = datarel_va + raw
    elif app == 0x40:
        value = func_va + raw
    else:
        raise ValueError('unsupported pointer application 0x%02x' % app)
    return value, pos, indirect


def parse_sections(data):
    _exact_image_data(data, "data")
    if data[:4] != ELF_MAGIC or data[4] != 2 or data[5] != 1:
        raise ValueError('not a little-endian ELF64 image')
    shoff = struct.unpack_from('<Q', data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3A)
    if shentsize < 64 or shnum == 0:
        raise ValueError('unusable section header table')
    sections = []
    for index in range(shnum):
        base = shoff + index * shentsize
        name_off, sh_type, flags, va, offset, size = struct.unpack_from(
            '<IIQQQQ', data, base)
        sections.append({'index': index, 'name_off': name_off,
                         'type': sh_type, 'flags': flags, 'va': va,
                         'offset': offset, 'size': size})
    strtab = sections[shstrndx]['offset']
    for section in sections:
        start = strtab + section['name_off']
        stop = data.index(NUL, start)
        section['name'] = data[start:stop].decode('utf-8')
    return sections


def parse_cie(blob, pos, base_va):
    _exact_image_data(blob, "blob")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    cie = {'version': blob[pos]}
    pos += 1
    stop = blob.index(NUL, pos)
    augmentation = blob[pos:stop].decode('ascii')
    pos = stop + 1
    cie['augmentation'] = augmentation
    address_size = 8
    segment_size = 0
    if cie['version'] >= 4:
        address_size = blob[pos]
        segment_size = blob[pos + 1]
        pos += 2
    code_align, pos = read_uleb(blob, pos)
    data_align, pos = read_sleb(blob, pos)
    if cie['version'] == 1:
        return_register = blob[pos]
        pos += 1
    else:
        return_register, pos = read_uleb(blob, pos)
    cie.update({'address_size': address_size, 'segment_size': segment_size,
                'code_alignment': code_align, 'data_alignment': data_align,
                'return_address_register': return_register,
                'fde_encoding': 0x00, 'lsda_encoding': PE_OMIT,
                'personality': None, 'augmentation_data_length': None})
    if augmentation.startswith('z'):
        aug_len, pos = read_uleb(blob, pos)
        aug_end = pos + aug_len
        cie['augmentation_data_length'] = aug_len
        for char in augmentation[1:]:
            if char == 'R':
                cie['fde_encoding'] = blob[pos]
                pos += 1
            elif char == 'L':
                cie['lsda_encoding'] = blob[pos]
                pos += 1
            elif char == 'P':
                encoding = blob[pos]
                pos += 1
                value, pos, indirect = read_encoded(
                    blob, pos, encoding, base_va + pos)
                cie['personality'] = {'encoding': encoding, 'value': value,
                                      'indirect': indirect}
            elif char in ('S', 'B', 'G'):
                continue
            else:
                raise ValueError('unsupported CIE augmentation %r' % char)
        pos = max(pos, aug_end)
    cie['size'] = pos
    return cie


def parse_fde(blob, pos, cie, base_va):
    _exact_image_data(blob, "blob")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_dict(cie, "cie")
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    encoding = cie['fde_encoding']
    entry, pos, entry_indirect = read_encoded(blob, pos, encoding, base_va + pos)
    length, pos, length_indirect = read_encoded(
        blob, pos, encoding & 0x0F, base_va + pos)
    fde = {'entry': entry, 'range': length, 'end': None,
           'initial_location_encoding': encoding,
           'initial_location_indirect': entry_indirect,
           'range_indirect': length_indirect,
           'augmentation_data_length': None, 'lsda': None}
    if entry is not None and length is not None:
        fde['end'] = entry + length
    if cie['augmentation'].startswith('z'):
        aug_len, pos = read_uleb(blob, pos)
        aug_end = pos + aug_len
        fde['augmentation_data_length'] = aug_len
        if 'L' in cie['augmentation'][1:]:
            value, pos, indirect = read_encoded(
                blob, pos, cie['lsda_encoding'], base_va + pos)
            fde['lsda'] = {'encoding': cie['lsda_encoding'], 'value': value,
                           'indirect': indirect}
        pos = max(pos, aug_end)
    return fde, pos


def walk_eh_frame(blob, base_va):
    _exact_image_data(blob, "blob")
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    cies = {}
    fdes = []
    pos = 0
    total = len(blob)
    while pos + 4 <= total:
        start = pos
        length = struct.unpack_from('<I', blob, pos)[0]
        pos += 4
        if length == 0:
            break
        if length == 0xFFFFFFFF:
            length = struct.unpack_from('<Q', blob, pos)[0]
            pos += 8
        record_end = pos + length
        if record_end > total:
            raise ValueError('record at offset %d overruns .eh_frame' % start)
        cie_pointer = struct.unpack_from('<I', blob, pos)[0]
        if cie_pointer == 0:
            cie = parse_cie(blob, pos + 4, base_va)
            cie['record_offset'] = start
            cie['record_bytes_hex'] = blob[start:record_end].hex()
            cies[start] = cie
        else:
            cie_offset = pos - cie_pointer
            cie = cies.get(cie_offset)
            if cie is None:
                raise ValueError('FDE at %d references unknown CIE %d'
                                 % (start, cie_offset))
            fde, _pos = parse_fde(blob, pos + 4, cie, base_va)
            fde['record_offset'] = start
            fde['cie_record_offset'] = cie_offset
            fde['record_bytes_hex'] = blob[start:record_end].hex()
            fdes.append(fde)
        pos = record_end
    return cies, fdes


def decode_lsda(blob, lsda_va, section_va):
    _exact_image_data(blob, "blob")
    _exact_int(lsda_va, "lsda_va", 1 << 512, -(1 << 512))
    _exact_int(section_va, "section_va", 1 << 512, -(1 << 512))
    pos = lsda_va - section_va
    if pos < 0 or pos >= len(blob):
        raise ValueError('LSDA pointer outside .gcc_except_table')
    header_start = pos
    lpstart_encoding = blob[pos]
    pos += 1
    lpstart_value = None
    if lpstart_encoding != PE_OMIT:
        lpstart_value, pos, _lp = read_encoded(
            blob, pos, lpstart_encoding, section_va + pos,
            datarel_va=section_va)
    ttype_encoding = blob[pos]
    pos += 1
    ttype_offset = None
    if ttype_encoding != PE_OMIT:
        ttype_offset, pos = read_uleb(blob, pos)
    call_site_encoding = blob[pos]
    pos += 1
    length_offset = pos - header_start
    table_length, pos = read_uleb(blob, pos)
    header_end = pos
    sites = []
    table_start = header_end
    remaining = table_length
    while remaining > 0:
        field_va = section_va + pos
        site_start, pos, _a = read_encoded(
            blob, pos, call_site_encoding, field_va)
        site_length, pos, _b = read_encoded(
            blob, pos, call_site_encoding, section_va + pos)
        landing, pos, _c = read_encoded(
            blob, pos, call_site_encoding, section_va + pos)
        action, pos = read_uleb(blob, pos)
        remaining = table_length - (pos - table_start)
        if remaining < 0:
            raise ValueError('call-site table overruns its declared length')
        sites.append({'index': len(sites),
                      'start_offset': site_start,
                      'byte_length': site_length,
                      'landing_pad': None if landing is None else '0x%x' % landing,
                      'action': action})
    if remaining != 0:
        raise ValueError('call-site table does not consume its length')
    return {'header': {
                'lpstart_encoding': lpstart_encoding,
                'lpstart_value': None if lpstart_value is None else '0x%x' % lpstart_value,
                'ttype_encoding': ttype_encoding,
                'ttype_offset': ttype_offset,
                'call_site_encoding': call_site_encoding,
                'call_site_table_length': table_length,
                'call_site_table_length_offset': length_offset,
                'call_site_table_offset': header_end - header_start,
                'header_bytes_hex': blob[header_start:header_end].hex()},
            'call_site_table_bytes_hex': blob[header_end:header_end + table_length].hex(),
            'call_sites': sites}


def negative_controls(eh_blob, eh_va, gcc_blob, gcc_va, lsda_va, record):
    _exact_image_data(eh_blob, "eh_blob")
    _exact_int(eh_va, "eh_va", 1 << 512, -(1 << 512))
    _exact_image_data(gcc_blob, "gcc_blob")
    _exact_int(gcc_va, "gcc_va", 1 << 512, -(1 << 512))
    _exact_int(lsda_va, "lsda_va", 1 << 512, -(1 << 512))
    _exact_dict(record, "record")
    results = []

    def expect_reject(name, func):
        try:
            func()
        except ValueError:
            results.append({'control': name, 'outcome': 'rejected'})
        else:
            results.append({'control': name, 'outcome': 'ACCEPTED'})

    corrupted = bytearray(eh_blob)
    corrupted[0:4] = (0xFFFFFFF0).to_bytes(4, 'little')
    expect_reject('eh-frame-record-length-overflow',
                  lambda: walk_eh_frame(bytes(corrupted), eh_va))
    expect_reject('lsda-pointer-outside-section',
                  lambda: decode_lsda(gcc_blob, gcc_va + len(gcc_blob), gcc_va))
    offset = lsda_va - gcc_va
    header = record['header']
    table_end = offset + header['call_site_table_offset'] + header['call_site_table_length']
    expect_reject('call-site-table-truncated',
                  lambda: decode_lsda(gcc_blob[:table_end - 1], lsda_va, gcc_va))
    mutated = bytearray(gcc_blob)
    length_pos = offset + header['call_site_table_length_offset']
    mutated[length_pos] = (header['call_site_table_length'] - 1) & 0x7F
    try:
        altered = decode_lsda(bytes(mutated), lsda_va, gcc_va)
    except ValueError:
        results.append({'control': 'declared-table-length-shortened',
                        'outcome': 'rejected'})
    else:
        if altered['header']['call_site_table_length'] != header['call_site_table_length']:
            results.append({'control': 'declared-table-length-shortened',
                            'outcome': 'changed'})
        else:
            results.append({'control': 'declared-table-length-shortened',
                            'outcome': 'UNCHANGED'})
    for entry in results:
        if entry['outcome'] not in ('rejected', 'changed'):
            raise ValueError('negative control %s did not discriminate: %s'
                             % (entry['control'], entry['outcome']))
    return results


def analyse(path=TARGET):
    _exact_path_or_text(path, "path")
    _exact_tables()
    with open(path, 'rb') as handle:
        data = handle.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError('target digest %s is not the pinned %s'
                         % (digest, TARGET_SHA256))
    if len(data) != TARGET_SIZE:
        raise ValueError('target size %d is not the pinned %d'
                         % (len(data), TARGET_SIZE))
    sections = parse_sections(data)
    found = {}
    for section in sections:
        if section['name'] in REQUIRED_SECTIONS:
            found[section['name']] = section
    for name in REQUIRED_SECTIONS:
        if name not in found:
            raise ValueError('missing required section %s' % name)
    eh = found['.eh_frame']
    gcc = found['.gcc_except_table']
    eh_blob = data[eh['offset']:eh['offset'] + eh['size']]
    gcc_blob = data[gcc['offset']:gcc['offset'] + gcc['size']]
    cies, fdes = walk_eh_frame(eh_blob, eh['va'])
    eligible = []
    for fde in fdes:
        if fde['lsda'] is None or fde['lsda']['value'] in (None, 0):
            continue
        if fde['lsda']['indirect'] or fde['entry'] in (None, 0):
            continue
        lsda_va = fde['lsda']['value']
        if not (gcc['va'] <= lsda_va < gcc['va'] + gcc['size']):
            continue
        try:
            record = decode_lsda(gcc_blob, lsda_va, gcc['va'])
        except ValueError:
            continue
        declared = record['header']['call_site_table_length']
        if not 12 <= declared <= 127:
            continue
        if len(record['call_sites']) < 2:
            continue
        eligible.append((fde['entry'], fde, record))
    if not eligible:
        raise ValueError('no FDE with a bounded LSDA call-site table found')
    eligible.sort(key=lambda item: item[0])
    _entry, fde, record = eligible[0]
    cie = cies[fde['cie_record_offset']]
    lsda_va = fde['lsda']['value']
    controls = negative_controls(eh_blob, eh['va'], gcc_blob, gcc['va'],
                                 lsda_va, record)
    return {
        'target': {'path': TARGET, 'release': 115, 'sha256': digest,
                   'size': len(data)},
        'sections': {name: {'va': '0x%x' % found[name]['va'],
                            'file_offset': '0x%x' % found[name]['offset'],
                            'size': found[name]['size']}
                     for name in REQUIRED_SECTIONS},
        'eh_frame_census': {'cie_count': len(cies), 'fde_count': len(fdes),
                            'fdes_with_lsda': sum(1 for f in fdes if f['lsda']),
                            'eligible_call_site_fdes': len(eligible)},
        'cie': {'record_offset': '0x%x' % cie['record_offset'],
                'version': cie['version'],
                'augmentation': cie['augmentation'],
                'code_alignment': cie['code_alignment'],
                'data_alignment': cie['data_alignment'],
                'return_address_register': cie['return_address_register'],
                'fde_encoding': '0x%02x' % cie['fde_encoding'],
                'lsda_encoding': '0x%02x' % cie['lsda_encoding'],
                'personality': cie['personality'],
                'record_bytes_hex': cie['record_bytes_hex']},
        'fde': {'record_offset': '0x%x' % fde['record_offset'],
                'entry': '0x%x' % fde['entry'],
                'range': fde['range'], 'end': '0x%x' % fde['end'],
                'initial_location_encoding': '0x%02x' % fde['initial_location_encoding'],
                'augmentation_data_length': fde['augmentation_data_length'],
                'record_bytes_hex': fde['record_bytes_hex']},
        'lsda': {'va': '0x%x' % lsda_va,
                 'file_offset': '0x%x' % (gcc['offset'] + lsda_va - gcc['va']),
                 'encoding': '0x%02x' % fde['lsda']['encoding'],
                 'header': record['header'],
                 'call_site_table_bytes_hex': record['call_site_table_bytes_hex'],
                 'call_sites': record['call_sites']},
        'negative_controls': controls,
    }


def compare_recorded(recorded, derived, path=''):
    if type(recorded) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("recorded must be exact")
    if type(derived) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("derived must be exact")
    _exact_str(path, "path")
    problems = []
    if isinstance(recorded, dict) and isinstance(derived, dict):
        for key in sorted(recorded):
            sub = path + '/' + key
            if key not in derived:
                problems.append('%s: recorded but not derived' % sub)
                continue
            problems.extend(compare_recorded(recorded[key], derived[key], sub))
    elif isinstance(recorded, list) and isinstance(derived, list):
        if len(recorded) != len(derived):
            problems.append('%s: recorded %d entries, derived %d'
                            % (path, len(recorded), len(derived)))
        else:
            for index, (left, right) in enumerate(zip(recorded, derived)):
                problems.extend(compare_recorded(left, right,
                                                 '%s[%d]' % (path, index)))
    elif recorded != derived:
        problems.append('%s: recorded %r, derived %r' % (path, recorded, derived))
    return problems


def main(argv):
    _exact_argv(argv)
    _exact_tables()
    path = TARGET
    packet = None
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == '--target':
            path = args.pop(0)
        elif arg == '--packet':
            packet = args.pop(0)
        else:
            raise SystemExit('unexpected argument %r' % arg)
    derived = analyse(path)
    if packet is None:
        print(json.dumps(derived, indent=2, sort_keys=True))
        return 0
    with open(os.path.join(packet, 'evidence.json'), 'r', encoding='utf-8') as handle:
        evidence = json.load(handle)
    recorded = evidence.get('derived')
    problems = ['evidence.json has no derived block'] if recorded is None \
        else compare_recorded(recorded, derived)
    if problems:
        print('packet mismatch: %d field(s)' % len(problems))
        for problem in problems:
            print('  ' + problem)
        return 1
    print('packet matches the derived node #115 LSDA record')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

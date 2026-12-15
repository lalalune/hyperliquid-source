#!/usr/bin/env python3
"""Bind one node #115 leaf from authenticated ELF bytes, without executing it."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x45514d0, 0x4551523
FDE, CIE = 0xecfb5c, 0xca6ed8
TEXT_START, TEXT_END, TEXT_OFFSET = 0x1419300, 0x63f0a00, 0x1418300
CALLER = 0x3d6ecb8
MASK = (1 << 64) - 1

# Exact opcode/operand forms are a deliberately narrow decoder, not a general x86 decoder.
# Relative branches are checked against instruction boundaries below.
FORMS = [
 ('488b4f18','mov rcx,[rdi+0x18]'), ('4885c9','test rcx,rcx'),
 ('7429','je 0x4551502'), ('488b37','mov rsi,[rdi]'),
 ('488b7f10','mov rdi,[rdi+0x10]'), ('31c0','xor eax,eax'),
 ('4839f7','cmp rdi,rsi'), ('4889f2','mov rdx,rsi'),
 ('480f42d0','cmovb rdx,rax'), ('4829fa','sub rdx,rdi'),
 ('4801f2','add rdx,rsi'), ('4839ca','cmp rdx,rcx'),
 ('722b','jb 0x4551522'), ('4883f901','cmp rcx,1'),
 ('750d','jne 0x455150a'), ('31d2','xor edx,edx'),
 ('31c0','xor eax,eax'), ('c3','ret'),
 ('b801000000','mov eax,1'), ('31d2','xor edx,edx'), ('c3','ret'),
 ('31c0','xor eax,eax'), ('31d2','xor edx,edx'), ('6690','nop'),
 ('4889ce','mov rsi,rcx'), ('48d1ee','shr rsi,1'),
 ('4801f2','add rdx,rsi'), ('4829f1','sub rcx,rsi'),
 ('4883f901','cmp rcx,1'), ('77ee','ja 0x4551510'), ('c3','ret'),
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
    _exact_int(CALLER, "caller", 1 << 64, -(1 << 63))
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_list(FORMS, "forms")
    _exact_pinned(FORMS, "forms")
    _exact_int(MASK, "mask", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFFSET, "text offset", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))

def digest(data):
    _exact_image_data(data)
    _exact_tables()
    return hashlib.sha256(data).hexdigest()


def model(capacity, head, length):
    """Raw register result for valid u64 input words, with wrapping arithmetic."""
    _exact_int(capacity, "capacity", 1 << 128, -(1 << 128))
    _exact_int(head, "head", 1 << 128, -(1 << 128))
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    _exact_tables()
    # Exact ints only: an int subclass can override __and__ so the qword
    # masking below reads a different word than the one spelled, aliasing
    # another (capacity, head, length) triple's register result.
    if any(type(x) is not int for x in (capacity, head, length)):
        raise ValueError('inputs must be u64')
    # All three inputs are qword fields/registers (mov rcx,[rdi+0x18],
    # mov rsi,[rdi], mov rdi,[rdi+0x10]): read at native qword width.
    capacity, head, length = capacity & MASK, head & MASK, length & MASK
    if length == 0:
        return (1, 0)
    distance = (capacity - head + (0 if head < capacity else capacity)) & MASK
    return (0, min(distance, length - 1))


def decode(body):
    _exact_bytes(body, "body")
    _exact_tables()
    rows, pos = [], 0
    for raw, mnemonic in FORMS:
        code = bytes.fromhex(raw)
        if body[pos:pos + len(code)] != code:
            raise ValueError('unexpected instruction at %#x' % (START + pos))
        rows.append({'address': START + pos, 'bytes': raw, 'instruction': mnemonic})
        pos += len(code)
    if pos != len(body) or START + pos != END:
        raise ValueError('instruction extent mismatch')
    boundaries = {x['address'] for x in rows}
    for row in rows:
        op = bytes.fromhex(row['bytes'])
        if op[0] in (0x72, 0x74, 0x75, 0x77):
            dest = row['address'] + 2 + int.from_bytes(op[1:2], 'little', signed=True)
            if dest not in boundaries or row['instruction'].split()[-1] != hex(dest):
                raise ValueError('invalid branch target')
    return rows


def offset(va):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    return TEXT_OFFSET + va - TEXT_START


def validate_sections(data):
    _exact_image_data(data)
    _exact_tables()
    if data[:16] != bytes.fromhex('7f454c46020101000000000000000000'):
        raise ValueError('unsupported ELF identification')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, strings_index = struct.unpack_from('<HHH', data, 58)
    if entsize != 64 or not 0 < strings_index < count:
        raise ValueError('unsupported ELF section table')
    def section(i):
        return struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize)
    strings = section(strings_index)
    table = data[strings[4]:strings[4] + strings[5]]
    found = {}
    for i in range(count):
        row = section(i)
        end = table.find(b'\0', row[0])
        if end < 0:
            raise ValueError('invalid section name')
        name = bytes(table[row[0]:end])
        if name in (b'.text', b'.eh_frame'):
            if name in found:
                raise ValueError('duplicate section')
            found[name] = row
    text = found.get(b'.text')
    frame = found.get(b'.eh_frame')
    if not text or (text[1], text[2], text[3], text[4], text[5]) != (1, 6, TEXT_START, TEXT_OFFSET, TEXT_END - TEXT_START):
        raise ValueError('text section changed')
    if not frame or (frame[1], frame[3], frame[4]) != (1, CIE, CIE) or not CIE <= FDE < FDE + 20 <= CIE + frame[5]:
        raise ValueError('frame section changed')


def validate_frame(data):
    _exact_image_data(data)
    _exact_tables()
    # The authenticated ELF uses an identity-mapped .eh_frame; decode its complete
    # fixed-size FDE and the zR CIE fields, including relative pointer encodings.
    if data[CIE:CIE + 24] != bytes.fromhex('1400000000000000017a5200017810011b0c070890010000'):
        raise ValueError('CIE changed')
    length, cie_delta, start_delta, size = struct.unpack_from('<IIiI', data, FDE)
    if (length, FDE + 4 - cie_delta, FDE + 8 + start_delta, size,
            data[FDE + 16:FDE + 20]) != (16, CIE, START, END - START, b'\0\0\0\0'):
        raise ValueError('FDE extent or encoding changed')


def callers(data):
    _exact_image_data(data)
    _exact_tables()
    # Scan every byte, including unaligned byte patterns. Such hits are candidates,
    # and the separately decoded caller context establishes the observed call site.
    hits = []
    segment = memoryview(data)[TEXT_OFFSET:TEXT_OFFSET + TEXT_END - TEXT_START]
    for opcode in (b'\xe8', b'\xe9'):
        pos = TEXT_OFFSET
        limit = TEXT_OFFSET + len(segment)
        while True:
            pos = data.find(opcode, pos, limit - 4)
            if pos < 0:
                break
            va = TEXT_START + pos - TEXT_OFFSET
            if va + 5 + struct.unpack_from('<i', data, pos + 1)[0] == START:
                hits.append({'address': va, 'opcode': opcode.hex(), 'target': START})
            pos += 1
    return sorted(hits, key=lambda x: x['address'])


def inspect(data, authenticate=True):
    _exact_image_data(data)
    _exact_bool(authenticate, "authenticate")
    _exact_tables()
    if authenticate and digest(data) != SHA:
        raise ValueError('node #115 digest mismatch')
    validate_sections(data)
    validate_frame(data)
    body = data[offset(START):offset(END)]
    insns = decode(body)
    padding = data[offset(END):offset(0x4551530)]
    if padding != b'\xcc' * 13:
        raise ValueError('padding changed')
    hits = callers(data)
    expected = [{'address': CALLER, 'opcode': 'e8', 'target': START}]
    if hits != expected:
        raise ValueError('caller scan changed')
    caller_context = data[offset(CALLER - 8):offset(CALLER + 13)]
    if caller_context != bytes.fromhex('be010000004889efe813287e00a80175514989d648'):
        raise ValueError('caller instruction context changed')
    return {'target_sha256': SHA, 'coordinate_system': 'ELF virtual address',
            'window': {'start': START, 'end_exclusive': END, 'size': len(body),
                       'file_offset': offset(START), 'body_sha256': digest(body),
                       'fde': FDE, 'cie': CIE, 'lsda': None,
                       'padding_end_exclusive': 0x4551530, 'padding_hex': padding.hex()},
            'instructions': insns, 'callees': [], 'direct_rel32_candidates': hits,
            'caller_context_hex': caller_context.hex(),
            'scan': {'start': TEXT_START, 'end_exclusive': TEXT_END,
                     'method': 'all byte positions e8/e9 followed by signed little-endian rel32'},
            'counts': {'instructions': len(insns), 'callees': 0, 'caller_candidates': len(hits),
                       'padding_bytes': len(padding)}}


def readme(r):
    _exact_dict(r, "r")
    _exact_value(r, "r")
    _exact_tables()
    w, c = r['window'], r['counts']
    return f'''# RE-001: node #115 bounded ring-style offset

- Component: RE-001 function map; original component and type are unresolved.
- Target: Linux x86-64 node #115, SHA-256 `{SHA}`. Source/reference revision: repository base `8fd8db680ec4bfef40996e5616bce3d5156d0b86`; no original source is available.
- Question: what raw return pair does the whole function at `0x{START:x}` compute from its three loaded words?

**Answer (inference from the complete decoded body):** let `C=[RDI]`, `H=[RDI+0x10]`, and `N=[RDI+0x18]` be unsigned 64-bit words, with wrapping arithmetic. If `N=0`, return `(RAX,RDX)=(1,0)`. Otherwise set `D=(C-H+(0 if H<C else C)) mod 2^64`, and return `(0,min(D,N-1))`. The last arm uses a loop to sum successive `floor(N/2)` terms until the remainder is one, which equals `N-1`. The input RSI value is overwritten before use. This is a raw register relation; ring terminology is a hypothesis, not an identified original type.

## Evidence and scope

The window is ELF VA `0x{w['start']:x}..0x{w['end_exclusive']:x}` (exclusive), {w['size']} bytes, file offset `0x{w['file_offset']:x}`; body SHA-256 `{w['body_sha256']}`. FDE `0x{w['fde']:x}` points to CIE `0x{w['cie']:x}`, has no LSDA and describes exactly this range. The following {c['padding_bytes']} bytes up to `0x{w['padding_end_exclusive']:x}` are `cc`. The {c['instructions']} individually decoded instructions and their original bytes are in `records.json`. Strict matching accepts only the recorded opcode/operand forms, validates all relative branch destinations, and covers the whole FDE. Each path returns locally; there are {c['callees']} direct or indirect callees. FDE plus reachable control flow and terminal returns support this bounded extent; unwind records alone do not establish every function.

The full `.text` byte-position `e8`/`e9` signed-rel32 scan yields {c['caller_candidates']} candidate, an `e8` at `0x{CALLER:x}`. Its contiguous instruction context loads RSI with one, moves the object pointer into RDI, calls the entry, tests AL and copies RDX on the non-error path. Byte scanning can include false positives and misses indirect calls, so it is not a complete semantic caller census. The caller's surrounding function and semantic purpose remain unbound.

## Instruction rule

The first `test`/`je` handles zero length. `cmp rdi,rsi` and unsigned `cmovb` select zero when `H<C`, otherwise `C`. Subtraction and addition wrap in 64 bits. An unsigned comparison returns `D` directly when `D<N`. Otherwise `N=1` returns zero; for larger `N`, the loop adds `floor(k/2)` to RDX and replaces `k` by `ceil(k/2)` until `k=1`, so the sum telescopes to `N-1`. Every control-flow edge and `ret` is included in the recorded walk. The model takes raw words and is not captured-node execution.

## Novelty and reproduction

Before selection, both commands below returned no matches (exit status 1):

```sh
rg -i '45514d0|72684752' research/
rg -i '45514d0|72684752' ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
```

From the repository root, Python 3.10+ stdlib only, with the materialized target:

```sh
python3 tools/node115_ring_offset.py --out research/work-items/RE-001-node115-ring-offset/
python3 -m unittest tests.test_node115_ring_offset -v
python3 research/work-items/RE-001-node115-ring-offset/verify.py
make verify
make catalogue-check
```

The generator authenticates the full input before producing output, decodes the fixed FDE/CIE and instruction forms, scans the entire `.text` for candidate rel32 calls/jumps, and reproduces the packet. No target binary is executed; no disassembler is needed by the generator, verifier or tests. Wrong digest, changed body, shifted FDE and changed caller target are rejected by focused controls. No byte comparison normalization is used.

## Limitations and next step

No original Rust signature, caller-wide behavior, source ownership, object invariants, units, implementation equivalence, data/relocation closure, full node behavior or acceptance gate is claimed. Counts are bounded to this packet and the specified raw scan. No Rust implementation or comparison build exists. Resolve the enclosing caller's object layout and establish its source association before assigning a domain meaning to these words.
'''


def verify_script():
    return '''#!/usr/bin/env python3
"""Verify only the expected packet files against the manifest."""
import hashlib
from pathlib import Path

p = Path(__file__).resolve().parent
names = {"README.md", "records.json", "verify.py"}
lines = (p / "MANIFEST.sha256").read_text().splitlines()
seen = set()
for line in lines:
    h, sep, name = line.partition("  ")
    if sep != "  " or name not in names or name in seen or len(h) != 64:
        raise SystemExit("invalid manifest whitelist")
    if hashlib.sha256((p / name).read_bytes()).hexdigest() != h:
        raise SystemExit("packet hash mismatch: " + name)
    seen.add(name)
if seen != names or {x.name for x in p.iterdir()} != names | {"MANIFEST.sha256"}:
    raise SystemExit("packet file set changed")
print("Packet manifest and whitelist OK")
'''


def generate(data, out):
    _exact_image_data(data)
    _exact_path(out, "out")
    _exact_tables()
    r = inspect(data)
    out.mkdir(parents=True, exist_ok=True)
    files = {'README.md': readme(r), 'records.json': json.dumps(r, indent=2) + '\n',
             'verify.py': verify_script()}
    for name, contents in files.items():
        (out / name).write_text(contents, encoding='utf-8')
    (out / 'MANIFEST.sha256').write_text(''.join(digest(files[n].encode()) + '  ' + n + '\n' for n in sorted(files)), encoding='utf-8')
    return r


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--binary', type=Path, default=TARGET)
    a = p.parse_args()
    r = generate(a.binary.read_bytes(), a.out)
    print(json.dumps(r['counts'], sort_keys=True))


if __name__ == '__main__':
    main()

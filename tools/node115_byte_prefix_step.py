#!/usr/bin/env python3
"""Bind one byte-prefix step from node #115 without executing the capture."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, FDE, CIE = 0x5434bb0, 0x5434c2f, 0xf7dfbc, 0xca6ed8
DESCRIPTOR = 0x64b0270
CALLERS = (0x534f9b1, 0x534fb6b, 0x534ff57, 0x5350475)
# Complete ordered encodings, including all branch and data-displacement bytes.
FORMS = [
 ('488b4618','mov rax, [rsi+0x18]'), ('4885c0','test rax, rax'),
 ('7421','je 0x5434bda'), ('488b5610','mov rdx, [rsi+0x10]'),
 ('48ffc8','dec rax'), ('0fb60a','movzx ecx, byte [rdx]'),
 ('48ffc2','inc rdx'), ('48895610','mov [rsi+0x10], rdx'),
 ('48894618','mov [rsi+0x18], rax'), ('b002','mov al, 2'),
 ('84c9','test cl, cl'), ('780a','js 0x5434bde'),
 ('31d2','xor edx, edx'), ('89ce','mov esi, ecx'), ('eb40','jmp 0x5434c1a'),
 ('31c0','xor eax, eax'), ('eb3c','jmp 0x5434c1a'),
 ('b2e0','mov dl, 0xe0'), ('80f9df','cmp cl, 0xdf'), ('7604','jbe 0x5434be9'),
 ('89ce','mov esi, ecx'), ('eb31','jmp 0x5434c1a'),
 ('80f990','cmp cl, 0x90'), ('7309','jae 0x5434bf7'),
 ('80e10f','and cl, 0x0f'), ('b280','mov dl, 0x80'),
 ('89ce','mov esi, ecx'), ('eb23','jmp 0x5434c1a'),
 ('80f9a0','cmp cl, 0xa0'), ('7309','jae 0x5434c05'),
 ('80e10f','and cl, 0x0f'), ('b290','mov dl, 0x90'),
 ('89ce','mov esi, ecx'), ('eb15','jmp 0x5434c1a'),
 ('89ce','mov esi, ecx'), ('4080e61f','and sil, 0x1f'),
 ('b2a0','mov dl, 0xa0'), ('80f9c0','cmp cl, 0xc0'),
 ('7208','jb 0x5434c1a'), ('89ca','mov edx, ecx'),
 ('7504','jne 0x5434c1a'), ('c60709','mov byte [rdi], 9'), ('c3','ret'),
 ('8807','mov byte [rdi], al'), ('885701','mov byte [rdi+1], dl'),
 ('40887702','mov byte [rdi+2], sil'), ('488d0546b60701','lea rax, [rip+0x107b646]'),
 ('48894708','mov [rdi+8], rax'), ('c3','ret'),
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
    _exact_tuple(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_int(DESCRIPTOR, "descriptor", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_list(FORMS, "forms")
    _exact_pinned(FORMS, "forms")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")

def decode(body):
    _exact_image_data(body, "body")
    _exact_tables()
    rows, pos, branch_targets = [], 0, []
    for raw, instruction in FORMS:
        code = bytes.fromhex(raw)
        if body[pos:pos + len(code)] != code:
            raise ValueError('instruction changed at %#x' % (START + pos))
        va = START + pos
        if code[0] in (0x72, 0x73, 0x74, 0x75, 0x76, 0x78, 0xeb):
            dest = va + 2 + struct.unpack('b', code[1:])[0]
            if instruction.split()[-1] != hex(dest):
                raise ValueError('branch target changed')
            branch_targets.append(dest)
        if code[:3] == b'\x48\x8d\x05':
            if va + len(code) + struct.unpack('<i', code[3:])[0] != DESCRIPTOR:
                raise ValueError('descriptor target changed')
        rows.append({'address': va, 'bytes': code.hex(), 'instruction': instruction})
        pos += len(code)
    if pos != len(body) or not set(branch_targets).issubset({r['address'] for r in rows}):
        raise ValueError('incomplete body or branch into instruction')
    return rows


def direct_refs(data, text):
    _exact_image_data(data)
    _exact_dict(text, "text")
    for field in ("offset", "size", "address"):
        _exact_int(text.get(field), "text " + field)
    _exact_tables()
    lo, hi = text['offset'], text['offset'] + text['size']
    result = []
    for op in (b'\xe8', b'\xe9'):
        pos = lo
        while True:
            pos = data.find(op, pos, hi - 4)
            if pos < 0:
                break
            va = text['address'] + pos - lo
            if va + 5 + struct.unpack_from('<i', data, pos + 1)[0] == START:
                result.append({'address': va, 'bytes': bytes(data[pos:pos+5]).hex(),
                               'opcode': op.hex(), 'target': START})
            pos += 1
    return sorted(result, key=lambda x: x['address'])


def inspect(data, authenticate=True):
    _exact_image_data(data)
    _exact_bool(authenticate, "authenticate")
    _exact_tables()
    if authenticate and hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('node #115 digest mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    if (text['address'], text['size'], text['offset'], text['flags']) != (0x1419300, 0x4fd7700, 0x1418300, 6):
        raise ValueError('unexpected text geometry')
    cies, fdes = eh_frame_records(data, secs)
    matches = [f for f in fdes if f['start'] == START]
    if matches != [{'fde': FDE, 'cie': CIE, 'start': START, 'end': END, 'lsda': None}]:
        raise ValueError('FDE changed')
    cie = cies[CIE]
    if cie['augmentation'] != 'zR' or cie['fde_encoding'] != 0x1b:
        raise ValueError('CIE changed')
    frame = next(s for s in secs if s['name'] == '.eh_frame')
    def frame_record(va):
        p = frame['offset'] + va - frame['address']
        length = struct.unpack_from('<I', data, p)[0]
        return bytes(data[p:p+4+length]).hex()
    off = text['offset'] + START - text['address']
    body = bytes(data[off:off+END-START])
    digest = hashlib.sha256(body).hexdigest()
    if digest != '4a021dbd4e8c12f7758be77760ec0e777966aaf3de048ed2fbda0f3e27c1e4ec':
        raise ValueError('body digest changed')
    rows = decode(body)
    padding = bytes(data[off+len(body):off+len(body)+1])
    if padding != b'\xcc':
        raise ValueError('padding changed')
    refs = direct_refs(data, text)
    if tuple(r['address'] for r in refs) != CALLERS or any(r['opcode'] != 'e8' for r in refs):
        raise ValueError('direct-reference census changed')
    return {'target_sha256': SHA, 'window': {'start': START, 'end': END, 'size': len(body),
            'file_offset': off, 'body_sha256': digest, 'fde': matches[0],
            'fde_bytes': frame_record(FDE), 'cie_bytes': frame_record(CIE),
            'cie_augmentation': cie['augmentation'], 'padding_hex': padding.hex()},
            'instructions': rows, 'callees': [], 'direct_rel32_candidates': refs,
            'descriptor_address': DESCRIPTOR,
            'rule': {'empty_tag': 0, 'nonempty_tag': 2, 'special_input': 192,
                     'special_tag': 9, 'input_cursor_offset': 16, 'input_count_offset': 24,
                     'output_descriptor_offset': 8}}


def model(byte):
    """Return the definite output writes (offset -> byte or descriptor VA)."""
    if byte is not None:
        _exact_int(byte, "byte", 1 << 128, -(1 << 128))
    _exact_tables()
    if byte is None:
        return {0: 0, 8: DESCRIPTOR}  # +1/+2 are incoming register bytes
    if type(byte) is not int:
        raise ValueError('expected a byte or None')
    byte &= 0xFF  # the input is read at native byte width
    if byte == 0xc0:
        return {0: 9}
    if byte < 0x80:
        x, y = 0, byte
    elif byte < 0x90:
        x, y = 0x80, byte & 15
    elif byte < 0xa0:
        x, y = 0x90, byte & 15
    elif byte < 0xc0:
        x, y = 0xa0, byte & 31
    elif byte <= 0xdf:
        x, y = byte, byte & 31
    else:
        x, y = 0xe0, byte
    return {0: 2, 1: x, 2: y, 8: DESCRIPTOR}


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--target', default=TARGET, type=Path)
    args = parser.parse_args()
    with args.target.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = inspect(data)
    source = ROOT / 'research/work-items/RE-001-node115-byte-prefix-step'
    static = {name: (source / name).read_bytes() for name in ('README.md', 'verify.py')}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'records.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    for name, contents in static.items():
        (args.out / name).write_bytes(contents)
    names = ('README.md', 'records.json', 'verify.py')
    manifest = ''.join(hashlib.sha256((args.out / name).read_bytes()).hexdigest() + '  ' + name + '\n' for name in names)
    (args.out / 'MANIFEST.sha256').write_text(manifest, encoding='ascii')


if __name__ == '__main__':
    main()

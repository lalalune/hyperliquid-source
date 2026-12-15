#!/usr/bin/env python3
"""Regenerate a static #115 guarded four-limb addition certificate (stdlib only)."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-guarded-limb-add'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BODY_SHA = '272d95480ebd94fb1aadb38d2f0a3eb1ba4d041b26947a919af5e0cc1d36061f'
START, END = 0x298f5b0, 0x298f5f9
FDE = {'fde': 0xd732d0, 'cie': 0xca6ed8, 'start': START, 'end': END, 'lsda': None}
# Exact supported instruction forms, in order. The conditional displacement is
# decoded separately; unsupported encodings fail closed rather than being guessed.
FORMS = (
 ('488b4730', 'mov rax, [rdi+0x30]'),
 ('4883f802', 'cmp rax, 2'),
 ('72', 'jb'),
 ('488b4f28', 'mov rcx, [rdi+0x28]'),
 ('48ffc8', 'dec rax'),
 ('4889c2', 'mov rdx, rax'),
 ('48c1e205', 'shl rdx, 5'),
 ('488b3411', 'mov rsi, [rcx+rdx]'),
 ('4c8b441108', 'mov r8, [rcx+rdx+8]'),
 ('4c8b4c1110', 'mov r9, [rcx+rdx+16]'),
 ('4c8b541118', 'mov r10, [rcx+rdx+24]'),
 ('48894730', 'mov [rdi+0x30], rax'),
 ('48017411e0', 'add [rcx+rdx-32], rsi'),
 ('4c114411e8', 'adc [rcx+rdx-24], r8'),
 ('4c114c11f0', 'adc [rcx+rdx-16], r9'),
 ('4c115411f8', 'adc [rcx+rdx-8], r10'),
 ('31c0', 'xor eax, eax'),
 ('c3', 'ret'),
 ('b02c', 'mov al, 0x2c'),
 ('c3', 'ret'),
)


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
    _exact_str(BODY_SHA, "body sha")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_dict(FDE, "fde")
    _exact_pinned(FDE, "fde")
    _exact_tuple(FORMS, "forms")
    _exact_pinned(FORMS, "forms")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")

def decode(body):
    """Strictly decode this body's supported instruction forms and branch."""
    _exact_image_data(body, "body")
    _exact_tables()
    rows, pos = [], 0
    for code, operation in FORMS:
        pattern = bytes.fromhex(code)
        if body[pos:pos + len(pattern)] != pattern:
            raise ValueError('Unsupported or changed instruction at offset %#x' % pos)
        length = len(pattern)
        row = {'address': START + pos, 'bytes': pattern.hex(), 'operation': operation}
        if operation == 'jb':
            if pos + 2 > len(body):
                raise ValueError('Truncated branch')
            displacement = struct.unpack_from('<b', body, pos + 1)[0]
            length = 2
            row['bytes'] = body[pos:pos + length].hex()
            row['target'] = START + pos + length + displacement
            if row['target'] != 0x298f5f6:
                raise ValueError('Changed branch target')
        rows.append(row)
        pos += length
    if pos != len(body):
        raise ValueError('Instruction coverage does not equal FDE extent')
    return rows


def scan_transfers(data, text_section, target=START):
    """Scan every byte offset, not only decoded instruction boundaries."""
    _exact_image_data(data)
    _exact_tables()
    _exact_dict(text_section, "section")
    _exact_value(text_section, "section")
    for _k in ("address", "offset", "size"):
        _exact_int(text_section.get(_k), "section " + _k, 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    off, size, base = (text_section[k] for k in ('offset', 'size', 'address'))
    result = []
    for op in (0xe8, 0xe9):
        cursor = off
        while True:
            at = data.find(bytes((op,)), cursor, off + size - 4)
            if at < 0:
                break
            site = base + at - off
            if site + 5 + struct.unpack_from('<i', data, at + 1)[0] == target:
                result.append({'site': site, 'opcode': '%02x' % op, 'target': target})
            cursor = at + 1
    return sorted(result, key=lambda row: row['site'])


def collect(data, authenticate=True):
    _exact_image_data(data)
    _exact_tables()
    _exact_bool(authenticate, "authenticate")
    if authenticate and hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('Node #115 digest mismatch')
    secs = sections(data)
    text = [s for s in secs if s['name'] == '.text']
    if len(text) != 1 or text[0]['address'] != 0x1419300 or text[0]['size'] != 0x63f0a00 - 0x1419300 or text[0]['flags'] & 4 == 0:
        raise ValueError('Unexpected .text mapping')
    t = text[0]
    off = t['offset'] + START - t['address']
    if off != 0x298e5b0:
        raise ValueError('Unexpected file mapping')
    body = bytes(data[off:off + END - START])
    rows = decode(body)
    if hashlib.sha256(body).hexdigest() != BODY_SHA:
        raise ValueError('Changed body')
    cies, fdes = eh_frame_records(data, secs)
    frame = next(s for s in secs if s['name'] == '.eh_frame')
    def frame_bytes(va):
        at = frame['offset'] + va - frame['address']
        length = struct.unpack_from('<I', data, at)[0] + 4
        if length < 8 or at + length > frame['offset'] + frame['size']:
            raise ValueError('Invalid frame length')
        return bytes(data[at:at + length]).hex()
    fde_raw, cie_raw = frame_bytes(FDE['fde']), frame_bytes(FDE['cie'])
    if (fde_raw != '10000000fcc30c00d8c2c1014900000000000000' or
            cie_raw != '1400000000000000017a5200017810011b0c070890010000'):
        raise ValueError('Changed FDE or CIE bytes')
    matches = [f for f in fdes if f['start'] == START]
    if matches != [FDE] or cies[FDE['cie']]['augmentation'] != 'zR':
        raise ValueError('Changed FDE or CIE')
    if any(f['start'] < END and f['end'] > START and f != FDE for f in fdes):
        raise ValueError('Overlapping FDE')
    pad = bytes(data[off + len(body):off + len(body) + 7])
    if pad != b'\xcc' * 7 or not any(f['start'] == END + len(pad) for f in fdes):
        raise ValueError('Changed following padding or FDE')
    callers = scan_transfers(data, t)
    if callers:
        raise ValueError('Unexpected direct rel32 candidate')
    rela = [s for s in secs if s['name'] == '.rela.dyn' and s['type'] == 4]
    if len(rela) != 1 or rela[0]['size'] % 24:
        raise ValueError('Unexpected relocation section')
    relocs = []
    for p in range(rela[0]['offset'], rela[0]['offset'] + rela[0]['size'], 24):
        slot, info, addend = struct.unpack_from('<QQq', data, p)
        if addend == START:
            relocs.append({'file_offset': p, 'slot': slot, 'info': info, 'addend': addend})
    if relocs != [{'file_offset': 0x61068, 'slot': 0x6441218, 'info': 8, 'addend': START},
                  {'file_offset': 0x62df0, 'slot': 0x6441f08, 'info': 8, 'addend': START}]:
        raise ValueError('Changed entry relocations')
    return {'target_sha256': SHA, 'window': {'start': START, 'end': END, 'size': len(body),
            'file_offset': off, 'body_sha256': BODY_SHA, 'fde': FDE,
            'cie': cies[FDE['cie']], 'fde_raw_hex': fde_raw, 'cie_raw_hex': cie_raw,
            'padding_hex': pad.hex()},
            'instructions': rows, 'callees': [], 'direct_rel32_candidates': callers,
            'entry_relocations': relocs,
            'counts': {'instruction_count': len(rows), 'body_bytes': len(body),
                       'padding_bytes': len(pad), 'callee_count': 0, 'caller_count': len(callers),
                       'entry_relocation_count': len(relocs),
                       'adc_count': sum(row['operation'].startswith('adc ') for row in rows)}}


def model(count, lower, upper):
    """Value-level rule, no machine state or captured code execution."""
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_int(lower, "lower", 1 << 512, -(1 << 512))
    _exact_tables()
    if any(type(v) is not int for v in (count, lower)):
        raise ValueError('input outside unsigned domain')
    # count is the qword at +0x30; lower/upper are four-limb values.
    # Upper is validated/masked only on the add arm: the guard arm
    # returns without reading it.
    count &= (1 << 64) - 1
    lower &= (1 << 256) - 1
    if count < 2:
        return count, lower, 0x2c
    if type(upper) is not int:
        raise ValueError('input outside unsigned domain')
    upper &= (1 << 256) - 1
    return count - 1, (lower + upper) % (1 << 256), 0


def render(record):
    _exact_dict(record, "record")
    _exact_value(record, "record")
    _exact_tables()
    return (json.dumps(record, indent=2) + '\n').encode()


def main():
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--binary', type=Path, default=TARGET)
    args = p.parse_args()
    with args.binary.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = collect(data)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'records.json').write_bytes(render(record))
    # The narrative and verifier are authored boilerplate; semantic records above
    # are regenerated from the authenticated artifact, not copied.
    for name in ('README.md', 'verify.py'):
        source = PACKET / name
        dest = args.out / name
        if source.resolve() != dest.resolve():
            dest.write_bytes(source.read_bytes())
    names = ('README.md', 'records.json', 'verify.py')
    manifest = ''.join(hashlib.sha256((args.out / name).read_bytes()).hexdigest()
                       + '  ' + name + '\n' for name in names)
    (args.out / 'MANIFEST.sha256').write_text(manifest)
    print('Authenticated #115; regenerated packet')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Statically bind one #115 leaf; never execute the captured ELF."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-billion-remainder'
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x63bfbc0, 0x63bfbed
TEXT_START, TEXT_END, TEXT_OFFSET = 0x1419300, 0x63f0a00, 0x1418300
FDE, CIE = 0x1037d48, 0xca6ed8
BODY_HASH = '28a0128a34a47371283b6550713075e152b3c8f3f91cd676d12b83cabf598a85'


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


def _exact_blob(value, label):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)



def _exact_tables():
    _exact_str(BODY_HASH, "body hash")
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_str(DIGEST, "digest")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFFSET, "text offset", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))

# Complete instruction encodings. Immediates are parsed separately, not guessed
# from source: the shape is strict and the resulting operands are checked.
def decode(body):
    _exact_blob(body, "body")
    _exact_tables()
    specs = [
        ('f30f1efa', 'endbr64'), ('48b8', 'movabs rax,imm64', 8),
        ('488b0f', 'mov rcx,[rdi]'), ('4889ca', 'mov rdx,rcx'),
        ('48c1ea', 'shr rdx,imm8', 1), ('48f7e2', 'mul rdx'),
        ('4889c8', 'mov rax,rcx'), ('48c1ea', 'shr rdx,imm8', 1),
        ('4869f2', 'imul rsi,rdx,imm32', 4), ('4829f0', 'sub rax,rsi'),
        ('c3', 'ret')]
    rows, pos = [], 0
    for spec in specs:
        prefix, name = bytes.fromhex(spec[0]), spec[1]
        n = spec[2] if len(spec) == 3 else 0
        if body[pos:pos + len(prefix)] != prefix or pos + len(prefix) + n > len(body):
            raise ValueError('unrecognized instruction or truncated body')
        end = pos + len(prefix) + n
        row = {'va': START + pos, 'bytes': body[pos:end].hex(), 'instruction': name}
        if n:
            row['immediate'] = int.from_bytes(body[pos + len(prefix):end], 'little')
        rows.append(row)
        pos = end
    if pos != len(body):
        raise ValueError('unconsumed instruction bytes')
    if [rows[i]['immediate'] for i in (1, 4, 7, 8)] != [0x44b82fa09b5a53, 9, 11, 1000000000]:
        raise ValueError('unexpected arithmetic operand')
    return rows


def frame(fde, cie):
    _exact_blob(fde, "fde")
    _exact_blob(cie, "cie")
    _exact_tables()
    # This CIE is the first record in .eh_frame, with the observed zR layout.
    if cie != bytes.fromhex('1400000000000000017a5200017810011b0c070890010000'):
        raise ValueError('unexpected CIE')
    if len(fde) != 20:
        raise ValueError('bad FDE length')
    length, delta, rel, size = struct.unpack_from('<IIiI', fde)
    if (length, FDE + 4 - delta, FDE + 8 + rel, size, fde[16:]) != (16, CIE, START, END-START, b'\0'*4):
        raise ValueError('unexpected FDE')
    return {'fde_va': FDE, 'fde_file_offset': FDE, 'fde_bytes': fde.hex(),
            'cie_va': CIE, 'cie_file_offset': CIE, 'cie_bytes': cie.hex(),
            'cie_augmentation': 'zR', 'lsda': None}


def direct_target(site, data):
    _exact_int(site, "site")
    _exact_blob(data, "data")
    _exact_tables()
    if len(data) != 5 or data[0] not in (0xe8, 0xe9):
        raise ValueError('not a rel32 direct call or jump')
    return site + 5 + struct.unpack_from('<i', data, 1)[0]


def check_reference(site, data):
    _exact_int(site, "site")
    _exact_blob(data, "data")
    _exact_tables()
    if direct_target(site, data) != START:
        raise ValueError('unexpected direct-reference target')


def scan(data):
    _exact_blob(data, "data")
    _exact_tables()
    # Scan each byte, not just presumed instruction boundaries. This includes
    # accidental opcode bytes; the two hits are separately contextualized.
    hits = []
    lo, hi = TEXT_OFFSET, TEXT_OFFSET + TEXT_END - TEXT_START
    for op in (b'\xe8', b'\xe9'):
        pos = lo
        while True:
            pos = data.find(op, pos, hi - 4)
            if pos < 0:
                break
            site = TEXT_START + pos - TEXT_OFFSET
            raw = data[pos:pos + 5]
            if direct_target(site, raw) == START:
                check_reference(site, raw)
                hits.append({'site': site, 'opcode': op.hex(), 'bytes': raw.hex(),
                             'target': START})
            pos += 1
    hits.sort(key=lambda x: x['site'])
    if [(h['site'], h['opcode']) for h in hits] != [(0x6368113, 'e8'), (0x636874e, 'e8')]:
        raise ValueError('unexpected direct-reference census')
    return hits


def checked_records(data):
    _exact_blob(data, "data")
    _exact_tables()
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError('node #115 size or digest mismatch')
    # ELF64 little-endian; validate target section geometry from the ELF table.
    if data[:16] != bytes.fromhex('7f454c46020101000000000000000000'):
        raise ValueError('unsupported ELF')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, names_index = struct.unpack_from('<HHH', data, 58)
    if entsize != 64 or names_index >= count or shoff + count * entsize > len(data):
        raise ValueError('invalid section table')
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff+i*entsize) for i in range(count)]
    names = headers[names_index]
    strings = data[names[4]:names[4]+names[5]]
    found = {}
    for h in headers:
        p = h[0]
        if p >= len(strings):
            raise ValueError('bad section name')
        end = strings.find(b'\0', p)
        if end < 0:
            raise ValueError('bad section name terminator')
        name = strings[p:end]
        if name in (b'.text', b'.eh_frame'):
            if name in found:
                raise ValueError('duplicate section')
            found[name] = h
    text = found[b'.text']
    eh = found[b'.eh_frame']
    if (text[2], text[3], text[4], text[5]) != (6, TEXT_START, TEXT_OFFSET, TEXT_END-TEXT_START):
        raise ValueError('unexpected text geometry')
    if (eh[3], eh[4], eh[5]) != (CIE, CIE, 0x77137c):
        raise ValueError('unexpected frame geometry')
    raw = data[START-0x1000:END-0x1000]
    if hashlib.sha256(raw).hexdigest() != BODY_HASH:
        raise ValueError('body mismatch')
    walk = decode(raw)
    frames = frame(data[FDE:FDE+20], data[CIE:CIE+24])
    pad = data[END-0x1000:END-0x1000+3]
    if pad != b'\xcc'*3:
        raise ValueError('unexpected trailing padding')
    hits = scan(data)
    caller_fde = 16967832
    caller_raw = data[caller_fde:caller_fde+48]
    if caller_raw != bytes.fromhex('2c000000c4793800c0953305df0f000000450e108602430d06498f038e048d058c0683070379030a0c0708460b000000'):
        raise ValueError('unexpected caller FDE')
    length, delta, rel, size = struct.unpack_from('<IIiI', caller_raw)
    if (length, caller_fde+4-delta, caller_fde+8+rel, size) != (44, CIE, 0x6367e60, 0xfdf):
        raise ValueError('invalid caller FDE geometry')
    # Validate immediate call-site context without claiming the enclosing owner.
    for hit, before in zip(hits, (bytes.fromhex('4c89e7488985b0feffff'), bytes.fromhex('4c89f7488985b0feffff'))):
        off = hit['site']-0x1000
        if data[off-len(before):off] != before:
            raise ValueError('unexpected caller context')
    return {'target': {'sha256': DIGEST, 'size': len(data)},
            'function': {'start': START, 'end': END, 'size': len(raw), 'file_offset': START-0x1000,
                         'body_sha256': BODY_HASH, 'body_hex': raw.hex(), 'padding_hex': pad.hex(),
                         'instructions': walk, 'frame': frames, 'callees': []},
            'direct_references': hits,
            'direct_reference_scan': {'start': TEXT_START, 'end': TEXT_END, 'method': 'every-byte e8/e9 rel32'},
            'arithmetic': {'divisor': 1000000000, 'reduced_divisor': 1953125,
                           'multiplier': 0x44b82fa09b5a53, 'reduced_shift': 75,
                           'reciprocal_error': 399807, 'maximum_reduced_input': (1<<55)-1},
            'caller_context': {'fde_start': 0x6367e60, 'fde_end': 0x6368e3f,
                               'fde_va': caller_fde, 'fde_bytes': caller_raw.hex(),
                               'qualification': 'contextual call sites; enclosing function behavior unbound'}}


def generate(binary, out):
    _exact_path(binary, "binary")
    _exact_path(out, "output")
    _exact_tables()
    with binary.open('rb') as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = checked_records(data)
    # Authenticate before creating output. Static packet companions are copied verbatim.
    out.mkdir(parents=True, exist_ok=True)
    (out/'records.json').write_text(json.dumps(record, indent=2, sort_keys=True)+'\n', encoding='utf-8')
    for name in ('README.md', 'verify.py'):
        content = (PACKET/name).read_bytes()
        (out/name).write_bytes(content)
    names = ('README.md', 'records.json', 'verify.py')
    (out/'MANIFEST.sha256').write_text(''.join(hashlib.sha256((out/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in names), encoding='ascii')


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=TARGET)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    generate(args.binary, args.out)


if __name__ == '__main__':
    main()

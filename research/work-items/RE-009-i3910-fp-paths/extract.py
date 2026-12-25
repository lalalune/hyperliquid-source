"""Extract complete rustc pool entries via compiler relocations, with no #115 input."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(raw):
    return sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode()


# Each consumer name and source coordinate belongs to the Rust input.
# The two positions in the join module were informed by earlier #115 work.
USES = {
    'spawn': ('3src2lu10background', 116, 5),
    'resume': ('3src2lu10background', 111, 16),
    'quantity': ('5probe8quantity', 48, 10),
    'bytecode': ('5probe8original', 342, 25),
    'publication': ('3src2fu17mark_tar_complete', 15, 27),
}
STATICS = {'height': '11HEIGHT_FILE', 'marker': '11MARKER_FILE'}


def collect(file):
    raw = file.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    require(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64' and elf.little_endian, 'object')
    sec = list(elf.iter_sections())
    incoming = defaultdict(list)
    fields = defaultdict(list)
    for rela in sec:
        if rela['sh_type'] != 'SHT_RELA':
            continue
        i, syms = rela['sh_info'], sec[rela['sh_link']]
        for field in rela.iter_relocations():
            sym = syms.get_symbol(field['r_info_sym'])
            j = sym['st_shndx']
            record = (field['r_offset'], field['r_info_type'], j, sym['st_value'], field['r_addend'])
            fields[i].append(record)
            if sec[i].name.startswith('.text.') and record[1] == 2 and record[3:] == (0, -4):
                incoming[j].append((sec[i].name, record[0]))

    entries = {}
    for i, descriptor in enumerate(sec):
        n = descriptor['sh_size']
        if not descriptor.name.startswith('.data.rel.ro.') or n not in (16, 24):
            continue
        if len(fields[i]) != 1 or fields[i][0][:2] != (0, 1):
            continue
        data = descriptor.data()
        if n == 24:
            line, column = struct.unpack_from('<II', data, 16)
            keys = [k for k, (token, l, c) in USES.items()
                    if (l, c) == (line, column) and any(token in name for name, _ in incoming[i])]
        else:
            keys = [k for k, token in STATICS.items() if token in descriptor.name]
        if not keys:
            continue
        key, = keys
        require(key not in entries, 'duplicate Rust user')
        _, _, j, sym, add = fields[i][0]
        pool = sec[j]
        require(pool['sh_type'] == 'SHT_PROGBITS' and not fields[j], 'pool relocations')
        zero, logical = struct.unpack_from('<QQ', data)
        start = sym + add
        require(zero == 0 and 0 <= start < start + logical <= pool['sh_size'], 'length')
        storage = pool.data()
        if n == 24:
            require(pool.name == '.rodata.str1.1' and pool['sh_flags'] == 0x32 and
                    pool['sh_entsize'] == 1 and (not start or storage[start-1] == 0), 'merged C string')
            require(storage.index(0, start) == start + logical, 'first terminator')
            value = storage[start:start+logical+1]
        else:
            require(pool.name.startswith('.rodata.') and pool['sh_flags'] == 2 and
                    start == 0 and len(storage) == logical, 'complete string section')
            value = storage
        entries[key] = {
            'descriptor': descriptor.name, 'descriptor_hex': data.hex(),
            'pc32_users': sorted(incoming[i]), 'r_x86_64_64': [0, sym, add],
            'pool': pool.name, 'pool_flags': pool['sh_flags'], 'pool_size': len(storage),
            'pool_offset': start, 'pool_sha256': digest(storage), 'logical': logical,
            'value_hex': value.hex(), 'sha256': digest(value),
        }
    require(set(entries) == USES.keys() | STATICS.keys(), 'missing Rust use')
    return {'object_sha256': digest(raw), 'entries': entries}


def values(report, mode):
    entries = report[mode]['entries']
    out = {}
    require(set(entries) == USES.keys() | STATICS.keys(), 'missing captured item')
    for k, record in entries.items():
        location = k in USES
        data = bytes.fromhex(record['descriptor_hex'])
        value = bytes.fromhex(record['value_hex'])
        n = record['logical']
        require(n > 0 and struct.unpack_from('<QQ', data) == (0, n) and
                len(value) == n + int(location) and digest(value) == record['sha256'], 'value')
        field, symbol, addend = record['r_x86_64_64']
        offset = record['pool_offset']
        require(field == 0 and symbol + addend == offset and 0 <= offset and
                offset + len(value) <= record['pool_size'], 'address')
        if location:
            token, line, col = USES[k]
            require(struct.unpack('<II', data[16:]) == (line, col) and
                    any(token in name for name, _ in record['pc32_users']), 'caller')
            require(record['pool_flags'] == 50 and record['pool'] == '.rodata.str1.1' and
                    value.index(0) == n and value[:-1].endswith(b'.rs'), 'pool element')
        else:
            require(len(data) == 16 and STATICS[k] in record['descriptor'] and record['pool_flags'] == 2
                    and offset == 0 and record['pool_size'] == n and
                    record['pool_sha256'] == digest(value), 'static')
        out[k] = value
    require(out['resume'] == out['spawn'] and
            entries['resume']['pool_offset'] == entries['spawn']['pool_offset'], 'shared path')
    return out


def validate(report):
    positive, negative = (values(report, k) for k in ('primary', 'control'))
    require({k for k in positive if positive[k] != negative[k]} == {'quantity', 'bytecode'},
            'vendor path control')
    for k in ('quantity', 'bytecode'):
        require(len(positive[k]) < len(negative[k]) and
                positive[k].split(b'/src/')[-1] == negative[k].split(b'/src/')[-1], 'vendor suffix')
    return positive


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('out', type=Path)
    args = ap.parse_args()
    report = {case: collect(args.out / case / 'probe.o') for case in ('primary', 'control')}
    values_by_key = validate(report)
    (args.out / 'compiler.json').write_bytes(encode(report))
    for key, body in values_by_key.items():
        print(key, len(body), 'B', digest(body), 'control', len(values(report, 'control')[key]))
    saved = Path(__file__).with_name('compiler.json')
    if saved.exists():
        old = json.loads(saved.read_bytes())
        require(validate(old) == values_by_key and
                values(old, 'control') == values(report, 'control'), 'different rebuilt elements')
        print('Rebuilt primary and control elements agree with the saved capture.')

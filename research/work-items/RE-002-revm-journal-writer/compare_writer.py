"""Compare complete #115 journal writer and check its ThinLTO references."""
from pathlib import Path
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path[:0] = ['research/work-items/RE-002-revm-context-features',
                'research/work-items/RE-002-hyper-config-map']
from check import SHA, compare, constant, digest, frames, read, relocations, secs, slots, text
from verify import unwind

HERE = Path(__file__).resolve().parent
A = 0x2972390
END = 0x2972c20
assert frames[A]['end'] == END and frames[A]['lsda'] is None
TARGET = read(A, END-A, '.text')
CALL = 0x2994f0c
assert frames[0x2994e90]['end'] == 0x2994f1e
assert read(CALL, 1) == b'\xe8' and CALL+5+struct.unpack('<i', read(CALL+1, 4))[0] == A
GOT = {1474: (0x64e6cf0, 0x43bc980, 'grow_one'),
       1961: (0x64e6c90, 0x5be4ac0, 'reserve_rehash'),
       2061: (0x64e6d78, 0x5be16e0, 'reserve_rehash'),
       2107: (0x64e22e8, 0x1770b40, 'init_slow')}


def resolve(elf, fields):
    assert [f['offset'] for f in fields] == [
        63, 340, 579, 620, 640, 675, 687, 1280, 1474, 1961, 2061, 2107, 2121]
    for f in fields:
        i, kind, sym = f['offset'], f['kind'], f['symbol']
        v = struct.unpack_from('<i', TARGET, i)[0] - f['addend']
        if i in (620, 640):
            prefix = bytes.fromhex('6448330425' if i == 620 else '6448890425')
            assert kind == 23 and f['addend'] == 0 and 'PER_HASHER_NONDETERMINISM' in sym
            assert TARGET[i-5:i] == prefix and v == -1400
            f['fs_displacement'] = v
            continue
        base = A+i+v
        f['base'] = hex(base)
        if i in (675, 687):
            assert kind == 2 and base == 0x6441bc8 and f['addend'] == (12 if i == 675 else -4)
            assert constant(elf, sym) == read(base, 32) == bytes(32)
            ptr, = relocations(elf, sym)
            assert (ptr['offset'], ptr['kind']) == (0, 1)
            pos = ptr['addend']
            raw = constant(elf, ptr['symbol'])[pos:pos+16]
            assert slots[base] == 0x450150 and not any(base+j in slots for j in (8, 16, 24))
            assert raw == read(slots[base], 16, '.rodata') == b'\xff'*16
            f.update(pointer=ptr, pointee=hex(slots[base]), literal=raw.hex())
        elif i == 1280:
            assert kind == 2 and base == 0x450790 and f['addend'] == -5
            s, = elf.get_section_by_name('.symtab').get_symbol_by_name(sym)
            pos = s['st_value']
            raw = elf.get_section(s['st_shndx']).data()[pos:pos+16]
            assert raw == read(base, 16, '.rodata') == bytes(8)+b'\xff'*8
            f['literal'] = raw.hex()
        else:
            assert kind == 9 and f['addend'] == -4
            dest = slots[base]
            f['relative'] = hex(dest)
            if i in GOT:
                slot, expected, name = GOT[i]
                assert name in sym and (base, dest) == (slot, expected)
                assert TARGET[i-2:i] == b'\xff\x15'
                f['callee_end'] = hex(frames[dest]['end'])
            else:
                assert 'GLOBAL_SEED_STORAGE' in sym and (base, dest) == (0x64dfa78, 0x64ffe90)
                assert 0 <= dest-secs['.bss']['address'] < secs['.bss']['size']


def helper_rows(paths, fields):
    # Skip alloc, which has its own packet. Require the exact symbol used at each call.
    names = {r['symbol']: GOT[r['offset']][1] for r in fields if r['offset'] in (1961, 2061, 2107)}
    rows = {}
    for path in paths:
        if not any('.'+name+'-' in path.name for name in ('revm_database', 'revm_context_interface', 'foldhash')):
            continue
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size'] or s.name not in names:
                    continue
                addr = names[s.name]
                assert addr not in rows
                sec, body, rels = text(elf, s)
                t = read(addr, frames[addr]['end']-addr, '.text')
                row = dict(symbol=s.name, frame=frames[addr], target_body_sha256=digest(t),
                           source_size=len(body), source_body_sha256=digest(body), relocations=rels)
                if len(body) != len(t):
                    assert (addr, len(body), len(t)) == (0x5be4ac0, 1831, 1094)
                    row['result'] = 'extent-mismatch'
                else:
                    row.update(compare(body, t, rels))
                    assert row['relocation_qualified']
                    row.update(unwind(elf, sec, frames[addr]))
                rows[addr] = row
    assert len(rows) == 3
    return [rows[key] for key in sorted(rows)]


def build(directory, units):
    root = Path('work/revm-journal') / directory
    binary, = (root / f'{units}.id').read_text().splitlines()
    suffix = binary.rsplit('-', 1)[1]
    paths = sorted((root / 'release/deps').glob(f'*-{suffix}.*.rcgu.o.rcgu.o'))
    matches = []
    for path in paths:
        if '.w7_evm_alloy_revm_crypto-' not in path.name:
            continue
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64'
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size'] or 'JournalInner' not in s.name or '6tstore17h' not in s.name:
                    continue
                sec, body, fields = text(elf, s)
                row = dict(units=units, symbol=s.name, source_size=len(body),
                           source_body_sha256=digest(body), relocations=fields)
                if units == 1:
                    assert len(body) == 2201
                    row['result'] = 'extent-mismatch'
                else:
                    assert len(body) == len(TARGET)
                    assert all(body[f['offset']:f['offset']+4] == bytes(4) for f in fields)
                    row.update(compare(body, TARGET, fields))
                    assert row['relocation_qualified'] and row['raw_equal_bytes'] == 2140
                    row.update(unwind(elf, sec, frames[A]))
                    resolve(elf, fields)
                    row['helpers'] = helper_rows(paths, fields)
                matches.append((body, row))
    result, = matches
    return result


code, yes = build('a', 8)
assert (code, yes) == build('b', 8)
_, no = build('a', 1)
fields = yes['relocations']
masked = {f['offset']+j for f in fields for j in range(4)}
assert len(masked) == 52
for i in range(len(code)):
    changed = bytearray(TARGET)
    changed[i] ^= 1
    assert compare(code, changed, fields)['relocation_qualified'] == (i in masked)
for shift in (-1, 1):
    assert not compare(code, read(A+shift, len(code), '.text'), fields)['relocation_qualified']
for i in range(len(fields)):
    assert not compare(code, TARGET, fields[:i]+fields[i+1:])['relocation_qualified']
report = dict(target_sha256=SHA, target_body_sha256=digest(TARGET), frame=frames[A],
              caller=hex(CALL), call_bytes=read(CALL, 5).hex(), writer=yes, control=no)
assert sys.argv[1:] in ([], ['--write'])
for filename, raw in [('bodies.bin', code), ('records.json', (json.dumps(report, indent=1)+'\n').encode())]:
    if sys.argv[1:]:
        (HERE/filename).write_bytes(raw)
    assert (HERE/filename).read_bytes() == raw
    print(filename, digest(raw))
print('node115', SHA, hex(A), hex(END), digest(TARGET))
print('8 CGUs x2', len(code), 'raw', yes['raw_equal_bytes'], 'fields', len(fields), 'fixed', len(code)-len(masked))
print('1 CGU', no['source_size'], no['result'])
for h in yes['helpers']:
    print(hex(h['frame']['start']), h['source_size'], h.get('result', h.get('raw_equal_bytes')))
print('mutations rejected', len(code)-len(masked), 'masked', len(masked), 'shifts rejected 2, omitted fields rejected 13')

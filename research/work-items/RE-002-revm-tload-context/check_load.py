"""Bind the TLOAD instruction and the previously registered lookup in one ThinLTO object."""
from pathlib import Path
import json
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path[:0] = ['research/work-items/RE-002-revm-context-features',
                'research/work-items/RE-002-hyper-config-map']
from check import SHA, digest, compare, text, frames, slots, read, secs
from verify import unwind

HERE = Path(__file__).resolve().parent
BASE = Path('work/tload')
LOAD, GET, STORE, WRITE = 0x2994410, 0x295f490, 0x2994e90, 0x2972390
assert [frames[a]['end']-a for a in (LOAD, GET, STORE, WRITE)] == [126, 499, 142, 2192]
assert all(frames[a]['lsda'] is None for a in (LOAD, GET, STORE))


def target(a):
    return read(a, frames[a]['end']-a, '.text')


def linked(a, offset):
    return a + offset + 4 + struct.unpack_from('<i', target(a), offset)[0]


assert linked(LOAD, 77) == GET and linked(STORE, 125) == WRITE
got = linked(GET, 24)
assert got == 0x64dfa78 and slots[got] == 0x64ffe90
assert 0 <= slots[got]-secs['.bss']['address'] < secs['.bss']['size']
tables = {hex(base): slots[base+8*0x5c] for base in (0x6441210, 0x6441f00, 0x6485ef8, 0x6486c60, 0x649eea0)}
assert list(tables.values()) == [LOAD, LOAD, 0x43310d0, 0x43310d0, 0x4f04370]


def inspect(path, pair):
    loads, stores, helpers = [], [], {}
    with path.open('rb') as f:
        elf = ELFFile(f)
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            name = sym.name
            if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                continue
            if 'instructions4host5tload17h' in name:
                a, at = LOAD, 77
            elif 'TransientStorage9get_value17h' in name:
                a, at = GET, 24
            elif pair and 'instructions4host6tstore17h' in name:
                a, at = STORE, 125
            elif pair and 'JournalInner' in name and '6tstore17h' in name:
                a, at = WRITE, None
            else:
                continue
            section, code, fields = text(elf, sym)
            row = dict(symbol=name, source_size=len(code), source_body_sha256=digest(code),
                       target_body_sha256=digest(target(a)), frame=frames[a], relocations=fields)
            if len(code) != len(target(a)):
                assert a == WRITE or (a == GET and not pair)
                helpers[section] = row
                continue
            field, = fields
            assert (field['offset'], field['kind'], field['addend']) == (at, 9 if a == GET else 4, -4)
            assert code[at:at+4] == bytes(4)
            row.update(compare(code, target(a), fields))
            if row['relocation_qualified']:
                row.update(unwind(elf, section, frames[a]))
                for i in range(len(code)):
                    flipped = bytearray(target(a))
                    flipped[i] ^= 1
                    assert compare(code, flipped, fields)['relocation_qualified'] == (at <= i < at+4)
                assert not compare(code, read(a+1, len(code), '.text'), fields)['relocation_qualified']
            if a == GET:
                assert 'foldhash4seed6global19GLOBAL_SEED_STORAGE' in field['symbol']
                assert row['relocation_qualified']
                old = HERE.parent / 'RE-002-i3929-dep-coverage-wave4/bodies.bin'
                assert code == old.read_bytes()[:499]
                helpers[section] = row
            elif a == STORE:
                stores.append((row, code))
            else:
                row['map_offset'] = struct.unpack_from('<I', code, 64)[0]
                loads.append((row, code))
    assert len(loads) == 2
    loads.sort(key=lambda pair: pair[0]['map_offset'])
    (first, body), (other, _) = loads
    assert first['relocations'] == other['relocations']
    helper = helpers[first['relocations'][0]['symbol']]
    if pair:
        assert first['relocation_qualified'] and first['map_offset'] == 0x360
        assert other['non_relocation_difference_offsets'] == [64]
        store, = [r for r, _ in stores if r['relocation_qualified']]
        writer = helpers[store['relocations'][0]['symbol']]
        assert writer['source_size'] == 2200
        return first, body, other, helper, store, writer
    return first, helper


def rebuild(d):
    obj, = (BASE/d/'release/deps').glob('w7_evm*.w7_evm*.rcgu.o')
    return inspect(obj, True)


first = rebuild('a')
assert first == rebuild('b')
yes, body, other, helper, store, writer = first
fx = sorted([inspect(p, False) for p in (BASE/'fx/release/deps').glob(
    'hl_node115_revm_w18_bin-*.hl_node115_revm_w18_lib-*.rcgu.o')], key=lambda x:x[0]['map_offset'])
(no, plain), (alt, randomized) = fx
assert no['map_offset'] == 0x348 and no['non_relocation_difference_offsets'] == [64]
assert alt['map_offset'] == 0x360 and alt['relocation_qualified']
assert [plain['source_size'], randomized['source_size']] == [505, 504]
row = dict(start=LOAD, end=LOAD+126, role='host::tload', source_offset=0, **yes,
           controls=dict(other_context=other, no_rand=no))
doc = dict(target_sha256=SHA, records=[row], tables=tables, lookup=helper, got=got, seed=slots[got],
           store=store, writer=writer, no_rand_lookup=plain, rand_lookup=randomized, rand_handler=alt)
print(SHA, 'paired ThinLTO builds equal')
for a, r in [(LOAD, yes), (GET, helper), (STORE, store)]:
    print(hex(a), 'raw', r['raw_equal_bytes'], 'fixed', r['non_relocation_bytes'], 'flip and shift checks passed')
print('Map offsets', *(hex(r['map_offset']) for r in (yes, other, no, alt)))
print('Handler call', hex(LOAD+76), 'lookup', hex(GET), 'GOT', hex(got), 'seed storage', hex(slots[got]))
print('Wave 18 lookup lengths without/with rand', plain['source_size'], randomized['source_size'])
print('Excluded writer', hex(WRITE), writer['source_size'], 'vs', len(target(WRITE)))
for file, data in [('bodies.bin', body), ('records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
    print(digest(data), file)
    if sys.argv[1:] == ['--write']:
        (HERE/file).write_bytes(data)
    else:
        assert not sys.argv[1:] and data == (HERE/file).read_bytes()

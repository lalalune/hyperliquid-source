"""Compare the two TSTORE instantiations in Wave 18 with a borrowed database."""
from pathlib import Path
import json
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path[:0] = ['research/work-items/RE-002-revm-context-features',
                'research/work-items/RE-002-hyper-config-map']
from check import SHA, digest, compare, text, frames, slots, read
from verify import unwind

HERE = Path(__file__).resolve().parent
VA = 0x2994e90
WRITER = 0x2972390
target = read(VA, 142, '.text')


def build(folder, count):
    groups = {}
    for path in Path('work', folder, 'x86_64-unknown-linux-gnu/release/deps').glob(
            'hl_node115_revm_w18_bin-*.hl_node115_revm_w18_lib-*.rcgu.o'):
        groups.setdefault(path.name.split('.')[0], []).append(path)
    paths, = [paths for paths in groups.values() if len(paths) == count]
    rows, writers = [], {}
    for path in sorted(paths):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if '6tstore17h' not in sym.name or sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                sec, code, fields = text(elf, sym)
                if 'JournalInner' in sym.name:
                    writers[sym.name] = dict(source_size=len(code), source_sha256=digest(code))
                    continue
                if 'instructions4host' not in sym.name:
                    continue
                assert len(code) == 142 and len(fields) == 1
                call, = fields
                assert (call['kind'], call['offset'], call['addend']) == (4, 125, -4)
                assert code[124:129] == b'\xe8'+bytes(4)
                result = compare(code, target, fields)
                frame = unwind(elf, sec, frames[VA]) if result['relocation_qualified'] else {}
                rows.append((dict(symbol=sym.name, relocations=fields, source_body_sha256=digest(code),
                                  journal_offset=struct.unpack_from('<I', code, 103)[0],
                                  **frame, **result), code))
    assert len(rows) == 2
    for row, _ in rows:
        row['helper'] = writers[row['relocations'][0]['symbol']]
    return sorted(rows, key=lambda x: len(x[0]['non_relocation_difference_offsets']))


assert frames[VA]['end'] == VA+len(target) and frames[VA]['lsda'] is None
assert VA+129+struct.unpack_from('<i', target, 125)[0] == WRITER
assert frames[WRITER]['end']-WRITER == 2192
tables = {hex(base):slots[base+8*0x5d] for base in (0x6441210, 0x6441f00, 0x6485ef8, 0x6486c60, 0x649eea0)}
assert list(tables.values()) == [VA, VA, 0x4331640, 0x4331640, 0x4f04dd0]
first = build('i9t18a', 4)
assert first == build('i9t18b', 4)
(yes, body), (no, _) = first
assert yes['relocation_qualified'] and yes['journal_offset'] == 0x270
assert no['non_relocation_difference_offsets'] == [103] and no['journal_offset'] == 0x2e8
assert yes['relocations'] == no['relocations']
controls = {'other_context': no}
for c in (8, 32):
    variants = build('i9t18a', c)
    control, = [row for row, _ in variants if row['journal_offset'] == 0x270]
    assert len(control['non_relocation_difference_offsets']) == 46
    controls[str(c)] = control
for i in range(len(body)):
    flipped = bytearray(target)
    flipped[i] ^= 1
    assert compare(body, flipped, yes['relocations'])['relocation_qualified'] == (125 <= i < 129)
assert not compare(body, read(VA+1, len(body), '.text'), yes['relocations'])['relocation_qualified']
row = dict(start=VA, end=VA+142, role='host::tstore', source_offset=0,
           target_body_sha256=digest(target), frame=frames[VA], controls=controls, **yes)
doc = dict(target_sha256=SHA, records=[row], tables=tables, writer=frames[WRITER],
           writer_sha256=digest(read(WRITER, 2192, '.text')))
print(SHA, hex(VA), 'raw', yes['raw_equal_bytes'], 'fixed', yes['non_relocation_bytes'])
print('Two builds equal, 138 fixed-bit changes rejected, 4 masked, shift rejected')
print('Other journal', hex(no['journal_offset']), 'differences', no['non_relocation_difference_offsets'])
print('8 and 32 units: 46 fixed differences each')
print('Writer', hex(WRITER), yes['helper']['source_size'], 'vs', 2192, 'excluded')
for file, data in [('bodies.bin', body), ('records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
    print(digest(data), file)
    if sys.argv[1:] == ['--write']:
        (HERE/file).write_bytes(data)
    else:
        assert not sys.argv[1:] and data == (HERE/file).read_bytes()

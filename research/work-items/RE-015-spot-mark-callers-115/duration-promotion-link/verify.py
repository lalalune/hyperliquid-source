"""MIT. Check promotion call identities across a single rows rlib and ThinLTO link."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
root = here.parent
sys.path.insert(0, str(root / 'duration-flat-insert'))
from check import TARGET, compare, decode, lines, show, validate, verify_calls

assert __debug__
bulk, steal, dedup = 0x353a200, 0x3524c90, 0x3654490
tree, short, large = 0x387e760, 0x4370010, 0x36f0d60
src = root / 'duration-bulk-push/bulk.rs'
base = root / 'duration-btree-collector/map.rs'
driver = root / 'duration-drift-link/driver.rs'


# Section and local symbol extraction from sibling duration-bulk-push/check.py.
def extract(obj, sym):
    blob = obj.read_bytes()
    headers = [l.split() for l in lines('objdump', '-h', obj)]
    sections = {r[1]: (int(r[5], 16), int(r[2], 16))
                for r in headers if r and r[0].isdigit()}

    def section(name):
        pos, size = sections[name]
        return blob[pos:pos+size]

    def refs(name):
        return [l.split() for l in lines('objdump', '-r', '-j', name, obj)
                if 'R_X86_64_' in l]

    text = '.text.' + sym
    raw = section(text)
    row, = [l.split() for l in lines('nm', '-S', obj) if l.endswith(' ' + sym)]
    assert int(row[0], 16) == 0 and int(row[1], 16) == len(raw)
    fields = []
    for offset, kind, expr in refs(text):
        name, addend = expr.rsplit('-', 1)
        assert int(addend, 16) == 4
        body = path = None
        if kind == 'R_X86_64_PC32':
            if name.startswith('.L'):
                r, = [l.split() for l in lines('objdump', '-t', obj) if l.endswith(' ' + name)]
                start, size = int(r[0], 16), int(r[-2], 16)
                body = section(r[-3])[start:start+size]
                assert len(body) == size
            else:
                body = section(name)
            if name.startswith('.data.rel.ro'):
                assert refs(name) == [['0000000000000000', 'R_X86_64_64', '.rodata.str1.1']]
                path = section('.rodata.str1.1')
        fields.append((int(offset, 16), kind, name, body, path))
    return sym, raw, fields


def build(source):
    common = ['rustc', '--edition=2021', '-O', '-Ccodegen-units=16']
    lib = common + ['--crate-type=rlib', '--crate-name=rows', '-Coverflow-checks=yes']
    link = common + ['--crate-type=cdylib', '--extern', 'rows=librows.rlib',
                     '-Clto=thin', '-Csave-temps']
    with tempfile.TemporaryDirectory(dir='work') as folder:
        for args, path in [(lib, source), (link, driver)]:
            print(*args, path.name)
            subprocess.run([*args, path], cwd=folder, check=True)
        defs = [(o, l.split()[-1]) for o in Path(folder).glob('driver.rows.*.o')
                for l in lines('nm', '-S', o) if ' T ' in l or ' t ' in l]

        def get(token):
            (obj, sym), = [(o, s) for o, s in defs if token in s]
            return extract(obj, sym)

        if source == base:
            return get('9bulk_push17')[1]
        stub = get('promote')
        print('probe', stub)
        assert stub[1] == bytes.fromhex('e900000000') and len(stub[2]) == 1
        assert stub[2][0][:2] == (1, 'R_X86_64_PLT32')
        name = stub[2][0][2]
        assert 'BTreeMap' in name
        result = {tree: get(name), short: get('insertion_sort_shift_left'),
                  large: get('driftsort_main'), bulk: get('9bulk_push17'),
                  dedup: get('DedupSortedIter')}
        sym, raw, refs = get('15bulk_steal_left17')
        result[steal] = '.text.' + sym, raw, refs
        for parent, idx, token, target in [(tree, 0, 'SpecFromIterNested', 0x3dcbe40),
                                           (large, 2, '5drift4sort17', 0x3deffc0)]:
            label, raw, _ = get(token)
            assert result[parent][2][idx][2] == label
            expected = sum(i.size for i in decode(target))
            print('unmatched', label, len(raw), expected, sha256(raw).hexdigest())
            assert len(raw) != expected
        return result


for tool in ('rustc', 'objdump', 'nm', 'readelf'):
    print(lines(tool, '--version')[0])
for path in (base, src, driver, root / 'duration-collector/collector.rs',
             root / 'duration-flat-insert/check.py'):
    print(path.relative_to(root), sha256(path.read_bytes()).hexdigest())
entry = decode(0x3cc83c0)
validate(entry, tree, [0x19f])
show([i for i in entry if 0x3cc8516 <= i.address <= 0x3cc855f])
caller = decode(0x387e760)
validate(caller, bulk, [0xd5])
show([i for i in caller if i.address == 0x387e835])
verify_calls({0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df490: 0x141e251,
              0x64e9240: large, 0x64df498: 0x141e264, 0x64df730: 0x1680e60, 0x64df830: 0x1680c10})
imports = set()
for l in lines('readelf', '-Wr', TARGET):
    if l.startswith(('00000000064df508 ', '00000000064df568 ')):
        print(l)
        imports.add(int(l.split()[0], 16))
        assert 'GLOB_DAT' in l and ('memcpy@' if '508 ' in l[:17] else 'memmove@') in l
assert imports == {0x64df508, 0x64df568}
control = build(base)
print('without split', len(control), control.hex())
assert len(control) == 2100
built = build(src)
assert built == build(src)
panic = ('5panic', 0x64df730)
err = ('handle_alloc_error', 0x64df490)
free = ('sdallocx', 0x64df4a0)
move = ('memmove', 0x64df568)
copy = ('memcpy', 0x64df508)
compare(dedup, built, [])
compare(steal, built, [move, copy, copy, move, copy,
                ('.rodata', 0x797e52), ('.data.rel.ro', 0x64651b8), panic,
                ('.rodata', 0x797ea1), ('.data.rel.ro', 0x6465188), panic,
                ('.rodata', 0x797ed4), ('.data.rel.ro', 0x64651a0), panic,
                ('.rodata', 0x797df5), ('.data.rel.ro', 0x6465110), panic])
compare(bulk, built, [('malloc', 0x64df480), ('DedupSortedIter', dedup), free,
               ('bulk_steal_left', steal), err, ('.rodata', 0x797cfc),
               ('.data.rel.ro', 0x6465038), panic, err, ('.L', 0x4585c0),
               ('.data.rel.ro', 0x64650b0), panic, err, ('.data.rel.ro', 0x64650c8),
               ('unwrap_failed', 0x64df830), free, free, ('_Unwind_Resume', 0x63f0a50)])
resume = ('_Unwind_Resume', 0x63f0a50)
error = ('handle_error', 0x64df498)
malloc = ('malloc', 0x64df480)
compare(short, built, [])
compare(large, built, [error, malloc, ('5drift4sort17', 0x3deffc0), free,
                       error, resume, free, resume])
compare(tree, built, [('SpecFromIterNested', 0x3dcbe40), malloc, ('bulk_push', bulk),
                      free, ('insertion_sort_shift_left', short), err,
                      ('driftsort_main', 0x64e9240), free, resume])

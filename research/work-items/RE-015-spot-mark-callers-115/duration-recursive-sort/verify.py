"""MIT. Compare the recursive sort graph in a single promotion build."""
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
bulk = 0x353a200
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


drift, quick, scratch = 0x3deffc0, 0x42be030, 0x4384f40
median, four = 0x435d080, 0x4364dc0
tokens = {tree: 'BTreeMap', short: 'insertion_sort_shift_left', large: 'driftsort_main',
          drift: '5drift4sort17', quick: '9quicksort17', scratch: 'with_scratch17',
          median: 'median3_rec17', four: 'sort4_stable17'}


def build(limit):
    common = ['rustc', '--edition=2021', '-O', '-Ccodegen-units=16']
    lib = common + ['--crate-type=rlib', '--crate-name=rows', '-Coverflow-checks=yes']
    link = common + ['--crate-type=cdylib', '--extern', 'rows=librows.rlib',
                     '-Clto=thin', '-Csave-temps']
    if limit:
        link.append(f'-Cllvm-args=-import-instr-limit={limit}')
    with tempfile.TemporaryDirectory(dir='work') as folder:
        for args, path in [(lib, src), (link, driver)]:
            print(*args, path.name)
            subprocess.run([*args, path], cwd=folder, check=True)
        defs = [(o, l.split()[-1]) for o in Path(folder).glob('driver.rows.*.o')
                for l in lines('nm', '-S', o) if ' T ' in l or ' t ' in l]

        def get(token):
            (obj, sym), = [(o, s) for o, s in defs if token in s and
                           (token != 'BTreeMap' or '9from_iter17' in s)]
            return extract(obj, sym)

        for token in ('SpecFromIterNested', '9bulk_push17'):
            name, raw, _ = get(token)
            print('outside comparison', name, len(raw), sha256(raw).hexdigest())
        if not limit:
            name, raw, refs = get(tokens[drift])
            print('baseline', name, raw.hex(), refs)
            assert len(raw) == 1489 and '5merge5merge17' in refs[1][2]
            return
        result = {a: get(t) for a, t in tokens.items()}
        name, raw, refs = result[four]
        result[four] = '.text.' + name, raw, refs
        assert get('promote')[2][0][2] == result[tree][0]
        return result


if __name__ == '__main__':
    for tool in ('rustc', 'objdump', 'readelf', 'nm'):
        print(lines(tool, '--version')[0])
    for path in (src, base, driver, root / 'duration-collector/collector.rs',
                 root / 'duration-flat-insert/check.py'):
        print(path.relative_to(root), sha256(path.read_bytes()).hexdigest())
    entry = decode(0x3cc83c0)
    validate(entry, tree, [0x19f])
    show([i for i in entry if 0x3cc8516 <= i.address <= 0x3cc855f])
    verify_calls({0x64e9240: large, 0x64e9818: quick, 0x64df480: 0x6355830,
                  0x64df4a0: 0x635de30, 0x64df490: 0x141e251, 0x64df498: 0x141e264,
                  0x64dfb58: 0x1686060, 0x64df6b8: 0x1680e80, 0x64df570: 0x16817e0,
                  0x64840d0: 0x440d59, 0x64840e8: 0x440d59})
    line, = [l for l in lines('readelf', '-Wr', TARGET) if l.startswith('00000000064df508 ')]
    assert 'GLOB_DAT' in line and 'memcpy@GLIBC_2.14' in line
    print(line)
    build(None)
    built = build(200)
    assert built == build(200)
    copy = ('memcpy', 0x64df508)
    rec = ('9quicksort17', 0x64e9818)
    resume = ('_Unwind_Resume', 0x63f0a50)
    error = ('handle_error', 0x64df498)
    malloc = ('malloc', 0x64df480)
    free = ('sdallocx', 0x64df4a0)
    compare(tree, built, [('SpecFromIterNested', 0x3dcbe40), malloc, ('bulk_push', bulk),
                          free, (tokens[short], short), ('handle_alloc_error', 0x64df490),
                          (tokens[large], 0x64e9240), free, resume])
    compare(short, built, [])
    compare(large, built, [error, malloc, (tokens[drift], drift), free, error, resume, free, resume])
    compare(drift, built, [rec, copy, rec, rec, copy, rec])
    compare(quick, built, [(tokens[scratch], scratch), (tokens[median], median), copy, rec,
                           copy, (tokens[drift], drift), ('.rodata', 0x7c95f1),
                           ('.data.rel.ro', 0x64840d0), ('panic_fmt', 0x64df6b8),
                           ('.data.rel.ro', 0x64840e8), ('slice_index_fail', 0x64df570)])
    compare(scratch, built, [(tokens[four], four)] * 2 +
            [('panic_on_ord_violation', 0x64dfb58), copy, resume])
    compare(four, built, [])
    compare(median, built, [(tokens[median], median)] * 3)

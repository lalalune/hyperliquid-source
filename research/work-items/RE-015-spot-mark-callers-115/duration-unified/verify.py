"""MIT. Compare the entire promotion sort and construction path in one nine-unit rlib."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'duration-recursive-sort'))
from verify import (root, extract, sha256, subprocess, tempfile, src, driver, base, lines,
                    TARGET, decode, show, validate, verify_calls, compare, tree, short,
                    large, bulk, drift, quick, median, scratch, four, tokens)

assert __debug__
rows, steal, dedup = 0x3dcbe40, 0x3524c90, 0x3654490


def build(scoped):
    common = ['rustc', '--edition=2021', '-O']
    lib = common + ['--crate-type=rlib', '--crate-name=rows', '-Coverflow-checks=yes',
                    '-Ccodegen-units=9']
    link = common + ['--crate-type=cdylib', '--extern', 'rows=librows.rlib',
                     '-Clto=thin', '-Csave-temps', '-Ccodegen-units=16']
    if scoped:
        link.append('-Cllvm-args=-thinlto-workload-def=imports.json')
    with tempfile.TemporaryDirectory(dir='work') as folder:
        if scoped:
            (Path(folder) / 'imports.json').write_bytes((here / 'imports.json').read_bytes())
        for args, path in [(lib, src), (link, driver)]:
            print(*args, path.name)
            subprocess.run([*args, path], cwd=folder, check=True)
        defs = [(o, l.split()[-1]) for o in Path(folder).glob('driver.rows.*.o')
                for l in lines('nm', '-S', o) if ' T ' in l or ' t ' in l]

        def get(token):
            (obj, sym), = [(o, s) for o, s in defs if token in s]
            return extract(obj, sym)

        collector = get('SpecFromIterNested')
        if not scoped:
            name, raw, refs = get(tokens[drift])
            print('baseline', name, len(raw), raw.hex(), refs)
            assert len(raw) == 1489 and '5merge5merge17' in refs[1][2]
            assert len(get('9bulk_push17')[1]) == 1459
            return
        result = {a: get(t) for a, t in tokens.items() if a != tree}
        result.update({tree: get('promote'), rows: collector, bulk: get('9bulk_push17'),
                       steal: get('15bulk_steal_left17'), dedup: get('DedupSortedIter')})
        for addr in (steal, four):
            sym, raw, refs = result[addr]
            result[addr] = '.text.' + sym, raw, refs
        return result


for tool in ('rustc', 'objdump', 'nm', 'readelf'):
    print(lines(tool, '--version')[0])
for path in (here / "imports.json", root / "duration-collector/compare.py",
             root / "duration-owners/replay.py", base, src, driver, root / 'duration-collector/collector.rs',
             root / "duration-recursive-sort/verify.py", root / "duration-flat-insert/check.py"):
    print(path.relative_to(root), sha256(path.read_bytes()).hexdigest())
entry = decode(0x3cc83c0)
validate(entry, tree, [0x19f])
show([i for i in entry if 0x3cc8516 <= i.address <= 0x3cc855f])
caller = decode(0x387e760)
validate(caller, bulk, [0xd5])
show([i for i in caller if i.address == 0x387e835])
verify_calls({0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df490: 0x141e251,
              0x64e9240: large, 0x64df498: 0x141e264, 0x64df730: 0x1680e60, 0x64df830: 0x1680c10,
              0x64e9818: quick, 0x64dfb58: 0x1686060, 0x64df6b8: 0x1680e80,
              0x64df570: 0x16817e0, 0x64840d0: 0x440d59, 0x64840e8: 0x440d59})
imports = set()
for l in lines('readelf', '-Wr', TARGET):
    if l.startswith(('00000000064df508 ', '00000000064df568 ')):
        print(l)
        imports.add(int(l.split()[0], 16))
        assert 'GLOB_DAT' in l and ('memcpy@' if '508 ' in l[:17] else 'memmove@') in l
assert imports == {0x64df508, 0x64df568}
validate(caller, rows, [0x2c])
build(False)
built = build(True)
assert built == build(True)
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
compare(rows, built, [error, malloc, free, free, resume])
rec = ('9quicksort17', 0x64e9818)
compare(drift, built, [rec, copy, rec, rec, copy, rec])
compare(quick, built, [(tokens[scratch], scratch), (tokens[median], median), copy, rec,
                       copy, (tokens[drift], drift), ('.rodata', 0x7c95f1),
                       ('.data.rel.ro', 0x64840d0), ('panic_fmt', 0x64df6b8),
                       ('.data.rel.ro', 0x64840e8), ('slice_index_fail', 0x64df570)])
compare(scratch, built, [(tokens[four], four)] * 2 +
        [('panic_on_ord_violation', 0x64dfb58), copy, resume])
compare(four, built, [])
compare(median, built, [(tokens[median], median)] * 3)

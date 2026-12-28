"""Compare the CIE and FDE programs of the independently replayed LSDA bindings."""
from contextlib import redirect_stdout
from io import StringIO, BytesIO
import json
from pathlib import Path
from runpy import run_path
from subprocess import check_output

from elftools.elf.elffile import ELFFile

parent = Path(__file__).resolve().parent.parent / 'sysroot-exception-tables'
with redirect_stdout(StringIO()) as out:
    ctx = run_path(str(parent / 'compare.py'))
require, node, digest = (ctx[k] for k in ('require', 'node', 'digest'))
require(out.getvalue() == (parent / 'offline.log').read_text(encoding="utf-8"))
rows = [json.loads(x[6:]) for x in out.getvalue().splitlines() if x.startswith('MATCH ')]
print('RE-002 #11390 Linux x86-64 #115', digest(node), 'bindings', digest(out.getvalue().encode()))
print(ctx['command']('rustc', '-Vv'))


def word(b, i, signed=False):
    require(0 <= i <= len(b)-4)
    return int.from_bytes(b[i:i+4], 'little', signed=signed)


def record(b, i):
    end = i+4+word(b, i)
    require(i+21 <= end <= len(b))
    return b[i:end]


def delta(x):
    return x.to_bytes(4, 'little', signed=True)


def check(actual, expected, offsets):
    require(actual == expected)
    for k in offsets:
        bad = bytearray(actual)
        bad[k] ^= 1
        require(bad != expected)


total = raw = programs = shortened = 0
cies = set()
for crate in sorted({x['crate'] for x in rows}):
    archive, = ctx['lib'].glob('lib'+crate+'-*.rlib')
    obj, = [x for x in ctx['command']('ar', 't', archive).splitlines() if x.endswith('.o')]
    data = check_output(['ar', 'p', archive, obj])
    require(digest(data) in out.getvalue())
    print(crate, obj, digest(data))
    elf = ELFFile(BytesIO(data))
    eh = elf.get_section_by_name('.eh_frame').data()
    syms = elf.get_section_by_name('.symtab')
    refs = {r['r_offset']: r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()}
    for row in (x for x in rows if x['crate'] == crate):
        f = row['frame']
        i = row['source_fde']
        j = i+4-word(eh, i+4)
        a, b = f['fde'], f['cie']
        s, t = record(eh, i), record(node, a)
        require(s[8:12] == s[17:21] == bytes(4) and s[16] == 4)
        require(word(s, 12) == f['end']-f['start'])
        require({k-i for k in refs if i <= k < i+len(s)} == {8, 17})
        ref = refs[j+19]
        require(ref['r_info_type'] == 2 and ref['r_addend'] == 0)
        require(syms.get_symbol(ref['r_info_sym']).name == 'DW.ref.rust_eh_personality')
        c, d = record(eh, j), record(node, b)
        require(c[4:23] == bytes(4)+b'\x01zPLR\0\x01\x78\x10\x07\x9b'+bytes(4))
        require(c[23:25] == b'\x1b\x1b')
        slot = 0x64efa28
        check(d, c[:19]+delta(slot-b-19)+c[23:], [19, 25])
        if (crate, j, b) not in cies:
            print('CIE', crate, hex(j), hex(b), c.hex(), d.hex(), hex(slot))
            cies.add((crate, j, b))
        # Only the terminal core record has a four-byte DW_CFA_nop suffix removed.
        trim = 4 if crate == 'core' and i == 0x40ec else 0
        require(not trim or (i+len(s) == len(eh) and s[-4:] == bytes(4)))
        expected = (delta(len(s)-4-trim)+delta(a+4-b)+delta(f['start']-a-8)
                    + s[12:17]+delta(f['lsda']-a-17)+s[21:len(s)-trim])
        check(t, expected, [0, 4, 8, 12, 17, 21])
        count = sum(x == y for x, y in zip(s, t))
        print('FDE', crate, hex(i), *(hex(f[k]) for k in ('fde','start','end','lsda')),
              s.hex(), t.hex(), expected.hex(), count, len(t)-21, trim)
        raw += count
        total += len(t)
        programs += len(t)-21
        shortened += trim
require(len(rows) == 38 and len(cies) == 2 and len({b for _, _, b in cies}) == 1)
print('PASS FDEs', len(rows), 'target_bytes', total, 'aligned_equal', raw,
      'program_bytes', programs, 'source_nops_removed', shortened, 'FDE_controls', 6*len(rows))

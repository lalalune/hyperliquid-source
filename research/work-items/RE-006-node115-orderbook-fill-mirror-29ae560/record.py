"""Static comparison of node 115 0x29ae560..0x29ae8b6 with fill.rs.

types.rs and fill.rs are built with rustc 1.95.0 (ThinLTO, 16 codegen units). The post-LTO body of Fill::on_paired_book is
placed at the target address with the destinations in FIELDS, each checked against #115 first. The node is read as bytes;
nothing built or captured is run. See README.md.
"""
import argparse
import importlib.util
import json
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('order_row_record', HERE.parent / 'RE-006-node115-orderbook-p03-order-row-58e9e20/record.py')
row = importlib.util.module_from_spec(spec)
spec.loader.exec_module(row)
old, check, sha, place, ELFFile = row.old, row.check, row.sha, row.place, row.ELFFile
from byte_progress import compare  # noqa: E402

START, SIZE, CGU = 0x29AE560, 854, 16
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Crelocation-model=pic']
# (symbol fragment, relocation type, field destination in #115, what the GOT slot resolves to)
FIELDS = [
    ('types..opposite', 9, 0x64E4EE8, 0x3C06980), ('next_unchecked', 4, 0x296CFA0, None), ('memcpy', 9, 0x64DF508, 'memcpy'),
    ('next_unchecked', 4, 0x296CFA0, None), ('types..route', 9, 0x64E6428, 0x3D19AA0), ('memcpy', 9, 0x64DF508, 'memcpy'),
    ('Guard', 4, 0x29E5650, None), ('_Unwind_Resume', 4, 0x63F0A50, None)]
MATCH = '                Err(_) | Ok(None) => return None,\n                Ok(Some(p)) => p,\n            };'
CONTROLS = {
    'codegen-units-1': (1, []),
    'let-else-instead-of-match': (CGU, [('fill.rs', 'let paired = match route(meta, row.clone(), balance) {\n' + MATCH, 'let Ok(Some(paired)) = route(meta, row.clone(), balance) else { return None };')]),
    'no-closure': (CGU, [('fill.rs', '        (|| {', '        {'), ('fill.rs', '        })()', '        }')]),
    'price-and-index-not-exchanged': (CGU, [('types.rs', 'pub price: u64, pub index: u64, pub size', 'pub index: u64, pub price: u64, pub size')]),
    'side-not-flipped': (CGU, [('fill.rs', 'side: !side', 'side')]),
}


def build(tmp, cgu=CGU, edits=()):
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    files = {n: (HERE / n).read_text() for n in ('types.rs', 'fill.rs')}
    for name, a, b in edits:
        check(files[name].count(a) == 1, 'control edit')
        files[name] = files[name].replace(a, b)
    for n, s in files.items():
        (tmp / n).write_text(s)
    for args in (['-Cembed-bitcode=yes', 'types.rs'],
                 ['-Clto=thin', '-Ccodegen-units=%d' % cgu, '-Csave-temps', '--extern', 'types=libtypes.rlib', 'fill.rs']):
        r = subprocess.run(FLAGS + args, capture_output=True, text=True, cwd=tmp)
        check(r.returncode == 0, r.stderr[-3000:])
    found = []
    for p in sorted(tmp.glob('fill.fill*.rcgu.o')):
        o = ELFFile(p.open('rb'))
        for s in o.get_section_by_name('.symtab').iter_symbols():
            if 'on_paired_book17h' in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF':
                sec = o.get_section(s['st_shndx'])
                check(s['st_value'] == 0 and s['st_size'] == sec.data_size, 'extent')
                found.append((o, s, sec))
    check(len(found) == 1, 'one body')
    return found[0]


def examine(found):
    o, s, sec = found
    check(sec.data_size == SIZE, 'size')
    rows = []
    for r, (frag, kind, dest, _) in zip(o.get_section_by_name('.rela' + sec.name).iter_relocations(), FIELDS, strict=True):
        name = row.text.name_of(o, o.get_section_by_name('.symtab').get_symbol(r['r_info_sym']))
        plain = name.replace('5types8', 'types..').replace('5types5', 'types..')
        check(frag in plain and (r['r_info_type'], r['r_addend']) == (kind, -4), 'field ' + name)
        rows.append(dict(offset=r['r_offset'], kind=kind, symbol=old.slab.stable(name), base=dest, addend=-4, width=4))
    return sec.data(), rows, old.frame_parts(o, s['st_shndx'])


def observe(node, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = [i for i in md.disasm(target, START) if i.mnemonic in ('call', 'cmp', 'xor', 'pshufd')]
    for i in code:
        print('  %x: %s %s' % (i.address, i.mnemonic, i.op_str))
    for _, kind, dest, resolved in FIELDS:
        if kind == 9:
            check(node.rel[dest] == resolved and (isinstance(resolved, str) or resolved in node.entries), hex(dest))
        else:
            check(dest in node.entries or dest == 0x63F0A50, hex(dest))
    call = node.read('.text', 0x22F2349, 5)
    check(call[0] == 0xE8 and 0x22F2349 + 5 + int.from_bytes(call[1:], 'little', signed=True) == START, 'caller')
    print('  called at 0x22f2349 in 0x22f22a0')


def audit(out, write):
    node = row.Node()
    entry = node.entries[START]
    check(entry['end'] == START + SIZE, 'FDE extent')
    target = node.read('.text', START, SIZE)
    print('$ observations', hex(START), SIZE, sha(target))
    observe(node, target)
    jobs = {'a': (CGU, []), 'b': (CGU, []), **CONTROLS}
    with ThreadPoolExecutor(4) as pool:
        built = dict(zip(jobs, pool.map(lambda k: build(out / k, *jobs[k]), jobs)))
    raw, rows, parts = got = examine(built['a'])
    check(got == examine(built['b']), 'two builds')
    check(all(raw[r['offset']:r['offset'] + 4] == bytes(4) for r in rows), 'field contents')
    check(place(raw, rows, START) == target, 'full placement')
    stats = compare(raw, target, rows)
    check(stats['relocation_qualified'] and stats['relocation_bytes'] == 4 * len(rows), 'non-field difference')
    mask = {r['offset'] + j for r in rows for j in range(4)}
    for i in set(range(SIZE)) - mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        check(place(bad, rows, START) != target and not compare(bytes(bad), target, rows)['relocation_qualified'], 'byte mutation')
    for i, r in enumerate(rows):
        check(place(raw, rows[:i] + [dict(r, base=r['base'] + 1)] + rows[i + 1:], START) != target, 'wrong destination')
    personality, = [va for va, dest in node.rel.items() if dest == 0x5CAD7B0]
    cie, _ = old.linked_frame(*parts[:2], entry, personality)
    lsda = node.read('.gcc_except_table', entry['lsda'], len(parts[2]))
    unwind = dict(cie_equal=cie == node.read('.eh_frame', entry['cie'], len(cie)), lsda_length=len(lsda),
                  lsda_differing_offsets=[i for i, (a, b) in enumerate(zip(parts[2], lsda)) if a != b])
    print('$ comparison\nraw', stats['raw_equal_bytes'], '/', SIZE, 'fields', len(rows), 'placed', SIZE, '/', SIZE)
    print('unwind', json.dumps(unwind))
    print('rejected', SIZE - len(mask), 'byte mutations and', len(rows), 'shifted destinations')
    controls = {}
    for k in CONTROLS:
        body = built[k][2].data()
        check(body != raw, 'control equals ' + k)
        controls[k] = dict(length=len(body), body_sha256=sha(body))
        print('(negative)', k, len(body), 'bytes')
    record = dict(start=START, end=START + SIZE, target_body_sha256=sha(target), source_offset=0, source_length=SIZE,
                  source_body_sha256=sha(raw), codegen_units=CGU, stats=stats, relocations=rows, unwind=unwind)
    result = dict(target_sha256=old.SHA, toolchain='rustc 1.95.0', records=[record], controls=controls)
    for name, data in (('bodies.bin', raw), ('compiled.json', (json.dumps(result, indent=1) + '\n').encode())):
        if write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, 'drift in ' + name)
        print(name, sha(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)

"""Static RE-009 comparison of the replay callback's address map. MIT."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'fold', 'research/work-items/RE-009-node115-abci-batch-fold/record.py')
fold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fold)
from dispatch import Target, compare, imports, operands, require, sha
import unwind_compare_115 as unwind

prior = fold.prior
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOT = 0x4dc0330
CALLERS = {0x51515f0: 0x5151c16, 0x51520f0: 0x5152716,
           0x57d3eb0: 0x57d435f, 0x57d44d0: 0x57d497f, 0x5ad0aa0: 0x5ad0b5f}
# Direct destinations or GOT slots, in operand order. Shared helpers are controls.
EDGES = {
    ROOT: [0x5b2d7c0, 0x5166d60, 0x5801ca0, 0x53e6aa0, 0x64e8640, 0x64df4a0, 0x63f0a50],
    0x5b2d7c0: [],
    0x5166d60: [0x5ad68f0, 0x64df480, 0x4cc7770, 0x64df4a0, 0x53e6aa0,
                0x64df490, 0x64e5578, 0x64df4a0, 0x63f0a50],
    0x5801ca0: [0x64df508, 0x64df508, 0x64df568, 0x64df588, 0x64df498,
                0x64df4a0, 0x57be380, 0x63f0a50],
    0x53e6aa0: [0x64dfb50],
    0x4f3b0f0: [0x64df498, 0x64df480, 0x4f50b70, 0x64df4a0, 0x64df498, 0x64df4a0, 0x63f0a50],
}
DIRECT = {0x5b2d7c0: '8dedup_by', 0x5166d60: 'btree..map..BTreeMap',
          0x5801ca0: '9shrink_to', 0x53e6aa0: 'insertion_sort_shift_left',
          0x63f0a50: '_Unwind_Resume', 0x5ad68f0: 'SpecFromIter',
          0x4cc7770: 'btree6append', 0x57be380: 'vec_deque', 0x4f50b70: 'drift4sort'}
GOT = {0x64e8640: (0x4f3b0f0, 'driftsort_main'), 0x64e5578: (0x36fb2d0, 'driftsort_main'),
       0x64df480: (0x6355830, '_rjem_malloc'), 0x64df4a0: (0x635de30, '_rjem_sdallocx'),
       0x64df490: (0x141e251, 'handle_alloc_error'), 0x64df498: (0x141e264, 'handle_error'),
       0x64df588: (0x635a7a0, '_rjem_realloc')}
LIBC = {0x64df508: 'memcpy', 0x64df568: 'memmove', 0x64dfb50: 'memcmp'}


def build(dst, deps, base):
    dst.mkdir()
    (dst/'base.rs').write_text(base)
    (dst/'run.rs').write_bytes((HERE/'run.rs').read_bytes())
    lib, = deps.glob('libtikv_jemallocator-*.rlib')
    cmd = [*fold.base.BASE, '-Ccodegen-units=8', '-Csave-temps', '--out-dir', dst]
    subprocess.run([*cmd, '--crate-type=rlib', '-Clinker-plugin-lto', dst/'base.rs'], check=True)
    subprocess.run([*cmd, '--crate-type=cdylib', '-L', f'dependency={deps}',
                    '--extern', f'tikv_jemallocator={lib}', '--extern', f'base={dst}/libbase.rlib',
                    dst/'run.rs', '-Clto=thin'], check=True)
    objects = [prior.read_object(p) for p in sorted(dst.glob('run.*.o'))
               if p.name.startswith(('run.run.', 'run.base.'))]
    funcs = {u[1]: u for u in prior.functions(objects)}
    root, = [u for s, u in funcs.items() if '3run11materialize' in s]
    return root, funcs


def decoded(t, a):
    body = t.body(a)
    return operands(t.disassemble(a, body), a, a+len(body))


def xrefs(t):
    result = []
    for caller, site in CALLERS.items():
        edges = decoded(t, caller)
        ins, dest = edges[site+1-caller]
        require(ins.mnemonic == 'call' and ins.address == site and dest == ROOT, 'caller')
        row = dict(caller=hex(caller), site=hex(site), raw=ins.bytes.hex())
        if caller != 0x5ad0aa0:
            prev, dest = max((pair for pair in edges.values() if pair[0].address < site
                              and pair[0].mnemonic == 'call'), key=lambda pair: pair[0].address)
            require(dest == 0x5b7a830, 'remap edge')
            row.update(remap=hex(prev.address), remap_bytes=prev.bytes.hex())
        result.append(row)
    return result


def frame(unit):
    obj = unwind.Object(unit[0].data)
    sec, off, size = next((s, p, n) for names, s, p, n in obj.functions() if unit[1] in names)
    require(off == 0 and size == len(unit[2]) and obj.section(sec) == unit[2], 'extent')
    return obj.frame(sec, off)


def measure(t, image, built):
    root, funcs = built
    units, rows, bodies = {ROOT: root}, [], bytearray()
    for a, targets in EDGES.items():
        unit = units[a]
        code, fields = unit[2:]
        native, edges = t.body(a), decoded(t, a)
        relocs = prior.rows(fields)
        comparison = compare(code, native, relocs)
        require(len(code) == len(native) and comparison['relocation_qualified'], hex(a))
        require(sorted(edges) == [f[0] for f in fields], 'field offsets')
        linked, bindings = bytearray(code), []
        for (pos, kind, add, ref, *_), va in zip(fields, targets, strict=True):
            ins, found = edges[pos]
            symbol = ref.removeprefix('.text.')
            require(va == found and add == -4 and code[pos:pos+4] == bytes(4), ref)
            if va in DIRECT:
                require(kind == 4 and ins.mnemonic == 'call', ref)
                dest, token = va, DIRECT[va]
            elif va in GOT:
                dest, token = GOT[va]
                require(kind == 9 and t.relative[va] == dest, ref)
            else:
                dest, token = None, LIBC[va]
                require(kind == 9 and symbol == token, ref)
            require(token in symbol, (token, symbol))
            row = dict(field=pos, address=hex(ins.address), symbol=symbol, operand=hex(va),
                       destination=hex(dest) if dest else token)
            if dest in EDGES:
                child = funcs[symbol]
                first = units.setdefault(dest, child)
                require(first[2] == child[2] and [f[:4] for f in first[3]] ==
                        [f[:4] for f in child[3]], 'inconsistent child')
            elif dest in t.fdes and symbol in funcs and dest >= 0x4303b90:
                v = funcs[symbol]
                row.update(source_size=len(v[2]), target_size=len(t.body(dest)),
                           qualifies=prior.qualifies(v[2], t.body(dest), v[3]))
            bindings.append(row)
            struct.pack_into('<i', linked, pos, va-a-pos+add)
        require(linked == native, 'placement')
        src, dst = frame(unit), image.frame(a)
        require((src['personality'], dst['personality']) in
                [(None, None), ('rust_eh_personality', '0x5cad7b0')], 'personality')
        status = unwind.cause(dict(src, personality=dst['personality']), dst)
        require(status in ('equal', 'padding') and src['lsda'] == dst['lsda'], 'unwind')
        rows.append(dict(start=a, end=a+len(native), fde=t.fdes[a], symbol=unit[1],
                         source_offset=len(bodies), source_body_sha256=sha(code),
                         target_body_sha256=sha(native), comparison=comparison, relocations=relocs,
                         bindings=bindings, source_frame=src, target_frame=dst, unwind=status))
        bodies.extend(code)
    return bytes(bodies), rows


def replay(t, tmp, deps):
    from elftools.elf.elffile import ELFFile
    from io import BytesIO
    elf = ELFFile(BytesIO(t.data))
    names = elf.get_section_by_name('.dynsym')
    slots = {r['r_offset']: names.get_symbol(r['r_info_sym']).name
             for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 6 and r['r_offset'] in LIBC}
    require(slots == LIBC and imports(t)[0x63f0a50] == '_Unwind_Resume', 'imports')
    callers = xrefs(t)
    print('verified calls', [r['site'] for r in callers])
    base = (HERE/'base.rs').read_text()
    image = unwind.Image(t.data)
    bodies, rows = measure(t, image, build(tmp/'a', deps, base))
    require((bodies, rows) == measure(t, image, build(tmp/'b', deps, base)), 'repeat')
    for row in rows:
        c = row['comparison']
        print(hex(row['start']), row['end']-row['start'], 'raw', c['raw_equal_bytes'],
              'outside', c['equal_non_relocation_bytes'], 'fields', len(row['bindings']),
              'unwind', row['unwind'])
    code, native, rel = bodies[:297], t.body(ROOT), rows[0]['relocations']
    require(len(native) == 297 and len(rel) == 7, 'constructor')
    hits = [a for a, f in t.fdes.items() if f['end']-a == 297 and
            compare(code, t.body(a), rel)['relocation_qualified']]
    require(hits == [0x2dafd30, ROOT], hits)
    other = decoded(t, hits[0])
    changed = [off for off, (_, va) in decoded(t, ROOT).items() if va != other[off][1]]
    require(changed == [47, 109, 160, 211], 'twin')
    print('297-byte hits', list(map(hex, hits)), 'different targets at', changed)
    mask = {p+i for p in decoded(t, ROOT) for i in range(4)}
    for pos in range(len(native)):
        wrong = bytearray(native)
        wrong[pos] ^= 1
        require(compare(code, wrong, rel)['relocation_qualified'] == (pos in mask), 'mutation')
        if pos in mask:
            field, = [p for p in decoded(t, ROOT) if p <= pos < p+4]
            require(operands(t.disassemble(ROOT, wrong), ROOT, ROOT+297)[field][1]
                    != decoded(t, ROOT)[field][1], 'undetected destination corruption')
    print('269 non-field mutations and 28 changed destinations rejected')
    controls = []
    for name, variant in [
        ('no_upstream', base.split('#[inline(never)]')[0]),
        ('cutoff63', base.replace('> 64', '> 63')),
        ('first_wins', base.replace('std::mem::swap(later, earlier);', '')),
    ]:
        require(variant != base, name)
        u, funcs = build(tmp/name, deps, variant)
        matched = prior.qualifies(u[2], native, u[3])
        require(not matched, name)
        result = dict(name=name, length=len(u[2]), body_sha256=sha(u[2]),
                      relocations=prior.rows(u[3]), raw=u[2].hex())
        if name == 'no_upstream':
            require(any(f[1] == 4 and 'driftsort_main' in f[3] for f in u[3]), 'direct')
        if len(u[2]) == len(native):
            result['comparison'] = compare(u[2], native, result['relocations'])
        print(name, len(u[2]), 'rejected')
        controls.append(result)
    return bodies, dict(target_sha256=SHA, callers=callers, records=rows, hits=hits,
                        controls=controls, sources={p: sha((HERE/p).read_bytes())
                                                   for p in ['base.rs', 'run.rs']})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = Target()
    require(sha(target.data) == SHA, 'target')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        bodies, report = replay(target, tmp, (args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin', bodies),
                      ('census.json', (json.dumps(report, indent=2, default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name, sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)

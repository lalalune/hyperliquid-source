#!/usr/bin/env python3
"""RE-007 #3916, static oracle batch object and referent checks for Linux #115."""
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / 'RE-007-risk-oracle-batch'
base = runpy.run_path(str(OLD / 'verify.py'))
seq, tier, require, sha, decode, NODE, LOCK, START, END = (
    base[k] for k in ('seq', 'tier', 'require', 'sha', 'decode', 'NODE', 'LOCK', 'START', 'END'))
from byte_progress import compare

WORK = Path('work/risk-batch')
RUSTC = '59807616e1fa2540724bfbac14d7976d7e4a3860'
CMD = 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --emit=obj batch.rs'
TUNE = ('-Cllvm-args=-import-instr-limit=95 -Cllvm-args=-import-instr-evolution-factor=1.1 '
        '-Cllvm-args=-inline-threshold=310 -Cllvm-args=-inline-cold-callsite-threshold=310')
# Each tuple is object offset, psABI relocation number, required symbol
# fragment, and expected pre-dereference virtual address in the node.
EDGES = {
    START: [
        (543, 4, '16binary_search_by', 0x45547e0),
        (831, 4, '5batch8evaluate', 0x366e7a0),
        (1072, 4, '12insert_entry', 0x370c9e0),
        (1123, 2, '.data.rel.ro.', 0x646e440),
        (1129, 9, 'alert', 0x64e4ea8),
        (1187, 9, '_rjem_sdallocx', 0x64df4a0),
        (1225, 4, '4drop17h', 0x38edac0),
        (1258, 9, '_rjem_sdallocx', 0x64df4a0),
        (1266, 4, '_Unwind_Resume', 0x63f0a50),
        (1272, 9, 'panic_in_cleanup', 0x64df4c0),
    ],
    0x45547e0: [],
    0x370c9e0: [
        (76, 4, '16insert_recursing', 0x350dd90),
        (112, 9, '_rjem_malloc', 0x64df480),
        (238, 9, 'handle_alloc_error', 0x64df490),
        (245, 2, 'anon.', 0x4585c0),
        (252, 2, 'anon.', 0x6465080),
        (263, 9, 'panicking5panic', 0x64df730),
    ],
    0x38edac0: [
        *((off, 9, '_rjem_sdallocx', 0x64df4a0) for off in (51, 694, 785, 828)),
        (835, 2, 'anon.', 0x646ebc0),
        (841, 9, 'unwrap_failed', 0x64df830),
    ],
}
SLOTS = {
    0x64e4ea8: 0x4524e40, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
    0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df730: 0x1680e60,
    0x64df830: 0x1680c10, 0x64e8080: START, 0x64efa28: 0x5cad7b0,
}
SITES = {0x646e440: (0x448ed3, 37, 335, 25),
         0x6465080: (0x4344f8, 91, 670, 9),
         0x646ebc0: (0x43a956, 95, 600, 48)}


def reject(reason, check, *args):
    try:
        check(*args)
    except ValueError as error:
        require(str(error) == reason, f'wrong rejection: {error}')
        return
    raise ValueError('accepted ' + reason)


def signed(blob, offset):
    return struct.unpack_from('<i', blob, offset)[0]


def relas(elf, sec):
    tab = elf.get_section_by_name('.rela' + sec.name)
    out = []
    if tab:
        require(elf.get_section(tab['sh_info']).name == sec.name, 'relocation section')
        for r in tab.iter_relocations():
            symbol = elf.get_section(tab['sh_link']).get_symbol(r['r_info_sym'])
            label = symbol.name or elf.get_section(symbol['st_shndx']).name
            out.append((r['r_offset'], r['r_info_type'], r['r_addend'], label))
    return out


def record(data, off):
    return data[off:off + 4 + struct.unpack_from('<I', data, off)[0]]


def unwind(elf, obj, symbol):
    eh = elf.get_section_by_name('.eh_frame')
    refs = relas(elf, eh)
    pos, = [off - 8 for off, kind, add, name in refs if (kind, add, name) == (2, 0, '.text.' + symbol.name)]
    cie = pos + 4 - signed(eh.data(), pos + 4)
    lsda = elf.get_section_by_name('.gcc_except_table.' + symbol.name)
    if lsda:
        require((pos + 17, 2, 0, lsda.name) in refs
                and (cie + 19, 2, 0, 'DW.ref.rust_eh_personality') in refs, 'unwind relocations')
        require(not relas(elf, lsda), 'LSDA relocation')
    size = symbol['st_size']
    return dict(fde=record(eh.data(), pos).hex(), cie=record(eh.data(), cie).hex(),
                lsda=lsda.data().hex() if lsda else '',
                rules=[] if size == 289 else seq['object_frames'](elf, obj, symbol, size))


def build(source, flags, deps, parts=False):
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    sysroot = sp.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
    prefix = sysroot + '/lib/rustlib/src/rust'
    if '-Ccodegen-units=' not in flags:
        flags = '-Ccodegen-units=256 ' + flags
    cmd = [*CMD.split(), *flags.split(), f'--remap-path-prefix={prefix}=/rustc/{RUSTC}',
           '-Ldependency=' + str(deps), '--extern', 'tikv_jemallocator=' + str(jem)]
    functions, constants, frames = {}, {}, {}
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        root = Path(tmp)
        (root / 'batch.rs').write_text(source)
        sp.run(cmd, cwd=root, check=True)
        for obj in sorted(root.glob('batch.batch*.rcgu.o')):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not isinstance(s['st_shndx'], int):
                    continue
                sec = elf.get_section(s['st_shndx'])
                if parts and sec.name.startswith(('.rodata.', '.data.rel.ro.')):
                    start = s['st_value']
                    size = s['st_size'] or sec.data_size
                    constants[s.name or sec.name] = (sec.data()[start:start+size], relas(elf, sec))
                if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                    continue
                if s.name != 'batch' and not (parts and any(
                        key in s.name for key in ('16binary_search_by', '12insert_entry', '4drop17h'))):
                    continue
                require(s['st_value'] == 0 and s['st_size'] == sec.data_size
                        and sec.name == '.text.' + s.name, 'whole symbol')
                require(s.name not in functions, 'duplicate definition')
                functions[s.name] = (sec.data(), relas(elf, sec))
                if parts and (s.name == 'batch' or s['st_size'] in (289, 267, 849)):
                    frames[s.name] = unwind(elf, obj, s)
        if not parts:
            return functions['batch']
        return functions, constants, frames


def check_data(va, name, constants, slots, read):
    raw, refs = constants[name]
    require(raw == read(va, len(raw)), 'data bytes')
    if va == 0x4585c0:
        require(not refs and raw == b'assertion failed: idx < CAPACITY', 'panic string')
        return dict(va=va, text=raw.decode())
    text, length, line, column = SITES[va]
    require(raw == struct.pack('<QQII', 0, length, line, column), 'site layout')
    require(len(refs) == 1 and refs[0][:3] == (0, 1, 0) and slots[va] == text, 'site relocation')
    path, children = constants[refs[0][3]]
    suffix = b'' if va == 0x646e440 else bytes(1)
    require(not children and path[length:] == suffix and len(path) == length + len(suffix)
            and path == read(text, len(path)), 'site path')
    return dict(va=va, bytes=raw.hex(), pointer_rela=refs[0], file_va=text,
                file=path[:length].decode(), file_object_size=len(path), line=line, column=column)


def bind(va, target, body, refs, constants, slots, read, fdes):
    require(len(body) == len(target) and len(refs) == len(EDGES[va]), 'extent or RELA count')
    masks, roles = [], []
    for (off, kind, add, sym), (field, typ, fragment, address) in zip(refs, EDGES[va]):
        require((off, kind, add) == (field, typ, -4) and fragment in sym
                and body[off:off+4] == bytes(4), 'object operand')
        require(va + off + signed(target, off) - add == address, 'operand destination')
        masks.append(dict(offset=off, width=4, kind=kind, addend=add))
        edge = dict(offset=off, symbol=sym, address=address, target_bytes=target[off:off+4].hex())
        if kind == 2:
            edge['data'] = check_data(address, sym, constants, slots, read)
        else:
            dest = address
            if kind == 9:
                require(slots.get(address) == SLOTS[address], 'slot')
                dest = slots[address]
                edge['addend'] = dest
            if dest == 0x63f0a50:
                edge['plt'] = '_Unwind_Resume'
            else:
                require(dest in fdes, 'callee FDE')
                edge['callee_end'] = fdes[dest]['end']
                edge['callee_sha256'] = sha(read(dest, edge['callee_end'] - dest))
        roles.append(edge)
    result = compare(body, target, masks)
    return dict(start=va, end=va + len(body), target_body_sha256=sha(target),
                source_body_sha256=sha(body), relocations=masks, bindings=roles, comparison=result)


def checked_unwind(elf, read, fde, frames, text):
    raw = elf.get_section_by_name('.eh_frame')

    def frame(addr):
        return record(raw.data(), addr - raw['sh_addr'])

    start, size = fde['start'], fde['end'] - fde['start']
    node, cie = frame(fde['fde']), frame(fde['cie'])
    source, scie, lsda = (bytes.fromhex(frames[k]) for k in ('fde', 'cie', 'lsda'))
    require(fde['fde'] + 4 - signed(node, 4) == fde['cie']
            and fde['fde'] + 8 + signed(node, 8) == start
            and source[12:17] == node[12:17], 'node frame links')
    if fde['lsda'] is not None:
        require(fde['fde'] + 17 + signed(node, 17) == fde['lsda']
                and fde['cie'] + 19 + signed(cie, 19) == 0x64efa28
                and cie[:19] == scie[:19] and cie[23:] == scie[23:], 'CIE')
        require(source[21:] == node[21:] + bytes(4), 'CFI instructions')
        require(len(lsda) == (44 if start == START else 16) and lsda == read(fde['lsda'], len(lsda)), 'LSDA')
    else:
        require(not lsda and cie == scie and source[16:] == node[16:], 'leaf unwind')
    if start == 0x45547e0:
        require(node[16:] == bytes(4), 'leaf has no CFI transitions')
        count = 0
    else:
        rows = seq['frames'](text, start, size)
        require(rows == frames['rules'], 'CFI rows')
        count = len(rows) - 1
    return dict(object=frames, node_fde=node.hex(), node_cie=cie.hex(),
                equal_cfi_rows=count, equal_lsda_bytes=len(lsda))


def check_callers(read, fdes):
    out = []
    for start, site in ((0x2d193f0, 0x2d194e5), (0x5180e40, 0x5180f32)):
        body = read(start, fdes[start]['end'] - start)
        ops = {i.address: i for i in decode(body, start)}
        call = ops[site]
        require(call.bytes[:2] == b'\xff\x15' and site + 6 + call.disp == 0x64e8080
                and ops[site - 26].bytes.hex() == '48890424', 'caller')
        out.append(dict(start=start, end=fdes[start]['end'], site=site,
                        staged_call=body[site-82-start:site+6-start].hex()))
    return out


def check_resume(elf, read):
    thunk = read(0x63f0a50, 16)
    require(thunk[:2] == b'\xff\x25' and 0x63f0a56 + signed(thunk, 2) == 0x64ee178, 'resume PLT')
    tab = elf.get_section_by_name('.rela.plt')
    r, = [x for x in tab.iter_relocations() if x['r_offset'] == 0x64ee178]
    name = elf.get_section(tab['sh_link']).get_symbol(r['r_info_sym']).name
    require(name == '_Unwind_Resume' and r['r_info_type'] == 7 and r['r_addend'] == 0, 'resume name')
    return dict(address=0x63f0a50, bytes=thunk.hex(), slot=0x64ee178, symbol=name)


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    node = NODE.read_bytes()
    require(sha(node) == tier['SHA'], 'node digest')
    print('RE-007 #3916 risk-batch-115 Linux x86-64', sha(node))
    print('python3 -B research/work-items/RE-007-risk-batch-115/verify.py')
    print('Python', sys.version.split()[0], 'Capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(sp.check_output(['readelf', '--version'], text=True).splitlines()[0])
    version = sp.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    require(RUSTC in version and 'host: x86_64-unknown-linux-gnu' in version, 'toolchain')
    print(version.strip())
    elf = ELFFile(io.BytesIO(node))
    text = elf.get_section_by_name('.text')
    fdes = {row['start']: row for row in tier['eh_frame_records'](node)[1]}
    slots = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8 and not r['r_info_sym']}
    require(all(slots.get(a) == v for a, v in SLOTS.items()), 'RELATIVE addends')

    def read(addr, size):
        pos, = elf.address_offsets(addr, size)
        return node[pos:pos+size]

    def fde(va, size):
        require(fdes[va]['end'] == va + size
                and text['sh_addr'] <= va < va + size <= text['sh_addr'] + text.data_size, 'FDE')
        return read(va, size)

    target = fde(START, END - START)
    ops = base['edges'](target, slots)
    callers, resume = check_callers(read, fdes), check_resume(elf, read)
    print('FDE', fdes[START], 'file', hex(next(elf.address_offsets(START))), 'instructions', len(ops))
    print('target', len(target), sha(target), 'caller sites', *(hex(x['site']) for x in callers))
    require(sha(LOCK.read_bytes()) == 'ce244d819a20d67fd5d4a02ec93391ee8b46885c266eaf33bb54a42dbdd894c3',
            'lockfile')
    cargo = ['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release', '-j', '1',
             '--manifest-path', str(LOCK.with_name('Cargo.toml')), '--target-dir', str(WORK / 'target')]
    print(' '.join(cargo), sha(LOCK.read_bytes()))
    p = sp.run(cargo, text=True, capture_output=True)
    require(p.returncode == 0, p.stderr)
    deps = (WORK / 'target/release/deps').resolve()
    source = (HERE / 'batch.rs').read_text()
    print('batch.rs', sha(source.encode()), 'controls.rs', sha((HERE / 'controls.rs').read_bytes()))
    print(CMD, '-Ccodegen-units=256', TUNE, '--remap-path-prefix=$SYSROOT/lib/rustlib/src/rust=/rustc/' + RUSTC,
          '-Ldependency=$DEPS --extern tikv_jemallocator=$JEM')
    old, _ = build((OLD / 'batch.rs').read_text(), '-Clto=thin', deps)
    require(old == (OLD / 'batch.bin').read_bytes() and len(old) == 1113, 'previous object')
    print('previous candidate rebuilt, extent mismatch', len(old), sha(old))

    # The batch itself compiles with ordinary local ThinLTO. Cross-crate
    # ThinLTO additionally folds the no-allocation shim. Keep VacantEntry
    # out of line in this second profile, as observed at 0x38bbc9f.
    local, _, _ = build(source, TUNE, deps, True)
    body, refs = local['batch']
    entry = refs[2][3]
    require('12insert_entry' in entry and len(local[entry][0]) == 273, 'local insert')
    flags = '-Ccodegen-units=4 ' + TUNE + ' -Clto=thin -Cllvm-args=-force-attribute=' + entry + ':noinline'
    print('cross-crate profile', flags)
    parts, constants, frames = build(source, flags, deps, True)
    require((parts, constants, frames) == build(source, flags, deps, True), 'repeat object comparison')
    require(parts['batch'][0] == body and [r[:3] for r in parts['batch'][1]] == [r[:3] for r in refs],
            'local and cross-crate batch')
    print('local and two cross-crate builds', len(body), sha(body))
    refs = parts['batch'][1]
    current = bind(START, target, body, refs, constants, slots, read, fdes)
    require(current['comparison']['raw_equal_bytes'] == 1238
            and current['comparison']['equal_non_relocation_bytes'] == 1236, 'batch comparison')
    print('target VA   target bytes                     object bytes                     target instruction')
    for op in ops:
        pos = op.address - START
        print(f'{op.address:#09x}  {op.bytes.hex():32} {body[pos:pos+op.size].hex():32} {op.mnemonic} {op.op_str}'.rstrip())
    base['arithmetic'](target, START)
    base['arithmetic'](body, 0)
    for edge in current['bindings']:
        print('RELA', edge['offset'], edge['symbol'], '->', hex(edge['address']), hex(edge.get('addend', 0)))
    interpreted = sp.check_output(['readelf', '-wF', NODE], text=True)
    cfi = checked_unwind(elf, read, fdes[START], frames['batch'], interpreted)
    print('CFI rows equal', cfi['equal_cfi_rows'], 'LSDA bytes equal', cfi['equal_lsda_bytes'])
    print('scope local FDE 1238/1276 raw, 1236/1236 outside 10 four-byte RELAs')
    print('direct helper diagnostics, excluded from batch credit')
    helpers = []
    for i, va, length in [(0, 0x45547e0, 289), (2, 0x370c9e0, 267), (6, 0x38edac0, 849)]:
        name = refs[i][3]
        helper, hrels = parts[name]
        check = bind(va, fde(va, length), helper, hrels, constants, slots, read, fdes)
        residual = check['comparison']['non_relocation_difference_offsets']
        require(not residual, 'helper residual')
        check['unwind'] = checked_unwind(elf, read, fdes[va], frames[name], interpreted)
        check['fde'] = fdes[va]
        print(hex(va), length, sha(helper), 'raw equal', check['comparison']['raw_equal_bytes'],
              'RELA bytes', len(hrels)*4, 'residual offsets', residual,
              'CFI rows', check['unwind']['equal_cfi_rows'], 'LSDA bytes', check['unwind']['equal_lsda_bytes'])
        helpers.append(check)
    print('local insert extent', len(local[entry][0]), sha(local[entry][0]))
    # A nominal BTreeSet has the same batch body. Keep the 256-CGU
    # negative for the separately compiled destructor in that context.
    set_flags = '--cfg nominal_set ' + TUNE
    plain, ordinary = build(source, set_flags, deps)
    require(plain == body, 'nominal set body')
    set_flags += ' -Clto=thin -Cllvm-args=-force-attribute=' + ordinary[2][3] + ':noinline'
    nominal, _, _ = build(source, set_flags, deps, True)
    nb, nr = nominal['batch']
    require(nb == body and [x[:3] for x in nr] == [x[:3] for x in refs], 'nominal set RELAs')
    db, dr = nominal[nr[6][3]]
    dm = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a, _ in dr]
    require(dm == helpers[2]['relocations'], 'drop field layout')
    negative = compare(db, fde(0x38edac0, 849), dm)
    residual = [67, 68, 69, 70, 72, 73, 74, 500, 501, 502, 503, 505, 506, 507]
    require(negative['non_relocation_difference_offsets'] == residual, 'nominal drop control')
    print('nominal set batch identical, 256-CGU destructor', sha(db), 'residual', residual)
    flip = tier['flip']
    masks = current['relocations']
    fields = {off for r in masks for off in range(r['offset'], r['offset']+4)}
    for off in range(len(body)):
        if off in fields:
            reject('operand destination', bind, START, flip(target, off), body, refs, constants, slots, read, fdes)
            reject('object operand', bind, START, target, flip(body, off), refs, constants, slots, read, fdes)
        else:
            require(not compare(flip(body, off), target, masks)['relocation_qualified'], 'fixed mutation')
    reject('extent or RELA count', bind, START, target, body[:-1], refs, constants, slots, read, fdes)
    reject('extent or RELA count', bind, START, target, body, refs[:-1], constants, slots, read, fdes)
    for va in {a for _, k, _, a in EDGES[START] if k == 9}:
        reject('slot', bind, START, target, body, refs, constants, {**slots, va: slots[va] + 1}, read, fdes)
    site = refs[3][3]
    blob, r = constants[site]
    reject('data bytes', check_data, 0x646e440, site, {**constants, site: (flip(blob, 16), r)}, slots, read)
    reject('site relocation', check_data, 0x646e440, site, constants, {**slots, 0x646e440: 0x448ed4}, read)
    reject('LSDA', checked_unwind, elf, read, fdes[START],
           {**frames['batch'], 'lsda': flip(bytes.fromhex(frames['batch']['lsda']), 8).hex()}, interpreted)
    print('rejected 1236 fixed-byte, 40 linked-field, 40 object-field, 3 GOT, 2 extent/RELA, 2 site and 1 LSDA controls')
    variants = {}
    for label, before, after in (
            ('wrapping', 'i64::try_from(mark).ok()?.checked_mul(*scale.get(i)?)',
             'Some(i64::try_from(mark).ok()?.wrapping_mul(*scale.get(i)?))'),
            ('selector', '2 => row[2].price', '2 => row[0].price'),
            ('wrong_scale', 'scaled_mark(row[1].price,', 'scaled_mark(row[0].price,'),
            ('wrong_site', 'line: 335,', 'line: 336,')):
        require(source.count(before) == 1, 'variant')
        trial = source.replace(before, after)
        if label == 'wrong_site':
            fs, data, _ = build(trial, TUNE, deps, True)
            changed, rr = fs['batch']
            require(changed == body, 'control requires equal code')
            reject('data bytes', check_data, 0x646e440, rr[3][3], data, slots, read)
        else:
            changed, _ = build(trial, TUNE, deps)
            require(changed != body, 'variant unexpectedly equal')
        if label == 'wrapping':
            require(not any(i.mnemonic == 'setno' for i in decode(changed, 0)), 'overflow control')
        variants[label] = dict(size=len(changed), sha256=sha(changed))
        print('control', label, len(changed), sha(changed))
    for cfg in ([], ['--cfg', 'nominal_set']):
        print('rustc +1.95.0 --edition=2021 --test batch.rs', *cfg)
        exe = WORK / 'tests'
        sp.run(['rustc', '+1.95.0', '--edition=2021', '--test', HERE / 'batch.rs', *cfg, '-o', exe], check=True)
        test = sp.check_output([exe, '--test-threads=1'], text=True)
        require('6 passed' in test, 'Rust tests')
        print(test.split('finished in')[0].strip())
    current.update(target_sha256=tier['SHA'], target_fde=fdes[START], callers=callers, resume=resume,
                   compiler_commit=RUSTC, flags=flags, source_sha256=sha(source.encode()), source_length=len(body),
                   unwind=cfi, helpers=helpers, controls=variants, previous_candidate_sha256=sha(old),
                   nominal_set=dict(flags=set_flags, source_body_sha256=sha(nb), drop_sha256=sha(db),
                                    drop_comparison=negative))
    for filename, blob in (('batch.bin', body), ('records.json', (json.dumps(current, indent=2, sort_keys=True)+'\n').encode())):
        path = HERE / filename
        if '--write' in sys.argv:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, filename)
        print(filename, sha(blob))


if __name__ == '__main__':
    main()

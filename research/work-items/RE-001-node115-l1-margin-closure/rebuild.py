"""RE-001 #3929. Static comparison of the margin conversion and its concrete callees."""
import json
import struct
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-ownership'))
from inventory import own, sha, check
from pair.verify import ELFFile, section, symbols, refs, name, record, dest, u32, compare

CONVERT, COLLECT, BUILD, DEDUP = 0x3896d80, 0x3db1790, 0x3cc5bd0, 0x3d9a120
FOLD, INSERT, RESERVE, SHRINK = 0x37c0740, 0x4370370, 0x43bd910, 0x4565590
TREE = 0x387b360
FREE = ('_rjem_sdallocx', 0x64df4a0, 0x635de30)
RESUME = ('_Unwind_Resume', 0x63f0a50)
ERROR = ('handle_error', 0x64df498, 0x141e264)
COPY = ('memcpy', 0x64df508, None)
# Each tuple has a rustc symbol fragment, call destination or GOT slot,
# and (for GOT calls) a relative addend or a dynamic import.
CALLS = {
    CONVERT: [('SpecFromIterNested', COLLECT), ('6margin5build', BUILD), FREE, RESUME, FREE, FREE, RESUME],
    BUILD: [('dedup_by', DEDUP), ('BTreeMap', TREE), ('9shrink_to', SHRINK),
            ('insertion_sort_shift_left', INSERT), ('driftsort_main', 0x64e9120, 0x36eac80), FREE, RESUME],
    COLLECT: [ERROR, ('_rjem_malloc', 0x64df480, 0x6355830), ERROR,
              ('4fold17h', FOLD), ('do_reserve_and_handle', RESERVE), FREE, RESUME],
    DEDUP: [], FOLD: [], INSERT: [],
    RESERVE: [ERROR, ('finish_grow', 0x43bd550), ERROR],
    SHRINK: [COPY, COPY, ('memmove', 0x64df568, None), ('_rjem_realloc', 0x64df588, 0x635a7a0),
             ERROR, FREE, ('shrink_to..Guard', 0x451fd30), RESUME],
}


def compile_probe(folder, control=False, builtin=False):
    flags = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes']
    lib, archive = folder/'libtiers.rlib', folder/'test.a'
    subprocess.run(flags+['--crate-type=rlib', '-Cembed-bitcode=yes', HERE/'tiers.rs', '-o', lib], check=True)
    extra = ['--cfg', 'local_sort'] if control else []
    if builtin:
        extra = ['--cfg', 'builtin']
    units = 4 if builtin else 16
    subprocess.run(flags+['--extern', f'tiers={lib}', '--crate-type=staticlib', '-Clto=thin',
                          f'-Ccodegen-units={units}', HERE/'margin.rs', '-o', archive]+extra, check=True)
    funcs = {}
    for member in subprocess.check_output(['ar', 't', archive], text=True).splitlines():
        if not member.startswith(('test.margin.', 'test.libtiers.')):
            continue
        obj = ELFFile(BytesIO(subprocess.check_output(['ar', 'p', archive, member])))
        for s in symbols(obj).iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                code = section(obj, s)
                check(s['st_value'] == 0 and code.data_size == s['st_size'], s.name)
                funcs[s.name] = obj, code
    return funcs


def frames(obj, code, im, fde):
    eh = obj.get_section_by_name('.eh_frame')
    rels = refs(obj, eh)
    r, = [r for r, s in rels if s['st_shndx'] == obj.get_section_index(code.name)]
    check(r['r_info_type'] == 2 and r['r_addend'] == 0, 'FDE reference')
    start = r['r_offset']-8
    src = record(eh.data(), start)
    cie = record(eh.data(), start+4-u32(src, 4))
    target = record(im.data, im.offset(fde['fde']))
    common = record(im.data, im.offset(fde['cie']))
    check(u32(src, 12) == u32(target, 12) == code.data_size, code.name)
    details = dict(source=src.hex(), target=target.hex(), source_cie=cie.hex(), target_cie=common.hex(),
                   fde_va=hex(fde['fde']), cie_va=hex(fde['cie']))
    skip = 17
    if fde['lsda'] is not None:
        skip = 21
        ls, sym = next((r, s) for r, s in rels if r['r_offset'] == start+17)
        table = section(obj, sym)
        check(ls['r_info_type'] == 2 and not ls['r_addend'] and
              table.name == '.gcc_except_table.'+code.name[6:], table.name)
        raw = table.data()
        va = fde['lsda']
        check(raw == im.data[im.offset(va):im.offset(va)+len(raw)] and raw[:3] == b'\xff\xff\x01'
              and 4+raw[3] <= len(raw) <= 7+raw[3], ('LSDA', hex(va)))
        check(dest(target, fde['fde']-4, 17) == va and cie[19:23] == bytes(4)
              and cie[:19]+cie[23:] == common[:19]+common[23:], 'zPLR')
        person = dest(common, fde['cie']-4, 19)
        check(person == 0x64efa28 and im.relative[person] == 0x5cad7b0, 'personality')
        details.update(lsda_va=hex(va), lsda=raw.hex(), personality_slot=hex(person))
    else:
        check(cie == common, 'CIE')
    check(src[16] == target[16] == skip-17 and src[skip:].rstrip(b'\0') == target[skip:].rstrip(b'\0'),
          ('CFI', code.name))
    return details


def select(funcs, a, labels):
    label = labels[a]
    obj, code = funcs[label]
    return obj, code, refs(obj, code) if obj.get_section_by_name('.rela'+code.name) else []


def run(im, fdes, imports, folder, control=False):
    funcs = compile_probe(folder, control)
    labels = {CONVERT: 'convert'}
    records = []
    for a, expected in CALLS.items():
        if control and a not in (CONVERT, BUILD):
            continue
        obj, code, fields = select(funcs, a, labels)
        raw = code.data()
        target = im.data[im.offset(a):im.offset(a)+fdes[a]['end']-a]
        row = dict(start=a, end=fdes[a]['end'], symbol=labels[a], source_hex=raw.hex(),
                   target_hex=target.hex(), source_body_sha256=sha(raw), target_body_sha256=sha(target))
        masks, bindings = [], []
        for (r, sym), ref in zip(fields, expected, strict=True):
            pattern, va, *got = ref
            symbol = name(obj, sym)
            i, kind = r['r_offset'], r['r_info_type']
            check(pattern in symbol and r['r_addend'] == -4 and u32(raw, i) == 0, (symbol, ref))
            masks.append(dict(offset=i, width=4, type=kind, addend=-4, symbol=symbol))
            if va in CALLS or va == TREE:
                labels[va] = symbol.removeprefix('.text.')
            if control:
                continue
            check(kind == (9 if got else 4) and dest(target, a, i) == va and
                  (raw[i-2:i] == b'\xff\x15' if got else raw[i-1] == 232), (symbol, hex(va)))
            binding = dict(offset=i, destination=hex(va))
            if got and got[0] is None:
                check(imports[va] == (6, pattern), 'import')
            elif ref == RESUME:
                off = im.offset(va)
                check(im.data[off:off+2] == b'\xff\x25' and
                      imports[dest(im.data[off:off+6], va, 2)] == (7, pattern), 'PLT')
            else:
                callee = va
                if got:
                    callee = im.relative[va]
                    check(callee == got[0] and im.within(va, '.got'), symbol)
                binding.update(callee=hex(callee), end=hex(fdes[callee]['end']))
            bindings.append(binding)
        row.update(relocations=masks, bindings=bindings)
        if len(raw) == len(target):
            row.update(compare(raw, target, masks))
        if control:
            check(not row.get('relocation_qualified') and len(raw) == {BUILD:293, CONVERT:315}[a], row)
        else:
            check(row.get('relocation_qualified'), (hex(a), len(raw), len(target)))
            row['unwind'] = frames(obj, code, im, fdes[a])
            if masks:
                check(not compare(raw, target, masks[1:])['relocation_qualified'], 'missing mask')
            masked = {b['offset']+j for b in bindings for j in range(4)}
            for i in range(len(raw)):
                bad = bytearray(target)
                bad[i] ^= 1
                survived = compare(raw, bad, masks)['relocation_qualified']
                check(survived == (i in masked), i)
                if survived:
                    check(any(dest(bad, a, b['offset']) != int(b['destination'], 16)
                              for b in bindings), 'undetected displacement change')
        records.append(row)
    if not control:
        obj, code, fields = select(funcs, TREE, labels)
        check(code.data_size == 393 and fdes[TREE]['end']-TREE == 394, 'tree gap')
        records.append(dict(start=TREE, end=fdes[TREE]['end'], symbol=labels[TREE],
                            source_hex=code.data().hex(), target_hex=im.data[im.offset(TREE):im.offset(TREE)+394].hex(),
                            extent_mismatch=True, fields=[[r['r_offset'], r['r_info_type'], name(obj,s)]
                                                         for r,s in fields]))
    return records


def second_caller(im, fdes, folder):
    funcs = compile_probe(folder, builtin=True)
    obj, code = funcs['builtins']
    a = 0x38dfb50
    target = im.data[im.offset(a):im.offset(a)+fdes[a]['end']-a]
    check(len(target) == 1450 and code.data_size == 1451, ('initializer',code.data_size))
    fields = [[r['r_offset'],r['r_info_type'],name(obj,s),r['r_addend']] for r,s in refs(obj,code)]
    label, = [n for _,_,n,_ in fields if 'SpecFromIterNested' in n]
    b = 0x3db1bd0
    check(dest(target,a,0x38dfd10-a) == b and dest(target,a,0x38dfd1b-a) == BUILD,
          'BTreeMap input path')
    obj2, code2 = funcs[label]
    body = im.data[im.offset(b):im.offset(b)+fdes[b]['end']-b]
    dying = ('dying_next',0x39077c0)
    panic = ('panic_in_cleanup',0x64df4c0,0x1680cab)
    calls = [ERROR, ('_rjem_malloc',0x64df480,0x6355830), dying, dying,
             ('do_reserve_and_handle',RESERVE), dying, panic, dying, panic, FREE,
             RESUME, dying, RESUME, panic]
    masks, links = [], []
    for (r,s), (pattern,va,*got) in zip(refs(obj2,code2),calls,strict=True):
        i = r['r_offset']
        check(pattern in name(obj2,s) and dest(body,b,i) == va and r['r_addend'] == -4
              and r['r_info_type'] == (9 if got else 4) and not u32(code2.data(), i)
              and (not got or im.relative[va] == got[0]), (pattern,hex(va)))
        masks.append(dict(offset=i,type=r['r_info_type'],width=4,addend=-4,symbol=name(obj2,s)))
        links.append([i,hex(va),*map(hex,got)])
    result = compare(code2.data(),body,masks)
    check(result['relocation_qualified'], 'tree collector')
    return dict(start=a,end=fdes[a]['end'],source_hex=code.data().hex(),target_hex=target.hex(),
                fields=fields, extent_mismatch=True, collector=dict(start=b,end=fdes[b]['end'],
                symbol=label, source_hex=code2.data().hex(), target_hex=body.hex(), relocations=masks,
                bindings=links, **result))


def save(filename, data):
    path = HERE/filename
    if '--write' in sys.argv:
        path.write_bytes(data)
    check(path.read_bytes() == data, filename)
    print(filename, sha(data))


def main():
    im = own.Image(own.TARGET.read_bytes())
    fdes = {r['start']:r for r in own.fde_extents(im.data)[1] if r['section'] == '.text'}
    elf = ELFFile(BytesIO(im.data))
    dyn = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']:(r['r_info_type'], dyn.get_symbol(r['r_info_sym']).name)
               for s in ('.rela.dyn', '.rela.plt') for r in elf.get_section_by_name(s).iter_relocations()
               if r['r_info_type'] in (6,7)}
    version = subprocess.check_output(['rustc','+1.95.0','--version'], text=True).strip()
    print(own.SHA, version)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        folder = Path(tmp)
        rows = run(im, fdes, imports, folder)
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as repeat:
            check(rows == run(im, fdes, imports, Path(repeat)), 'second build')
        negative = run(im, fdes, imports, folder, True)
        other = second_caller(im, fdes, folder)
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as repeat:
            check(other == second_caller(im, fdes, Path(repeat)), 'repeat initializer')
    data = dict(sha256=own.SHA, rustc=version, records=rows, control=negative, builtin=other)
    bodies = bytearray()
    for r in rows[:4]:
        r['source_offset'] = len(bodies)
        bodies.extend(bytes.fromhex(r['source_hex']))
    save('bodies.bin', bodies)
    for r in rows+negative+[other, other['collector']]:
        print(hex(r['start']), len(bytes.fromhex(r['source_hex'])), r['end']-r['start'],
              r.get('raw_equal_bytes'), r.get('equal_non_relocation_bytes'), r.get('non_relocation_bytes'))
    save('comparison.json', (json.dumps(data,indent=2, sort_keys=True)+'\n').encode())


if __name__ == '__main__':
    main()

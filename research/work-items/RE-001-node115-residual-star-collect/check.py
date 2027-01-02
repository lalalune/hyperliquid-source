"""RE-001 #3929, static comparison of the star-state row collectors."""
import csv
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
lib = runpy.run_path(str(P.parent/'RE-001-node115-residual-collection-drops/check.py'))
bp, digest, ABI = lib['bp'], lib['digest'], lib['ABI']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VEC, MAP = 0x2eed140, 0x2eed750
MALLOC, FREE, ERROR, RESUME = 0x64df480, 0x64df4a0, 0x64df498, 0x63f0a50
# Target VA, symbol fragment, expected direct target or GOT slot in instruction order.
CASES = {
    VEC: ('spec_from_iter..SpecFromIter', [0x2f19330, MALLOC, 0x2f19330, 0x2ef3770,
                                         ERROR, FREE, FREE, RESUME, 0x2ee78a0, RESUME]),
    MAP: ('rows..Hybrid', [VEC, 0x2eea080, 0x2f08310, 0x2ee0c00, 0x2eda320,
                          0x64e8b70, 0x2eee300, RESUME, 0x2eee220, RESUME]),
    0x2eea080: ('dedup_by', [0x64df9f8, FREE]*2),
    0x2ef3770: ('do_reserve_and_handle', [ERROR, 0x2ef3680, ERROR]),
    0x2ee78a0: ('drop_in_place$LT$alloc..vec..Vec', [FREE, FREE]),
    0x2eee220: ('drop_in_place$LT$alloc..vec..Vec', [FREE, FREE]),
    0x2eee300: ('drop_in_place$LT$alloc..collections..vec_deque..VecDeque', [FREE]*3),
    0x2ee0c00: ('9shrink_to', [0x64df508, 0x64df508, 0x64df568, 0x64df588,
                             ERROR, FREE, 0x2edea90, RESUME]),
    0x2eda320: ('insertion_sort_shift_left', [0x64dfb50]*2),
    0x455ada0: ('binary_search_by', [0x64dfb50]*5),
    0x35bea90: ('search_tree', [0x64dfb50]),
}
EXTRA = {0x2f19330: '8call_mut', 0x2f08310: 'BTreeMap', 0x2ef3680: 'finish_grow',
         0x2edea90: 'Guard', RESUME: '_Unwind_Resume'}
RELATIVE = {MALLOC: ('_rjem_je_malloc', 0x6355830), ERROR: ('handle_error', 0x141e264),
            FREE: ('_rjem_je_sdallocx', 0x635de30), 0x64df588: ('_rjem_je_realloc', 0x635a7a0),
            0x64e8b70: ('driftsort_main', 0x2eee620)}
IMPORTS = {0x64df508: 'memcpy', 0x64df568: 'memmove', 0x64df9f8: 'bcmp', 0x64dfb50: 'memcmp'}


def build(out, shared=True):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(flags + ['--crate-type=rlib', ABI], check=True)
    flags += ['-Ccodegen-units=16']
    if shared:
        flags += ['--cfg', 'shared']
    subprocess.run(flags + ['--crate-type=rlib', '-Cembed-bitcode=yes', P/'rows.rs'], check=True)
    subprocess.run(flags + ['--extern', f'jem_abi={out}/libjem_abi.rlib',
                             '--extern', f'rows={out}/librows.rlib',
                             '-Clto=thin', '--emit=obj', P/'collect.rs'], check=True)
    for path in sorted(out.glob('collect.collect.*.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                yield elf, sym


def extract(elf, sym):
    sec = elf.get_section(sym['st_shndx'])
    if not (sym['st_value'] == 0 and sym['st_size'] == sec.data_size):
        raise AssertionError()
    body = sec.data()
    rel = elf.get_section_by_name('.rela'+sec.name)
    refs = []
    for r in rel.iter_relocations():
        dest = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        name = dest.name or elf.get_section(dest['st_shndx']).name
        pos = r['r_offset']
        if not (body[pos:pos+4] == bytes(4)):
            raise AssertionError()
        refs.append(dict(offset=pos, type=r['r_info_type'], addend=r['r_addend'], symbol=name))
    return body, refs


def compare(data, target_elf, frames, funcs, va):
    fragment, calls = CASES[va]
    f = frames[va]
    target = data[va-4096:f['end']-4096]
    options = [(e, s) for e, s in funcs if fragment in s.name and s['st_size'] == len(target)]
    # Vec drop is local in several CGUs. Require identical instructions and operands.
    if va in (0x2eda320, 0x2eee220, 0x2ee78a0):
        caller = VEC if va == 0x2ee78a0 else MAP
        e, s = next((e, s) for e, s in funcs if CASES[caller][0] in s.name and '9from_iter' in s.name and s['st_size'] == frames[caller]['end'] - caller)
        called = extract(e, s)[1][CASES[caller][1].index(va)]['symbol'].removeprefix('.text.')
        options = [(e, s) for e, s in options if s.name == called]
    elf, sym = options[0]
    body, refs = extract(elf, sym)
    for e, s in options[1:]:
        if not (extract(e, s) == (body, refs)):
            raise AssertionError()
    if va in (MAP, VEC):
        if not (len(options) == 1 and '9from_iter' in sym.name):
            raise AssertionError()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = list(md.disasm(target, va))
    if not (ins[-1].address + ins[-1].size == f['end']):
        raise AssertionError()
    for ref, addr in zip(refs, calls, strict=True):
        kind = 9 if addr in RELATIVE or addr in IMPORTS else 4
        name = (RELATIVE[addr][0] if addr in RELATIVE else IMPORTS[addr] if addr in IMPORTS
                else CASES[addr][0] if addr in CASES else EXTRA[addr])
        if not (name in ref['symbol']):
            raise AssertionError((va, ref, name))
        if not ((ref['type'], ref['addend']) == (kind, -4)):
            raise AssertionError()
        pos = ref['offset']
        i, = [i for i in ins if i.address + i.size == va + pos + 4]
        if va in (MAP, VEC):
            if not (i.mnemonic == 'call' and i.bytes[:-4] == (b'\xe8' if kind == 4 else b'\xff\x15')):
                raise AssertionError()
        ref['expected'] = addr
    qualified = lib['qualified']
    if not (qualified(va, body, target, refs)):
        raise AssertionError(hex(va))
    if not (not qualified(va, body, target[:-1], refs)):
        raise AssertionError()
    for pos in [0, len(body)//2, len(body)-1] + [r['offset'] for r in refs]:
        bad = bytearray(target)
        bad[pos] ^= 1
        if not (not qualified(va, body, bad, refs)):
            raise AssertionError()
    rec = dict(start=va, end=f['end'], fde=f, symbol=sym.name, copies=len(options),
               source_body_sha256=digest(body), target_body_sha256=digest(target),
               relocations=refs, comparison=bp.compare(body, target, refs))
    if va in (MAP, VEC):
        if not (len([i for i in ins if i.mnemonic == 'call']) == len(refs)):
            raise AssertionError()
        u = lib['object_unwind'](elf, sym)
        obj = bytes.fromhex(u['fde_hex'])
        raw = lib['frame_record'](data, f['fde'])
        if not (obj[12:17] == raw[12:17]):
            raise AssertionError()
        if va == MAP:
            if not (obj[21:] == raw[21:]):
                raise AssertionError()
        else:
            if not (obj[21:]+bytes(4) == raw[21:]):
                raise AssertionError()
        lsda = bytes.fromhex(u['lsda_hex'])
        offset, = target_elf.address_offsets(f['lsda'], len(lsda))
        native = data[offset:offset+len(lsda)]
        diff = [i for i, (a, b) in enumerate(zip(lsda, native)) if a != b]
        if not (not diff):
            raise AssertionError(diff)
        rec['unwind'] = dict(**u, target_fde_hex=raw.hex(), target_lsda_hex=native.hex(),
                             lsda_difference_offsets=diff)
    return rec, body


def measure():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    target = ELFFile(io.BytesIO(data))
    text = target.get_section_by_name('.text')
    if not (text['sh_addr'] - text['sh_offset'] == 4096):
        raise AssertionError()
    frames = {f['start']: f for f in lib['eh_frame_records'](data)[1]}
    with (P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as stream:
        rows = csv.reader(stream, delimiter='\t')
        next(rows)
        unowned = {int(s, 16): int(e, 16) for s, e, _, _, _, a in rows if not a}
    if not (unowned[VEC] == frames[VEC]['end'] == 0x2eed37b):
        raise AssertionError()
    if not (unowned[MAP] == frames[MAP]['end'] == 0x2eed886):
        raise AssertionError()
    dynamic = target.get_section_by_name('.rela.dyn')
    slots = {r['r_offset']: r for r in dynamic.iter_relocations()}
    relative = {k: r['r_addend'] for k, r in slots.items() if r['r_info_type'] == 8}
    lib['check_unwind_slots'](target, data, relative)
    for slot, (_, dest) in RELATIVE.items():
        if not (relative[slot] == dest):
            raise AssertionError()
    for slot, name in IMPORTS.items():
        r = slots[slot]
        if not ((r['r_info_type'], r['r_addend']) == (6, 0)):
            raise AssertionError()
        if not (target.get_section(dynamic['sh_link']).get_symbol(r['r_info_sym']).name == name):
            raise AssertionError()
    incoming = []
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for caller, site, dest in [(0x2a53be0, 0x2a53d5e, MAP), (0x2a53be0, 0x2a53ec3, MAP),
                               (MAP, 0x2eed773, VEC), (VEC, 0x2eed19e, 0x2f19330),
                               (VEC, 0x2eed25b, 0x2f19330), (0x2f19330, 0x2f19444, 0x35bea90),
                               (0x2f19330, 0x2f19472, 0x455ada0)]:
        code = data[caller-4096:frames[caller]['end']-4096]
        i, = [i for i in md.disasm(code, caller) if i.address == site]
        if not ((i.mnemonic, i.op_str) == ('call', hex(dest))):
            raise AssertionError()
        incoming.append(dict(site=hex(site), caller=frames[caller], call_hex=i.bytes.hex(), dest=hex(dest)))
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        def run(name):
            funcs = list(build(Path(tmp)/name))
            results = {va: compare(data, target, frames, funcs, va) for va in CASES}
            gaps = []
            for va, fragment in [(0x2f19330, '8call_mut'), (0x2f08310, 'BTreeMap')]:
                sym, = [s for _, s in funcs if fragment in s.name and
                        (va == 0x2f19330 or 'FromIterator' in s.name)]
                if not (sym['st_size'] != frames[va]['end']-va):
                    raise AssertionError()
                gaps.append(dict(target=frames[va], symbol=sym.name, object_length=sym['st_size']))
            return results, gaps
        results, gaps = run('first')
        if not ((results, gaps) == run('repeat')):
            raise AssertionError()
        e, s = next((e, s) for e, s in build(Path(tmp)/'single', False)
                    if 'rows..Hybrid' in s.name and '9from_iter' in s.name)
        neg, rel = extract(e, s)
        if not (len(neg) == 309 and rel[5]['type'] == 4 and 'driftsort_main' in rel[5]['symbol']):
            raise AssertionError()
    vec, body = results.pop(VEC)
    outer, more = results.pop(MAP)
    if not (outer['relocations'][0]['symbol'] == vec['symbol']):
        raise AssertionError()
    if not (outer['relocations'][2]['symbol'] == gaps[1]['symbol']):
        raise AssertionError()
    for ref in outer['relocations'] + vec['relocations']:
        addr = ref['expected']
        if addr in results:
            if not (ref['symbol'].removeprefix('.text.') == results[addr][0]['symbol']):
                raise AssertionError((ref['symbol'], results[addr][0]['symbol']))
    if not (vec['relocations'][0]['symbol'] == vec['relocations'][2]['symbol'] == gaps[0]['symbol']):
        raise AssertionError()
    vec.update(source_offset=0, label='alloc Vec SpecFromIter, star-state rows', dependency='rust-alloc')
    outer.update(source_offset=len(body), label='foundation L1Map FromIterator, star-state rows')
    return dict(target_sha256=SHA, sources={str(p): digest(p.read_bytes()) for p in
                (ABI, P/'rows.rs', P/'collect.rs')}, incoming=incoming, relative=RELATIVE, imports=IMPORTS,
                records=[vec, outer], helper_controls=[r for r, _ in results.values()], gaps=gaps,
                without_shared_sort=dict(length=len(neg), sha256=digest(neg), sort=rel[5]),
                totals=bp.summarize([vec['comparison'], outer['comparison']])), body+more


if __name__ == '__main__':
    if not (__debug__ and sys.argv[1:] in ([], ['--register'])):
        raise AssertionError()
    doc, blob = measure()
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if sys.argv[1:]:
        evidence = str(P/'comparison.json')
        existing = bp.load_registry(Path.cwd())['windows']
        groups = {}
        for index, r in enumerate(doc['records']):
            start, end = r['start'], r['end']
            w = dict(id=f'node115-residual-star-collect-{start:x}', label=f"{r['label']} ({start:#x})",
                     component='foundation', target='node115', start=start, end=end,
                     target_body_sha256=r['target_body_sha256'],
                     source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                                 body_sha256=r['source_body_sha256']),
                     source_kind='Independent Rust 1.95.0 ThinLTO with layout stand-ins',
                     boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                     evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
            if 'dependency' in r:
                w['dependency'] = r['dependency']
            for other in existing:
                if other['target'] == 'node115' and start < other['end'] and end > other['start']:
                    if not (other['id'] == w['id']):
                        raise AssertionError(other['id'])
            shard = 'dep-rust-alloc-02' if start == VEC else 'fp-foundation'
            groups[shard] = w
        for path, data in files.items():
            path.write_bytes(data)
        for shard, w in groups.items():
            lib['upsert_windows']([w], shard=f'research/byte-windows/{shard}.json',
                                  evidence={str(p): digest(b) for p, b in files.items()})
    else:
        for path, data in files.items():
            if not (path.read_bytes() == data):
                raise AssertionError()
    print(doc['totals'])

"""RE-001 #3929. Static comparison of alloc's duplicate-key iterator in node #115."""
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
drops = P.parent / 'RE-001-node115-residual-collection-drops/check.py'
lib = runpy.run_path(str(drops))
bp, digest, ABI = lib['bp'], lib['digest'], lib['ABI']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, END, SITE = 0x36576c0, 0x36578d8, 0x3557761
CALLS = [
    ('btree..map..IntoIter', 4, 0x3939710),
    ('vec_deque..VecDeque', 4, 0x458ca60),
    ('_rjem_je_sdallocx', 9, 0x64df4a0),
    ('_rjem_je_sdallocx', 9, 0x64df4a0),
    ('_Unwind_Resume', 4, 0x63f0a50),
]


def compile_probe(out, threshold):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(flags + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    subprocess.run(flags + ['--extern', f'jem_abi={out}/libjem_abi.rlib',
                   '-Clto=thin', '-Ccodegen-units=16', '--emit=obj',
                   f'-Cllvm-args=-inline-threshold={threshold}', P/'iter48.rs'], check=True)
    candidates, sizes = [], {}
    for path in out.glob('iter48.iter48.*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                continue
            sizes[sym.name] = sym['st_size']
            if 'dedup_sorted_iter..DedupSortedIter' in sym.name and '4next' in sym.name:
                candidates.append((elf, sym))
    (elf, sym), = candidates
    sec = elf.get_section(sym['st_shndx'])
    if not (sym['st_value'] == 0 and sym['st_size'] == sec.data_size):
        raise AssertionError()
    body = sec.data()
    if threshold == 225:
        if not (len(body) == 445):
            raise AssertionError()
        return dict(inline_threshold=threshold, length=len(body), sha256=digest(body))
    reloc = elf.get_section_by_name('.rela' + sec.name)
    refs = []
    for r, (fragment, kind, dest) in zip(reloc.iter_relocations(), CALLS, strict=True):
        name = elf.get_section(reloc['sh_link']).get_symbol(r['r_info_sym']).name
        if not ((r['r_info_type'], r['r_addend']) == (kind, -4)):
            raise AssertionError()
        offset = r['r_offset']
        if not (body[offset:offset+4] == bytes(4)):
            raise AssertionError()
        ref = dict(offset=offset, type=kind, addend=-4, symbol=name, expected=dest)
        if fragment.startswith('_'):
            if not (name == fragment):
                raise AssertionError()
        else:
            if not (fragment in name and 'ops..drop..Drop' in name and '4drop' in name):
                raise AssertionError()
            ref['helper_probe_size'] = sizes[name]
        refs.append(ref)
    return sym.name, body, refs, lib['object_unwind'](elf, sym)


def check_ring(out, data, frames):
    """Verify the deque specialization separately at two codegen units."""
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(flags + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    subprocess.run(flags + ['--extern', f'jem_abi={out}/libjem_abi.rlib',
                   '-Clto=thin', '-Ccodegen-units=2', '--emit=obj', P/'iter48.rs'], check=True)
    va = 0x458ca60
    frame, = [f for f in frames if f['start'] == va]
    target = data[va-4096:frame['end']-4096]
    matches = []
    for path in out.glob('iter48.iter48.*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if ('vec_deque..VecDeque' in sym.name and 'ops..drop..Drop' in sym.name
                    and '4drop' in sym.name and sym['st_size'] == len(target)):
                matches.append((elf, sym))
    (elf, sym), = matches
    sec = elf.get_section(sym['st_shndx'])
    if not (sym['st_value'] == 0 and sec.data_size == len(target) == 262):
        raise AssertionError()
    reloc = elf.get_section_by_name('.rela' + sec.name)
    refs = []
    for r in reloc.iter_relocations():
        name = elf.get_section(reloc['sh_link']).get_symbol(r['r_info_sym']).name
        if 'drop_in_place' in name and 'vec_deque..VecDeque' in name:
            kind, expected = 4, (0x45338c0 if 'Dropper' in name else 0x452dd80)
        else:
            kind, expected = {
                '_Unwind_Resume': (4, 0x63f0a50),
                '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup': (9, 0x64df4c0),
            }[name]
        if not ((r['r_info_type'], r['r_addend']) == (kind, -4)):
            raise AssertionError()
        refs.append(dict(offset=r['r_offset'], type=kind, addend=-4,
                         symbol=name, expected=expected))
    if not (len(refs) == 9 and lib['qualified'](va, sec.data(), target, refs)):
        raise AssertionError()
    return dict(codegen_units=2, symbol=sym.name, source_sha256=digest(sec.data()),
                target_sha256=digest(target), relocations=refs,
                comparison=bp.compare(sec.data(), target, refs))


SET = 0x2eed380
SET_CALLS = [
    ('SpecFromIter', 4, 0x2eec960),
    ('bulk_build_from_sorted_iter', 4, 0x2f08dc0),
    ('_rjem_je_sdallocx', 9, 0x64df4a0),
    ('insertion_sort_shift_left', 4, 0x2eda090),
    ('driftsort_main', 9, 0x64e8b58),
    ('drop_in_place$LT$alloc..vec..Vec$LT$alloc..string..String', 4, 0x2eee420),
    ('_Unwind_Resume', 4, 0x63f0a50),
]


def compile_set(out, shared):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(flags + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    flags += ['-Ccodegen-units=16']
    if shared:
        subprocess.run(flags + ['--crate-type=rlib', '-Cembed-bitcode=yes', P/'sortlib.rs'], check=True)
        flags += ['--cfg', 'shared_sort', '--extern', f'sortlib={out}/libsortlib.rlib']
    subprocess.run(flags + ['--extern', f'jem_abi={out}/libjem_abi.rlib',
                   '-Clto=thin', '--emit=obj', P/'nameslib.rs'], check=True)
    candidates, sizes = [], {}
    for path in out.glob('nameslib.*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                continue
            sizes[sym.name] = sym['st_size']
            if 'BTreeSet' in sym.name and 'FromIterator' in sym.name:
                candidates.append((elf, sym))
    (elf, sym), = candidates
    sec = elf.get_section(sym['st_shndx'])
    if not (sym['st_value'] == 0 and sym['st_size'] == sec.data_size):
        raise AssertionError()
    body = sec.data()
    reloc = elf.get_section_by_name('.rela' + sec.name)
    refs = []
    for r, (fragment, kind, dest) in zip(reloc.iter_relocations(), SET_CALLS, strict=True):
        name = elf.get_section(reloc['sh_link']).get_symbol(r['r_info_sym']).name
        if not (fragment in name and r['r_addend'] == -4):
            raise AssertionError()
        if fragment == 'driftsort_main' and not shared:
            kind = 4
        if not (kind == r['r_info_type']):
            raise AssertionError()
        refs.append(dict(offset=r['r_offset'], type=kind, addend=-4, symbol=name,
                         expected=dest, probe_size=sizes.get(name)))
    if not shared:
        if not (len(body) == 255):
            raise AssertionError()
        return dict(length=len(body), sha256=digest(body), driftsort_type=refs[4]['type'])
    return sym.name, body, refs, lib['object_unwind'](elf, sym)


def measure_set(data, elf, frames, relative, source_offset):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        first = compile_set(Path(tmp)/'first', True)
        if not (first == compile_set(Path(tmp)/'again', True)):
            raise AssertionError()
        negative = compile_set(Path(tmp)/'single', False)
    symbol, body, refs, unwind = first
    frame, = [f for f in frames if f['start'] == SET]
    if not (frame['end'] == SET + len(body) == 0x2eed480):
        raise AssertionError()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    incoming = []
    for site in [0x2a4ebe2, 0x2a4ed6f, 0x2b81488]:
        caller, = [f for f in frames if f['start'] <= site < f['end']]
        code = data[caller['start']-4096:caller['end']-4096]
        xref, = [i for i in md.disasm(code, caller['start']) if i.address == site]
        if not ((xref.mnemonic, xref.op_str) == ('call', hex(SET))):
            raise AssertionError()
        incoming.append(dict(site=hex(site), caller=caller, call_hex=xref.bytes.hex()))
    target = data[SET-4096:frame['end']-4096]
    if not (relative[0x64e8b58] == 0x2eee500):
        raise AssertionError()
    calls = [i for i in md.disasm(target, SET) if i.mnemonic == 'call']
    for i, ref in zip(calls, refs, strict=True):
        if not (i.address + i.size == SET + ref['offset'] + 4):
            raise AssertionError()
        if not (i.bytes[:-4] == (b'\xff\x15' if ref['type'] == 9 else b'\xe8')):
            raise AssertionError()
        dest = ref['expected']
        if ref['type'] == 9:
            dest = relative[dest]
        if dest != 0x63f0a50 and dest != 0x635de30:
            ref['helper_fde'], = [f for f in frames if f['start'] == dest]
    obj = bytes.fromhex(unwind['fde_hex'])
    raw = lib['frame_record'](data, frame['fde'])
    if not (obj[12:17] == raw[12:17] and obj[21:] == raw[21:] + bytes(4)):
        raise AssertionError()
    table = bytes.fromhex(unwind['lsda_hex'])
    offset, = elf.address_offsets(frame['lsda'], len(table))
    if not (len(table) == 20 and data[offset:offset+len(table)] == table):
        raise AssertionError()
    unwind.update(target_fde_hex=raw.hex(), extra_object_nops=4)
    qualified = lib['qualified']
    if not (qualified(SET, body, target, refs)):
        raise AssertionError()
    if not (not qualified(SET, body, target[:-1], refs)):
        raise AssertionError()
    for pos in [0, 0xb8] + [r['offset'] for r in refs]:
        corrupt = bytearray(target)
        corrupt[pos] ^= 1
        if not (not qualified(SET, body, corrupt, refs)):
            raise AssertionError()
    return dict(start=SET, end=frame['end'], fde=frame, incoming=incoming,
                dependency='rust-alloc', label='alloc BTreeSet::from_iter (String layout probe)',
                symbol=symbol, source_offset=source_offset, source_body_sha256=digest(body),
                target_body_sha256=digest(target), relocations=refs, unwind=unwind,
                negative=negative, comparison=bp.compare(body, target, refs)), body


def measure():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr'] - text['sh_offset'] == 4096):
        raise AssertionError()
    frames = lib['eh_frame_records'](data)[1]
    frame, = [f for f in frames if f['start'] == VA]
    if not ((frame['end'], frame['lsda']) == (END, 0x2b98b4)):
        raise AssertionError()
    caller, = [f for f in frames if f['start'] <= SITE < f['end']]
    if not (caller['start'] == 0x35575b0):
        raise AssertionError()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    code = data[caller['start']-4096:caller['end']-4096]
    xref, = [i for i in md.disasm(code, caller['start']) if i.address == SITE]
    if not ((xref.mnemonic, xref.op_str) == ('call', hex(VA))):
        raise AssertionError()
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        a = compile_probe(Path(tmp)/'a', 350)
        if not (a == compile_probe(Path(tmp)/'b', 350)):
            raise AssertionError()
        negative = compile_probe(Path(tmp)/'negative', 225)
        ring = check_ring(Path(tmp)/'ring', data, frames)
        if not (ring == check_ring(Path(tmp)/'repeat', data, frames)):
            raise AssertionError()
    symbol, body, refs, unwind = a
    target = data[VA-4096:END-4096]
    if not (len(body) == len(target) == 536):
        raise AssertionError()
    calls = [i for i in md.disasm(target, VA) if i.mnemonic == 'call']
    for i, r in zip(calls, refs, strict=True):
        if not (i.address + i.size == VA + r['offset'] + 4):
            raise AssertionError()
        if not (i.bytes[:-4] == (b'\xff\x15' if r['type'] == 9 else b'\xe8')):
            raise AssertionError()
        if 'helper_probe_size' in r:
            helper, = [f for f in frames if f['start'] == r['expected']]
            r['helper_fde'] = helper
            if not (r['helper_probe_size'] != helper['end'] - helper['start']):
                raise AssertionError()
    relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8}
    if not (relative[0x64df4a0] == 0x635de30):
        raise AssertionError()
    lib['check_unwind_slots'](elf, data, relative)
    # The last FDE in the object has four additional DW_CFA_nop bytes.
    obj = bytes.fromhex(unwind['fde_hex'])
    raw = lib['frame_record'](data, frame['fde'])
    if not (obj[12:17] == raw[12:17] and obj[21:] == raw[21:] + bytes(4)):
        raise AssertionError()
    table = bytes.fromhex(unwind['lsda_hex'])
    offset, = elf.address_offsets(frame['lsda'], len(table))
    if not (len(table) == 24 and data[offset:offset+len(table)] == table):
        raise AssertionError()
    unwind.update(target_fde_hex=raw.hex(), extra_object_nops=4)
    qualified = lib['qualified']
    if not (qualified(VA, body, target, refs)):
        raise AssertionError()
    if not (not qualified(VA, body, target[:-1], refs)):
        raise AssertionError()
    for pos in [0, len(target)-5] + [r['offset'] for r in refs]:
        corrupt = bytearray(target)
        corrupt[pos] ^= 1
        if not (not qualified(VA, body, corrupt, refs)):
            raise AssertionError()
    record = dict(start=VA, end=END, fde=frame, caller=caller, site=hex(SITE),
                  call_hex=xref.bytes.hex(), dependency='rust-alloc',
                  label='alloc BTreeMap DedupSortedIter::next (48-byte layout probe)',
                  symbol=symbol, source_offset=0, source_body_sha256=digest(body),
                  target_body_sha256=digest(target), relocations=refs, unwind=unwind,
                  comparison=bp.compare(body, target, refs))
    second, set_body = measure_set(data, elf, frames, relative, len(body))
    return dict(target_sha256=SHA, names_sha256=digest((P/'nameslib.rs').read_bytes()),
                sort_sha256=digest((P/'sortlib.rs').read_bytes()), source_sha256=digest((P/'iter48.rs').read_bytes()),
                abi_sha256=digest(ABI.read_bytes()), negative=negative,
                ring_control=ring, records=[record, second],
                totals=bp.summarize([record['comparison'], second['comparison']])), body + set_body


if __name__ == '__main__':
    if not (__debug__ and sys.argv[1:] in ([], ['--register'])):
        raise AssertionError()
    doc, blob = measure()
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if sys.argv[1:]:
        for path, data in files.items():
            path.write_bytes(data)
        # Use the repository's shard writer, with a single alloc group.
        evidence = str(P/'comparison.json')
        windows = []
        existing = bp.load_registry(Path.cwd())['windows']
        for index, r in enumerate(doc['records']):
            start, end = r['start'], r['end']
            if start == 0x2eed380:  # Reserved by node115-info-capped-markets-2eed380.
                continue
            window = dict(
                id=f'node115-residual-dedup-{start:x}', label=f"{r['label']} ({start:#x})",
                component='foundation', dependency='rust-alloc', target='node115',
                start=start, end=end, target_body_sha256=r['target_body_sha256'],
                source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                            body_sha256=r['source_body_sha256']),
                source_kind='rustc 1.95.0 sysroot with layout stand-ins',
                boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
            for w in existing:
                if w['target'] == 'node115' and start < w['end'] and end > w['start']:
                    if not (w['id'] == window['id']):
                        raise AssertionError()
            windows.append(window)
        lib['upsert_windows'](windows, shard='research/byte-windows/dep-rust-alloc-02.json',
                              evidence={str(p): digest(b) for p, b in files.items()})
    else:
        for path, data in files.items():
            if not (path.read_bytes() == data):
                raise AssertionError()
    print(doc['totals'])

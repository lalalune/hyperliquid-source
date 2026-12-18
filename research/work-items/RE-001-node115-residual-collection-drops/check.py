"""Static node #115 collection drop comparisons. Run from repository root."""
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import byte_progress as bp
from fde_extents import eh_frame_records
from vaults_registry_i3925 import upsert_windows

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ABI = P.parent / 'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Target, size, incoming call, symbol fragment, allocation, layout
CASES = [
    (0x2e4ba50, 257, 0x29ec5c9, 'linked_list..LinkedList', 'rust-alloc',
     'LinkedList<Vec<Item48>>::drop with nested Vec of 152-byte elements'),
    (0x3d00480, 129, 0x3c6dc13, 'layout..Entry', 'rust-core',
     'drop_in_place<Vec<Entry64>> with optional Vec of 16-byte elements'),
]


def digest(data):
    return sha256(data).hexdigest()


def compile_probe(out):
    rust = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
            '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(rust + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    subprocess.run(rust + ['--extern', f'jem_abi={out}/libjem_abi.rlib', '-Clto=thin',
                           '-Ccodegen-units=16', '--emit=obj', P / 'layout.rs'], check=True)
    functions = {}
    for path in out.glob('layout.layout.*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for symbol in elf.get_section_by_name('.symtab').iter_symbols():
            if symbol['st_info']['type'] != 'STT_FUNC' or not symbol['st_size']:
                continue
            section = elf.get_section(symbol['st_shndx'])
            if not any(tag in symbol.name and symbol['st_size'] == size
                       for _, size, _, tag, _, _ in CASES):
                continue
            assert symbol['st_value'] == 0 and symbol['st_size'] == section.data_size
            rel = elf.get_section_by_name('.rela' + section.name)
            refs = []
            for r in rel.iter_relocations():
                name = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name
                assert (r['r_info_type'], r['r_addend'], name) == (9, -4, '_rjem_je_sdallocx')
                refs.append(dict(offset=r['r_offset'], type=9, addend=-4, symbol=name))
            assert symbol.name not in functions
            functions[symbol.name] = (section.data(), refs)
    return functions


def qualified(va, body, target, refs):
    if len(target) != len(body) or not bp.compare(body, target, refs)['relocation_qualified']:
        return False
    return all(va + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0]
               == 0x64df4a0 for r in refs)


def measure():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr'] - text['sh_offset'] == 4096
    got = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_offset'] == 0x64df4a0]
    assert len(got) == 1 and (got[0]['r_info_type'], got[0]['r_addend']) == (8, 0x635de30)
    fdes = eh_frame_records(data)[1]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        a, b = Path(tmp)/'a', Path(tmp)/'b'
        a.mkdir()
        b.mkdir()
        funcs = compile_probe(a)
        assert funcs == compile_probe(b)
    records, blob = [], b''
    for va, n, call, tag, owner, label in CASES:
        frame, = [f for f in fdes if f['start'] == va]
        assert frame['end'] == va+n and frame['lsda'] is None
        caller, = [f for f in fdes if f['start'] <= call < f['end']]
        code = data[caller['start']-4096:caller['end']-4096]
        xref, = [i for i in md.disasm(code, caller['start']) if i.address == call]
        assert (xref.mnemonic, xref.op_str) == ('call', hex(va))
        captured = data[va-4096:va-4096+n]
        (symbol, (body, refs)), = [(k, v) for k, v in funcs.items()
                                    if tag in k and len(v[0]) == n]
        assert refs and qualified(va, body, captured, refs)
        assert not qualified(va, body, captured[:-1], refs)
        for pos in [0] + [r['offset'] for r in refs]:
            corrupt = bytearray(captured)
            corrupt[pos] ^= 1
            assert not qualified(va, body, corrupt, refs)
        records.append(dict(start=va, end=va+n, fde=frame, caller=caller, site=hex(call),
                            call_hex=xref.bytes.hex(), dependency=owner, label=label,
                            symbol=symbol, source_offset=len(blob), source_body_sha256=digest(body),
                            target_body_sha256=digest(captured), relocations=refs,
                            comparison=bp.compare(body, captured, refs)))
        blob += body
    return dict(target_sha256=SHA, got='0x64df4a0', relative='0x635de30',
                abi_sha256=digest(ABI.read_bytes()), layout_sha256=digest((P/'layout.rs').read_bytes()),
                records=records, totals=bp.summarize([r['comparison'] for r in records])), blob


def register(doc, files):
    evidence = str(P / 'comparison.json')
    windows = []
    for i, r in enumerate(doc['records']):
        va = r['start']
        windows.append(dict(
            id=f'node115-residual-collection-{va:x}', label=f"{r['label']} ({va:#x})",
            component='foundation', dependency=r['dependency'], target='node115',
            start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot with layout stand-ins',
            boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    for old in bp.load_registry(Path.cwd())['windows']:
        for w in windows:
            if old['target'] == 'node115' and old['start'] < w['end'] and w['start'] < old['end']:
                assert old['id'] == w['id']
    for w in windows:
        upsert_windows([w], shard=f"research/byte-windows/dep-{w['dependency']}-02.json",
                       evidence={str(path): digest(data) for path, data in files.items()})


if __name__ == '__main__':
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, blob = measure()
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if sys.argv[1:]:
        for path, data in files.items():
            path.write_bytes(data)
        register(doc, files)
    else:
        for path, data in files.items():
            assert path.read_bytes() == data
    print(doc['totals'], 'two builds equal, corruption and short extent rejected')

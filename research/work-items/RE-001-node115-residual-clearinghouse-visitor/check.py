"""Static verification for the serde_core Vec visitor at node #115 VA 0x3899fe0."""
import argparse
import csv
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
LIB = runpy.run_path(str(P.parent/'RE-001-node115-residual-collection-drops/check.py'))
BP, digest = LIB['bp'], LIB['digest']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, END = 0x3899fe0, 0x389a27d
SRC = P.parent/'RE-008-alt-state-type-decoders/harness/state'
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e6118: 0x43bd1d0,
       0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
CLEANUP = ('panic_in_cleanup', 0x64df4c0)
DROP = ('drop_in_place', 0x3d93110)
FREE = ('_rjem_je_sdallocx', 0x64df4a0)
RESUME = ('_Unwind_Resume', 0x63f0a50)
REFS = [('_rjem_je_malloc', 0x64df480), ('memcpy', 0x64df508),
        ('any_inner', 0x3274e70), ('grow_one', 0x64e6118), DROP, FREE,
        ('handle_error', 0x64df498), ('drop_in_place', 0x38fb820), CLEANUP, DROP,
        FREE, RESUME, CLEANUP, ('drop_in_place', 0x38fecb0), RESUME, CLEANUP]
PROBE = P.parent/'RE-001-node115-residual-perp-visitor/probe.rs'
objects = runpy.run_path(str(PROBE.parent/'check.py'))['objects']


def measure(folder, data, elf, frame):
    visitors = [(e, s) for e, s in objects(folder)
                if all(x in s.name for x in ('serde_core', 'VecVisitor', 'ClearinghouseLayout', 'visit_seq'))]
    (e, s), = [(e, s) for e, s in visitors if 'SeqAccess' in s.name]
    assert 'ReadRefReader' in s.name and 'rmp_serde' in s.name
    _, other = next((e, s) for e, s in visitors if 'SeqDeserializer' in s.name)
    assert other['st_size'] == 655
    sec = e.get_section(s['st_shndx'])
    body = sec.data()
    assert s['st_value'] == 0 and s['st_size'] == len(body) == END-VA
    rel = e.get_section_by_name('.rela'+sec.name)
    target = data[VA-4096:END-4096]
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(target, VA))
    assert ins[-1].address + ins[-1].size == END
    refs = []
    for r, (tag, addr) in zip(rel.iter_relocations(), REFS, strict=True):
        dest = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        kind = 9 if addr in GOT or addr == 0x64df508 else 4
        assert tag in dest.name and (r['r_info_type'], r['r_addend']) == (kind, -4)
        if tag in ('any_inner', 'grow_one', 'drop_in_place'):
            assert 'ClearinghouseLayout' in dest.name
        offset = r['r_offset']
        i, = [i for i in ins if i.address+i.size == VA+offset+4]
        assert i.mnemonic == ('mov' if tag == 'memcpy' else 'call')
        assert body[offset:offset+4] == bytes(4)
        refs.append(dict(offset=offset, type=kind, addend=-4, symbol=dest.name, expected=addr))
    assert refs[4]['symbol'] == refs[9]['symbol']
    assert [i.address for i in ins if i.mnemonic == 'call' and i.op_str == 'r12'] == [
        0x389a079, 0x389a0da, 0x389a10b]
    good = LIB['qualified']
    assert good(VA, body, target, refs)
    assert not good(VA, body, target[:-1], refs)
    for pos in [0, 0x27, 0xbf, 0xe0] + [r['offset'] for r in refs]:
        bad = bytearray(target)
        bad[pos] ^= 1
        assert not good(VA, body, bad, refs)
    u = LIB['object_unwind'](e, s)
    unwind = LIB['check_unwind'](data, elf, frame, u)
    return dict(start=VA, end=END, source_offset=0, source_body_sha256=digest(body),
                target_body_sha256=digest(target), symbol=s.name, fde=frame, unwind=unwind,
                relocations=refs, comparison=BP.compare(body, target, refs),
                other_visitor=dict(symbol=other.name, length=other['st_size'])), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr']-text['sh_offset'] == 4096
    with (P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as f:
        row, = [r for r in csv.reader(f, delimiter='\t') if r[0] == hex(VA)]
        assert row[1] == hex(END) and row[-1] == ''
    frames = {x['start']: x for x in LIB['eh_frame_records'](data)[1]}
    frame = frames[VA]
    assert frame['end'] == END and frame['lsda'] == 0x2cdf48
    caller = frames[0x2f4d3e0]
    code = data[caller['start']-4096:caller['end']-4096]
    call, = [i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, caller['start']) if i.address == 0x2f4d668]
    assert (call.mnemonic, call.op_str) == ('call', hex(VA))
    dyn = elf.get_section_by_name('.rela.dyn')
    slots = {r['r_offset']: r for r in dyn.iter_relocations()}
    relative = {k: r['r_addend'] for k, r in slots.items() if r['r_info_type'] == 8}
    LIB['check_unwind_slots'](elf, data, relative)
    for slot, va in GOT.items():
        assert relative[slot] == va
    memcpy = slots[0x64df508]
    assert (memcpy['r_info_type'], memcpy['r_addend']) == (6, 0)
    assert elf.get_section(dyn['sh_link']).get_symbol(memcpy['r_info_sym']).name == 'memcpy'
    # Check the size-hint cap, stride and result tag at the real instruction boundaries.
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    instructions = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(data[VA-4096:END-4096], VA)}
    assert instructions[0x3899ff9] == ('cmp', 'ebp, 0x329')
    assert instructions[0x389a014] == ('imul', 'rbx, r15, 0x510')
    assert instructions[0x389a09e] == ('call', '0x3274e70')
    assert instructions[0x389a0c2] == ('jo', '0x389a169')
    assert 0x100000 // 0x510 == 0x329
    rec, blob = measure(root/'first', data, elf, frame)
    assert (rec, blob) == measure(root/'repeat', data, elf, frame)
    hashes = {str(f): digest(f.read_bytes()) for f in (LIB['ABI'], PROBE, P/'layout.rs', P/'build.sh',
               SRC/'Cargo.toml', SRC/'Cargo.lock', SRC/'l/src/lib.rs', SRC/'l/src/oracle_hip3.rs')}
    return dict(target_sha256=SHA, sources=hashes, caller=caller, call_hex=call.bytes.hex(),
                site=hex(call.address), slots=GOT,
                records=[rec]), blob


if __name__ == '__main__':
    assert __debug__
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    doc, blob = check(args.root)
    ev, src = str(P/'comparison.json'), str(P/'bodies.bin')
    files = {ev: (json.dumps(doc, indent=2)+'\n').encode(), src: blob}
    rec, = doc['records']
    if args.register:
        key = 'node115-residual-clearinghouse-visitor-3899fe0'
        for w in BP.load_registry(Path.cwd())['windows']:
            if w['target'] == 'node115' and w['start'] < END and w['end'] > VA:
                assert w['id'] == key
        for p, b in files.items():
            Path(p).write_bytes(b)
        window = dict(id=key, label='serde_core VecVisitor::visit_seq over rmp SeqAccess, 1296-byte layout (0x3899fe0)',
                      component='foundation', dependency='vendored-crates', target='node115', start=VA, end=END,
                      target_body_sha256=rec['target_body_sha256'],
                      source=dict(path=src, offset=0, encoding='binary', body_sha256=digest(blob)),
                      source_kind='rustc 1.95.0 ThinLTO, vendored serde_core 1.0.229, layout stand-in',
                      boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                      evidence=ev, relocations=dict(path=ev, pointer=['records', 0, 'relocations']))
        LIB['upsert_windows']([window], shard='research/byte-windows/dep-vendored-crates-06.json',
                              evidence={p: digest(b) for p, b in files.items()})
    else:
        for p, b in files.items():
            assert Path(p).read_bytes() == b
    print(BP.summarize([rec['comparison']]))

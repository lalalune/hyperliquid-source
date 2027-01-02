"""Static verification for the serde_core Vec visitor at node #115 VAs 0x3899fe0 and 0x38a11b0."""
import argparse
import csv
import io
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
LIB = runpy.run_path(str(P.parent/'RE-001-node115-residual-collection-drops/check.py'))
BP, digest = LIB['bp'], LIB['digest']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ACCESS = (0x3899fe0, 0x389a27d)
COPIED = (0x38a11b0, 0x38a143f)
SRC = P.parent/'RE-008-alt-state-type-decoders/harness/state'
COMMON_GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e6118: 0x43bd1d0,
       0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
CLEANUP = ('panic_in_cleanup', 0x64df4c0)
DROP = ('drop_in_place', 0x3d93110)
FREE = ('_rjem_je_sdallocx', 0x64df4a0)
RESUME = ('_Unwind_Resume', 0x63f0a50)
ACCESS_REFS = [('_rjem_je_malloc', 0x64df480), ('memcpy', 0x64df508),
        ('any_inner', 0x3274e70), ('grow_one', 0x64e6118), DROP, FREE,
        ('handle_error', 0x64df498), ('drop_in_place', 0x38fb820), CLEANUP, DROP,
        FREE, RESUME, CLEANUP, ('drop_in_place', 0x38fecb0), RESUME, CLEANUP]
PROBE = P.parent/'RE-001-node115-residual-perp-visitor/probe.rs'
PERP = runpy.run_path(str(PROBE.parent/'check.py'))
objects = PERP['objects']


COPIED_REFS = [('_rjem_je_malloc', 0x64df480), ('handle_error', 0x64df498), ('memcpy', 0x64df508),
            ('U8Deserializer', 0x44826b0), ('grow_one', 0x64e6118), DROP, FREE,
            ('anon.', 0x6473f88), ('panic_const_add_overflow', 0x64df520),
            ('drop_in_place', 0x38fb820), CLEANUP, DROP, FREE, RESUME, CLEANUP,
            ('drop_in_place', 0x38fecb0), RESUME, CLEANUP]


def measure(folder, data, elf, frame, got):
    va, end = frame['start'], frame['end']
    expected = COPIED_REFS if va == COPIED[0] else ACCESS_REFS
    visitors = [(e, s) for e, s in objects(folder)
                if all(x in s.name for x in ('serde_core', 'VecVisitor', 'ClearinghouseLayout', 'visit_seq'))]
    access, = [item for item in visitors if 'SeqAccess' in item[1].name]
    copied, = [item for item in visitors if 'SeqDeserializer' in item[1].name]
    if not ('ReadRefReader' in access[1].name and '6Copied' in copied[1].name):
        raise AssertionError()
    if not ((access[1]['st_size'], copied[1]['st_size']) == (669, 655)):
        raise AssertionError()
    (e, s), (_, other) = (copied, access) if va == COPIED[0] else (access, copied)
    if not ('rmp_serde' in s.name):
        raise AssertionError()
    sec = e.get_section(s['st_shndx'])
    body = sec.data()
    if not (s['st_value'] == 0 and s['st_size'] == len(body) == end-va):
        raise AssertionError()
    rel = e.get_section_by_name('.rela'+sec.name)
    target = data[va-4096:end-4096]
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(target, va))
    if not (ins[-1].address + ins[-1].size == end):
        raise AssertionError()
    refs = []
    for r, (tag, addr) in zip(rel.iter_relocations(), expected, strict=True):
        dest = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        kind = 9 if addr in got or addr == 0x64df508 else 2 if addr == 0x6473f88 else 4
        if not (tag in dest.name and (r['r_info_type'], r['r_addend']) == (kind, -4)):
            raise AssertionError()
        if tag in ('any_inner', 'U8Deserializer', 'grow_one', 'drop_in_place'):
            if not ('ClearinghouseLayout' in dest.name):
                raise AssertionError()
        offset = r['r_offset']
        i, = [i for i in ins if i.address+i.size == va+offset+4]
        if not (i.mnemonic == ('mov' if tag == 'memcpy' else 'lea' if kind == 2 else 'call')):
            raise AssertionError()
        if not (body[offset:offset+4] == bytes(4)):
            raise AssertionError()
        refs.append(dict(offset=offset, type=kind, addend=-4, symbol=dest.name, expected=addr))
    if va == COPIED[0]:
        if not (refs[5]['symbol'] == refs[11]['symbol']):
            raise AssertionError()
        calls = [0x38a1279, 0x38a12c5, 0x38a12da]
        loc = PERP['location'](folder, refs[7]['symbol'])
    else:
        if not (refs[4]['symbol'] == refs[9]['symbol']):
            raise AssertionError()
        calls = [0x389a079, 0x389a0da, 0x389a10b]
        loc = None
    if not ([i.address for i in ins if i.mnemonic == 'call' and i.op_str == 'r12'] == calls):
        raise AssertionError()
    good = LIB['qualified']
    if not (good(va, body, target, refs)):
        raise AssertionError()
    if not (not good(va, body, target[:-1], refs)):
        raise AssertionError()
    for pos in [0, 0x27, 0xbf, 0xe0] + [r['offset'] for r in refs]:
        bad = bytearray(target)
        bad[pos] ^= 1
        if not (not good(va, body, bad, refs)):
            raise AssertionError()
    u = LIB['object_unwind'](e, s)
    unwind = LIB['check_unwind'](data, elf, frame, u)
    return dict(start=va, end=end, source_offset=0, source_body_sha256=digest(body),
                target_body_sha256=digest(target), symbol=s.name, fde=frame, unwind=unwind,
                **({'location': loc} if loc else {}), relocations=refs, comparison=BP.compare(body, target, refs),
                other_visitor=dict(symbol=other.name, length=other['st_size'])), body


def check(root, copied):
    va, end = COPIED if copied else ACCESS
    got = dict(COMMON_GOT)
    if copied:
        got[0x64df520] = 0x1681da0
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    with (P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as f:
        row, = [r for r in csv.reader(f, delimiter='\t') if r[0] == hex(va)]
        if not (row[1] == hex(end) and row[-1] == ''):
            raise AssertionError()
    frames = {x['start']: x for x in LIB['eh_frame_records'](data)[1]}
    frame = frames[va]
    if not (frame['end'] == end and frame['lsda'] == (0x2ce6e0 if va == COPIED[0] else 0x2cdf48)):
        raise AssertionError()
    caller = frames[0x2f4d3e0]
    code = data[caller['start']-4096:caller['end']-4096]
    site = 0x2f4d844 if va == COPIED[0] else 0x2f4d668
    call, = [i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, caller['start']) if i.address == site]
    if not ((call.mnemonic, call.op_str) == ('call', hex(va))):
        raise AssertionError()
    dyn = elf.get_section_by_name('.rela.dyn')
    slots = {r['r_offset']: r for r in dyn.iter_relocations()}
    relative = {k: r['r_addend'] for k, r in slots.items() if r['r_info_type'] == 8}
    LIB['check_unwind_slots'](elf, data, relative)
    for slot, destination in got.items():
        if not (relative[slot] == destination):
            raise AssertionError()
    memcpy = slots[0x64df508]
    if not ((memcpy['r_info_type'], memcpy['r_addend']) == (6, 0)):
        raise AssertionError()
    if not (elf.get_section(dyn['sh_link']).get_symbol(memcpy['r_info_sym']).name == 'memcpy'):
        raise AssertionError()
    # Check the size-hint cap, stride and result tag at the real instruction boundaries.
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    instructions = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(data[va-4096:end-4096], va)}
    extra = {}
    if va == COPIED[0]:
        if not (instructions[0x38a11d6] == ('cmp', 'rax, 0x329')):
            raise AssertionError()
        if not (instructions[0x38a11f5] == ('imul', 'r14, rax, 0x510')):
            raise AssertionError()
        if not (instructions[0x38a12a0] == ('call', '0x44826b0')):
            raise AssertionError()
        if not (instructions[0x38a12b3] == ('jo', '0x38a1331')):
            raise AssertionError()
        if not (relative[0x6473f88] == 0x4366e1):
            raise AssertionError()
        off, = elf.address_offsets(0x6473f88, 24)
        loc = data[off:off+24]
        if not (struct.unpack('<QQII', loc) == (0, 64, 1096, 17)):
            raise AssertionError()
        path = data[0x4366e1:0x4366e1+64]
        if not (path.endswith(b'/serde_core/src/de/value.rs')):
            raise AssertionError()
        local = Path('src/node-runtime/vendor/serde_core-1.0.229/src/de/value.rs')
        if not (local.read_text().splitlines()[1095][16:] == 'self.count += 1;'):
            raise AssertionError()
        extra = dict(location_hex=loc.hex(), path_sha256=digest(path))
    else:
        if not (instructions[0x3899ff9] == ('cmp', 'ebp, 0x329')):
            raise AssertionError()
        if not (instructions[0x389a014] == ('imul', 'rbx, r15, 0x510')):
            raise AssertionError()
        if not (instructions[0x389a09e] == ('call', '0x3274e70')):
            raise AssertionError()
        if not (instructions[0x389a0c2] == ('jo', '0x389a169')):
            raise AssertionError()
    if not (0x100000 // 0x510 == 0x329):
        raise AssertionError()
    rec, blob = measure(root/'first', data, elf, frame, got)
    if not ((rec, blob) == measure(root/'repeat', data, elf, frame, got)):
        raise AssertionError()
    hashes = {str(f): digest(f.read_bytes()) for f in (LIB['ABI'], PROBE, P/'layout.rs', P/'build.sh',
               SRC/'Cargo.toml', SRC/'Cargo.lock', SRC/'l/src/lib.rs', SRC/'l/src/oracle_hip3.rs')}
    if extra:
        hashes[str(local)] = digest(local.read_bytes())
    return dict(target_sha256=SHA, sources=hashes, **extra, caller=caller, call_hex=call.bytes.hex(),
                site=hex(call.address), slots=got,
                records=[rec]), blob


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--copied', action='store_true')
    args = parser.parse_args()
    va, end = COPIED if args.copied else ACCESS
    doc, blob = check(args.root, args.copied)
    ev, src = str(P/'comparison.json'), str(P/'bodies.bin')
    if args.copied:
        ev, src = str(P/'copied.json'), str(P/'copied.bin')
    files = {ev: (json.dumps(doc, indent=2)+'\n').encode(), src: blob}
    rec, = doc['records']
    if args.register:
        key = f'node115-residual-clearinghouse-visitor-{va:x}'
        mode = 'copied bytes' if args.copied else 'rmp SeqAccess'
        for w in BP.load_registry(Path.cwd())['windows']:
            if w['target'] == 'node115' and w['start'] < end and w['end'] > va:
                if not (w['id'] == key):
                    raise AssertionError()
        for p, b in files.items():
            Path(p).write_bytes(b)
        window = dict(id=key, label=f'serde_core VecVisitor::visit_seq over {mode}, 1296-byte layout ({va:#x})',
                      component='foundation', dependency='vendored-crates', target='node115', start=va, end=end,
                      target_body_sha256=rec['target_body_sha256'],
                      source=dict(path=src, offset=0, encoding='binary', body_sha256=digest(blob)),
                      source_kind='rustc 1.95.0 ThinLTO, vendored serde_core 1.0.229, layout stand-in',
                      boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                      evidence=ev, relocations=dict(path=ev, pointer=['records', 0, 'relocations']))
        LIB['upsert_windows']([window], shard='research/byte-windows/dep-vendored-crates-06.json',
                              evidence={p: digest(b) for p, b in files.items()})
    else:
        for p, b in files.items():
            if not (Path(p).read_bytes() == b):
                raise AssertionError()
    print(BP.summarize([rec['comparison']]))

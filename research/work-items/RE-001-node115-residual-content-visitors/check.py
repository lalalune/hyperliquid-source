"""Recheck the two #115 serde Content vector walks against independent links."""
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
CASES = [
    (0x389ccd0, 0x389cf1c, 0x2ce230, 0x3968dc0, 0x3968e12, 0x3a9c2d0, 'rmp_serde', 0),
    (0x38a9790, 0x38a99b7, 0x2ceff8, 0x396cda0, 0x396cdf2, 0x3a9d1f0, 'serde_json', 4),
]
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e60f8: 0x43bbcd0,
         0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab,
         0x6473fb8: 0x443ca6}
SRC = P.parent/'RE-008-alt-state-type-decoders/harness/state'
DE = Path('src/node-runtime/vendor/serde-1.0.229/src/private/de.rs')


def instructions(data, frame):
    start, end = frame['start'], frame['end']
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    code = list(md.disasm(data[start-4096:end-4096], start))
    if not (code[-1].address + code[-1].size == end):
        raise AssertionError()
    return code


def measure(folder, data, elf, frames):
    symbols = {}
    for path in sorted(folder.glob('content_bin.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size']:
                symbols[sym.name] = (obj, sym)

    def section(name):
        obj, sym = symbols[name]
        sec = obj.get_section(sym['st_shndx'])
        if not (sym['st_value'] == 0 and sec.data_size == sym['st_size']):
            raise AssertionError()
        return obj, sec

    rows, blob = [], b''
    for va, end, lsda, parent, site, inner, error, padding in CASES:
        f = frames[va]
        if not ((f['end'], f['lsda']) == (end, lsda)):
            raise AssertionError()
        call, = [i for i in instructions(data, frames[parent]) if i.address == site]
        if not ((call.mnemonic, call.op_str) == ('call', hex(va))):
            raise AssertionError()
        ins = instructions(data, f)
        name, = [n for n in symbols if all(k in n for k in
                 ('serde_core', 'VecVisitor', 'Unvalidatedy', 'visit_seq', 'SeqDeserializer', error))]
        obj, sec = section(name)
        body, target = sec.data(), data[va-4096:end-4096]
        if not (len(body) == end-va):
            raise AssertionError()
        expected = [('_rjem_je_malloc', 0x64df480), ('anon.', 0x7db279),
                    ('deserialize_newtype_struct', inner), ('grow_one', 0x64e60f8),
                    ('_rjem_je_sdallocx', 0x64df4a0), ('anon.', 0x6473fb8),
                    ('panic_const_add_overflow', 0x64df520), ('handle_error', 0x64df498),
                    ('drop_in_place', 0x3b62630), ('panic_in_cleanup', 0x64df4c0),
                    ('_rjem_je_sdallocx', 0x64df4a0), ('_Unwind_Resume', 0x63f0a50)]
        refs = []
        rel = obj.get_section_by_name('.rela'+sec.name)
        for r, (key, addr) in zip(rel.iter_relocations(), expected, strict=True):
            kind = 2 if key == 'anon.' else 9 if addr in SLOTS else 4
            sym = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            if not (key in sym.name and (r['r_info_type'], r['r_addend']) == (kind, -4)):
                raise AssertionError()
            off = r['r_offset']
            i, = [i for i in ins if i.address+i.size == va+off+4]
            if not (i.mnemonic == ('lea' if kind == 2 else 'call')):
                raise AssertionError()
            if not (body[off:off+4] == bytes(4)):
                raise AssertionError()
            refs.append(dict(offset=off, type=kind, addend=-4, symbol=sym.name, expected=addr))
        if not (error in refs[2]['symbol'] and 'ContentDeserializer' in refs[2]['symbol']):
            raise AssertionError()
        if not ('Unvalidatedy' in refs[3]['symbol'] and 'Content' in refs[8]['symbol']):
            raise AssertionError()
        if not (section(refs[1]['symbol'])[1].data() == data[0x7db279:0x7db284] == b'Unvalidated'):
            raise AssertionError()
        loc_obj, loc = section(refs[5]['symbol'])
        if not (struct.unpack('<QQII', loc.data()) == (0, 64, 1575, 21)):
            raise AssertionError()
        link = loc_obj.get_section_by_name('.rela'+loc.name)
        r, = link.iter_relocations()
        if not ((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0)):
            raise AssertionError()
        path = loc_obj.get_section(link['sh_link']).get_symbol(r['r_info_sym'])
        if not (section(path.name)[1].data() == b'/rebuild/' + str(DE).encode() + b'\0'):
            raise AssertionError()
        good = LIB['qualified']
        if not (good(va, body, target, refs)):
            raise AssertionError()
        if not (not good(va, body, target[:-1], refs)):
            raise AssertionError()
        for pos in range(len(body)):
            bad = bytearray(target)
            bad[pos] ^= 1
            if not (not good(va, body, bad, refs)):
                raise AssertionError()
        unwind = LIB['object_unwind'](obj, symbols[name][1])
        linked = LIB['frame_record'](data, f['fde'])
        compiled = bytes.fromhex(unwind['fde_hex'])
        if not (len(compiled) == len(linked)+padding):
            raise AssertionError()
        if not (compiled[12:17] == linked[12:17]):
            raise AssertionError()
        if not (compiled[21:] == linked[21:] + bytes(padding)):
            raise AssertionError()
        at, = elf.address_offsets(lsda, 40)
        if not (bytes.fromhex(unwind['lsda_hex']) == data[at:at+40]):
            raise AssertionError()
        rows.append(dict(start=va, end=end, symbol=name, source_offset=len(blob), fde=f,
                         caller=frames[parent], site=hex(site), call_hex=call.bytes.hex(),
                         source_body_sha256=digest(body), target_body_sha256=digest(target),
                         unwind=dict(**unwind, target_fde_hex=linked.hex(), object_nops=padding),
                         relocations=refs, comparison=BP.compare(body, target, refs)))
        blob += body
    return rows, blob


def check(first, repeat):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr'] - text['sh_offset'] == 4096):
        raise AssertionError()
    with (P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as fh:
        rows = list(csv.reader(fh, delimiter='\t'))
        for start, end, *_ in CASES:
            row, = [r for r in rows if r[0] == hex(start)]
            if not (row[1] == hex(end) and row[-1] == ''):
                raise AssertionError()
    frames = {r['start']: r for r in LIB['eh_frame_records'](data)[1]}
    rel = elf.get_section_by_name('.rela.dyn')
    relative = {r['r_offset']: r['r_addend'] for r in rel.iter_relocations() if r['r_info_type'] == 8}
    LIB['check_unwind_slots'](elf, data, relative)
    if not (all(relative[k] == v for k, v in SLOTS.items())):
        raise AssertionError()
    off, = elf.address_offsets(0x6473fb8, 24)
    if not (struct.unpack_from('<QQII', data, off) == (0, 61, 1575, 21)):
        raise AssertionError()
    path = data[0x443ca6:0x443ca6+61]
    if not (path.endswith(b'/serde/src/private/de.rs')):
        raise AssertionError()
    if not (DE.read_text().splitlines()[1574][20:] == 'self.count += 1;'):
        raise AssertionError()
    records, blob = measure(first, data, elf, frames)
    if not ((records, blob) == measure(repeat, data, elf, frames)):
        raise AssertionError()
    sources = {str(p): digest(p.read_bytes()) for p in
               (LIB['ABI'], P/'probe.rs', P/'build.sh', SRC/'l/src/lib.rs', SRC/'Cargo.lock', DE)}
    return dict(target_sha256=SHA, sources=sources, slots=SLOTS, path_sha256=digest(path),
                location_hex=data[off:off+24].hex(), records=records), blob


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('repeat', type=Path)
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    doc, blob = check(args.first, args.repeat)
    ev, src = str(P/'comparison.json'), str(P/'bodies.bin')
    files = {ev: (json.dumps(doc, indent=2)+'\n').encode(), src: blob}
    if args.register:
        windows = []
        prior = BP.load_registry(Path.cwd())['windows']
        for i, rec in enumerate(doc['records']):
            va, end = rec['start'], rec['end']
            key = f'node115-residual-content-visitor-{va:x}'
            for w in prior:
                if w['target'] == 'node115' and w['start'] < end and w['end'] > va:
                    if not (w['id'] == key):
                        raise AssertionError()
            label = f'serde_core VecVisitor for Unvalidated, {CASES[i][6]} error ({va:#x})'
            windows.append(dict(id=key, label=label, target='node115', component='foundation',
                dependency='vendored-crates', start=va, end=end, evidence=ev,
                target_body_sha256=rec['target_body_sha256'],
                source=dict(path=src, offset=rec['source_offset'], encoding='binary',
                            body_sha256=rec['source_body_sha256']),
                source_kind='rustc 1.95.0 ThinLTO serde_core 1.0.229, u64 layout probe',
                boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
                relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
        for p, b in files.items():
            Path(p).write_bytes(b)
        LIB['upsert_windows'](windows, shard='research/byte-windows/dep-vendored-crates-06.json',
                              evidence={p: digest(b) for p, b in files.items()})
    else:
        for p, b in files.items():
            if not (Path(p).read_bytes() == b):
                raise AssertionError()
    print(BP.summarize([r['comparison'] for r in doc['records']]))

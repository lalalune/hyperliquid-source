"""Static verification for the serde_core Vec visitor at node #115 VA 0x38a3b90."""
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
VA, END = 0x38a3b90, 0x38a3e0c
SRC = P.parent/'RE-008-alt-state-type-decoders/harness/state'
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e60c8: 0x43bc6e0,
       0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
CLEANUP = ('panic_in_cleanup', 0x64df4c0)
DROP = ('drop_in_place', 0x3d90a50)
FREE = ('_rjem_je_sdallocx', 0x64df4a0)
RESUME = ('_Unwind_Resume', 0x63f0a50)
REFS = [('_rjem_je_malloc', 0x64df480), ('handle_error', 0x64df498), ('memcpy', 0x64df508),
        ('U8Deserializer', 0x4201640), ('grow_one', 0x64e60c8), DROP, FREE,
        ('anon.', 0x6473f88), ('panic_const_add_overflow', 0x64df520),
        ('drop_in_place', 0x38f9d40), CLEANUP, DROP, FREE, RESUME, CLEANUP,
        ('drop_in_place', 0x38fd4e0), RESUME, CLEANUP]


def objects(folder):
    for p in sorted(folder.glob('alt_state_decode_bin.*.rcgu.o')):
        e = ELFFile(io.BytesIO(p.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_size']:
                yield e, s


def location(folder, symbol):
    e, s = next((e, s) for e, s in objects(folder) if s.name == symbol)
    sec = e.get_section(s['st_shndx'])
    if not (s['st_value'] == 0 and sec.data_size == 24):
        raise AssertionError()
    rel = e.get_section_by_name('.rela'+sec.name)
    r, = rel.iter_relocations()
    if not ((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0)):
        raise AssertionError()
    f = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
    filename = e.get_section(f['st_shndx']).data().rstrip(b'\0')
    if not (filename == b'/rebuild/src/node-runtime/vendor/serde_core-1.0.229/src/de/value.rs'):
        raise AssertionError()
    if not (struct.unpack('<QQII', sec.data()) == (0, len(filename), 1096, 17)):
        raise AssertionError()
    return dict(source=filename.decode(), line=1096, column=17, object_hex=sec.data().hex())


def measure(folder, data, elf, frame):
    visitors = [(e, s) for e, s in objects(folder)
                if all(x in s.name for x in ('serde_core', 'VecVisitor', 'PerpDex', 'visit_seq'))]
    (e, s), = [(e, s) for e, s in visitors if 'SeqDeserializer' in s.name]
    if not ('6Copied' in s.name and 'rmp_serde' in s.name):
        raise AssertionError()
    _, other = next((e, s) for e, s in visitors if 'SeqAccess' in s.name)
    if not (other['st_size'] == 666):
        raise AssertionError()
    sec = e.get_section(s['st_shndx'])
    body = sec.data()
    if not (s['st_value'] == 0 and s['st_size'] == len(body) == END-VA):
        raise AssertionError()
    rel = e.get_section_by_name('.rela'+sec.name)
    target = data[VA-4096:END-4096]
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(target, VA))
    if not (ins[-1].address + ins[-1].size == END):
        raise AssertionError()
    refs = []
    for r, (tag, addr) in zip(rel.iter_relocations(), REFS, strict=True):
        dest = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        kind = 9 if addr in GOT or addr == 0x64df508 else 2 if addr == 0x6473f88 else 4
        if not (tag in dest.name and (r['r_info_type'], r['r_addend']) == (kind, -4)):
            raise AssertionError()
        if tag in ('U8Deserializer', 'grow_one', 'drop_in_place'):
            if not ('PerpDex' in dest.name):
                raise AssertionError()
        offset = r['r_offset']
        i, = [i for i in ins if i.address+i.size == VA+offset+4]
        if not (i.mnemonic == ('mov' if tag == 'memcpy' else 'lea' if kind == 2 else 'call')):
            raise AssertionError()
        if not (body[offset:offset+4] == bytes(4)):
            raise AssertionError()
        refs.append(dict(offset=offset, type=kind, addend=-4, symbol=dest.name, expected=addr))
    if not (refs[5]['symbol'] == refs[11]['symbol']):
        raise AssertionError()
    if not ([i.address for i in ins if i.mnemonic == 'call' and i.op_str == 'r12'] == [
        0x38a3c59, 0x38a3ca5, 0x38a3cba]):
        raise AssertionError()
    loc = location(folder, refs[7]['symbol'])
    good = LIB['qualified']
    if not (good(VA, body, target, refs)):
        raise AssertionError()
    if not (not good(VA, body, target[:-1], refs)):
        raise AssertionError()
    for pos in [0, 0x27, 0xbf, 0xe0] + [r['offset'] for r in refs]:
        bad = bytearray(target)
        bad[pos] ^= 1
        if not (not good(VA, body, bad, refs)):
            raise AssertionError()
    u = LIB['object_unwind'](e, s)
    unwind = LIB['check_unwind'](data, elf, frame, u)
    return dict(start=VA, end=END, source_offset=0, source_body_sha256=digest(body),
                target_body_sha256=digest(target), symbol=s.name, fde=frame, unwind=unwind,
                location=loc, relocations=refs, comparison=BP.compare(body, target, refs),
                other_visitor=dict(symbol=other.name, length=other['st_size'])), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    with (P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as f:
        row, = [r for r in csv.reader(f, delimiter='\t') if r[0] == hex(VA)]
        if not (row[1] == hex(END) and row[-1] == ''):
            raise AssertionError()
    frames = {x['start']: x for x in LIB['eh_frame_records'](data)[1]}
    frame = frames[VA]
    if not (frame['end'] == END and frame['lsda'] == 0x2ce9f8):
        raise AssertionError()
    caller = frames[0x2f43040]
    code = data[caller['start']-4096:caller['end']-4096]
    call, = [i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, caller['start']) if i.address == 0x2f434a4]
    if not ((call.mnemonic, call.op_str) == ('call', hex(VA))):
        raise AssertionError()
    dyn = elf.get_section_by_name('.rela.dyn')
    slots = {r['r_offset']: r for r in dyn.iter_relocations()}
    relative = {k: r['r_addend'] for k, r in slots.items() if r['r_info_type'] == 8}
    LIB['check_unwind_slots'](elf, data, relative)
    for slot, va in GOT.items():
        if not (relative[slot] == va):
            raise AssertionError()
    memcpy = slots[0x64df508]
    if not ((memcpy['r_info_type'], memcpy['r_addend']) == (6, 0)):
        raise AssertionError()
    if not (elf.get_section(dyn['sh_link']).get_symbol(memcpy['r_info_sym']).name == 'memcpy'):
        raise AssertionError()
    if not (relative[0x6473f88] == 0x4366e1):
        raise AssertionError()
    offset, = elf.address_offsets(0x6473f88, 24)
    loc = data[offset:offset+24]
    if not (struct.unpack('<QQII', loc) == (0, 64, 1096, 17)):
        raise AssertionError()
    path = data[0x4366e1:0x4366e1+64]
    if not (path.endswith(b'/serde_core/src/de/value.rs')):
        raise AssertionError()
    local = Path('src/node-runtime/vendor/serde_core-1.0.229/src/de/value.rs')
    if not (local.read_text().splitlines()[1095][16:] == 'self.count += 1;'):
        raise AssertionError()
    rec, blob = measure(root/'first', data, elf, frame)
    if not ((rec, blob) == measure(root/'repeat', data, elf, frame)):
        raise AssertionError()
    hashes = {str(f): digest(f.read_bytes()) for f in (LIB['ABI'], P/'probe.rs', P/'build.sh',
               SRC/'Cargo.toml', SRC/'Cargo.lock', SRC/'l/src/lib.rs', SRC/'l/src/trackers.rs', local)}
    return dict(target_sha256=SHA, sources=hashes, caller=caller, call_hex=call.bytes.hex(),
                site=hex(call.address), slots=GOT, location_hex=loc.hex(), path_sha256=digest(path),
                records=[rec]), blob


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    doc, blob = check(args.root)
    ev, src = str(P/'comparison.json'), str(P/'bodies.bin')
    files = {ev: (json.dumps(doc, indent=2)+'\n').encode(), src: blob}
    rec, = doc['records']
    if args.register:
        key = 'node115-residual-perp-visitor-38a3b90'
        for w in BP.load_registry(Path.cwd())['windows']:
            if w['target'] == 'node115' and w['start'] < END and w['end'] > VA:
                if not (w['id'] == key):
                    raise AssertionError()
        for p, b in files.items():
            Path(p).write_bytes(b)
        window = dict(id=key, label='serde_core VecVisitor::visit_seq over copied bytes, 512-byte layout (0x38a3b90)',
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
            if not (Path(p).read_bytes() == b):
                raise AssertionError()
    print(BP.summarize([rec['comparison']]))

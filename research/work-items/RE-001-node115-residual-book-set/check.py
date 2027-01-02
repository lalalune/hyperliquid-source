"""Check the #115 Book drop and two serde_core BTreeSet sequence visitors."""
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
BASE = Path('research/work-items')
SRC = BASE/'RE-008-fam-a-order-decoders/state'
lib = runpy.run_path(str(BASE/'RE-001-node115-residual-collection-drops/check.py'))
bp, digest = lib['bp'], lib['digest']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FREE, OVER, CLEAN, RESUME = 0x64df4a0, 0x64df520, 0x64df4c0, 0x63f0a50
GOT = {FREE: (0x635de30, '_rjem_je_sdallocx'), OVER: (0x1681da0, 'add_overflow'),
       CLEAN: (0x1680cab, 'panic_in_cleanup')}
HB1, HB2, SEQ = 0x647a820, 0x647a910, 0x6473f88
LOC = {HB1: (b'hashbrown-0.15.2/src/raw/mod.rs', 2489, 9),
       HB2: (b'hashbrown-0.15.2/src/raw/mod.rs', 169, 43),
       SEQ: (b'src/de/value.rs', 1096, 17)}
BOOK = 0x30332d0
BOOK_REFS = [0x3005ab0, FREE, FREE, FREE, 0x3d823c0, FREE, FREE, FREE, 0x392feb0,
             0x458e360, FREE, HB1, HB2, OVER, HB1, HB2, OVER, FREE, RESUME,
             0x300bc10, 0x3008e80, CLEAN, FREE, 0x3003690, 0x3d823c0, FREE,
             0x3003ab0, 0x300b310, RESUME, CLEAN, CLEAN]
TAIL = [0x390d330, SEQ, OVER, 0x392e0b0, RESUME, CLEAN]
CASES = [(0x2fce8f0, 0x328a040, [0x328a5da], [0x370ec10, 0x3c04a20]+TAIL),
         (0x2fced70, 0x32bd5d0, [0x32bdb6a], [0x3709480, 0x38d28a0]+TAIL),
         (BOOK, 0x31f1170, [0x31f332b, 0x31f3f3d, 0x31f4145, 0x31f416f], BOOK_REFS)]


def objects(folder):
    for path in sorted(folder.glob('fam_a_decode_bin.*.rcgu.o')):
        e = ELFFile(io.BytesIO(path.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_size']:
                yield e, s


def location(pair, slot, data, elf, relative):
    e, s = pair
    sec = e.get_section(s['st_shndx'])
    rel = e.get_section_by_name('.rela'+sec.name)
    r, = rel.iter_relocations()
    if not ((r['r_offset'], r['r_info_type']) == (0, 1)):
        raise AssertionError()
    f = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
    start = f['st_value'] + r['r_addend']
    size, = struct.unpack_from('<Q', sec.data(), 8)
    file = e.get_section(f['st_shndx']).data()[start:start+size]
    suffix, line, col = LOC[slot]
    if not (struct.unpack('<QQII', sec.data()) == (0, len(file), line, col)):
        raise AssertionError()
    pos, = elf.address_offsets(slot, 24)
    raw = data[pos:pos+24]
    zero, n, l, c = struct.unpack('<QQII', raw)
    if not ((zero, l, c) == (0, line, col)):
        raise AssertionError()
    pos, = elf.address_offsets(relative[slot], n)
    name = data[pos:pos+n]
    if not (name.endswith(suffix) and file.endswith(suffix)):
        raise AssertionError()
    if slot == SEQ:
        if not (b'serde_core' in name and b'serde_core' in file):
            raise AssertionError()
    return dict(target_path_sha256=digest(name), source_path_sha256=digest(file), suffix=suffix.decode(),
                slot=slot, pointer=relative[slot], target_hex=raw.hex(), source_hex=sec.data().hex())


def measure(folder, data, elf, frames, relative):
    symbols = {s.name: (e, s) for e, s in objects(folder) if
               ('4book4Book' in s.name or 'BTreeSet' in s.name or s.name.startswith('anon.'))}
    records = []
    bodies = b''
    for va, caller, sites, addresses in CASES:
        frame = frames[va]
        target = data[va-4096:frame['end']-4096]
        calls = {}
        code = data[caller-4096:frames[caller]['end']-4096]
        for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, caller):
            if i.address in sites:
                if not ((i.mnemonic, i.op_str) == ('call', hex(va))):
                    raise AssertionError()
                calls[hex(i.address)] = i.bytes.hex()
        if not (len(calls) == len(sites)):
            raise AssertionError()
        tags = ('drop_in_place', '4book4BookNt', 'PerpMarket') if va == BOOK else (
            'serde_core', 'BTreeSet', 'SeqVisitor', 'visit_seq', 'Copied', 'rmp_serde', '3Oid')
        (e, s), = [v for k, v in symbols.items() if all(t in k for t in tags)
                   and '.llvm.' not in k and v[1]['st_size'] == len(target)]
        sec = e.get_section(s['st_shndx'])
        body = sec.data()
        if not (s['st_value'] == 0 and s['st_info']['type'] == 'STT_FUNC' and len(body) == len(target)):
            raise AssertionError()
        rel = e.get_section_by_name('.rela'+sec.name)
        refs, locations = [], {}
        for r, a in zip(rel.iter_relocations(), addresses, strict=True):
            dest = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            name = dest.name or e.get_section(dest['st_shndx']).name
            kind = 9 if a in GOT else 2 if a in LOC else 4
            off = r['r_offset']
            if not ((r['r_info_type'], r['r_addend']) == (kind, -4)):
                raise AssertionError()
            if not (body[off:off+4] == bytes(4)):
                raise AssertionError()
            if a in GOT:
                if not (GOT[a][1] in name):
                    raise AssertionError()
            elif a in LOC:
                locations[hex(a)] = location(symbols[name], a, data, elf, relative)
            elif a == RESUME:
                if not (name == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                if not (a in frames):
                    raise AssertionError()
            refs.append(dict(offset=off, type=kind, addend=-4, expected=a, symbol=name))
        good = lib['qualified']
        if not (good(va, body, target, refs) and not good(va, body, target[:-1], refs)):
            raise AssertionError()
        for off in [0, len(body)-1] + [r['offset'] for r in refs]:
            bad = bytearray(target)
            bad[off] ^= 1
            if not (not good(va, body, bad, refs)):
                raise AssertionError()
        u = lib['object_unwind'](e, s)
        unwind = lib['check_unwind'](data, elf, frame, u)
        offset = len(bodies)
        if va == 0x2fced70:
            if not (bodies == body and not good(va, body, target, records[0]['relocations'])):
                raise AssertionError()
            offset = 0
        else:
            bodies += body
        records.append(dict(start=va, end=frame['end'], fde=frame, caller=caller, calls=calls,
                            symbol=s.name, source_offset=offset, source_body_sha256=digest(body),
                            target_body_sha256=digest(target), locations=locations, unwind=unwind,
                            relocations=refs, comparison=bp.compare(body, target, refs)))
    return records, bodies


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    sec = elf.get_section_by_name('.text')
    if not (sec['sh_addr']-sec['sh_offset'] == 4096):
        raise AssertionError()
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    with (BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv').open() as f:
        rows = {int(r[0], 16): r for r in list(csv.reader(f, delimiter='\t'))[1:]}
    for va, *_ in CASES:
        if not (frames[va]['end'] == int(rows[va][1], 16) and not rows[va][-1]):
            raise AssertionError()
    relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8}
    lib['check_unwind_slots'](elf, data, relative)
    for slot, (dest, _) in GOT.items():
        if not (relative[slot] == dest):
            raise AssertionError()
    records, blob = measure(root/'first', data, elf, frames, relative)
    if not ((records, blob) == measure(root/'repeat', data, elf, frames, relative)):
        raise AssertionError()
    sources = {str(p): digest(p.read_bytes()) for p in
               (SRC/'Cargo.lock', SRC/'Cargo.toml', SRC/'l/src/lib.rs', SRC/'l/src/book.rs',
                P/'build.sh', lib['ABI'], BASE/'RE-001-node115-residual-perp-visitor/probe.rs')}
    return dict(target_sha256=SHA, sources=sources, got=GOT, records=records), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    groups = {}
    existing = bp.load_registry(Path.cwd())['windows']
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-book-set-{a:x}'
        if a == BOOK:
            dep, shard = 'rust-core', 'dep-rust-core-02'
            name = 'core::ptr::drop_in_place<Book<M>>, market unresolved'
        else:
            dep, shard = 'vendored-crates', 'dep-vendored-crates-06'
            name = 'serde_core BTreeSet SeqVisitor over copied bytes, Oid layout probe'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        groups.setdefault(shard, []).append(dict(
            id=key, component='foundation', dependency=dep, target='node115',
            start=a, end=r['end'], label=f'{name} ({a:#x})', target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 ThinLTO with reconstructed order types',
            boundary_basis='Complete #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    for shard, windows in groups.items():
        lib['upsert_windows'](windows, shard=f'research/byte-windows/{shard}.json',
                              evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    ap = argparse.ArgumentParser()
    ap.add_argument('root', type=Path)
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    doc, blob = check(args.root)
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if args.register:
        register(doc, files)
    else:
        for f, b in files.items():
            if not (f.read_bytes() == b):
                raise AssertionError()
    print(bp.summarize([r['comparison'] for r in doc['records']]))

"""Static #115 RetraceLimit dispatch and newtype controls."""
import argparse
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
ORDER = BASE/'RE-001-node115-residual-untriggered'
common = runpy.run_path(str(ORDER/'check.py'))
bp, lib, digest, SRC = (common[k] for k in ('bp', 'lib', 'digest', 'SRC'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = [(0x38b3270, 0x2f390a0, 0x2f39221, 0x2f54900),
         (0x38b3500, 0x2f3b750, 0x2f3b8d1, 0x2f629c0)]


def symbols(folder):
    out = {}
    for obj in sorted(folder.glob('fam_a_decode_bin.*.rcgu.o')):
        e = ELFFile(io.BytesIO(obj.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_size'] and any(k in s.name for k in ('RetraceLimit', 'anon.', 'Decibps', '2Px')):
                out[s.name] = (e, s)
    return out


def measure(folder, original, data, frames):
    syms, prior = symbols(folder), symbols(original)
    select, extract = common['select'], common['extract']
    records, controls = [], {}
    blob = b''

    def code(addr):
        return data[addr-4096:frames[addr]['end']-4096]

    def call(addr, site, end):
        i, = [i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code(addr), addr) if i.address == site]
        if not ((i.mnemonic, i.op_str) == ('call', hex(end))):
            raise AssertionError()
        return i.bytes.hex()

    def control(va, pair):
        source, refs = extract(pair)
        target = code(va)
        row = dict(symbol=pair[1].name, source_size=len(source), target_size=len(target),
                   source_sha256=digest(source), target_sha256=digest(target))
        if len(source) == len(target):
            row['comparison'] = bp.compare(source, target, refs)
            row['relocations'] = refs
        controls[hex(va)] = row

    for site, dest in [(0x3075cb1, 0x38b3040), (0x3075d3b, 0x38b3040), (0x3075d66, 0x38b3110)]:
        call(0x3075890, site, dest)
    for va, tag in [(0x38b3040, '11visit_bytes'), (0x38b3110, '9visit_str')]:
        control(va, select(syms, 'RetraceLimit', tag, 'rmp_serde'))
    for index, (va, caller, site, px) in enumerate(CASES):
        market = ('PerpMarket', 'SpotMarket')[index]
        tags = ('RetraceLimit', '10visit_enum', '13VariantAccess', market)
        pair = select(syms, *tags)
        body, refs = extract(pair)
        old, _ = extract(select(prior, *tags))
        target = code(va)
        if not (len(body) == len(target) == 230 and len(old) != len(body)):
            raise AssertionError()
        fields = [(0x18, 0x3075890, 'any_inner'), (0x32, 0x7c61a4, b'Px'), (0x44, px, '2Px'),
                  (0x97, 0x7c9474, b'Decibps'), (0xa9, 0x2f4f140, '7Decibps')]
        for ref, (off, dest, tag) in zip(refs, fields, strict=True):
            if not ((ref['offset'], ref['addend']) == (off, -4) and body[off:off+4] == bytes(4)):
                raise AssertionError()
            name = ref['symbol']
            if isinstance(tag, bytes):
                if not (ref['type'] == 2 and target[off-3:off] == b'\x48\x8d\x15'):
                    raise AssertionError()
                e, s = syms[name]
                start = s['st_value']
                raw = e.get_section(s['st_shndx']).data()[start:start+s['st_size']]
                if not (raw == tag == data[dest:dest+len(tag)]):
                    raise AssertionError()
                ref['literal'] = tag.decode()
            else:
                if not (ref['type'] == 4 and tag in name):
                    raise AssertionError()
                call(va, va+off-1, dest)
                control(dest, syms[name])
            ref['expected'] = dest
        good = lib['qualified']
        if not (good(va, body, target, refs)):
            raise AssertionError()
        if not (not good(va, body, target[:-1], refs)):
            raise AssertionError()
        if not (not good(va, body, code(CASES[1-index][0]), refs)):
            raise AssertionError()
        for off in range(len(body)):
            bad = bytearray(target)
            bad[off] ^= 1
            if not (not good(va, body, bad, refs)):
                raise AssertionError()
        control(caller, select(syms, 'RetraceLimit', market, 'deserialize_enum', 'rmp_serde'))
        records.append(dict(start=va, end=frames[va]['end'], symbol=pair[1].name,
                            caller=caller, site=site, call_hex=call(caller, site, va),
                            fde=frames[va], cfi=common['cfi'](pair, data, frames[va]),
                            old_length=len(old), old_sha256=digest(old), source_offset=0,
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=refs, comparison=bp.compare(body, target, refs)))
        if not (not blob or blob == body):
            raise AssertionError()
        blob = body
    return dict(target_sha256=SHA, records=records, controls=controls), blob


def check(root, original):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    for va, size in ((0x7c61a4, 2), (0x7c9474, 7)):
        if not (list(elf.address_offsets(va, size)) == [va]):
            raise AssertionError()
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    path = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    rows = {r[0]: r for r in (line.split('\t') for line in path.read_text().splitlines())}
    for va, *_ in CASES:
        row = rows[hex(va)]
        if not (not row[-1] and int(row[1], 16) == frames[va]['end']):
            raise AssertionError()
    doc, blob = measure(root/'first', original/'first', data, frames)
    if not ((doc, blob) == measure(root/'repeat', original/'repeat', data, frames)):
        raise AssertionError()
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', ORDER/'build.sh', ORDER/'check.py', SRC/'Cargo.lock',
                       SRC/'Cargo.toml', SRC/'l/src/lib.rs', SRC/'l/src/book.rs', lib['ABI'],
                       BASE/'RE-001-node115-residual-perp-visitor/probe.rs')}
    return doc, blob
def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-retrace-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='orderbook', target='node115', start=a, end=r['end'],
            label=f'RetraceLimit<M> MessagePack visit_enum, Pct(Decibps) or Px ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=0,
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, derived order enum visitor',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    lib['upsert_windows'](windows, shard='research/byte-windows/fp-orderbook.json',
                          evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    ap = argparse.ArgumentParser()
    ap.add_argument('root', type=Path)
    ap.add_argument('original', type=Path)
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    doc, blob = check(args.root, args.original)
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if args.register:
        register(doc, files)
    else:
        for f, b in files.items():
            if not (f.read_bytes() == b):
                raise AssertionError()
    print(bp.summarize([r['comparison'] for r in doc['records']]))

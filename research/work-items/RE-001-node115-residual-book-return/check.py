"""#115 Book user conversion from four wire fields, static ELF checks."""
import argparse
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
STAR = P.parent/'RE-001-node115-residual-star-collect'
shared = runpy.run_path(str(STAR/'check.py'))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
CASES = [
    ('spot', 0x3877250, 0x372a070, 0x372a250, 0x3bcc180, 0x38ef2b0),
    ('perp', 0x3877390, 0x3734590, 0x3734770, 0x3bcc2e0, 0x38ef150),
]
OTHER = {
    0x3877250: (0x31a8300, 0x38d03a0, 0x3f48840, 0x3f5da90),
    0x3877390: (0x3157750, 0x38d0540, 0x3f48940, 0x3f75850),
}


def symbols(folder, model):
    for f in sorted(folder.glob(f'{model}.{model}.*.rcgu.o')):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                yield e, s


def measure(folder, data, elf, frames):
    records = []
    blob = b''
    controls = {}

    def code(va):
        return data[va-4096:frames[va]['end']-4096]

    def decode(va):
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        return {i.address: i for i in md.disasm(code(va), va)}

    for model, va, caller, site, collector, cleanup in CASES:
        source = list(symbols(folder, model))
        (e, s), = [(e, s) for e, s in source if s.name.endswith('7convert')]
        body, refs = shared['extract'](e, s)
        target = code(va)
        if not (len(body) == len(target) == 317):
            raise AssertionError()
        call = decode(caller)
        if not ((call[site].mnemonic, call[site].op_str) == ('call', hex(va))):
            raise AssertionError()
        reader, wrapper, short, long = OTHER[va]
        paths = []
        for start, offset in [(caller, 0x1e0), (wrapper, 0x44), (short, 0xce), (long, 0x31b)]:
            ins = decode(start)
            i = ins[start+offset]
            if not ((i.mnemonic, i.op_str) == ('call', hex(va))):
                raise AssertionError()
            paths.append(dict(caller=start, site=i.address, instruction=i.bytes.hex()))
            if start in (caller, wrapper):
                where = caller+0x194 if start == caller else wrapper+0x12
                if not ((ins[where].mnemonic, ins[where].op_str) == ('call', hex(reader))):
                    raise AssertionError()
                paths[-1].update(reader=reader, reader_site=where, reader_call=ins[where].bytes.hex())
        key = call[caller+0x144]
        if not (key.mnemonic == 'lea' and key.address+key.size+key.disp == 0x45a0ec):
            raise AssertionError()
        if not ((call[caller+0x14b].mnemonic, call[caller+0x14b].op_str) == ('call', '0x2f660a0')):
            raise AssertionError()
        if not (any(i.mnemonic == 'sub' and i.op_str == 'rsp, 0x78'
                   for i in decode(wrapper).values())):
            raise AssertionError()
        edges = [(cleanup, 'drop_in_place'), (collector, 'FromIterator'),
                 (0x64df4a0, '_rjem_je_sdallocx'), (0x392f8e0, 'SetValZST'),
                 (0x63f0a50, '_Unwind_Resume'), (0x64df4c0, 'panic_in_cleanup')]
        calls = [i for i in decode(va).values() if i.mnemonic == 'call']
        for i, ref, (dest, name) in zip(calls, refs, edges, strict=True):
            kind = 9 if dest in (0x64df4a0, 0x64df4c0) else 4
            if not (name in ref['symbol'] and (ref['type'], ref['addend']) == (kind, -4)):
                raise AssertionError()
            if not (i.address + i.size == va + ref['offset'] + 4):
                raise AssertionError()
            if not (i.bytes[:-4] == (b'\xff\x15' if kind == 9 else b'\xe8')):
                raise AssertionError()
            ref['expected'] = dest
            if dest in (collector, cleanup, 0x392f8e0):
                symbol = ref['symbol'].removeprefix('.text.')
                candidates = [pair for pair in source if pair[1].name == symbol]
                src, rows = shared['extract'](*candidates[0])
                if not (all(shared['extract'](*pair) == (src, rows) for pair in candidates)):
                    raise AssertionError()
                dst = code(dest)
                control = dict(symbol=symbol, source_length=len(src), target_length=len(dst),
                               source_sha256=digest(src), target_sha256=digest(dst))
                if len(src) == len(dst):
                    control.update(comparison=bp.compare(src, dst, rows), relocations=rows)
                controls[model+'-'+hex(dest)] = control
        good = lib['qualified']
        if not (good(va, body, target, refs)):
            raise AssertionError()
        if not (not good(va, body, target[:-1], refs)):
            raise AssertionError()
        twin = CASES[1-len(records)][1]
        if not (not good(twin, body, code(twin), refs)):
            raise AssertionError()
        for pos in range(len(body)):
            bad = bytearray(target)
            bad[pos] ^= 1
            if not (not good(va, body, bad, refs)):
                raise AssertionError()
        u = lib['object_unwind'](e, s)
        unwind = lib['check_unwind'](data, elf, frames[va], u)
        records.append(dict(start=va, end=va+317, symbol=s.name, caller=caller, site=site,
                            call_hex=call[site].bytes.hex(), callers=paths, user_lea=key.bytes.hex(),
                            fde=frames[va], unwind=unwind, source_offset=len(blob),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=refs, comparison=bp.compare(body, target, refs)))
        if not (not blob or blob == body):
            raise AssertionError()
        blob += body
    return dict(target_sha256=SHA, records=records, controls=controls), blob


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    if not (list(elf.address_offsets(0x45a0ec, 4)) == [0x45a0ec]):
        raise AssertionError()
    if not (data[0x45a0ec:0x45a0f0] == b'User'):
        raise AssertionError()
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8}
    if not (relative[0x64df4a0] == 0x635de30):
        raise AssertionError()
    lib['check_unwind_slots'](elf, data, relative)
    path = P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    rows = {r[0]: r for r in (line.split('\t') for line in path.read_text().splitlines())}
    for _, va, *_ in CASES:
        row = rows[hex(va)]
        if not (not row[-1] and int(row[1], 16) == frames[va]['end']):
            raise AssertionError()
    doc, blob = measure(root/'first', data, elf, frames)
    if not ((doc, blob) == measure(root/'repeat', data, elf, frames)):
        raise AssertionError()
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'book.rs', STAR/'rows.rs', STAR/'check.py', lib['ABI'],
                       P.parent/'RE-001-node115-residual-collection-drops/check.py')}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-book-return-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='orderbook', target='node115', start=a, end=r['end'],
            label=f'Book user state from optional order map or legacy trigger map, layout probe ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, book user conversion',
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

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
VA = 0x38c6590
BASE = P.parent/'RE-001-engine-cleanup-38f92a0'
BINDINGS = {
    0x64e80e8: VA, 0x64df480: 0x6355830, 0x64df498: 0x141e264,
    0x64df4a0: 0x635de30, 0x64e11e0: 0x1560e30, 0x64df4c0: 0x1680cab,
}
LITERALS = {0x459fd8: b'true', 0x7a145d: b'false', 0x7a14dc: b'abci_engine'}
COPY = (0x64df508, 'memcpy')
DROP = (0x38f92a0, 'drop_in_place')
FREE = (0x64df4a0, '_rjem_sdallocx')
EDGES = [
    COPY, COPY, DROP, (0x64df480, '_rjem_malloc'), (0x459fd8, '.Lanon'),
    (0x7a145d, '.Lanon'), COPY, (0x7a14dc, '.Lanon'), (0x64e11e0, 'register'),
    FREE, COPY, (0x64df498, 'handle_error'), FREE, DROP, (0x63f0a50, '_Unwind_Resume'),
    (0x64df4c0, 'panic_in_cleanup'),
]


def measure(folder, data, elf, frames):
    source = []
    for f in sorted(folder.glob('user.engine*.rcgu.o')):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        source.extend((e, s) for s in e.get_section_by_name('.symtab').iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])
    (obj, sym), = [pair for pair in source if pair[1].name.endswith('6engine4fill')]
    body, refs = shared['extract'](obj, sym)
    target = data[VA-4096:frames[VA]['end']-4096]
    if not (len(body) == len(target) == 348):
        raise AssertionError()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address+i.size: i for i in md.disasm(target, VA)}
    if not (max(ops) == VA+348):
        raise AssertionError()
    rel = obj.get_section_by_name('.rela'+obj.get_section(sym['st_shndx']).name)
    for r, ref, (dest, name) in zip(rel.iter_relocations(), refs, EDGES, strict=True):
        kind = 2 if dest in LITERALS else 4 if dest in (DROP[0], 0x63f0a50) else 9
        if not ((ref['type'], ref['addend']) == (kind, -4) and name in ref['symbol']):
            raise AssertionError()
        op = ops[VA+ref['offset']+4]
        if kind == 2:
            if not (op.mnemonic == 'lea' and op.disp_size == 4):
                raise AssertionError()
            s = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            lit = obj.get_section(s['st_shndx']).data()
            if not (lit[s['st_value']:s['st_value']+len(LITERALS[dest])] == LITERALS[dest]):
                raise AssertionError()
            if not (data[dest:dest+len(LITERALS[dest])] == LITERALS[dest]):
                raise AssertionError()
            ref['literal'] = LITERALS[dest].decode()
        else:
            if not (op.bytes[:-4] == (b'\xe8' if kind == 4 else b'\xff\x15')):
                raise AssertionError()
        ref['expected'] = dest
    good = lib['qualified']
    if not (good(VA, body, target, refs)):
        raise AssertionError()
    if not (not good(VA, body, target[:-1], refs)):
        raise AssertionError()
    if not (not good(VA+1, body, target, refs)):
        raise AssertionError()
    for k in range(len(body)):
        corrupt = bytearray(target)
        corrupt[k] ^= 1
        if not (not good(VA, body, corrupt, refs)):
            raise AssertionError()
    u = lib['check_unwind'](data, elf, frames[VA], lib['object_unwind'](obj, sym))
    if not (refs[2]['symbol'] == refs[13]['symbol']):
        raise AssertionError()
    drop, = [pair for pair in source if pair[1].name == refs[2]['symbol'].removeprefix('.text.')]
    cleanup, rows = shared['extract'](*drop)
    other = data[DROP[0]-4096:frames[DROP[0]]['end']-4096]
    control = dict(start=DROP[0], symbol=drop[1].name, source_sha256=digest(cleanup),
                   target_sha256=digest(other), relocations=rows, comparison=bp.compare(cleanup, other, rows))
    if not (control['comparison']['relocation_qualified']):
        raise AssertionError()
    rec = dict(start=VA, end=VA+348, symbol=sym.name, fde=frames[VA], unwind=u,
               source_offset=0, source_body_sha256=digest(body), target_body_sha256=digest(target),
               relocations=refs, comparison=bp.compare(body, target, refs))
    return dict(target_sha256=SHA, records=[rec], cleanup_control=control), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    dyn = elf.get_section_by_name('.rela.dyn')
    relative = {r['r_offset']: r['r_addend'] for r in dyn.iter_relocations() if r['r_info_type'] == 8}
    if not (all(relative[a] == b for a, b in BINDINGS.items())):
        raise AssertionError()
    lib['check_unwind_slots'](elf, data, relative)
    copy, = [r for r in dyn.iter_relocations() if r['r_offset'] == COPY[0]]
    if not (copy['r_info_type'] == 6 and copy['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section(dyn['sh_link']).get_symbol(copy['r_info_sym']).name == 'memcpy'):
        raise AssertionError()
    for a, lit in LITERALS.items():
        if not (list(elf.address_offsets(a, len(lit))) == [a]):
            raise AssertionError()
    calls = []
    for a, site in [(0x2d275d0, 0x2d2760c), (0x5a08f80, 0x5a08fbc), (0x5a6bfb0, 0x5a6c104)]:
        if not (a <= site < frames[a]['end'] - 5):
            raise AssertionError()
        raw = data[site-4096:site-4096+6]
        if not (raw[:2] == b'\xff\x15' and site+6+int.from_bytes(raw[2:], 'little', signed=True) == 0x64e80e8):
            raise AssertionError()
        calls.append(dict(start=a, site=site, instruction=raw.hex()))
    path = P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    row, = [line.split('\t') for line in path.read_text().splitlines() if line.startswith(hex(VA)+'\t')]
    if not (not row[-1] and int(row[1], 16) == frames[VA]['end']):
        raise AssertionError()
    doc, blob = measure(root/'first', data, elf, frames)
    if not ((doc, blob) == measure(root/'repeat', data, elf, frames)):
        raise AssertionError()
    doc.update(callers=calls, slots={hex(k): v for k, v in BINDINGS.items()})
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'engine.rs', BASE/'engine.rs', BASE/'driver.rs', STAR/'check.py',
                       P.parent/'RE-001-node115-residual-collection-drops/check.py',
                       P.parent/'RE-001-node115-l1map-sampler/jem.rs', Path('src/node115-base/src/l1_map.rs'),
                       P.parent/'RE-002-node115-sysroot-residual-census/harnesses/rsc4_mapdrop_e/lib/src/lib.rs')}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-engine-fill-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI engine tag and boolean registration, layout probe ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, engine tag and registration',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    lib['upsert_windows'](windows, shard='research/byte-windows/fp-abci.json',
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

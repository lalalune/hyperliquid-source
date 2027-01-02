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

BASE = P.parent
JSON = BASE/'RE-001-node115-residual-twap-json/check.py'
js = runpy.run_path(str(JSON))
VA = 0x38c3e70
EMPTY = bytes.fromhex('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
LITERALS = {0x452020: EMPTY[16:], 0x4537f0: EMPTY[:16], 0x7a03fb: b'b', 0x7a0454: b'n', 0x7a145c: b'c'}
KEY = ('write_str', 0x41c6110)
EDGES = [('.LCPI', 0x452020), ('.LCPI', 0x4537f0),
         ('write_map_len', 0x3d4f6d0), ('write_array_len', 0x3d50270),
         ('.Lanon', 0x7a03fb), KEY, ('ruint', 0x43c43a0),
         ('.Lanon', 0x7a0454), KEY, ('write_uint', 0x3d517e0),
         ('.Lanon', 0x7a145c), KEY, ('alloy_primitives', 0x3d3fa20)]


def measure(folder, data, frames):
    source = []
    for f in sorted((folder/'target/release/deps').glob('evm_ser_bin-*.rcgu.o')):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        source.extend((e, s) for s in e.get_section_by_name('.symtab').iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])
    pair, = [pair for pair in source if 'CompactAccount' in pair[1].name and '9serialize' in pair[1].name]
    obj, sym = pair
    body, refs = shared['extract'](*pair)
    target = data[VA-4096:frames[VA]['end']-4096]
    if not (len(body) == len(target) == 631):
        raise AssertionError()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address+i.size: i for i in md.disasm(target, VA)}
    if not (max(ops) == VA+631):
        raise AssertionError()
    rel = obj.get_section_by_name('.rela'+obj.get_section(sym['st_shndx']).name)
    controls = {}
    for r, ref, (name, dest) in zip(rel.iter_relocations(), refs, EDGES, strict=True):
        kind = 2 if dest in LITERALS else 4
        if not ((ref['type'], ref['addend']) == (kind, -4) and name in ref['symbol']):
            raise AssertionError()
        op = ops[VA+ref['offset']+4]
        if kind == 2:
            if not (op.mnemonic in ('lea', 'pcmpeqb') and op.size - op.disp_offset == 4):
                raise AssertionError()
            if not ('rip' in op.op_str and op.address + op.size + op.disp == dest):
                raise AssertionError()
            s = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            lit = obj.get_section(s['st_shndx']).data()
            n = len(LITERALS[dest])
            if not (lit[s['st_value']:s['st_value']+n] == data[dest:dest+n] == LITERALS[dest]):
                raise AssertionError()
            ref['literal_hex'] = LITERALS[dest].hex()
        else:
            if not (op.bytes[:1] == b'\xe8'):
                raise AssertionError()
            if hex(dest) not in controls:
                helper, = [x for x in source if x[1].name == ref['symbol']]
                src, rows = shared['extract'](*helper)
                dst = data[dest-4096:frames[dest]['end']-4096]
                control = dict(start=dest, symbol=ref['symbol'], source_length=len(src),
                               target_length=len(dst), source_sha256=digest(src), target_sha256=digest(dst))
                if len(src) == len(dst):
                    control.update(relocations=rows, comparison=bp.compare(src, dst, rows))
                controls[hex(dest)] = control
            if not (controls[hex(dest)]['symbol'] == ref['symbol']):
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
    rec = dict(start=VA, end=VA+631, symbol=sym.name, fde=frames[VA],
               unwind=js['cfi'](pair, data, frames[VA]), source_offset=0,
               source_body_sha256=digest(body), target_body_sha256=digest(target),
               relocations=refs, comparison=bp.compare(body, target, refs))
    return dict(target_sha256=SHA, records=[rec], controls=controls), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    for addr, lit in LITERALS.items():
        if not (list(elf.address_offsets(addr, len(lit))) == [addr]):
            raise AssertionError()
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    path = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    row, = [line.split('\t') for line in path.read_text().splitlines() if line.startswith(hex(VA)+'\t')]
    if not (not row[-1] and int(row[1], 16) == frames[VA]['end']):
        raise AssertionError()
    caller = 0x3d49a60
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address: i for i in md.disasm(data[caller-4096:frames[caller]['end']-4096], caller)}
    calls = []
    for site, mode in [(0x3d49e4c, 0x400), (0x3d49f71, 0x1000400)]:
        if not ((ops[site].mnemonic, ops[site].op_str) == ('call', hex(VA))):
            raise AssertionError()
        if not (ops[site-3].op_str == 'rsi, r12'):
            raise AssertionError()
        if not (ops[site-11].op_str == 'rdx, [rsp + 0xa8]'):
            raise AssertionError()
        if not (ops[site-35].op_str == f'dword ptr [rsp + 0xb0], {mode:#x}'):
            raise AssertionError()
        calls.append(dict(site=site, flags=mode, raw=data[site-35-4096:site+5-4096].hex()))
    doc, blob = measure(root/'first', data, frames)
    if not ((doc, blob) == measure(root/'repeat', data, frames)):
        raise AssertionError()
    doc.update(caller=caller, calls=calls)
    h = BASE/'RE-011-node115-evm-block-writers/harness'
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'account.rs', JSON, STAR/'check.py',
                       P.parent/'RE-001-node115-residual-collection-drops/check.py',
                       h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs')))}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-evm-account-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='evm', target='node115', start=a, end=r['end'],
            label=f'Compact EVM account b n c, skip defaults ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, MessagePack account writer',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-evm.json')
    multiline = shard.read_bytes().startswith(b'{\n  "')
    lib['upsert_windows'](windows, shard=str(shard),
                          evidence={str(f): digest(b) for f, b in files.items()})
    # Preserve the existing EVM shard's indentation after the compact registry writer.
    if multiline:
        shard.write_text(json.dumps(json.loads(shard.read_bytes()), indent=2)+'\n')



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

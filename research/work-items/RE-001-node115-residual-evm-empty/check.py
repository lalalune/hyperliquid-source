import argparse
import io
import struct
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
VA = 0x38c3aa0
SLOTS = {a: js['SLOTS'][a] for a in (0x64df508, 0x64df520)}
SLOTS.update({0x64df498: (8, 0x141e264, ''), 0x64e13d8: (8, 0x946dcc, ''),
              0x64e13e0: (8, 0x946ecc, '')})
HELPERS = {'handle_error': 0x64df498, 'finish_grow': 0x43bd550,
           'ESCAPE': 0x64e13d8, 'HEX_DIGITS': 0x64e13e0, 'memcpy': 0x64df508,
           'do_reserve_and_handle': 0x43bd910}
LOCATIONS = {0x646ed90: (2022, 9)}
COPY = (9, 'memcpy', 0x64df508)
RESERVE = js['RESERVE']
ESCAPE = (4, 'format_escaped_str_contents', 0x46708b0)
EDGES = ([COPY, RESERVE, (2, '.Lanon', 0x7a0323), ESCAPE, COPY] + [RESERVE]*10 +
         [(2, '.Lanon', 0x646ed90), (9, 'panic_const_add_overflow', 0x64df520)])


def measure(folder, data, frames):
    tables = {}
    for f in (folder/'target/release/deps').glob('named-*.serde_json*.rcgu.o'):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            for tag, size in [('ESCAPE', 256), ('HEX_DIGITS', 16)]:
                if tag in s.name and s['st_size'] == size:
                    addr = SLOTS[HELPERS[tag]][1]
                    pos = s['st_value']
                    contents = e.get_section(s['st_shndx']).data()[pos:pos+size]
                    if not (contents == data[addr:addr+size]):
                        raise AssertionError()
                    tables[tag] = dict(start=addr, size=size, sha256=digest(contents))
    if not (len(tables) == 2):
        raise AssertionError()
    source = []
    for f in sorted((folder/'target/release/deps').glob('named-*.named.*.rcgu.o')):
        e = ELFFile(io.BytesIO(f.read_bytes()))
        source.extend((e, s) for s in e.get_section_by_name('.symtab').iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])
    pair, = [pair for pair in source if 'EvmDbSerde' in pair[1].name and '9serialize' in pair[1].name]
    obj, sym = pair
    body, refs = shared['extract'](*pair)
    target = data[VA-4096:frames[VA]['end']-4096]
    if not (len(body) == len(target) == 974):
        raise AssertionError()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address+i.size: i for i in md.disasm(target, VA)}
    if not (max(ops) == VA+974):
        raise AssertionError()
    rel = obj.get_section_by_name('.rela'+obj.get_section(sym['st_shndx']).name)
    controls = []
    for r, ref, (kind, name, dest) in zip(rel.iter_relocations(), refs, EDGES, strict=True):
        if not ((ref['type'], ref['addend']) == (kind, -4) and name in ref['symbol']):
            raise AssertionError()
        op = ops[VA+ref['offset']+4]
        if kind == 2:
            if not (op.mnemonic == 'lea' and op.disp_size == 4):
                raise AssertionError()
            s = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            if dest in LOCATIONS:
                sec = obj.get_section(s['st_shndx'])
                if not (s['st_value'] == 0):
                    raise AssertionError()
                ptr, size, line, col = struct.unpack('<QQII', sec.data())
                if not (ptr == 0 and (line, col) == LOCATIONS[dest]):
                    raise AssertionError()
                loc = obj.get_section_by_name('.rela'+sec.name)
                row, = loc.iter_relocations()
                if not ((row['r_offset'], row['r_info_type'], row['r_addend']) == (0, 1, 0)):
                    raise AssertionError()
                path = obj.get_section(loc['sh_link']).get_symbol(row['r_info_sym'])
                start = path['st_value']
                name = obj.get_section(path['st_shndx']).data()[start:start+size]
                if not (name.endswith(b'serde_json-1.0.154/src/ser.rs')):
                    raise AssertionError()
            else:
                lit = obj.get_section(s['st_shndx']).data()
                if not (lit[s['st_value']:s['st_value']+7] == data[dest:dest+7] == b'NoEvmDb'):
                    raise AssertionError()
        elif kind == 4:
            if not (op.bytes[:1] == b'\xe8'):
                raise AssertionError()
            if dest not in [c['start'] for c in controls]:
                helper, = [x for x in source if x[1].name == ref['symbol']]
                src, rows = shared['extract'](*helper)
                dst = data[dest-4096:frames[dest]['end']-4096]
                control = dict(start=dest, symbol=ref['symbol'], source_length=len(src),
                               target_length=len(dst), source_sha256=digest(src), target_sha256=digest(dst))
                for row in rows:
                    slot, = [addr for key, addr in HELPERS.items() if key in row['symbol']]
                    if not ((row['type'], row['addend']) == (9 if slot in SLOTS else 4, -4)):
                        raise AssertionError()
                    row['expected'] = slot
                if not (lib['qualified'](dest, src, dst, rows)):
                    raise AssertionError()
                control.update(relocations=rows, comparison=bp.compare(src, dst, rows))
                controls.append(control)
        elif dest == COPY[2]:
            if not (op.mnemonic == 'mov' and op.disp_size == 4):
                raise AssertionError()
        else:
            if not (op.bytes[:2] == b'\xff\x15'):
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
    rec = dict(start=VA, end=VA+974, symbol=sym.name, fde=frames[VA],
               unwind=js['cfi'](pair, data, frames[VA]), source_offset=0,
               source_body_sha256=digest(body), target_body_sha256=digest(target),
               relocations=refs, comparison=bp.compare(body, target, refs))
    return dict(target_sha256=SHA, records=[rec], controls=controls, tables=tables), body


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    rela = elf.get_section_by_name('.rela.dyn')
    slots = {}
    for r in rela.iter_relocations():
        addr = r['r_offset']
        if addr in SLOTS or addr in LOCATIONS:
            if not (addr not in slots):
                raise AssertionError()
            slots[addr] = (r['r_info_type'], r['r_addend'],
                           elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym']).name)
    if not (slots == {**SLOTS, **{a: (8, 0x449ad3, '') for a in LOCATIONS}}):
        raise AssertionError()
    for addr, coord in LOCATIONS.items():
        pos, = elf.address_offsets(addr, 24)
        _, n, line, col = struct.unpack_from('<QQII', data, pos)
        if not ((n, line, col) == (59, *coord)):
            raise AssertionError()
        if not (data[0x449ad3:0x449ad3+n].endswith(b'/serde_json/src/ser.rs')):
            raise AssertionError()
    path = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    row, = [line.split('\t') for line in path.read_text().splitlines() if line.startswith(hex(VA)+'\t')]
    if not (not row[-1] and int(row[1], 16) == frames[VA]['end']):
        raise AssertionError()
    caller = 0x4344cf0
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address: i for i in md.disasm(data[caller-4096:frames[caller]['end']-4096], caller)}
    for addr, dest, key in [(0x4344d45, 0x7caadd, b'evm_db'), (0x4344daf, 0x7caae3, b'block_hashes')]:
        op = ops[addr]
        if not (op.mnemonic == 'lea' and addr+op.size+op.disp == dest):
            raise AssertionError()
        if not (data[dest:dest+len(key)] == key):
            raise AssertionError()
    for addr, dest in [(0x4344d56, 0x4713ba0), (0x4344d9c, VA), (0x4344dc3, 0x4659060)]:
        if not ((ops[addr].mnemonic, ops[addr].op_str) == ('call', hex(dest))):
            raise AssertionError()
    if not (ops[0x4344d94].op_str == 'rdi, [rsp + 7]'):
        raise AssertionError()
    doc, blob = measure(root/'first', data, frames)
    if not ((doc, blob) == measure(root/'repeat', data, frames)):
        raise AssertionError()
    doc.update(slots={hex(a): v for a, v in slots.items()}, caller=caller, site=0x4344d9c,
               caller_hex=data[0x4344d45-4096:0x4344dc8-4096].hex())
    h = js['TWAP']/'harness'
    doc['sources'] = {str(f): digest(f.read_bytes()) for f in
                      (P/'build.sh', P/'empty.rs', JSON, STAR/'check.py',
                       P.parent/'RE-001-node115-residual-collection-drops/check.py',
                       h/'Cargo.toml', h/'Cargo.lock', *sorted((h/'src').glob('*.rs')))}
    return doc, blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-evm-empty-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='evm', target='node115', start=a, end=r['end'],
            label=f'NoEvmDb empty struct variant, pretty JSON ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, pretty JSON empty EVM marker',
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

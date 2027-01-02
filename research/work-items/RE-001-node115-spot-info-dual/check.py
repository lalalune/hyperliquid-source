"""Compare SpotInfo in two encodings without execution."""
import argparse
import io
import json
from pathlib import Path
import runpy
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
ROWS = BASE/'RE-001-node115-residual-user-evm-rows/check.py'
util = runpy.run_path(str(ROWS))
shared, cfi, stable = (util[k] for k in ("shared", "cfi", "stable"))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
pretty = runpy.run_path(str(util['JSON']))
SPOT = 0x5a27a60
PACK = 0x5a27d20
GROW = (4, 'do_reserve_and_handle', 0x5963a10)
KEY = (4, 'serialize_key', 0x510d230)
EDGES = [(2, 'tokens', 0x93a900), (4, '5field', 0x509ffa0),
         (2, 'deploy_time', 0x93a2ed), KEY, (4, 'collect_str', 0x4fcd720),
         (9, 'memcpy', 0x64df508), GROW, (9, 'Error6syntax', 0x64e0b08), GROW,
         (2, 'internal error: entered unreachable code', 0x91c251),
         (2, 'location', 0x64a1eb8), (9, 'panicking5panic', 0x64df730)] + [GROW]*3 + [
         (2, 'location', 0x64bab28), (9, 'panic_const_add_overflow', 0x64df520),
         (2, 'location', 0x64bab10), (9, 'panic_const_sub_overflow', 0x64df848)]
LOCATIONS = {0x64a1eb8: (664, 42), 0x64bab28: (2022, 9), 0x64bab10: (2032, 9)}


def objects(folder):
    for path in sorted(folder.glob('replies.replies*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                yield obj, sym


def compare_one(root, va):
    if va == SPOT:
        edges, locations = EDGES, LOCATIONS
        folder, length = root/'json', 693
        parent, load, site, seq, nested = 0x5a28080, 0x5a280d1, 0x5a280e3, 0x50864d0, 0x508666f
    else:
        if not (va == PACK):
            raise AssertionError()
        edges = [(2, 'SideMap', 0x91b3d1), (4, 'serialize_newtype_struct', 0x52f98b0),
                 (2, 'Time', 0x459f78), (4, 'serialize_newtype_struct', 0x52f9680)] + [GROW]*5
        locations = {}
        folder, length = root/'msgpack', 516
        parent, load, site, seq, nested = 0x5a28380, 0x5a28401, 0x5a2842a, 0x52dba50, 0x52dbc7b
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    if not (text['sh_addr']-text['sh_offset'] == 4096):
        raise AssertionError()
    frames = {r['start']: r for r in lib['eh_frame_records'](data)[1]}
    ledger = BASE/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    def code(a):
        return data[a-4096:frames[a]['end']-4096]

    def decode(a):
        ops = list(md.disasm(code(a), a))
        if not (sum(i.size for i in ops) == len(code(a))):
            raise AssertionError()
        return {i.address: i for i in ops}

    def edge(op, name, dest):
        if not (op.mnemonic == name and op.size == 5 and op.op_str == hex(dest)):
            raise AssertionError()
        return dict(site=op.address, destination=dest, raw=op.bytes.hex())

    def key(op, addr, name):
        if not (op.mnemonic == 'lea' and op.address+op.size+op.disp == addr):
            raise AssertionError()
        if not (list(elf.address_offsets(addr, len(name))) == [addr]):
            raise AssertionError()
        if not (data[addr:addr+len(name)] == name.encode()):
            raise AssertionError()
        return dict(site=op.address, address=addr, name=name, raw=op.bytes.hex())

    source = list(objects(folder))
    pair, = [x for x in source if 'replies..SpotInfo' in x[1].name and x[1]['st_size'] == length]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
    if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+len(body)):
        raise AssertionError()
    target = code(va)
    outer = decode(parent)
    callers = [key(outer[load], 0x93a21a, 'spot_infos'), edge(outer[site], 'call', seq),
               edge(decode(seq)[nested], 'call', va)]
    ins = decode(va)
    if va == PACK:
        if not (bytes(ins[va+108].bytes[-2:]) == b'ns'):
            raise AssertionError()
        if not (bytes(ins[va+115].bytes[-4:]) == b'toke'):
            raise AssertionError()
        if not (bytes(ins[va+230].bytes[-8:]) == b'deploy_t'):
            raise AssertionError()
        if not (bytes(ins[va+244].bytes[-4:]) == b'time'):
            raise AssertionError()
        if not (ins[va+175].op_str == 'r14, 0x10'):
            raise AssertionError()
        callers.extend([edge(decode(0x52f98b0)[i], 'call', 0x5320d20)
                        for i in (0x52f994d, 0x52f9967)])
    else:
        if not (ins[0x5a27b03].op_str == 'rbx, 0x10'):
            raise AssertionError()
        callers.extend([edge(decode(0x509ffa0)[i], 'call', 0x4dfe400)
                        for i in (0x50a00c0, 0x50a01b3)])
    slots = {addr: pretty['SLOTS'][addr] for k, _, addr in edges if k == 9}
    slots.update({addr: (8, 0x449ad3, '') for addr in locations})
    dyn = elf.get_section_by_name('.rela.dyn')
    seen = {}
    for r in dyn.iter_relocations():
        addr = r['r_offset']
        if addr in slots:
            if not (addr not in seen):
                raise AssertionError()
            seen[addr] = (r['r_info_type'], r['r_addend'],
                          elf.get_section(dyn['sh_link']).get_symbol(r['r_info_sym']).name)
    if not (seen == slots):
        raise AssertionError()
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob('replies.*.rcgu.o')]
    helpers = {}
    for ref, (kind, name, dest) in zip(refs, edges, strict=True):
        if not ((ref['type'], ref['addend']) == (kind, -4)):
            raise AssertionError()
        ref['expected'] = dest
        sym = ref['symbol']
        op, = [i for i in ins.values() if i.address+i.size == va+ref['offset']+4]
        if kind == 2:
            if not (op.mnemonic == 'lea'):
                raise AssertionError()
            if va == PACK:
                key(op, dest, name)
                if not (util["literal"](pair[0], sym) == name.encode()):
                    raise AssertionError()
                continue
            obj, = [e for e in objs if any(s['st_size'] for s in
                    e.get_section_by_name('.symtab').get_symbol_by_name(sym) or [])]
            if dest in locations:
                coord = locations[dest]
                pretty['location'](obj, sym, coord)
                pos, = elf.address_offsets(dest, 24)
                if not (struct.unpack_from('<QQII', data, pos) == (0, 59, *coord)):
                    raise AssertionError()
                if not (data[0x449ad3:0x449ad3+59].endswith(b'/serde_json/src/ser.rs')):
                    raise AssertionError()
                ref['line_column'] = list(coord)
            else:
                key(op, dest, name)
                if not (util['literal'](obj, sym) == name.encode()):
                    raise AssertionError()
        elif kind == 9:
            if not (name in sym and 'rip' in op.op_str and op.mnemonic in ('mov', 'call')):
                raise AssertionError()
            ref['slot'] = list(slots[dest])
        else:
            if not (kind == 4 and name in sym):
                raise AssertionError()
            edge(op, 'call', dest)
            helper, = [x for x in source if x[1].name == sym.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            info = dict(start=dest, symbol=sym, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if len(src) == len(dst):
                _, rels = shared['extract'](*helper)
                info.update(relocations=rels, comparison=bp.compare(src, dst, rels))
            if not (helpers.setdefault(hex(dest), info) == info):
                raise AssertionError()
    if va == PACK:
        if not (helpers['0x52f9680']['comparison']['relocation_qualified']):
            raise AssertionError()
        if not (helpers['0x52f98b0']['comparison']['equal_non_relocation_bytes'] == 317):
            raise AssertionError()
    else:
        if not (helpers['0x510d230']['comparison']['relocation_qualified']):
            raise AssertionError()
    if not (helpers['0x5963a10']['comparison']['relocation_qualified']):
        raise AssertionError()
    if not (good(va, body, target, refs)):
        raise AssertionError()
    if not (not good(va+1, body, target, refs)):
        raise AssertionError()
    if not (not good(va, body, target[:-1], refs)):
        raise AssertionError()
    for k in range(len(body)):
        corrupt = bytearray(target)
        corrupt[k] ^= 1
        if not (not good(va, body, corrupt, refs)):
            raise AssertionError()
    records = [dict(start=va, end=va+len(body), callers=callers,
                    helpers=helpers, symbol=pair[1].name, fde=frames[va],
                    unwind=cfi(pair, data, frames[va]), source_offset=0,
                    source_body_sha256=digest(body), target_body_sha256=digest(target),
                    relocations=refs, comparison=bp.compare(body, target, refs))]
    return records[0], body


def check(root):
    first, a = compare_one(root, SPOT)
    second, b = compare_one(root, PACK)
    if not (first['symbol'] != second['symbol'] and a != b):
        raise AssertionError()
    second['source_offset'] = len(a)
    records = [first, second]
    return dict(target_sha256=SHA, records=records), a+b


def normalize(doc):
    for row in doc['records']:
        helpers = row['helpers'].values()
        nested = [ref for h in helpers for ref in h.get('relocations', [])]
        for item in [row, *row['relocations'], *helpers, *nested]:
            item['symbol'] = re.sub(r'anon[.][0-9a-f]{32}[.]', 'anon.', item['symbol'])
            item['symbol'] = re.sub(r'[.]llvm[.][0-9]+$', '', item['symbol'])
    return stable(doc)


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-spot-info-dual-{a:x}'
        component, label = ('assets', 'SpotInfo pretty JSON') if a == SPOT else (
            'abci', 'SpotInfo MessagePack')
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component=component, target='node115', start=a, end=r['end'],
            label=f'{label} serializer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde_json 1.0.154 and rmp-serde 1.3.0 with outlined tuple methods',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    for w in windows:
        shard = Path('research/byte-windows') / ('fp-'+w['component']+'.json')
        lib['upsert_windows']([w], shard=str(shard),
                              evidence={str(f): digest(b) for f, b in files.items()})


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    ap = argparse.ArgumentParser()
    ap.add_argument('root', type=Path)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--register', action='store_true')
    mode.add_argument('--record', action='store_true')
    args = ap.parse_args()
    doc, blob = check(args.root)
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if args.record:
        for path, data in files.items():
            path.write_bytes(data)
    elif args.register:
        if not ((P/'bodies.bin').read_bytes() == blob):
            raise AssertionError()
        if not (json.loads((P/'comparison.json').read_bytes()) == doc):
            raise AssertionError()
        register(doc, files)
    else:
        if not ((P/'bodies.bin').read_bytes() == blob):
            raise AssertionError()
        if not (normalize(json.loads((P/'comparison.json').read_bytes())) == normalize(doc)):
            raise AssertionError()
    print(bp.summarize([r['comparison'] for r in doc['records']]))

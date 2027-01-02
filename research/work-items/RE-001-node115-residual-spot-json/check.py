"""Compare the ABCI spot information pretty JSON writer without execution."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
ROWS = BASE/'RE-001-node115-residual-user-evm-rows/check.py'
util = runpy.run_path(str(ROWS))
shared, functions, cfi, stable = (util[k] for k in ('shared', 'functions', 'cfi', 'stable'))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
pretty = runpy.run_path(str(util['JSON']))
VA = 0x2925b40
GROW = (4, 'do_reserve_and_handle', 0x231e050)
KEY = (4, 'serialize_key', 0x26077c0)
EDGES = [(2, 'tokens', 0x5feda3), KEY, (4, 'SideMap', 0x22f8440),
         (2, 'deploy_time', 0x5fea65), KEY, (4, 'collect_str', 0x2506190),
         (9, 'memcpy', 0x64df508), GROW,
         (2, 'internal error: entered unreachable code', 0x5f2167),
         (2, 'location', 0x6433bb0), (9, 'panicking5panic', 0x64df730)] + [GROW]*5 + [
         (2, 'location', 0x6440c20), (9, 'panic_const_add_overflow', 0x64df520),
         (2, 'location', 0x6440bf0), (9, 'panic_const_sub_overflow', 0x64df848)]
LOCATIONS = {0x6433bb0: (664, 42), 0x6440c20: (2022, 9), 0x6440bf0: (2032, 9)}


def check(root):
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

    source = list(functions(root/'stock'))
    pair, = [x for x in source if 'opt..SpotInfo' in x[1].name and x[1]['st_size'] == 764]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    va = VA
    row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
    if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+len(body)):
        raise AssertionError()
    target = code(va)
    parent = decode(0x2925f90)
    callers = [key(parent[0x2925fe1], 0x5fe992, 'spot_infos'),
               edge(parent[0x2925ff3], 'call', 0x25a3830),
               edge(decode(0x25a3830)[0x25a39cf], 'call', va)]
    ins = decode(va)
    slots = {addr: pretty['SLOTS'][addr] for k, _, addr in EDGES if k == 9}
    slots.update({addr: (8, 0x449ad3, '') for addr in LOCATIONS})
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
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in (root/'stock').glob('opt.*.rcgu.o')]
    helpers = {}
    for ref, (kind, name, dest) in zip(refs, EDGES, strict=True):
        if not ((ref['type'], ref['addend']) == (kind, -4)):
            raise AssertionError()
        ref['expected'] = dest
        sym = ref['symbol']
        op, = [i for i in ins.values() if i.address+i.size == va+ref['offset']+4]
        if kind == 2:
            if not (op.mnemonic == 'lea'):
                raise AssertionError()
            obj, = [e for e in objs if any(s['st_size'] for s in
                    e.get_section_by_name('.symtab').get_symbol_by_name(sym) or [])]
            if dest in LOCATIONS:
                coord = LOCATIONS[dest]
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
            if not (helpers.setdefault(name, info) == info):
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
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [P/'build.sh', P/'pretty.rs', ROWS, util['JSON'], util['STAR'],
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records,
                sources={str(f): digest(f.read_bytes()) for f in files}), body


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-spot-json-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI spot_infos tokens and deploy_time pretty JSON writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and serde_json 1.0.154 with token layout stand-ins',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-abci.json')
    lib['upsert_windows'](windows, shard=str(shard),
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
        if not ((P/'bodies.bin').read_bytes() == blob):
            raise AssertionError()
        if not (stable(json.loads((P/'comparison.json').read_bytes())) == stable(doc)):
            raise AssertionError()
    print(bp.summarize([r['comparison'] for r in doc['records']]))

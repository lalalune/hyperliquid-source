"""Compare the staking Proposal writer without execution."""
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
VA = 0x3c32760
STR = ('write_str', 0x41c6110)
EDGES = [('write_map_len', 0x3d4f6d0), ('write_array_len', 0x3d50270),
         ('title', 0x7ba1b3), STR, STR, ('description', 0x7b9afa), STR, STR,
         ('end', 0x7ba1b8), STR, ('Time', 0x459f78), ('send_time', 0x41a0380),
         ('votes', 0x7ba1bb), STR, ('VecDeque', 0x4561f00), ('collect_seq', 0x412d830),
         ('proposer', 0x459ad0), STR, ('User', 0x4200500),
         ('quorum', 0x3d323f0), ('category', 0x3d32490)]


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
    pair, = [x for x in source if 'opt..Proposal' in x[1].name and x[1]['st_size'] == 789]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    va = VA
    row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
    if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+len(body)):
        raise AssertionError()
    target = code(va)
    state, proposals = decode(0x3d30d90), decode(0x3d30a90)
    chain = [key(state[0x3d30db7], 0x7ba37f, 'c_staking'),
             edge(state[0x3d31094], 'call', 0x3d30a90),
             key(proposals[0x3d30aae], 0x7ba01a, 'proposals'),
             edge(proposals[0x3d30ba9], 'call', 0x417d5a0),
             edge(decode(0x417d5a0)[0x417d8a4], 'call', va)]
    ops = decode(va)
    category = decode(0x3d32490)
    table = 0x7b96e4
    load = category[0x3d324cd]
    if not (load.mnemonic == 'lea' and load.address+load.size+load.disp == table):
        raise AssertionError()
    if not (list(elf.address_offsets(table, 16)) == [table]):
        raise AssertionError()
    branches = []
    entries = [(0x7ba2b7, 'accelerated'), (0x7ba2c2, 'constitutional'),
               (0x7ba2d0, 'ecosystem'), (0x7ba2d9, 'electoral')]
    for rel, (address, label) in zip(struct.unpack_from('<4i', data, table), entries, strict=True):
        branches.append(key(category[table+rel], address, label))
    helpers = {}
    for ref, (name, dest) in zip(refs, EDGES, strict=True):
        pos = va+ref['offset']
        sym = ref['symbol']
        if not (ref['addend'] == -4):
            raise AssertionError()
        ref['expected'] = dest
        if name in ('title', 'description', 'end', 'Time', 'votes', 'proposer'):
            if not (ref['type'] == 2):
                raise AssertionError()
            key(ops[pos-3], dest, name)
            if not (util['literal'](pair[0], sym) == name.encode()):
                raise AssertionError()
            continue
        field = name in ('quorum', 'category')
        if not (ref['type'] == 4 and ('serialize_field' if field else name) in sym):
            raise AssertionError()
        edge(ops[pos-1], 'call', dest)
        helper, = [x for x in source if x[1].name == sym.removeprefix('.text.')]
        src = helper[0].get_section(helper[1]['st_shndx']).data()
        dst = code(dest)
        info = dict(start=dest, symbol=sym, source_length=len(src), target_length=len(dst),
                    source_sha256=digest(src), target_sha256=digest(dst))
        if field:
            info['key'] = key(decode(dest)[dest+(30 if name == 'quorum' else 31)],
                              0x7ba1c0 if name == 'quorum' else 0x459690, name)
        if len(src) == len(dst):
            section = helper[0].get_section(helper[1]['st_shndx'])
            rels = []
            if helper[0].get_section_by_name('.rela'+section.name):
                _, rels = shared['extract'](*helper)
            info.update(relocations=rels, comparison=bp.compare(src, dst, rels))
            if not (info['comparison']['relocation_qualified']):
                raise AssertionError()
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
    records = [dict(start=va, end=va+len(body), callers=chain,
                    helpers=helpers, category_branches=branches, symbol=pair[1].name, fde=frames[va],
                    unwind=cfi(pair, data, frames[va]), source_offset=0,
                    source_body_sha256=digest(body), target_body_sha256=digest(target),
                    relocations=refs, comparison=bp.compare(body, target, refs))]
    original = BASE/'RE-002-node115-trading-state-encoders/harness/l/src/l1_map.rs'
    inline = original.read_bytes().replace(b'    pub fn iter', b'    #[inline(always)] pub fn iter')
    if not (inline == (root/'stock/l1_map.rs').read_bytes()):
        raise AssertionError()
    if not ((root/'stock/proposal.rs').read_bytes() == (P/'proposal.rs').read_bytes()):
        raise AssertionError()
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [P/'build.sh', P/'proposal.rs', original,
             BASE/'RE-004-node115-order-record-writers/harness/u/src/lib.rs', ROWS, util['JSON'], util['STAR'],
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
        key = f'node115-residual-staking-proposal-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='staking', target='node115', start=a, end=r['end'],
            label=f'Staking Proposal MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-staking.json')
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

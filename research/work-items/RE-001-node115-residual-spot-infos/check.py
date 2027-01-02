"""Compare two ABCI spot information writers without execution."""
import argparse
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
ROWS = BASE/'RE-001-node115-residual-user-evm-rows/check.py'
util = runpy.run_path(str(ROWS))
shared, functions, cfi, stable = (util[k] for k in ('shared', 'functions', 'cfi', 'stable'))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
# SpotMeta parent, key load, key, sequence call, sequence, record call,
# SideMap literal and helper, time helper and growth helper.
CASES = {
    0x2925930: (0x2926290, 0x2926311, 0x5fe992, 0x292633a, 0x220a3f0, 0x220a61b,
                0x5ea8db, 0x226ef20, 0x226cf70, 0x231e050),
    0x3c438d0: (0x3c13960, 0x3c13c0e, 0x7b9895, 0x3c13c3b, 0x4158dc0, 0x4158feb,
                0x7db945, 0x41a1a90, 0x419a5c0, 0x43bd910),
}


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
    pair, = [x for x in source if 'opt..SpotInfo' in x[1].name and x[1]['st_size'] == 516]
    body, refs = shared['extract'](*pair)
    good = lib['qualified']
    records = []
    n = len(body)
    for va, (parent, load, label, site, seq, nested, side, tokens, time, grow) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n):
            raise AssertionError()
        target = code(va)
        outer = decode(parent)
        if not (outer[load+7].op_str == 'edx, 0xa'):
            raise AssertionError()
        callers = [key(outer[load], label, 'spot_infos'), edge(outer[site], 'call', seq),
                   edge(decode(seq)[nested], 'call', va)]
        ops = decode(va)
        if not (bytes(ops[va+108].bytes[-2:]) == b'ns'):
            raise AssertionError()
        if not (bytes(ops[va+115].bytes[-4:]) == b'toke'):
            raise AssertionError()
        if not (bytes(ops[va+230].bytes[-8:]) == b'deploy_t'):
            raise AssertionError()
        if not (bytes(ops[va+244].bytes[-4:]) == b'time'):
            raise AssertionError()
        if not (ops[va+175].op_str == 'r14, 0x10'):
            raise AssertionError()
        names = ['SideMap', 'tokens', 'Time', 'deploy_time'] + ['do_reserve_and_handle'] * 5
        edges = dict(SideMap=side, tokens=tokens, Time=0x459f78, deploy_time=time,
                     do_reserve_and_handle=grow)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = edges[name]
            symbol = ref['symbol']
            if not (ref['addend'] == -4):
                raise AssertionError()
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if name in ('SideMap', 'Time'):
                if not (ref['type'] == 2):
                    raise AssertionError()
                key(ops[pos-3], dest, name)
                if not (util['literal'](pair[0], symbol) == name.encode()):
                    raise AssertionError()
                continue
            fn = '4send' if name in ('tokens', 'deploy_time') else name
            if not (ref['type'] == 4 and fn in symbol):
                raise AssertionError()
            edge(ops[pos-1], 'call', dest)
            helper, = [x for x in source if x[1].name == symbol.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            ctrl = dict(start=dest, symbol=symbol, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if len(src) == len(dst):
                _, rels = shared['extract'](*helper)
                ctrl.update(relocations=rels, comparison=bp.compare(src, dst, rels))
                if not (ctrl['comparison']['relocation_qualified']):
                    raise AssertionError()
            if not (helpers.setdefault(name, ctrl) == ctrl):
                raise AssertionError()
        if not (good(va, body, target, rows)):
            raise AssertionError()
        if not (not good(va+1, body, target, rows)):
            raise AssertionError()
        if not (not good(va, body, target[:-1], rows)):
            raise AssertionError()
        for k in range(n):
            corrupt = bytearray(target)
            corrupt[k] ^= 1
            if not (not good(va, body, corrupt, rows)):
                raise AssertionError()
        records.append(dict(start=va, end=va+n, callers=callers,
                            helpers=helpers, symbol=pair[1].name, fde=frames[va],
                            unwind=cfi(pair, data, frames[va]), source_offset=0,
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
    for r, other in zip(records, reversed(records)):
        if not (not good(r['start'], body, code(r['start']), other['relocations'])):
            raise AssertionError()
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [P/'build.sh', P/'spot.rs', ROWS, util['JSON'], util['STAR'],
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
        key = f'node115-residual-spot-infos-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI spot_infos tokens and deploy_time MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0',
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

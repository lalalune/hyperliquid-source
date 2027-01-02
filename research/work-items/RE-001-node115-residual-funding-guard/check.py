"""Compare two ABCI funding error duration guard writers without execution."""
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
CASES = {
    0x2d4ede0: ('stock', 704, 0x2ce8360, 0x60cd8b, 0x2d18e80, 0x2d18f6e, 0x616996,
                [0x25e7670, 0x25e7940, 0x616e61, 0x25e8750, 0x25e85a0, 0x616e6d,
                 0x227e960, 0x616e7b, 0x226a420, 0x231dc90, 0x231e050]),
    0x38dc2c0: ('outlined', 727, 0x3d331c0, 0x7ba388, 0x38b9390, 0x38b947d, 0x7a04f9,
                [0x3d4f6d0, 0x3d50270, 0x7a15e8, 0x41c6110, 0x4199450, 0x7a15f4,
                 0x41b0a80, 0x7a1602, 0x4199820, 0x43bd550, 0x43bd910]),
}
FIELDS = ('err_duration', 'first_err_time', 'last_err_time')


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

    records = []
    blob = b''
    good = lib['qualified']
    for va, (mode, n, wrapper, field, oracle, site, guard, dests) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n):
            raise AssertionError()
        source = list(functions(root/mode))
        pair, = [x for x in source if 'opt..Guard' in x[1].name and x[1]['st_size'] == n]
        body, refs = shared['extract'](*pair)
        target = code(va)
        outer, other = decode(wrapper), decode(oracle)
        if not (outer[wrapper+24].op_str == 'edx, 0x15'):
            raise AssertionError()
        callers = [
            [key(outer[wrapper+17], field, 'funding_err_dur_guard'), edge(outer[wrapper+60], 'jmp', va)],
            [key(other[site-45], guard, 'err_dur_guard'), edge(other[site], 'call', va)],
        ]
        floating = 'write_f64' if mode == 'stock' else 'serialize_f64'
        names = ['write_map_len', 'write_array_len', FIELDS[0], 'write_str', floating,
                 FIELDS[1], 'write_str', 'collect_str', FIELDS[2], 'write_str', 'collect_str',
                 'serialize_none', 'finish_grow', 'do_reserve_and_handle']
        edges = dict(zip(dict.fromkeys(names), dests, strict=True))
        ops = decode(va)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = edges[name]
            symbol = ref['symbol']
            if not (ref['addend'] == -4):
                raise AssertionError()
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if name in FIELDS:
                if not (ref['type'] == 2):
                    raise AssertionError()
                key(ops[pos-3], dest, name)
                if not (util['literal'](pair[0], symbol) == name.encode()):
                    raise AssertionError()
                continue
            if not (ref['type'] == 4 and name in symbol):
                raise AssertionError()
            edge(ops[pos-1], 'call', dest)
            helper, = [x for x in source if x[1].name == symbol.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            ctrl = dict(start=dest, symbol=symbol, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if name in (floating, 'serialize_none'):
                offset, tag = (52, '0xc0') if name == 'serialize_none' else (41 if n == 704 else 42, '0xcb')
                marker = decode(dest)[dest+offset]
                if not (marker.mnemonic == 'mov' and marker.op_str.endswith(', '+tag)):
                    raise AssertionError()
                ctrl['marker'] = dict(site=marker.address, raw=marker.bytes.hex())
            if name == 'collect_str':
                ctrl['string_edge'] = edge(decode(dest)[dest+168], 'call', edges['write_str'])
            if len(src) == len(dst):
                _, rels = shared['extract'](*helper)
                ctrl.update(relocations=rels, comparison=bp.compare(src, dst, rels))
                if not (ctrl['comparison']['relocation_qualified'] == (name != 'write_f64')):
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
        records.append(dict(start=va, end=va+n, mode=mode, callers=callers,
                            helpers=helpers, symbol=pair[1].name, fde=frames[va],
                            unwind=cfi(pair, data, frames[va]), source_offset=len(blob),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
        blob += body
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    original = Path('src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs')
    lines = original.read_bytes().splitlines(keepends=True)
    if not (b'fn serialize_f64' in lines[635]):
        raise AssertionError()
    lines.insert(635, b'    #[inline(never)]\n')
    if not (b''.join(lines) == (root/'outlined/rmp-serde/src/encode.rs').read_bytes()):
        raise AssertionError()
    files = [P/'build.sh', P/'guard.rs', ROWS, util['JSON'], util['STAR'], original,
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records,
                sources={str(f): digest(f.read_bytes()) for f in files}), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-funding-guard-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI funding_err_dur_guard MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0 with stock or outlined serialize_f64',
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

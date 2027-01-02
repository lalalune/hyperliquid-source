"""Static ReserveAccumulator EMA writer comparison for Linux node #115."""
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
common = runpy.run_path(str(ROWS))
bp, lib, digest, SHA, cfi, shared = (common[k] for k in ('bp', 'lib', 'digest', 'SHA', 'cfi', 'shared'))
literal, functions, stable = (common[k] for k in ('literal', 'functions', 'stable'))

# FDE start -> ReserveAccumulator caller, key load, key VA, call, unique operand
# destinations in order of first occurrence, secondary sequence callers.
CASES = {
    0x2baf7f0: (0x2d22840, 0x2d22985, 0x616b04, 0x2d229aa,
                [0x25e7670, 0x25e7940, 0x60d27d, 0x25e8750, 0x25e85a0, 0x60d280,
                 0x60d285, 0x451250, 0x459f78, 0x226f130, 0x226a420, 0x60d293, 0x25e9c70],
                [(0x2243fd0, 0x2244388), (0x225cf20, 0x225d2d8)]),
    0x2baf330: (0x2d22a10, 0x2d22bce, 0x616b04, 0x2d22bf1,
                [0x451250, 0x25e8bf0, 0x459f78, 0x226cf70, 0x226a3b0,
                 0x60d293, 0x25e9f10, 0x231e050], [(0x2289490, 0x22895c8)]),
    0x3bf09c0: (0x420eb90, 0x420ed4e, 0x7c8ae8, 0x420ed71,
                [0x451250, 0x41c6610, 0x459f78, 0x419a5c0, 0x41997b0,
                 0x7bae6f, 0x3d51450, 0x43bd910], [(0x41bd660, 0x41bd798)]),
}
TAIL = ['last_sample_time', 'write_str', 'Time', 'send_time', 'serialize_none',
        'n_samples', 'write_str', 'write_uint']
DIRECT = ['write_map_len', 'write_array_len', 'num', 'write_str', 'write_f64',
          'denom', 'write_str', 'write_f64', 'decay_duration', 'write_str', 'write_f64'] + TAIL
BUFFER = TAIL + ['do_reserve_and_handle'] * 13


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
    source = list(functions(root/'stock'))
    lengths = sorted(s['st_size'] for _, s in source if 'opt..EmaTracker' in s.name)
    if not (lengths == [3, 547, 1208]):
        raise AssertionError()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    def code(a):
        return data[a-4096:frames[a]['end']-4096]

    def decode(a):
        ops = list(md.disasm(code(a), a))
        if not (sum(i.size for i in ops) == len(code(a))):
            raise AssertionError()
        return {i.address: i for i in ops}

    def call(ops, addr, dest):
        i = ops[addr]
        if not (i.mnemonic == 'call' and i.size == 5 and i.op_str == hex(dest)):
            raise AssertionError()
        return dict(site=addr, destination=dest, raw=i.bytes.hex())

    records = []
    blob = b''
    good = lib['qualified']
    for va, (caller, key_site, key, site, edges, others) in CASES.items():
        direct = va == 0x2baf7f0
        n = 547 if direct else 1208
        names = DIRECT if direct else BUFFER
        dests = dict(zip(dict.fromkeys(names), edges, strict=True))
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n):
            raise AssertionError()
        pair, = [x for x in source if 'opt..EmaTracker' in x[1].name and x[1]['st_size'] == n]
        body, refs = shared['extract'](*pair)
        if body not in blob:
            blob += body
        target = code(va)
        outer = decode(caller)
        load = outer[key_site]
        if not (load.mnemonic == 'lea' and load.address+load.size+load.disp == key):
            raise AssertionError()
        if not (outer[key_site+7].op_str == 'edx, 3'):
            raise AssertionError()
        if not (list(elf.address_offsets(key, 3)) == [key] and data[key:key+3] == b'ema'):
            raise AssertionError()
        chain = [call(outer, key_site+15, dests['write_str']), call(outer, site, va)]
        secondary = [call(decode(start), addr, va) for start, addr in others]
        ops = decode(va)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = dests[name]
            symbol = ref['symbol']
            if not (ref['addend'] == -4):
                raise AssertionError()
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if name in ('num', 'denom', 'decay_duration', 'last_sample_time', 'n_samples', 'Time'):
                if not (ref['type'] == 2):
                    raise AssertionError()
                op = ops[pos-3]
                if not (op.mnemonic == 'lea' and op.address+op.size+op.disp == dest):
                    raise AssertionError()
                if not (list(elf.address_offsets(dest, len(name))) == [dest]):
                    raise AssertionError()
                if not (literal(pair[0], symbol) == data[dest:dest+len(name)] == name.encode()):
                    raise AssertionError()
                continue
            if not (ref['type'] == 4 and name in symbol):
                raise AssertionError()
            call(ops, pos-1, dest)
            helper, = [x for x in source if x[1].name == symbol.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            ctrl = dict(start=dest, symbol=symbol, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if len(src) == len(dst):
                _, rels = shared['extract'](*helper)
                ctrl.update(relocations=rels, comparison=bp.compare(src, dst, rels))
            if name == 'send_time':
                if not (len(dst) == 172):
                    raise AssertionError()
                time = decode(dest)
                ctrl['time_calls'] = [int(time[dest+k].op_str, 16) for k in (65, 113)]
                if not (all(time[dest+k].mnemonic == 'call' for k in (65, 113))):
                    raise AssertionError()
                if not (ctrl['time_calls'][0] == {
                    0x226f130: 0x227e960, 0x41a0380: 0x41b0a80,
                    0x226cf70: 0x227e5c0, 0x419a5c0: 0x41b0e20}[dest]):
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
        records.append(dict(start=va, end=va+n, key=key, key_site=key_site, key_load=load.bytes.hex(),
                            caller=caller, caller_chain=chain, secondary_calls=secondary,
                            helpers=helpers, symbol=pair[1].name, fde=frames[va],
                            unwind=cfi(pair, data, frames[va]), source_offset=blob.index(body),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
    if not (len(blob) == 1755):
        raise AssertionError()
    for r, other in ((records[1], records[2]), (records[2], records[1])):
        a = r['start']
        if not (not good(a, blob[r['source_offset']:], code(a), other['relocations'])):
            raise AssertionError()
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    files = [P/'build.sh', P/'ema.rs', ROWS, common['JSON'], common['STAR'],
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records, lengths=lengths,
                sources={str(f): digest(f.read_bytes()) for f in files}), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-ema-tracker-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='exchange', target='node115', start=a, end=r['end'],
            label=f'ReserveAccumulator ema field EmaTracker MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-exchange.json')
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

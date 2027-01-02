"""Static user EVM state writer comparison for Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path('research/work-items')
STAR = BASE/'RE-001-node115-residual-star-collect/check.py'
JSON = BASE/'RE-001-node115-residual-twap-json/check.py'
shared = runpy.run_path(str(STAR))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
cfi = runpy.run_path(str(JSON))['cfi']
CASES = {
    0x2c6d280: (0x2ce9400, 0x60cf83, 0x223c800, 0x223cb82,
                [0x25e7670, 0x25e7940, 0x60ea03, 0x25e8750, 0x25e9c70,
                 0x60c480, 0x60d269, 0x25eab50, 0x60c47f, 0x459f78, 0x226f130,
                 0x231dc90, 0x231e050]),
    0x3c2fec0: (0x3d2ebe0, 0x7ba580, 0x417ad70, 0x417b0f2,
                [0x3d4f6d0, 0x3d50270, 0x7bbe48, 0x41c6110, 0x3d517e0,
                 0x7b9b60, 0x7b9b3b, 0x3d52310, 0x7bb503, 0x459f78, 0x41a0380,
                 0x43bd550, 0x43bd910]),
    0x2c6d580: (0x2ce9400, 0x60cf83, 0x223c800, 0x223cd0b,
                [0x25e7540, 0x25e7c10, 0x25e9f10, 0x25eab50, 0x459f78, 0x226cf70, 0x231e050]),
    0x3c301c0: (0x3d2ebe0, 0x7ba580, 0x417ad70, 0x417b27b,
                [0x3d4f9a0, 0x3d50540, 0x3d51450, 0x3d52310, 0x459f78, 0x419a5c0, 0x43bd910]),
}
DIRECT = ['write_map_len', 'write_array_len', 'g', 'write_str', 'write_uint',
          't', 'write_str', 'write_uint', 'b', 'write_str', 'convert',
          'T', 'write_str', 'Time', 'send_time', 'finish_grow', 'convert', 'do_reserve_and_handle']
BUFFER = ['write_map_len', 'write_array_len', 'write_uint', 'write_uint', 'convert',
          'Time', 'send_time'] + ['do_reserve_and_handle'] * 9


def literal(obj, name):
    section = obj.get_section_by_name(name)
    if section:
        return section.data()
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
    start = sym['st_value']
    return obj.get_section(sym['st_shndx']).data()[start:start+sym['st_size']]


def functions(folder):
    for path in sorted(folder.glob('opt.opt.*.rcgu.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                yield elf, sym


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
    source = list(functions(root/'isolated'))
    control = sorted(s['st_size'] for _, s in functions(root/'stock') if 'opt..Timed' in s.name)
    if not (control == [3, 735, 969]):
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
    for va, (wrapper, key, caller, site, edges) in CASES.items():
        direct = site == caller+0x382
        n = 767 if direct else 984
        names = DIRECT if direct else BUFFER
        dests = dict(zip(dict.fromkeys(names), edges, strict=True))
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n):
            raise AssertionError()
        pair, = [x for x in source if 'opt..Timed' in x[1].name and x[1]['st_size'] == n]
        body, refs = shared['extract'](*pair)
        if body not in blob:
            blob += body
        target = code(va)
        outer = decode(wrapper)
        load = outer[wrapper+30]
        if not (load.mnemonic == 'lea' and load.address+load.size+load.disp == key):
            raise AssertionError()
        if not (outer[wrapper+37].op_str == 'edx, 0x11'):
            raise AssertionError()
        if not (list(elf.address_offsets(key, 17)) == [key]):
            raise AssertionError()
        if not (data[key:key+17] == b'user_to_evm_state'):
            raise AssertionError()
        chain = [call(outer, wrapper+269, caller), call(decode(caller), site, va)]
        ops = decode(va)
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = dests[name]
            symbol = ref['symbol']
            if not (ref['addend'] == -4):
                raise AssertionError()
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if name in ('g', 't', 'b', 'T', 'Time'):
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
            if len(src) == len(dst) and name != 'convert':
                _, rels = shared['extract'](*helper)
                ctrl.update(relocations=rels, comparison=bp.compare(src, dst, rels))
                if not (ctrl['comparison']['relocation_qualified']):
                    raise AssertionError()
            if name == 'convert':
                if not (len(src) == 78 and src == dst):
                    raise AssertionError()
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
        records.append(dict(start=va, end=va+n, key=key, key_load=load.bytes.hex(), caller_chain=chain,
                            helpers=helpers, symbol=pair[1].name, fde=frames[va],
                            unwind=cfi(pair, data, frames[va]), source_offset=blob.index(body),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
    if not (len(blob) == 1751):
        raise AssertionError()
    for i, r in enumerate(records):
        a = r['start']
        off = r['source_offset']
        if not (not good(a, blob[off:off+len(code(a))], code(a), records[i ^ 1]['relocations'])):
            raise AssertionError()
    h = BASE/'RE-006-node115-orderbook-twap-writers/harness'
    vendor = Path('src/node115-db/vendor/rmp-0.8.14/src')
    touched = [Path(x) for x in ('marker.rs', 'encode/mod.rs', 'encode/str.rs')]
    files = [P/'build.sh', P/'rows.rs', JSON, STAR,
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs')),
             *(vendor/f for f in touched)]
    return dict(target_sha256=SHA, records=records, stock_lengths=control,
                isolated={str(f): digest((root/'isolated/rmp/src'/f).read_bytes()) for f in touched},
                sources={str(f): digest(f.read_bytes()) for f in files}), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-user-evm-rows-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI user_to_evm_state row g t b T MessagePack writer ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, serde derive and rmp-serde 1.3.0 with outlined marker conversion',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-abci.json')
    lib['upsert_windows'](windows, shard=str(shard),
                          evidence={str(f): digest(b) for f, b in files.items()})



def stable(doc):
    # Keep raw object metadata in the packet. Rust symbol disambiguators and
    # the compiler FDE's backward CIE pointer can change with the build path.
    def visit(item):
        if isinstance(item, dict):
            for k, v in item.items():
                if k == 'symbol':
                    v = re.sub(r'Lanon[.][0-9a-f]{32}[.]', 'Lanon.', v)
                    item[k] = re.sub(r'17h[0-9a-f]{16}E(?:[.]llvm[.][0-9]+)?$', '', v)
                else:
                    visit(v)
        elif isinstance(item, list):
            for v in item:
                visit(v)
    visit(doc)
    for r in doc['records']:
        src = r['unwind']['source']
        r['unwind']['source'] = src[:8] + src[16:]
    return doc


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

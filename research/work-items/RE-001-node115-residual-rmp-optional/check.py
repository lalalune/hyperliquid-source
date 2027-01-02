"""Static optional-field writer comparison for Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = P.parent
STAR = BASE/'RE-001-node115-residual-star-collect/check.py'
JSON = BASE/'RE-001-node115-residual-twap-json/check.py'
shared = runpy.run_path(str(STAR))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
cfi = runpy.run_path(str(JSON))['cfi']
CASES = {
    0x2ceaaa0: (0x2bbdba0, 0x2bbddcc, [0x60c484, 0x60c47e],
                [0x25e8750, 0x25e9c70, 0x231dc90, 0x231e050]),
    0x37bc2a0: (0x369e6a0, 0x369e8cc, [0x79c6e0, 0x79c6e1],
                [0x41c6110, 0x3d517e0, 0x43bd550, 0x43bd910]),
}
EDGES = ['write_str', 'write_uint', 'finish_grow', 'do_reserve_and_handle']
FIELD = 'SerializeStruct$GT$15serialize_field'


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
    source = list(functions(root/'isolated/field'))
    pair, = [x for x in source if FIELD in x[1].name and x[1]['st_size'] == 315]
    if not ('rmp_serde..encode..Compound' in pair[1].name):
        raise AssertionError()
    stock, = [x for x in functions(root/'stock/adapter') if '3opt3put' in x[1].name]
    control = sorted(s['st_size'] for _, s in functions(root/'isolated/control') if FIELD in s.name)
    if not (control == [291, 291, 314]):
        raise AssertionError()
    body, refs = shared['extract'](*pair)
    baseline, other = shared['extract'](*stock)
    if not (body == baseline and len(body) == 315):
        raise AssertionError()
    if not (len(refs) == len(other) == 4):
        raise AssertionError()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    def decode(a):
        ops = list(md.disasm(data[a-4096:frames[a]['end']-4096], a))
        if not (ops[-1].address+ops[-1].size == frames[a]['end']):
            raise AssertionError()
        return {i.address: i for i in ops}
    records = []
    for va, (caller, first, keys, edges) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+315):
            raise AssertionError()
        ops = decode(caller)
        calls = []
        for site, addr, key in zip([first, first+41], keys, b'Mm', strict=True):
            if not ((ops[site].mnemonic, ops[site].op_str) == ('call', hex(va))):
                raise AssertionError()
            if not ((ops[site-20].mnemonic, ops[site-20].op_str) == ('test', 'rcx, rcx')):
                raise AssertionError()
            if not ((ops[site-17].mnemonic, ops[site-17].op_str) == ('je', hex(site+16))):
                raise AssertionError()
            op = ops[site-15]
            if not (op.mnemonic == 'lea' and op.op_str.startswith('rdx, [rip')):
                raise AssertionError()
            if not (op.address+op.size+op.disp == addr):
                raise AssertionError()
            if not (list(elf.address_offsets(addr, 1)) == [addr] and data[addr] == key):
                raise AssertionError()
            calls.append(dict(site=site, key=chr(key), address=addr,
                              raw=data[site-20-4096:site+5-4096].hex()))
        target = data[va-4096:va+315-4096]
        ops = decode(va)
        rows, helpers = [], []
        for ref, alt, name, dest in zip(refs, other, EDGES, edges, strict=True):
            for item in (ref, alt):
                if not (name in item['symbol'] and item['offset'] == ref['offset']):
                    raise AssertionError()
                if not ((item['type'], item['addend']) == (4, -4)):
                    raise AssertionError()
            call = ops[va+ref['offset']-1]
            if not (call.size == 5 and (call.mnemonic, call.op_str) == ('call', hex(dest))):
                raise AssertionError()
            rows.append(dict(ref, expected=dest))
            helper, = [x for x in source if x[1].name == ref['symbol']]
            src, rel = shared['extract'](*helper)
            dst = data[dest-4096:frames[dest]['end']-4096]
            ctrl = dict(start=dest, symbol=ref['symbol'], source_length=len(src),
                        target_length=len(dst), source_sha256=digest(src), target_sha256=digest(dst))
            if len(src) == len(dst):
                ctrl.update(relocations=rel, comparison=bp.compare(src, dst, rel))
            helpers.append(ctrl)
        good = lib['qualified']
        if not (good(va, body, target, rows)):
            raise AssertionError()
        if not (not good(va+1, body, target, rows)):
            raise AssertionError()
        if not (not good(va, body, target[:-1], rows)):
            raise AssertionError()
        for k in range(len(target)):
            corrupt = bytearray(target)
            corrupt[k] ^= 1
            if not (not good(va, body, corrupt, rows)):
                raise AssertionError()
        records.append(dict(start=va, end=va+315, caller=caller, calls=calls, helpers=helpers,
                            symbol=pair[1].name, fde=frames[va], unwind=cfi(pair, data, frames[va]),
                            source_offset=0, source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rows, comparison=bp.compare(body, target, rows)))
    for r, twin in zip(records, reversed(records)):
        a = r['start']
        if not (not good(a, body, data[a-4096:a+315-4096], twin['relocations'])):
            raise AssertionError()
    h = BASE/'RE-011-node115-evm-block-writers/harness'
    original = Path('src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs')
    lines = original.read_bytes().splitlines(keepends=True)
    if not (lines[419].strip() == b'#[inline]'):
        raise AssertionError()
    lines[419] = lines[419].replace(b'inline', b'inline(never)')
    if not (b''.join(lines) == (root/'isolated/rmp-serde/src/encode.rs').read_bytes()):
        raise AssertionError()
    files = [P/'build.sh', P/'stock.rs', P/'fields.rs', JSON, STAR, original,
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records, stock_symbol=stock[1].name,
                stock_sha256=digest(baseline), stock_relocations=other, cgu16_lengths=control,
                sources={str(f): digest(f.read_bytes()) for f in files}), body


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-rmp-optional-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='foundation', dependency='vendored-crates', target='node115', start=a, end=r['end'],
            label=f'rmp-serde 1.3.0 optional nonzero integer M m ({a:#x})',
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO, rmp-serde 1.3.0 isolated serialize_field',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/dep-vendored-crates-05.json')
    lib['upsert_windows'](windows, shard=str(shard),
                          evidence={str(f): digest(b) for f, b in files.items()})



def stable(doc):
    # Keep raw object metadata in the packet. Rust symbol disambiguators and
    # the compiler FDE's backward CIE pointer can change with the build path.
    def visit(item):
        if isinstance(item, dict):
            for k, v in item.items():
                if k in ('symbol', 'stock_symbol'):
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

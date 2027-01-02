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
BORROWED = BASE/'RE-001-node115-residual-funding-guard/comparison.json'
# Parent, inline err_dur_guard stores, call, g key, call, sequence caller,
# and destination VAs for collect_str, serialize_none, reserve, write_str.
CASES = {
    0x2d4f0a0: (0x2d18590, 0x2d18670, 0x2d1869d, 0x2d1885b, 0x616a71, 0x2d18888,
                0x2288020, 0x2288158, 0x227e5c0, 0x226a3b0, 0x231e050, 0x25e8bf0),
    0x38dbef0: (0x38b8ee0, 0x38b8fbd, 0x38b8fe8, 0x38b90f7, 0x7a0611, 0x38b9122,
                0x41be5b0, 0x41be6e8, 0x41b0e20, 0x41997b0, 0x43bd910, 0x41c6610),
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

    def immediate(ops, addr):
        op = ops[addr]
        if not (op.mnemonic == 'movabs' and op.size == 10):
            raise AssertionError()
        return bytes(op.bytes[2:])

    source = list(functions(root/'stock'))
    candidates = [x for x in source if 'opt..Guard' in x[1].name]
    if not (sorted(x[1]['st_size'] for x in candidates) == [3, 704, 964]):
        raise AssertionError()
    good = lib['qualified']
    prior = json.loads(BORROWED.read_bytes())
    if not (prior['target_sha256'] == SHA):
        raise AssertionError()
    ref, = [r for r in prior['records'] if r['start'] == 0x2d4ede0]
    borrowed, = [x for x in candidates if x[1]['st_size'] == 704]
    raw, old_refs = shared['extract'](*borrowed)
    if not (digest(raw) == ref['source_body_sha256']):
        raise AssertionError()
    if not (good(ref['start'], raw, code(ref['start']), ref['relocations'])):
        raise AssertionError()
    for a, b in zip(old_refs, ref['relocations'], strict=True):
        if not (all(a[k] == b[k] for k in ('offset', 'type', 'addend'))):
            raise AssertionError()
    if not (edge(decode(0x2ce8360)[0x2ce839c], 'jmp', ref['start'])):
        raise AssertionError()
    key(decode(0x2ce8360)[0x2ce8371], 0x60cd8b, 'funding_err_dur_guard')

    mpcg = {
        0x2d18590: (0x2d18a10, 0x2e49310, 0x22096a0),
        0x38b8ee0: (0x38b91db, 0x391a550, 0x4135360),
    }
    n = 964
    pair, = [x for x in candidates if x[1]['st_size'] == n]
    body, refs = shared['extract'](*pair)
    records = []
    for va, (parent, tag, site, key_va, g, second, seq, third, text_fn, nil, grow, string) in CASES.items():
        row, = [line.split('\t') for line in ledger.read_text().splitlines() if line.startswith(hex(va)+'\t')]
        if not (not row[-1] and int(row[1], 16) == frames[va]['end'] == va+n):
            raise AssertionError()
        target = code(va)
        outer = decode(parent)
        suffix, prefix = immediate(outer, tag), immediate(outer, tag+15)
        if not (prefix == b'err_dur_' and suffix == b'ur_guard'):
            raise AssertionError()
        if not (outer[tag+10].op_str == 'qword ptr [rcx + rax + 5], rdx'):
            raise AssertionError()
        if not (outer[tag+25].op_str == 'qword ptr [rcx + rax], rdx'):
            raise AssertionError()
        if not (outer[key_va+7].op_str == 'edx, 1'):
            raise AssertionError()
        map_site, field, iterator = mpcg[parent]
        field_ops = decode(field)
        if not (bytes(field_ops[field+60].bytes[-4:]) == b'mpcg'):
            raise AssertionError()
        calls = decode(iterator)
        callers = [
            [dict(site=tag, raw=code(parent)[tag-parent:tag-parent+29].hex()),
             edge(outer[site], 'call', va)],
            [key(outer[key_va], g, 'g'), edge(outer[key_va+15], 'call', string),
             edge(outer[second], 'call', va)],
            [edge(outer[map_site], 'call', field), edge(field_ops[field+280], 'call', iterator),
             edge(calls[iterator+379], 'call', seq), edge(calls[iterator+533], 'call', seq),
             edge(decode(seq)[third], 'call', va)],
        ]
        names = ['collect_str', 'collect_str', 'serialize_none'] + ['do_reserve_and_handle'] * 10
        edges = dict(collect_str=text_fn, serialize_none=nil, do_reserve_and_handle=grow)
        ops = decode(va)
        if not (immediate(ops, va+110) == b'err_dura'):
            raise AssertionError()
        if not (bytes(ops[va+124].bytes[-4:]) == b'tion'):
            raise AssertionError()
        if not (immediate(ops, va+245) == b'err_time'):
            raise AssertionError()
        if not (immediate(ops, va+260) == b'first_er'):
            raise AssertionError()
        if not (immediate(ops, va+489) == b'err_time'):
            raise AssertionError()
        if not (immediate(ops, va+504) == b'last_err'):
            raise AssertionError()
        rows, helpers = [], {}
        for ref, name in zip(refs, names, strict=True):
            dest = edges[name]
            symbol = ref['symbol']
            if not (ref['addend'] == -4):
                raise AssertionError()
            rows.append(dict(ref, expected=dest))
            pos = va+ref['offset']
            if not (ref['type'] == 4 and name in symbol):
                raise AssertionError()
            edge(ops[pos-1], 'call', dest)
            helper, = [x for x in source if x[1].name == symbol.removeprefix('.text.')]
            src = helper[0].get_section(helper[1]['st_shndx']).data()
            dst = code(dest)
            ctrl = dict(start=dest, symbol=symbol, source_length=len(src), target_length=len(dst),
                        source_sha256=digest(src), target_sha256=digest(dst))
            if name == 'collect_str':
                ctrl['string_edge'] = edge(decode(dest)[dest+168], 'call', string)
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
    files = [P/'build.sh', P/'guard.rs', ROWS, util['JSON'], util['STAR'], BORROWED,
             BASE/'RE-001-node115-residual-collection-drops/check.py',
             h/'Cargo.lock', *sorted(h.rglob('Cargo.toml')), *sorted(h.rglob('*.rs'))]
    return dict(target_sha256=SHA, records=records, borrowed_control=digest(raw),
                sources={str(f): digest(f.read_bytes()) for f in files}), body


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-guard-owned-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='abci', target='node115', start=a, end=r['end'],
            label=f'ABCI shared err_dur_guard owned MessagePack writer ({a:#x})',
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

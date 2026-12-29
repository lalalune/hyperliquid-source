"""MessagePack order variants and their writers. Static Linux x86-64 node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone
import elftools

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT/'research/work-items'
BASE = ITEMS/'RE-004-node115-order-record-writers'
REL = 'research/work-items/RE-006-order-variants-44f91e0'
sys.path.insert(0, str(ITEMS/'RE-006-open-orders-1a90990'))
from orders import plain_frame
from tracker import (SHA, SHARD, Target, byte_windows_io, census, check, datum, equal,
                     flip, key, reject, sha)

# Ordered by binding column. Start, parent FDE, call offset.
ROWS = {
    225: [(0x23fb1d0, 0x221ab70, 0x3b8), (0x23fb8c0, 0x22090f0, 0x3b8),
          (0x38d05a0, 0x413ec70, 0x3b8), (0x38d0690, 0x4146d60, 0x3b8)],
    496: [(0x23fafe0, 0x2289900, 0x138), (0x23fb9b0, 0x2287930, 0x138),
          (0x38d0780, 0x41bade0, 0x138), (0x38d1b30, 0x41bd410, 0x138)],
    505: [(0x44fb490, 0x449add0, 0x223), (0x520b570, 0x5195dd0, 0x223)],
    2183: [(0x44f91e0, 0x449a870, 0x248), (0x520a860, 0x5195870, 0x248)],
}


def files(root):
    d = root/'release/deps'
    e = d.parent/'order_writers_bin'
    linked, = [f for f in d.glob('order_writers_bin-*') if f.samefile(e)]
    result = sorted(d.glob(linked.name+'.order_writers-*.rcgu.o.rcgu.o'))
    equal(len(result), 16)
    return result


def table(t, obj, fn, ix, va, a):
    equal(obj.bytes(ix), bytes(44))
    equal(len(obj.relocs[ix]), 11)
    out = bytearray()
    offsets = []
    for i in range(0, 44, 4):
        k, sym, ad = obj.relocs[ix][i]
        equal((k, sym['st_shndx'], sym['st_value']), (2, fn[3], 0))
        check(0 <= ad-i < len(fn[1]), 'case outside writer')
        offsets.append(ad-i)
        out.extend(struct.pack('<i', a+ad-i-va))
    ref = t.read('.rodata', va, 44)
    equal(out, ref)
    for i in range(0, 44, 4):
        reject(equal, flip(out, i), ref)
    print('dispatch', hex(va), offsets, out.hex())
    return offsets


def helper(t, name, dest):
    child = t.functions[name]
    raw, ref = child[1], t.code(dest)
    print('callee', hex(dest), len(raw), len(ref), sha(raw), sha(ref), name)
    if len(raw) != len(ref):
        print('extent mismatch')
        return
    mask = {i+j for i, k, _, _ in child[2] for j in range(4) if k in (2, 4, 9)}
    diffs = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
    print('helper diff', diffs, 'relocations', [i for i, *_ in child[2]])
    check(set(diffs) <= mask, 'unexpected helper difference')


def payload(t, ins, name, vector):
    branches = [x for x in ins if x.mnemonic in ('call', 'jmp') and x.size == 5]
    branch = branches[0 if vector else 1]
    dest = branch.operands[0].imm
    raw = t.code(dest)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = {x.address-dest: x for x in md.disasm(raw, dest)}
    print('payload', chr(name), hex(branch.address), hex(dest), len(raw))
    if name == ord('t') and vector:
        for i, value in [(0x210, 'word ptr [rcx + rsi], 0x7850'),
                         (0x275, 'byte ptr [rcx + rsi + 2], 0x74'),
                         (0x27a, 'word ptr [rcx + rsi], 0x6350')]:
            equal((code[i].mnemonic, code[i].op_str), ('mov', value))
            print('store', hex(dest+i), code[i].bytes.hex(), value)
        return
    if name == ord('s'):
        lo, hi = (0x22b, 0x25a) if vector else (0x25e, 0x289)
        labels = [(lo, b'sl'), (hi, b'tp')]
        equal((code[lo+7].mnemonic, code[lo+7].operands[0].imm), ('jmp', dest+hi+7))
    else:
        labels = [(0x19e, b'Px'), (0x201, b'Pct')]
    for i, label in labels:
        x = code[i]
        check(x.mnemonic == 'lea' and x.op_str.startswith('rsi, [rip'), 'payload string')
        length = code[(hi if label == b'sl' else i)+7]
        equal((length.mnemonic, length.op_str), ('mov', 'edx, '+str(len(label))))
        addr = x.address+x.size+x.disp
        equal(t.read('.rodata', addr, len(label)), label)
        print('label', hex(dest+i), x.bytes.hex(), hex(addr), label, length.bytes.hex())


def check_keys(t, a, ref, cases):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    if cases:
        expected = b'lmTtSsvdbwz'
    else:
        i = 8 if len(ref) == 496 else 18
        equal(ref[i:i+4], bytes.fromhex('833e0275'))
        cases = [i+5, i+5+ref[i+4]]
        print('tag', hex(a+i), ref[i:i+5].hex())
        expected = b'st'
    found = bytearray()
    for off, name in zip(cases, expected, strict=True):
        ins = list(md.disasm(ref[off:off+112], a+off))
        if len(ref) in (496, 2183):
            stores = [x for x in ins if x.mnemonic == 'mov' and x.op_str.startswith('byte ptr')
                      and x.operands[1].type == capstone.CS_OP_IMM]
            prefix = [0x81, 0xa1] if len(ref) == 496 or name == ord('w') else [0xa1]
            equal([x.operands[1].imm for x in stores[:len(prefix)]], prefix)
            site = stores[len(prefix)]
            value = site.operands[1].imm
        else:
            site = next(x for x in ins if x.mnemonic == 'lea' and x.op_str.startswith('rsi, [rip'))
            value = t.read('.rodata', site.address+site.size+site.disp, 1)[0]
        print('arm', hex(a+off), hex(site.address), site.bytes.hex(), hex(value))
        if len(ref) in (225, 496):
            payload(t, [x for x in ins if x.address > site.address], name, len(ref) == 496)
        found.append(value)
    equal(found, expected)
    reject(equal, found[::-1], expected)


def compare(t, a, parent, off, obj, fn, col):
    name, raw, fields, idx, offset = fn
    ref = t.code(a)
    equal((offset, len(ref)), (0, len(raw)))
    equal(obj.bytes(idx), raw)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = [p-parent for p, n, op, arg in md.disasm_lite(t.code(parent), parent)
             if op == 'call' and n == 5 and arg == hex(a)]
    equal(calls, [off])
    print('caller', hex(parent), hex(parent+off), 'FDE', hex(a), hex(a+len(ref)), name)
    plain_frame(t, obj, fn, a)
    placed = bytearray(raw)
    bindings, mask, cases = {}, set(), []
    for i, k, sym, ad in fields:
        symbol = key(obj, sym)
        equal(ad, -4)
        check(k in (2, 4) and raw[i:i+4] == bytes(4), 'field')
        if symbol not in bindings:
            dest = t.labels[len(raw), i][col]
            bindings[symbol] = dest
            if k == 4:
                helper(t, symbol, dest)
            elif symbol.startswith('.rodata._R'):
                cases = table(t, obj, fn, sym['st_shndx'], dest, a)
            else:
                datum(t, obj, sym, dest, hex(i))
        dest = bindings[symbol]
        struct.pack_into('<i', placed, i, dest+ad-a-i)
        mask.update(range(i, i+4))
        print('RELA', hex(i), k, ad, hex(dest))
    equal(len(bindings), sum(1 for n, _ in t.labels if n == len(raw)))
    equal(len(mask), len(fields)*4)
    equal(placed, ref)
    reject(equal, placed[:-1], ref)
    reject(equal, placed+b'\x00', ref)
    for i in range(len(placed)):
        reject(equal, flip(bytes(placed), i), ref)
    for i, *_ in fields:
        bad = bytearray(placed)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', placed, i)[0]+8)
        reject(equal, bad, ref)
    diff = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
    check(set(diff) <= mask, 'non-RELA')
    check_keys(t, a, ref, cases)
    print('object', sha(raw), 'diff', diff, 'placed', sha(placed), 'diff []')
    return bytes(placed), len(raw)-len(diff)


def register(changes):
    check(HERE == ROOT/REL, 'packet')
    path = ITEMS/'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, 'node115-re006-order-variants-'
    reg.PINNED += ('bind.txt', 'compare.py', 'offline.log')
    reg.main()
    byte_windows_io.replace_windows(ROOT, changes)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'l/src/lib.rs'):
        print(path, sha((BASE/'harness'/path).read_bytes()))
    t = Target()
    t.labels = {}
    for line in (HERE/'bind.txt').read_text(encoding="utf-8").splitlines():
        n, i, *values = [int(s, 0) for s in line.split()]
        equal(len(values), len(ROWS[n]))
        t.labels[n, i] = values
    one = files(args.first)
    for f, g in zip(one, files(args.second), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('16 paired post-ThinLTO CGUs equal')
    objs = [census.Obj(f) for f in one]
    t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((BASE/'census.json').read_bytes())['windows']}
    blob, changes, metrics = bytearray(), {}, []
    for n, rows in ROWS.items():
        for col, (a, parent, off) in enumerate(rows):
            obj, fn = next((o, f) for o in objs for f in o.funcs if len(f[1]) == n and
                           sha(f[1]) == old[a]['body_sha256'] and census.demangle([f[0]])[0] == old[a]['symbol'])
            equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
            out, count = compare(t, a, parent, off, obj, fn, col)
            prior = shard[a].get('prior_candidate', shard[a])
            equal(prior['evidence'], str(BASE.relative_to(ROOT))+'/census.json')
            equal(prior['source']['body_sha256'], sha(fn[1]))
            equal(prior['target_body_sha256'], sha(out))
            src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
            w = dict(component='orderbook', target='node115', start=a, end=a+n,
                     id=prior['id'], label=prior['label'], prior_candidate=prior,
                     target_body_sha256=sha(out), source=src, source_kind='first-party clean-room rebuild',
                     evidence=REL+'/windows.json', relocations=None,
                     boundary_basis='Complete #115 writer FDE, CFI and rustc 1.95.0 post-ThinLTO '
                                    'STT_FUNC with target-assisted ELF placement')
            check(shard[a] in (prior, w), 'prior candidate')
            changes[w['id']] = w
            metrics.append(dict(start=a, raw_sha256=sha(fn[1]), raw_equal=count,
                                placed_equal=n, fields=len(fn[2])))
            blob.extend(out)
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=[],
                  replacements=list(changes.values()), comparisons=metrics)
    for name, data in [('windows.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if args.generate:
            (HERE/name).write_bytes(data)
        equal((HERE/name).read_bytes(), data)
    print('FDEs', len(metrics), 'raw, placed, fields',
          [sum(w[k] for w in metrics) for k in ('raw_equal', 'placed_equal', 'fields')])
    if args.register:
        register(changes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())

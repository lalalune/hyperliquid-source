"""Complete the two shorter node #115 Book sequence comparisons."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = 'research/work-items/RE-006-book-cloid-4800900'
ITEMS = ROOT/'research/work-items'
sys.path.insert(0, str(ITEMS/'RE-006-spot-schedule-4821900'))
import spot
from book import (SHA, BASE, Target, capstone, census, check, data_ref, datum, edge,
                  elftools, equal, flip, instructions, key, known, load, reject,
                  sha, tls, unwind, witness)

PREFIX = 'node115-re006-book-cloid-'
ROWS = [(0x4800900, 2661, 0x49c4280, 'Perp'), (0x47ffe40, 2746, 0x4ad3210, 'Spot')]


def source():
    old = '#[derive(De, Default)] pub struct CloidTracker { pub user_trackers: SeqMap<User, UserCloidTracker> }'
    text = spot.source()
    equal(text.count(old), 1)
    return text.replace(old, (HERE/'cloid.rs').read_text())


def cloid(t, sym, dest):
    o, s = t.extern[sym.name]
    ix = s['st_shndx']
    raw = o.bytes(ix)
    equal(raw, struct.pack('<QQQQ', 0, 0, 1, 0))
    equal(raw, t.read('.data.rel.ro', dest, 32))
    equal(list(o.relocs[ix]), [24])
    kind, method, add = o.relocs[ix][24]
    equal((kind, add, t.rel[dest+24]), (1, 0, 0x4d9ca60))
    name = key(o, method)
    check('Trackers' in name and 'Expected3fmt' in name, 'visitor')
    a = t.rel[dest+24]
    equal(known(t, a)['raw_equal_bytes'], 25)
    _, raw, fields, _, _ = t.functions[name]
    (i, kind, lit, add), = fields
    equal((i, kind, add), (14, 2, -4))
    addr = 0x7ca99c
    equal(t.read('.rodata', addr, 19), b'struct CloidTracker')
    datum(t, t.owners[name], lit, addr, 'CloidTracker')
    body = bytearray(raw)
    struct.pack_into('<i', body, i, addr+add-a-i)
    equal(body, t.code(a))
    reject(equal, flip(body, i), t.code(a))
    print('Expected::fmt', hex(dest), hex(a), name, hex(addr), raw.hex(), body.hex())


def compare(t, a, n, parent, role, obj, fn):
    name, raw, fields, ix, off = fn
    ref = t.code(a)
    equal((len(ref), len(raw), off, len(fields)), (n, n, 0, 65 if n == 2661 else 69))
    equal(raw, obj.bytes(ix))
    equal(instructions(t, parent)[0xef3], ('call', hex(a)))
    equal(known(t, parent)['raw_equal_bytes'], 13934)
    equal(instructions(t, a)[0x913 if n == 2661 else 0x96b], ('call', '0x4e39080'))
    print('caller', hex(parent+0xef3), hex(a), hex(a+n), census.demangle([name])[0])
    unwind(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s)
        check(k in (2, 4, 9, 22) and ad in (-4, 12), 'RELA')
        equal(raw[i:i+4], bytes(4))
        mask.update(range(i, i+4))
        if k == 22:
            equal((i, ad), (0x2f9 if n == 2661 else 0x2f0, -4))
            tls(t, out, ref, i, symbol)
            mask.update(range(i-3, i))
            continue
        if symbol not in bindings:
            dest = bindings[symbol] = t.labels[n, i]
            print('bind', hex(i), hex(dest), symbol)
            if dest == 0x649ad38:
                cloid(t, s, dest)
            elif dest == 0x649b5d8:
                equal(role, 'Spot')
                spot.expected(t, s, dest)
            elif dest == 0x64dfed0:
                check('Unexpected' in symbol and 'Display3fmt' in symbol, 'Display')
                equal((k, t.rel[dest]), (9, 0x5c4f380))
                equal(known(t, t.rel[dest])['raw_equal_bytes'], 705)
                print('Display GOT', hex(dest), hex(t.rel[dest]))
            elif dest in (0x649a358, 0x649e8b8, 0x649ea60):
                # Reuse the record checks of the longer Book visitors.
                record = {0x649a358: 0x301, 0x649e8b8: 0xa6d, 0x649ea60: 0xa76}
                data_ref(t, obj, fn, a, record[dest], s, dest)
            elif k == 2 and dest != 0x57a6f70:
                datum(t, obj, s, dest, {0x64978f8: 'vtable', 0x649cef8: 'loc1096'}.get(dest, hex(i)))
            else:
                edge(t, symbol, dest, k)
        dest = bindings[symbol]
        if ad == 12:
            equal((k, dest), (2, 0x649a358))
        struct.pack_into('<i', out, i, dest+ad-a-i)
        print('RELA', hex(i), k, ad, hex(dest))
    equal(len(bindings), sum(size == n for size, _ in t.labels))
    equal(len(mask), 4*len(fields)+3)
    diff = [i for i, pair in enumerate(zip(raw, ref)) if pair[0] != pair[1]]
    check(set(diff) <= mask, 'outside RELA and TLS')
    equal(out, ref)
    reject(equal, out[:-1], ref)
    reject(equal, out+b'\0', ref)
    for i in range(len(raw)):
        reject(equal, flip(out, i), ref)
    print('object', sha(raw), len(raw)-len(diff), 'diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out)


def register():
    equal(HERE, ROOT/REL)
    path = ITEMS/'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, PREFIX
    reg.PINNED += ('visitors.py', 'cloid.rs', 'layout.txt', 'offline.log')
    reg.main()


def run(args):
    print('Linux x86-64 node #115', SHA, elftools.__version__, capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    original = BASE/'state'
    copy = ROOT/'work/i29/both/state'
    for p in sorted(original.rglob('*')):
        if not p.is_file():
            continue
        rel = p.relative_to(original)
        raw = (copy/rel).read_bytes()
        equal(raw, source().encode() if str(rel) == 'l/src/exch.rs' else p.read_bytes())
        print(rel, sha(p.read_bytes()), sha(raw))
    t = Target()
    for section in ('.data.rel.ro', '.gcc_except_table', '.plt'):
        sec = t.elf.get_section_by_name(section)
        t.sections[section] = sec['sh_addr'], sec.data()
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    t.coverage = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    files = load(ROOT/'work/i29/both-a')
    for p, q in zip(files, load(ROOT/'work/i29/both-b'), strict=True):
        check(not p.samefile(q) and p.read_bytes() == q.read_bytes(), 'paired CGU')
    print('16 paired post-ThinLTO CGUs equal')
    objs = [census.Obj(f) for f in files]
    t.functions = {f[0]: f for o in objs for f in o.funcs}
    t.owners = {f[0]: o for o in objs for f in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}

    t.offset = witness(t)
    t.labels = {}
    for line in (HERE/'layout.txt').read_text().splitlines():
        size, i, dest = [int(x, 0) for x in line.split()]
        t.labels[size, i] = dest
    entries, bodies = [], bytearray()
    for a, n, parent, role in ROWS:
        fn, = [f for f in t.functions.values() if len(f[1]) == n and '4Bookp' in f[0]
               and '9visit_seq' in f[0] and '15SeqDeserializer' in f[0] and role+'Market' in f[0]]
        out = compare(t, a, n, parent, role, t.owners[fn[0]], fn)
        entries.append(dict(id=PREFIX+format(a, 'x'), label=f'{role} Book byte sequence visitor ({a:#x})',
                            component='orderbook', target='node115', start=a, end=a+n,
                            boundary_basis='Complete node #115 FDE, CIE and LSDA, paired post-ThinLTO '
                                           'STT_FUNC, target-assisted placement and TLS relaxation',
                            target_body_sha256=sha(out), source_kind='first-party clean-room rebuild',
                            source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(bodies),
                                        body_sha256=sha(out)),
                            evidence=REL+'/windows.json', relocations=None))
        bodies.extend(out)
    data = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=entries)
    for name, content in [('bodies.bin', bodies), ('windows.json', (json.dumps(data, indent=2, sort_keys=True)+'\n').encode())]:
        if args.generate:
            (HERE/name).write_bytes(content)
        equal((HERE/name).read_bytes(), content)
    if args.register:
        register()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    for flag in ('prepare', 'generate', 'register'):
        mode.add_argument('--'+flag, action='store_true')
    args = parser.parse_args()
    if args.prepare:
        dst = ROOT/'work/i29/both/state'
        shutil.copytree(BASE/'state', dst)
        (dst/'l/src/exch.rs').write_text(source())
    else:
        run(args)

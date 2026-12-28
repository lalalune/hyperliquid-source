"""Static node #115 Spot TwapSchedule visitor comparison."""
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
REL = 'research/work-items/RE-006-spot-schedule-4821900'
ITEMS = ROOT/'research/work-items'
sys.path.insert(0, str(ITEMS/'RE-006-order-readers-19c5200'))
from readers import (SHA, BASE, Target, capstone, census, check, datum, edge, elftools,
                     equal, flip, instructions, key, known, load, plain_frame, reject, sha)

START = 0x4821900
PREFIX = 'node115-re006-spot-schedule-'
# First relocation of each symbol. Repeats use the same ELF address.
ADDR = {0x1f: 0x6499ac8, 0x26: 0x64978f8, 0x33: 0x47d2d20,
        0xa8: 0x649b5d8, 0xc0: 0x64dfed0, 0xd6: 0x57a6f70, 0xe2: 0x44f07a,
        0xef: 0x4892290, 0x154: 0x586a260, 0x272: 0x57d3e30, 0x302: 0x57cdb70,
        0x393: 0x4e14340, 0x3fb: 0x649cef8, 0x401: 0x64df520, 0x420: 0x452a10,
        0x42d: 0x4891b10}


def source():
    old = (BASE/'state/l/src/exch.rs').read_text(encoding="utf-8")
    equal(old.count(', Perp, Spot);'), 1)
    return old.replace(', Perp, Spot);', ', Perp);\n'+(HERE/'spot.rs').read_text(encoding="utf-8"))


def prepare():
    dst = ROOT/'work/i29/spot/state'
    shutil.copytree(BASE/'state', dst)
    (dst/'l/src/exch.rs').write_text(source(), encoding="utf-8")


def expected(t, sym, dest):
    o, s = t.extern[sym.name]
    ix = s['st_shndx']
    raw = o.bytes(ix)
    equal(raw, struct.pack('<QQQQ', 0, 0, 1, 0))
    equal(raw, t.read('.data.rel.ro', dest, 32))
    equal(list(o.relocs[ix]), [24])
    k, method, ad = o.relocs[ix][24]
    equal((k, ad, t.rel[dest+24]), (1, 0, 0x4d9c150))
    name = key(o, method)
    check('SpotVisitor' in name and 'Expected3fmt' in name, 'visitor')
    a = t.rel[dest+24]
    equal(known(t, a)['raw_equal_bytes'], 25)
    _, raw, fields, _, _ = t.functions[name]
    (i, kind, lit, add), = fields
    equal((i, kind, add), (14, 2, -4))
    addr = 0x7d3a0d
    text = b'tuple struct Spot'
    equal(t.read('.rodata', addr, len(text)), text)
    owner = t.owners[name]
    datum(t, owner, lit, addr, 'Spot')
    body = bytearray(raw)
    struct.pack_into('<i', body, i, addr+add-a-i)
    equal(body, t.code(a))
    reject(equal, flip(body, i), t.code(a))
    print('Expected::fmt', hex(dest), hex(a), name, hex(addr), raw.hex(), body.hex())


def compare(t, obj, fn):
    name, raw, fields, ix, off = fn
    ref = t.code(START)
    equal((len(ref), len(raw), off, len(fields)), (1172, 1172, 0, 25))
    equal(raw, obj.bytes(ix))
    equal(instructions(t, 0x4a0da80)[0x92a], ('call', hex(START)))
    equal(instructions(t, START)[0xee], ('call', '0x4892290'))
    print('caller 0x4a0da80+0x92a', hex(START), hex(START+len(raw)), census.demangle([name])[0])
    plain_frame(t, obj, fn, START)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        check(k in (2, 4, 9) and ad == -4, 'RELA')
        equal(raw[i:i+4], bytes(4))
        mask.update(range(i, i+4))
        symbol = key(obj, s)
        if symbol not in bindings:
            dest = bindings[symbol] = ADDR[i]
            print('bind', hex(i), hex(dest), symbol)
            if i == 0xa8:
                expected(t, s, dest)
            elif i == 0xc0:
                check('Unexpected' in symbol and 'Display3fmt' in symbol, 'Display')
                equal((k, t.rel[dest]), (9, 0x5c4f380))
                equal(known(t, t.rel[dest])['raw_equal_bytes'], 705)
                print('Display GOT', hex(dest), hex(t.rel[dest]))
            elif k == 2 and i != 0xd6:
                datum(t, obj, s, dest, {0x26: 'vtable', 0x3fb: 'loc1096'}.get(i, hex(i)))
            else:
                edge(t, symbol, dest, k)
        struct.pack_into('<i', out, i, bindings[symbol]+ad-START-i)
        print('RELA', hex(i), k, ad, hex(bindings[symbol]))
    equal(len(bindings), len(ADDR))
    equal(len(mask), 4*len(fields))
    diff = [i for i, pair in enumerate(zip(raw, ref)) if pair[0] != pair[1]]
    check(set(diff) <= mask, 'outside RELA')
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
    reg.PINNED += ('spot.py', 'spot.rs', 'offline.log')
    reg.main()


def run(args):
    print('Linux x86-64 node #115', SHA, elftools.__version__, capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    original = BASE/'state'
    copy = ROOT/'work/i29/spot/state'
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
    files = load(ROOT/'work/i29/inline-a')
    for p, q in zip(files, load(ROOT/'work/i29/inline-b'), strict=True):
        check(not p.samefile(q) and p.read_bytes() == q.read_bytes(), 'paired CGU')
    print('16 paired post-ThinLTO CGUs equal')
    objs = [census.Obj(f) for f in files]
    t.functions = {f[0]: f for o in objs for f in o.funcs}
    t.owners = {f[0]: o for o in objs for f in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    def pick(market):
        fn, = [f for f in t.functions.values() if '12TwapSchedule' in f[0]
               and '9visit_seq' in f[0] and '15SeqDeserializer' in f[0] and market in f[0]]
        return fn
    perp = pick('PerpMarket')
    equal(len(perp[1]), 1065)
    reject(equal, len(perp[1]), len(t.code(START)))
    print('negative Perp', sha(perp[1]), 1065, len(t.code(START)))
    fn = pick('SpotMarket')
    out = compare(t, t.owners[fn[0]], fn)
    entry = dict(id=PREFIX+'4821900', label='Spot TwapSchedule byte sequence visitor (0x4821900)',
                 component='orderbook', target='node115', start=START, end=START+len(out),
                 boundary_basis='Complete node #115 FDE and CIE, paired post-ThinLTO STT_FUNC, '
                                'target-assisted ELF symbol placement',
                 target_body_sha256=sha(out), source_kind='first-party clean-room rebuild',
                 source=dict(path=REL+'/bodies.bin', encoding='binary', offset=0, body_sha256=sha(out)),
                 evidence=REL+'/windows.json', relocations=None)
    data = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=[entry])
    for name, content in [('bodies.bin', out), ('windows.json', (json.dumps(data, indent=2)+'\n').encode())]:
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
        prepare()
    else:
        run(args)

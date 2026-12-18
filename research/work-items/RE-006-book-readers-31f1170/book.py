"""Static placement of six Book readers (Linux x86-64 node #115)."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone
import elftools

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
BASE = ITEMS/'RE-008-fam-a-order-decoders'
REL = 'research/work-items/RE-006-book-readers-31f1170'
SHARD = ROOT/'research/byte-windows/fam-a-order-decoders.json'
sys.path.insert(0, str(ITEMS/'RE-006-twap-seq-1846b90'))
from tracker import (SHA, Target, byte_windows_io, census, check, datum, equal,
                     flip, helper, key, known, reject, sha, unwind, word)

ROWS = {13934: [(0x31f1170, 0x38a45d0), (0x325b610, 0x38aa820),
                (0x49c4280, 0x58ce000), (0x4ad3210, 0x58ccbe0)],
        2982: [(0x2fac6e0, 0x31f1170), (0x2fad290, 0x325b610)]}
RELAX = 'gottpoff-ie-le'


def load(root):
    deps = root/'x86_64-unknown-linux-gnu/release/deps'
    exe = deps.parent/'fam_a_decode_bin'
    linked, = [p for p in deps.glob('fam_a_decode_bin-*') if p.samefile(exe)]
    files = sorted(deps.glob(linked.name+'.fam_a_decode-*.rcgu.o.rcgu.o'))
    equal(len(files), 16)
    return files


def instructions(t, a):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return {p-a: (op, arg) for p, n, op, arg in md.disasm_lite(t.code(a), a)}


def witness(t):
    cold = instructions(t, 0x2fb0190)
    equal(cold[0x593], ('call', '0x3f11000'))
    equal(cold[0x136], ('cmp', 'byte ptr fs:[rbx + 0x10], 0'))
    equal(cold[0x178], ('inc', 'qword ptr fs:[rbx]'))
    equal(cold[0x12f][0], 'mov')
    offset = int(cold[0x12f][1].split(', ')[1], 16) - (1 << 64)
    equal(offset, -0x450)
    header, = [s for s in t.elf.iter_segments() if s['p_type'] == 'PT_TLS']
    check(-header['p_memsz'] <= offset < -16 and offset % 8 == 0, 'TLS bounds')
    for site in (0x3f11000, 0x4e39080):
        equal(known(t, site)['raw_equal_bytes'], 83)
        equal(instructions(t, site)[0x4e], ('mov', 'byte ptr [rax + 0x10], 1'))
    print('TLS witness', hex(0x2fb0190), cold[0x12f], cold[0x593], header['p_memsz'], offset)
    return offset


def tls(t, out, ref, off, symbol):
    check('RandomState3new4KEYS' in symbol, 'TLS symbol')
    raw = bytes(out)
    rex, op, modrm = raw[off-3:off]
    equal(modrm & 0xc7, 5)
    equal(raw[off:off+4], bytes(4))
    reg = (modrm >> 3) & 7
    if op == 0x8b:
        prefix = (0x48 | ((rex >> 2) & 1), 0xc7, 0xc0 | reg)
    else:
        equal((rex, op, reg), (0x48, 3, 7))
        prefix = (0x48, 0x8d, 0x80 | reg << 3 | reg)
    out[off-3:off] = bytes(prefix)
    struct.pack_into('<i', out, off, t.offset)
    rule = census.byte_progress.relaxation_bytes
    equal(rule(raw, ref, off, 22, RELAX), set(range(off-3, off)))
    for j in range(off-3, off):
        equal(rule(flip(raw, j), ref, off, 22, RELAX), None)
        equal(rule(raw, flip(ref, j), off, 22, RELAX), None)
    print('TLS', hex(off), symbol, raw[off-3:off+4].hex(), out[off-3:off+4].hex())


def accessor(t, obj, sym, dest):
    child = key(obj, sym)
    _, raw, fields, _, _ = t.functions[child]
    ref, out = t.code(dest), bytearray(raw)
    equal([(i, k, ad) for i, k, _, ad in fields], [(3, 22, -4), (43, 22, -4), (51, 4, -4)])
    for i, k, s, ad in fields:
        name = key(obj, s)
        if k == 22:
            tls(t, out, ref, i, name)
        else:
            check('internal_init_fn' in name, 'initializer')
            init = {0x3000c80: 0x3f11000, 0x484e0a0: 0x4e39080}[dest]
            struct.pack_into('<i', out, i, init+ad-dest-i)
            print('initializer', hex(init), name)
    equal(out, ref)
    print('accessor', child, hex(dest), sha(raw), sha(ref))


def data_ref(t, obj, fn, a, i, s, dest):
    if s['st_shndx'] == 'SHN_UNDEF':
        obj, s = t.extern[s.name]
    ix = s['st_shndx']
    data = obj.bytes(ix)
    if i == 0xa0:
        equal(data, bytes(1012))
        equal(len(obj.relocs[ix]), 253)
        for lo, hi in [(0, 900), (900, 972), (972, 1012)]:
            out = bytearray()
            for j in range(lo, hi, 4):
                k, label, add = obj.relocs[ix][j]
                equal((k, label['st_shndx'], label['st_value']), (2, fn[3], 0))
                check(0 <= lo+add-j < len(fn[1]), 'case')
                out.extend(struct.pack('<i', a+add-j-dest))
            ref = t.read('.rodata', dest+lo, len(out))
            equal(out, ref)
            for j in range(0, len(out), 4):
                reject(equal, flip(out, j), ref)
            print('dispatch', hex(dest+lo), len(out)//4, sha(out))
    elif i in (0x166b, 0x301, 0x163b, 0xa6d, 0xa76):
        equal(list(obj.relocs[ix]), [0])
        k, sym, add = obj.relocs[ix][0]
        equal(k, 1)
        ptr = t.rel[dest]
        raw = bytearray(data)
        if i == 0x163b:
            equal((len(raw), add), (8, 0))
            accessor(t, obj, sym, ptr)
        elif i in (0x166b, 0x301):
            equal(len(raw), 32)
            const = obj.bytes(sym['st_shndx'])[add:add+16]
            equal(const, b'\xff'*16)
            equal(const, t.read('.rodata', ptr, 16))
        else:
            path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2/src/raw/mod.rs'
            other, loc = t.extern[sym.name]
            start, size = loc['st_value'], word(data, 8)
            equal((size+1, add), (loc['st_size'], 0))
            source = other.bytes(loc['st_shndx'])[start:start+size]
            check(source.endswith(b'hashbrown-0.15.2/src/raw/mod.rs'), 'hashbrown')
            equal(t.read('.rodata', ptr, len(path)), path)
            struct.pack_into('<Q', raw, 8, len(path))
        equal(t.read('.data.rel.ro', dest, len(raw)), raw)
        print('record', hex(dest), hex(ptr), raw.hex())
    else:
        role = {0xc10: 'vtable', 0x3d: 'vtable', 0x9ef: 'loc1096', 0x2ef1: 'loc621',
                0x2efe: 'loc588', 0x2f0b: 'loc569', 0x2fa0: 'loc593', 0x2fbe: 'loc574'}
        datum(t, obj, s, dest, role.get(i, hex(i)))


def edge(t, name, dest, kind):
    if name == '_Unwind_Resume':
        helper(t, name, dest, 'resume', kind)
        return
    if kind == 9:
        if name == 'memcpy':
            equal(dest, 0x64df508)
            dyn = t.elf.get_section_by_name('.rela.dyn')
            rel, = [r for r in dyn.iter_relocations() if r['r_offset'] == dest]
            sym = t.elf.get_section(dyn['sh_link']).get_symbol(rel['r_info_sym'])
            equal((rel['r_info_type'], sym.name), (6, 'memcpy'))
            print('external memcpy GLOB_DAT', hex(dest))
            return
        if name not in t.functions:
            role = {0x64df4a0: 'free', 0x64dfca8: 'utf8', 0x64df848: 'sub',
                    0x64df520: 'add', 0x64df4c0: 'cleanup'}[dest]
            helper(t, name, dest, role, kind)
            return
        print('GOT', hex(dest), hex(t.rel[dest]))
        dest = t.rel[dest]
    _, raw, fields, _, _ = t.functions[name]
    ref = t.code(dest)
    print('callee', hex(dest), len(raw), len(ref), sha(raw), sha(ref))
    if len(raw) != len(ref):
        gaps = {0x4800900: (2982, 2661), 0x47ffe40: (2982, 2746),
                0x4852d60: (254, 417), 0x4857540: (254, 417)}
        equal((len(raw), len(ref)), gaps[dest])
        print('length gap', hex(dest))
        return
    mask = set()
    for i, k, s, ad in fields:
        check(k in (2, 4, 9, 22) and 0 <= i <= len(raw)-4, 'child RELA')
        mask.update(range(i, i+4))
    diff = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
    gaps = {0x2fac6e0: {720, 721, 722}, 0x2fad290: {720, 721, 722},
            0x30273d0: {26, 27}, 0x3010040: {38, 39}, 0x3014620: {38, 39}}
    equal(set(diff)-mask, gaps.get(dest, set()))
    print('child diff', diff, 'fields', [i for i, *_ in fields], 'outside', sorted(set(diff)-mask))


def compare(t, a, parent, obj, fn, col):
    name, raw, fields, idx, offset = fn
    ref = t.code(a)
    n = len(raw)
    equal((offset, len(ref), len(fields)), (0, n, 220 if n == 13934 else 72))
    equal(obj.bytes(idx), raw)
    ops = instructions(t, parent)
    hits = [p for p, (op, arg) in ops.items() if op in ('call', 'jmp') and arg == hex(a)]
    equal(hits, [0xc6 if n == 13934 else 0xef3])
    print('caller', hex(parent), hex(parent+hits[0]), ops[hits[0]], 'FDE', hex(a), hex(a+n), name)
    if n == 2982:
        equal(instructions(t, a)[0x9e2], ('call', '0x3f11000'))
        equal(instructions(t, a)[0x310], ('inc', 'qword ptr fs:[r13]'))
    unwind(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s)
        check(k in (2, 4, 9, 22) and raw[i:i+4] == bytes(4), 'RELA')
        special = ((0xee, 896), (0x27c, 968), (0x318, 12), (0x167a, 12), (0x1b00, 12))
        check(ad == -4 or (k == 2 and (i, ad) in special), 'addend')
        mask.update(range(i, i+4))
        if k == 22:
            equal((n, i), (2982, 0x2d3))
            tls(t, out, ref, i, symbol)
            mask.update(range(i-3, i))
            continue
        if symbol not in bindings:
            dest = t.labels[n, i][col]
            bindings[symbol] = dest
            print('bind', hex(i), hex(dest), symbol)
            if k == 2 and i != 0x1278:
                data_ref(t, obj, fn, a, i, s, dest)
            else:
                edge(t, symbol, dest, k)
        dest = bindings[symbol]
        struct.pack_into('<i', out, i, dest+ad-a-i)
        print('RELA', hex(i), k, ad, hex(dest))
    equal(len(bindings), sum(size == n for size, _ in t.labels))
    equal(len(mask), 4*len(fields)+(3 if n == 2982 else 0))
    equal(out, ref)
    reject(equal, out[:-1], ref)
    reject(equal, out+b'\x00', ref)
    for i in range(len(out)):
        reject(equal, flip(bytes(out), i), ref)
    for i, *_ in fields:
        bad = bytearray(out)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', bad, i)[0]+8)
        reject(equal, bad, ref)
    diff = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
    check(set(diff) <= mask, 'non-RELA')
    print('object', sha(raw), 'diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out), len(raw)-len(diff)


def register(changes):
    check(HERE == ROOT/REL, 'packet')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    for p in ('README.md', 'layout.txt', 'book.py', 'clock.rs', 'offline.log', 'windows.json', 'bodies.bin'):
        pins[REL+'/'+p] = sha((HERE/p).read_bytes())
    byte_windows_io.replace_windows(ROOT, changes, evidence_sha256=pins)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'l/src/book.rs'):
        print(path, sha((BASE/'state'/path).read_bytes()))

    t = Target()
    t.exchange = True
    for section in ('.data.rel.ro', '.gcc_except_table', '.plt'):
        sec = t.elf.get_section_by_name(section)
        t.sections[section] = sec['sh_addr'], sec.data()
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    t.coverage = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    t.labels = {}
    for line in (HERE/'layout.txt').read_text().splitlines():
        size, off, *values = [int(x, 0) for x in line.split()]
        equal(len(values), len(ROWS[size]))
        t.labels[size, off] = values
    t.offset = witness(t)
    one = load(args.first)
    for f, g in zip(one, load(args.second), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('16 paired post-ThinLTO CGUs equal')
    objs = [census.Obj(f) for f in one]
    t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((BASE/'census.json').read_bytes())['windows']}
    blob, changes, metrics = bytearray(), {}, []

    for n, col, a, parent in [(n, c, a, p) for n, rows in ROWS.items()
                              for c, (a, p) in enumerate(rows)]:
        obj, fn = next((o, f) for o in objs for f in o.funcs if len(f[1]) == n and
                       sha(f[1]) == old[a]['body_sha256'] and '10PerpMarket' in f[0])
        equal(census.demangle([fn[0]])[0], old[a]['symbol'])
        rel = [dict(offset=i, type=k, addend=ad, **({'relaxation': RELAX} if k == 22 else {}))
               for i, k, _, ad in fn[2]]
        equal(rel, old[a]['relocations'])
        out, count = compare(t, a, parent, obj, fn, col)
        prior = shard[a].get('prior_candidate', shard[a])
        equal(prior['evidence'], str(BASE.relative_to(ROOT))+'/census.json')
        equal(prior['source']['body_sha256'], sha(fn[1]))
        equal(prior['target_body_sha256'], sha(out))
        src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
        w = dict(component='orderbook', target='node115', start=a, end=a+n,
                 id=prior['id'], label=prior['label'], prior_candidate=prior,
                 target_body_sha256=sha(out), source=src, source_kind='first-party clean-room rebuild',
                 evidence=REL+'/windows.json', relocations=None,
                 boundary_basis='Complete #115 Book reader FDE, CFI, LSDA and rustc 1.95.0 post-ThinLTO '
                                'STT_FUNC with target-assisted ELF placement and applicable TLS relaxation')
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

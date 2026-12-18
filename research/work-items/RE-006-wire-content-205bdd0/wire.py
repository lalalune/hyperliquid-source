"""Node #115 OrderWireSerde / ModifyWire content reader placement."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
REL = 'research/work-items/RE-006-wire-content-205bdd0'
sys.path.insert(0, str(ITEMS/'RE-006-order-readers-19c5200'))
from readers import (SHA, BASE, SHARD, Target, byte_windows_io, census, check, datum, edge,
                     equal, flip, instructions, key, known, reject, sha, unwind, word,
                     capstone, elftools)

ROWS = {
    7077: ('OrderWireSerde', 143, [0x20d33f0, 0x3a67640]),
    3978: ('ModifyWire', 52, [0x20be860, 0x39bee00]),
    2949: ('ModifyWire', 47, [0x399ec30]),
    9426: ('OrderWireSerde', 139, [0x205bdd0, 0x3a780c0]),
}
SIZES = {
    0x3b83d70: (447, 417), 0x421ad40: (522, 527), 0x421af50: (371, 498),
    0x1ff30a0: (805, 887), 0x3975f90: (805, 887), 0x1ff3420: (1072, 1175),
    0x397fd50: (1072, 1175), 0x46f3570: (230, 228), 0x18bdbb0: (220, 218),
    0x30461f0: (220, 218),
}


def load(root):
    deps = root/'x86_64-unknown-linux-gnu/release/deps'
    exe = deps.parent/'deps_content_bin'
    linked, = [p for p in deps.glob('deps_content_bin-*') if p.samefile(exe)]
    files = sorted(deps.glob(linked.name+'.deps_content-*.rcgu.o.rcgu.o'))
    equal(len(files), 16)
    core, = deps.glob(linked.name+'.serde_core-*.serde_core.*-cgu.0.rcgu.o.rcgu.o')
    return files+[core]


def crossrefs(t):
    refs = {}
    for line in (HERE/'incoming.txt').read_text().splitlines():
        parent, site, dest = [int(x, 0) for x in line.split()]
        equal(instructions(t, parent)[site-parent], ('call', hex(dest)))
        refs.setdefault(dest, []).append((parent, site))
    equal(set(refs), {a for _, _, group in ROWS.values() for a in group})
    for a, hits in sorted(refs.items()):
        print('incoming', hex(a), [(hex(p), hex(i)) for p, i in hits])
    return refs


def data_ref(t, obj, fn, a, i, s, dest):
    if s['st_shndx'] == 'SHN_UNDEF':
        obj, s = t.extern[s.name]
    ix = s['st_shndx']
    data = obj.bytes(ix)
    rel = obj.relocs[ix]
    if not rel or len(data) == 16:
        return datum(t, obj, s, dest, hex(i))
    if len(rel) > 1:
        equal(len(data), 4*len(rel))
        equal(data, bytes(len(data)))
        out = bytearray()
        bounds = set(instructions(t, a))
        bases = [ad+4 for _, _, x, ad in fn[2] if key(obj, x) == key(obj, s)]
        equal(bases, [0, 60, 100, 180] if len(rel) == 53 else [0])
        for j in range(0, len(data), 4):
            base = max(b for b in bases if b <= j)
            k, label, ad = rel[j]
            equal((k, label['st_shndx'], label['st_value']), (2, fn[3], 0))
            check(ad-j+base in bounds, 'case boundary')
            out.extend(struct.pack('<i', a+ad-j-dest))
        ref = t.read('.rodata', dest, len(out))
        equal(out, ref)
        for j in range(0, len(out), 4):
            reject(equal, flip(out, j), ref)
        print('dispatch', hex(dest), len(rel), out.hex())
        return
    if len(data) == 24:
        k, ptr, add = rel[0]
        equal(k, 1)
        pos = ptr['st_value']+add
        path = obj.bytes(ptr['st_shndx'])[pos:pos+word(data, 8)]
        check(word(data, 16) in (1716, 1641, 1532), 'serde line')
        check(path.endswith(b'serde-1.0.229/src/private/de.rs'), 'path')
        path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde/src/private/de.rs'
        equal(t.read('.rodata', t.rel[dest], len(path)), path)
        data = data[:8]+struct.pack('<Q', len(path))+data[16:]
        equal(data, t.read('.data.rel.ro', dest, 24))
        print('location', hex(dest), path, data.hex())
        return
    equal(len(data), 32)
    if word(data, 8) == 8:
        equal(data, struct.pack('<QQQQ', 0, 8, 8, 0))
        equal(data, t.read('.data.rel.ro', dest, 32))
        k, ptr, add = rel[24]
        equal((k, add, t.rel[dest+24]), (1, 0, 0x5c4ef80))
        check('ExpectedInSeq' in ptr.name, 'sequence length')
        equal(known(t, 0x5c4ef80)['raw_equal_bytes'], 82)
        print('ExpectedInSeq', hex(dest), hex(t.rel[dest+24]), ptr.name)
        return
    if word(data, 16) == 8:
        return datum(t, obj, s, dest, 'vtable')
    equal(data, struct.pack('<QQQQ', 0, 0, 1, 0))
    equal(data, t.read('.data.rel.ro', dest, 32))
    kind, method, ad = rel[24]
    equal((kind, ad), (1, 0))
    name = key(obj, method)
    check('Expected3fmt' in name, 'Expected')
    target = t.rel[dest+24]
    _, raw, fields, _, _ = t.functions[name]
    (off, k, lit, add), = fields
    equal((len(raw), off, k, add), (25, 14, 2, -4))
    ref = t.code(target)
    addr = target+off-add+struct.unpack_from('<i', ref, off)[0]
    datum(t, t.owners[name], lit, addr, 'expected')
    out = bytearray(raw)
    struct.pack_into('<i', out, off, addr+add-target-off)
    equal(out, ref)
    reject(equal, flip(out, off), ref)
    print('Expected', hex(dest), hex(target), hex(addr), name, raw.hex(), out.hex())


def callee(t, name, dest, kind):
    if dest in (0x64df770, 0x64df4a0):
        va, tag, size = {0x64df770: (0x1680bd0, 'expect_failed', 52),
                         0x64df4a0: (0x635de30, '_rjem_je_sdallocx', 165)}[dest]
        equal((kind, t.rel[dest]), (9, va))
        check(name.endswith(tag), 'GOT name')
        equal(known(t, va)['raw_equal_bytes'], size)
        print('GOT', hex(dest), hex(va), tag)
    elif dest == 0x269f230:
        _, raw, fields, _, _ = t.functions[name]
        ref = t.code(dest)
        equal((len(raw), len(ref)), (371, 371))
        mask = {j for i, *_ in fields for j in range(i, i+4)}
        diff = [i for i in range(371) if raw[i] != ref[i]]
        equal(set(diff)-mask, {295})
        print('helper gap', hex(dest), sha(raw), sha(ref), diff, 'outside', 295, raw[295], ref[295])
    elif (t.rel[dest] if kind == 9 else dest) in SIZES:
        if kind == 9:
            print('GOT extent', hex(dest), hex(t.rel[dest]))
            dest = t.rel[dest]
        _, raw, fields, _, _ = t.functions[name]
        ref = t.code(dest)
        equal((len(raw), len(ref)), SIZES[dest])
        print('extent gap', hex(dest), len(raw), len(ref), sha(raw), sha(ref))
    else:
        edge(t, name, dest, kind)


def compare(t, a, obj, fn, col):
    name, raw, fields, idx, offset = fn
    ref = t.code(a)
    n = len(raw)
    equal((offset, len(ref), len(fields)), (0, n, ROWS[n][1]))
    equal(obj.bytes(idx), raw)
    print('FDE', hex(a), hex(a+n), name)
    unwind(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s).removeprefix('unlikely.')
        check(k in (2, 4, 9) and raw[i:i+4] == bytes(4), 'RELA')
        if ad != -4:
            check(k == 2 and ad in (56, 96, 176) and symbol in bindings, 'table addend')
        mask.update(range(i, i+4))
        if symbol not in bindings:
            dest = t.labels[n, i][col]
            bindings[symbol] = dest
            print('bind', hex(i), hex(dest), symbol)
            if k == 2 and symbol not in t.functions:
                data_ref(t, obj, fn, a, i, s, dest)
            else:
                callee(t, symbol, dest, k)
        dest = bindings[symbol]
        if dest in t.incoming:
            check((a, a+i-1) in t.incoming[dest], 'cross-reader call')
            equal(t.functions[symbol][1], t.raw[dest])
            t.links.add((a, a+i-1, dest))
        struct.pack_into('<i', out, i, dest+ad-a-i)
        print('RELA', hex(i), k, ad, hex(dest))
    equal(len(bindings), sum(size == n for size, _ in t.labels))
    equal(len(mask), 4*len(fields))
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
    for p in ('README.md', 'layout.txt', 'wire.py', 'incoming.txt', 'offline.log', 'windows.json', 'bodies.bin'):
        pins[REL+'/'+p] = sha((HERE/p).read_bytes())
    byte_windows_io.replace_windows(ROOT, changes, evidence_sha256=pins)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs'):
        print(path, sha((BASE/'wires'/path).read_bytes()))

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
        equal(len(values), len(ROWS[size][2]))
        t.labels[size, off] = values
    t.incoming = crossrefs(t)
    t.links = set()
    one = load(args.first)
    for f, g in zip(one, load(args.second), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('17 paired post-ThinLTO CGUs equal')
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((BASE/'census.json').read_bytes())['windows']}
    blob, changes, metrics = bytearray(), {}, []
    selected = {}
    t.raw = {}
    objs = [census.Obj(f) for f in one]
    t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
    t.owners = {fn[0]: o for o in objs for fn in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    current = {}
    for n, (record, _, group) in ROWS.items():
        for a in group:
            obj, fn = next((o, f) for o in objs for f in o.funcs if len(f[1]) == n and
                           sha(f[1]) == old[a]['body_sha256'] and
                           census.demangle([f[0]])[0] == old[a]['symbol'])
            check('::types::'+record in old[a]['symbol'], 'record')
            equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
            print('candidate', hex(a), old[a]['symbol'])
            current[a] = obj, fn
            selected[a] = n
            t.raw[a] = fn[1]
    for a, (obj, fn) in current.items():
        n = len(fn[1])
        col = ROWS[n][2].index(a)
        out, count = compare(t, a, obj, fn, col)
        prior = shard[a].get('prior_candidate', shard[a])
        equal(prior['evidence'], str(BASE.relative_to(ROOT))+'/census.json')
        equal(prior['source']['body_sha256'], sha(fn[1]))
        equal(prior['target_body_sha256'], sha(out))
        src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
        w = dict(component='orderbook', target='node115', start=a, end=a+n,
                 id=prior['id'], label=prior['label'], prior_candidate=prior,
                 target_body_sha256=sha(out), source=src, source_kind='first-party clean-room rebuild',
                 evidence=REL+'/windows.json', relocations=None,
                 boundary_basis='Complete #115 orderbook reader FDE, CFI, LSDA and rustc 1.95.0 post-ThinLTO '
                                'STT_FUNC with target-assisted ELF placement')
        check(shard[a] in (prior, w), 'prior candidate')
        changes[w['id']] = w
        metrics.append(dict(start=a, raw_sha256=sha(fn[1]), raw_equal=count,
                            placed_equal=n, fields=len(fn[2])))
        blob.extend(out)
    equal(len(set(t.raw.values())), 4)
    equal(t.links, {(p, i, a) for a, refs in t.incoming.items() for p, i in refs if p in selected})
    equal(t.links, {(0x20be860, 0x20bec59, 0x205bdd0),
                    (0x39bee00, 0x39bf1f9, 0x3a780c0),
                    (0x399ec30, 0x399efb5, 0x3a67640)})
    for p, i, a in sorted(t.links):
        print('internal', hex(p), hex(i), hex(a))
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

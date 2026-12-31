"""Check OrderWire wrappers and key visitors against the same compiled reader."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-006-order-links-2893d90'
sys.path.insert(0, str(ROOT/'research/work-items/RE-006-twap-content-2037380'))
from twap import (SHA, BASE, Target, byte_windows_io, census, check, equal, flip, instructions,
                  key, reject, sha, capstone, elftools, load, plain_frame)

# Wrapper, name, slice, content reader, key visitor, tables, custom error.
ORDERS = [
    (0x2893d90, 0x5ff577, 0x6440458, 0x205bdd0, 0x2869600, 0x5f85bc, 0x18bdbb0),
    (0x3be4410, 0x7bac44, 0x64763a0, 0x3a780c0, 0x3bd0ff0, 0x7b237c, 0x30461f0),
    (0x5179d50, 0x91e9dc, 0x64a33b8, 0x5709dc0, 0x5171cc0, 0x91c774, 0x4891cf0),
    (0x2893c80, 0x5ff577, 0x6440458, 0x20d33f0, 0x28694e0, 0x5f8544, 0x2e325b0),
    (0x3be4300, 0x7bac44, 0x64763a0, 0x3a67640, 0x3bd1110, 0x7b23f4, 0x46f3570),
]


def keys(t, obj, fn, a, addr):
    (_, _, s, _), (_, _, other, _) = fn[2]
    ix = s['st_shndx']
    equal(other['st_shndx'], ix)
    equal(obj.bytes(ix), bytes(120))
    equal(sorted(obj.relocs[ix]), list(range(0, 120, 4)))
    bounds = set(instructions(t, a))
    out = bytearray()
    cases = []
    for i in range(0, 120, 4):
        k, label, ad = obj.relocs[ix][i]
        equal((k, label['st_shndx'], label['st_value']), (2, fn[3], 0))
        dest = ad-i+(40 if i >= 40 else 0)
        check(dest in bounds, 'case boundary')
        cases.append(dest)
        out.extend(struct.pack('<i', a+ad-addr-i))
    ref = t.read('.rodata', addr, 120)
    equal(out, ref)
    for i in range(0, 120, 4):
        reject(equal, flip(out, i), ref)
    # The same table shape has different short keys and miss tags.
    order = len(fn[1]) == 278
    short = 'abpsrtc' if order else 'absrmt'
    miss = 242 if order else 220
    ops = instructions(t, a)
    equal(ops[3], ('dec', 'rdx'))
    equal(ops[6], ('cmp', 'rdx, 9'))
    equal(ops[10], ('ja', hex(a+miss)))
    equal(ops[41], ops[10])
    equal(ops[miss], ('mov', f'cl, {len(short)}'))
    for i, off in enumerate(cases[10:]):
        char = chr(97+i)
        if char in short:
            tag = short.index(char)
            equal(ops[off], ('mov', f'cl, {tag}') if tag else ('xor', 'ecx, ecx'))
        else:
            equal(off, miss)
    print('dispatch', hex(addr), cases, out.hex())


def wrapper(t, obj, fn, row):
    a, name, fields, reader, visitor, tables, error = row
    symbols = [s for _, _, s, _ in fn[2]]
    title, array, child, convert, custom = symbols
    equal(obj.bytes(title['st_shndx']), b'OrderWireSerde')
    equal(t.read('.rodata', name, 14), b'OrderWireSerde')
    ix = array['st_shndx']
    data = obj.bytes(ix)
    equal(data, t.read('.data.rel.ro', fields, 224))
    equal(sorted(obj.relocs[ix]), list(range(0, 224, 16)))
    labels = []
    for i in range(0, 224, 16):
        k, ptr, ad = obj.relocs[ix][i]
        equal((k, ad, ptr['st_value']), (1, 0, 0))
        n, = struct.unpack_from('<Q', data, i+8)
        label = obj.bytes(ptr['st_shndx'])[:n]
        equal(label, t.read('.rodata', t.rel[fields+i], n))
        labels.append(label.decode())
    equal(labels, 'a asset b isBuy limitPx p s sz r reduceOnly orderType t c cloid'.split())
    print('record', hex(name), hex(fields), labels)
    equal(t.rel[0x64e4cf8], 0x3b83d70)
    ops = instructions(t, a)
    equal(ops[44], ('call', hex(reader)))
    equal(ops[fn[2][3][0]+4], ('cmp', 'word ptr [rsp], 0x1a2'))
    equal(ops[fn[2][4][0]-1], ('call', hex(error)))
    for sym, target, tag, want in [(convert, 0x3b83d70, 'try_from', (447, 417)),
                                   (custom, error, 'custom', (220, 218) if len(fn[1]) == 277 else (230, 228))]:
        check(tag in sym.name, tag)
        raw, ref = t.functions[sym.name][1], t.code(target)
        equal((len(raw), len(ref)), want)
        print('extent gap', sym.name, hex(target), want, sha(raw), sha(ref))
    return t.functions[child.name]


def place(t, obj, fn, a, dests):
    name, raw, fields, ix, off = fn
    n = len(raw)
    ref = t.code(a)
    equal((off, len(ref), obj.bytes(ix)), (0, n, raw))
    plain_frame(t, obj, fn, a)
    expected = [(19, 2, -4), (50, 2, 36)] if n in (247, 278) else [
        (14, 2, -4), (21, 2, -4), (45, 4, -4), (113 if n == 277 else 101, 9, -4), (n-9, 4, -4)]
    equal([(i, k, ad) for i, k, s, ad in fields], expected)
    out = bytearray(raw)
    print('FDE', hex(a), hex(a+n), name)
    for (i, k, s, ad), dest in zip(fields, dests, strict=True):
        equal(raw[i:i+4], bytes(4))
        struct.pack_into('<i', out, i, dest+ad-a-i)
        print('RELA', i, k, key(obj, s), ad, hex(dest))
    equal(out, ref)
    reject(equal, out[:-1], ref)
    reject(equal, out+b'\x00', ref)
    for i in range(n):
        reject(equal, flip(out, i), ref)
    for i, *_ in fields:
        bad = bytearray(out)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', bad, i)[0]+4)
        reject(equal, bad, ref)
    diff = [i for i in range(n) if raw[i] != ref[i]]
    print('object', sha(raw), 'diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out), n-len(diff)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    t = Target()
    sec = t.elf.get_section_by_name('.data.rel.ro')
    t.sections[sec.name] = sec['sh_addr'], sec.data()
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    one = load(args.first)
    for f, g in zip(one, load(args.second), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('17 paired post-ThinLTO CGUs equal')
    objs = [census.Obj(f) for f in one]
    t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
    owners = {fn[0]: o for o in objs for fn in o.funcs}
    shard = {w['start']: w for w in json.loads((ROOT/'research/byte-windows/fp-orderbook.json').read_bytes())['windows']}
    blob, changes, metrics = bytearray(), {}, []
    incoming = {}
    for line in (HERE/'incoming.txt').read_text().splitlines():
        p, site, a = [int(x, 0) for x in line.split()]
        equal(instructions(t, p)[site-p], ('call', hex(a)))
        incoming.setdefault(a, []).append((p, site))
        print('xref', hex(p), hex(site), hex(a))
    for row in ORDERS + [(None, None, None, 0x56b0e30, 0x5171440, 0x91c6a4, None)]:
        wrap, title, labels, reader, visitor, table, error = row
        record = 'OrderWireSerde' if wrap else 'TwapWireSerde'
        codec = 'rmp_serde' if len(t.code(reader)) in (9426, 7095) else 'serde_json'
        check(len(incoming[visitor]) == 2, 'visitor xrefs')
        if wrap:
            equal(len(incoming[wrap]), 2)
        for a in ([wrap, visitor] if wrap else [visitor]):
            prior = shard[a].get('prior_candidate', shard[a])
            equal(prior['component'], 'orderbook')
            fn, = [f for f in t.functions.values() if codec in f[0] and
                   ('9OrderWire' if a == wrap else record) in f[0] and
                   len(f[1]) == len(t.code(a)) and sha(f[1]) == prior['source']['body_sha256']]
            obj = owners[fn[0]]
            if a == wrap:
                child = wrapper(t, obj, fn, row)
                dests = [title, labels, reader, 0x64e4cf8, error]
            else:
                if not wrap:
                    child, = [f for f in t.functions.values() if len(f[1]) == 7095 and record in f[0]]
                check(record in child[0] and 'deserialize_struct' in child[0], 'reader')
                equal(len(child[1]), len(t.code(reader)))
                if reader < 0x559ac10:
                    packet = ROOT/'research/work-items/RE-006-wire-content-205bdd0'
                    match, = [c for c in json.loads((packet/'windows.json').read_bytes())['comparisons']
                              if c['start'] == reader]
                    equal(sha(child[1]), match['raw_sha256'])
                    equal(len(child[1]), match['placed_equal'])
                sites = [(reader, reader+i-1) for i, k, s, ad in child[2] if k == 4 and s.name == fn[0]]
                equal(len(sites), 2)
                equal(sites, incoming[a])
                keys(t, obj, fn, a, table)
                dests = [table, table]
            out, count = place(t, obj, fn, a, dests)
            equal(prior['target_body_sha256'], sha(out))
            src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
            w = dict(prior, prior_candidate=prior, source=src, evidence=REL+'/windows.json',
                     relocations=None, boundary_basis='Complete #115 FDE, CFI and rustc 1.95.0 '
                     'post-ThinLTO STT_FUNC with target-assisted ELF placement')
            check(shard[a] in (prior, w), 'prior candidate')
            changes[w['id']] = w
            metrics.append(dict(start=a, raw_sha256=sha(fn[1]), raw_equal=count,
                                placed_equal=len(out), fields=len(fn[2])))
            blob.extend(out)
    equal({w['start'] for w in changes.values()}, set(incoming))
    equal(len(changes), 11)
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=[],
                  replacements=list(changes.values()), comparisons=metrics)
    for name, data in [('windows.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', blob)]:
        if args.generate:
            (HERE/name).write_bytes(data)
        equal((HERE/name).read_bytes(), data)
    print('FDEs', len(metrics), 'raw, placed, fields',
          [sum(w[k] for w in metrics) for k in ('raw_equal', 'placed_equal', 'fields')])
    if args.register:
        equal(HERE, ROOT/REL)
        pins = json.loads((ROOT/"research/byte-windows.json").read_bytes())["evidence_sha256"]
        for p in ("README.md", "links.py", "incoming.txt", "offline.log", "windows.json", "bodies.bin"):
            pins[REL+"/"+p] = sha((HERE/p).read_bytes())
        byte_windows_io.replace_windows(ROOT, changes, evidence_sha256=pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())

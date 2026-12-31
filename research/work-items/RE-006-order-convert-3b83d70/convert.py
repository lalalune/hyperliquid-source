"""OrderWire::try_from with two owned decimal inputs, #115."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-006-order-convert-3b83d70'
sys.path.insert(0, str(ROOT/'research/work-items/RE-006-wire-content-205bdd0'))
from wire import (SHA, Target, census, check, equal, flip, instructions, reject, sha,
                  unwind, capstone, elftools, load, callee)

A = 0x3b83d70
PREFIX = 'node115-re006-convert-'
WRAPPERS = {0x2893d90: 113, 0x3be4410: 113, 0x5179d50: 113, 0x2893c80: 101, 0x3be4300: 101}


def candidate(files):
    objs = [census.Obj(f) for f in files]
    (obj, fn), = [(o, f) for o in objs for f in o.funcs
                  if '9OrderWire' in f[0] and '14OrderWireSerde' in f[0] and '8try_from' in f[0]]
    return objs, obj, fn


def register():
    equal(ROOT/REL, HERE)
    sys.path.insert(0, str(ROOT/'research/work-items/RE-006-node115-orderbook-fde-rebuild'))
    import register as registry
    registry.PACKET, registry.PREFIX = REL, PREFIX
    registry.PINNED = ('README.md', 'windows.json', 'bodies.bin', 'raw.bin', 'convert.py',
                       'build.sh', 'offline.log')
    registry.main()


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'src/types.rs'):
        print(path, sha((ROOT/'work/i74/model/wires'/path).read_bytes()))
    t = Target()
    for section in ('.data.rel.ro', '.gcc_except_table', '.plt'):
        sec = t.elf.get_section_by_name(section)
        t.sections[section] = sec['sh_addr'], sec.data()
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    t.coverage = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    base = candidate(load(args.baseline))[2]
    one = load(args.first)
    for f, g in zip(one, load(args.second), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('17 paired post-ThinLTO CGUs equal')
    objs, obj, fn = candidate(one)
    name, raw, fields, ix, off = fn
    ref = t.code(A)
    equal((off, obj.bytes(ix), len(raw), len(ref)), (0, raw, 417, 417))
    equal((base[0], len(base[1])), (name, 447))
    reject(equal, base[1], ref)
    print('baseline', len(base[1]), sha(base[1]), 'new', len(raw), sha(raw), name)
    equal(t.rel[0x64e4cf8], A)
    for p, i in WRAPPERS.items():
        code = t.code(p)
        equal(code[i-2:i], b'\xff\x15')
        equal(p+i+4+struct.unpack_from('<i', code, i)[0], 0x64e4cf8)
        equal(instructions(t, p)[i+4], ('cmp', 'word ptr [rsp], 0x1a2'))
        # Match the target call with a reference from the very same build.
        wrapper, = [f for o in objs for f in o.funcs if len(f[1]) == len(code)
                    and any(j == i and k == 9 and s.name == name for j, k, s, ad in f[2])]
        equal(sha(wrapper[1]), next(w['raw_sha256'] for w in json.loads(
            (HERE.parent/'RE-006-order-links-2893d90/windows.json').read_bytes())['comparisons']
            if w['start'] == p))
        print('caller', hex(p), hex(p+i-2), 'GOT 0x64e4cf8', hex(A), sha(wrapper[1]))
    unwind(t, obj, fn, A)
    equal([(i, k, ad) for i, k, s, ad in fields],
          [(56, 9, -4), (89, 9, -4), (276, 9, -4), (405, 9, -4), (413, 4, -4)])
    parser = fields[0][2].name
    check(parser.endswith('12parse_scaled'), 'decimal helper')
    helper, = [f for o in objs for f in o.funcs if f[0] == parser]
    equal(t.rel[0x64e4d00], 0x3be4ba0)
    target = t.code(0x3be4ba0)
    reject(equal, helper[1], target)
    equal(target[42:44], b'\xff\x15')
    equal(0x3be4ba0+48+struct.unpack_from('<i', target, 44)[0], 0x64e95c0)
    equal(t.rel[0x64e95c0], 0x5c44210)
    exact = t.coverage[0x5c44210]
    equal((exact['id'], exact['bytes']), ('node115-vendor-5c44210', 210))
    equal(sha(t.code(0x5c44210)), exact['target_body_sha256'])
    equal(instructions(t, 0x3be4ba0)[52], ('cmp', 'eax, 6'))
    print('parser edge 0x3be4bca 0x64e95c0 0x5c44210', exact['id'], exact['target_body_sha256'])
    print('parser gap', len(helper[1]), sha(helper[1]), len(target), sha(target))
    bindings = {parser: 0x64e4d00, '_rjem_je_sdallocx': 0x64df4a0, '_Unwind_Resume': 0x63f0a50}
    out = bytearray(raw)
    allowed = set()
    for i, k, s, ad in fields:
        dest = bindings[s.name]
        if s.name != parser:
            callee(t, s.name, dest, k)
        equal(raw[i:i+4], bytes(4))
        allowed.update(range(i, i+4))
        struct.pack_into('<i', out, i, dest+ad-A-i)
        print('RELA', i, k, s.name, ad, hex(dest))
    equal(out, ref)
    reject(equal, out[:-1], ref)
    reject(equal, out+b'\x00', ref)
    for i in range(len(raw)):
        reject(equal, flip(out, i), ref)
    for i, *_ in fields:
        bad = bytearray(out)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', bad, i)[0]+8)
        reject(equal, bad, ref)
    diff = [i for i in range(len(raw)) if raw[i] != ref[i]]
    check(set(diff) <= allowed, 'non-RELA')
    print('FDE', hex(A), hex(A+len(out)), 'raw equal', len(raw)-len(diff),
          'diff', diff, 'placed', sha(out), 'diff []')
    w = dict(id=PREFIX+'3b83d70', component='orderbook', target='node115', start=A, end=A+len(out),
             label='OrderWire::try_from with owned price and size (0x3b83d70)',
             target_body_sha256=sha(out), source_kind='Independent Rust 1.95.0 rebuild',
             source=dict(path=REL+'/bodies.bin', encoding='binary', offset=0, body_sha256=sha(out)),
             boundary_basis='Complete #115 FDE, CFI, LSDA and post-ThinLTO STT_FUNC with target-assisted placement',
             evidence=REL+'/windows.json', relocations=None)
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=[w],
                  raw_sha256=sha(raw), differences=diff,
                  fields=[dict(offset=i, type=k, addend=ad, symbol=s.name, address=bindings[s.name])
                          for i, k, s, ad in fields])
    for file, data in [('windows.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                       ('raw.bin', raw), ('bodies.bin', out)]:
        if args.generate:
            (HERE/file).write_bytes(data)
        equal((HERE/file).read_bytes(), data)
    if args.register:
        register()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for arg in ('baseline', 'first', 'second'):
        parser.add_argument(arg, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())

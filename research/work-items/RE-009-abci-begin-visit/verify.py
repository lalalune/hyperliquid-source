"""RE-009 #3923. Begin-block parallel traversal of mutable 288-byte entries."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'lists', 'research/work-items/RE-009-abci-row-lists/verify.py')
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = lists.base, lists.fold, lists.prior
ROOT, OTHER = 0x5b34c40, 0x5b3ad50
ROUTES = [
    (0x54b66b0, 0x54b87ff, 0x5b35340, 0x5b35415, 0x5b354a6, 0x59eeab0,
     0x59e5780, 0x5445e40, ROOT, 0x5942dc0, 0x4de1240),
    (0x54b66b0, 0x54b880a, 0x5b34420, 0x5b344ef, 0x5b34516, 0x59eef80,
     0x59e65e0, 0x5446370, OTHER, 0x5943f40, 0x4de3340),
]


def trace(t, route):
    host, site, driver, split, leaf, worker, join, job, bridge, visit, remove = route
    steps = []
    for a, pc, dest in [
            (host, site, driver), (driver, split, worker), (driver, leaf, visit),
            (worker, worker+0x1e, join), (worker, worker+0x55, join),
            (join, join+0x1f6, visit), (join, join+0x27c, worker),
            (join, join+0x39f, job), (job, job+0x47, bridge),
            (bridge, bridge+0x46, visit), (bridge, bridge+0x11d, worker),
            (visit, visit+0x2ca, remove)]:
        ins, d = base.edges(t, a)[pc-a+1]
        require(ins.address == pc and d == dest and
                ins.mnemonic == ('jmp' if a == worker else 'call'), hex(pc))
        steps.append(dict(start=hex(a), length=len(t.body(a)), site=hex(pc),
                          raw=ins.bytes.hex(), dest=hex(d)))
    return steps


def measure(t, image, objects, fs, unit):
    code, fields = unit[2:]
    native = t.body(ROOT)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(native) == len(code) == 327 and result['relocation_qualified'], result)
    direct = {0x47: (0x5942dc0, '5visit17h'), 0x71: (0x5bbd780, 'FnOnce9call_once'),
              0x11e: (0x59eeab0, 'in_worker17h')}
    got = {0x91: (0x64e4e70, 0x5bbc210, 'global_registry'),
           0x143: (0x64df6b8, 0x1680e80, 'panic_fmt')}
    decoded, linked, links = base.edges(t, ROOT), bytearray(code), []
    require(set(decoded) == set(direct) | set(got) | {0x131, 0x138} ==
            {f[0] for f in fields}, 'operand set')
    for field in fields:
        pos, kind, add, ref, *_ = field
        ins, va = decoded[pos]
        require(add == -4 and code[pos:pos+4] == bytes(4), 'relocation')
        row = dict(offset=pos, instruction=hex(ins.address), target=hex(va),
                   raw=ins.bytes.hex(), symbol=base.parallel.stable(ref))
        if pos in direct or pos in got:
            if pos in direct:
                dest, token = direct[pos]
                require(va == dest and kind == 4, 'direct')
            else:
                slot, dest, token = got[pos]
                require(va == slot and kind == 9 and t.relative[slot] == dest, 'GOT')
                row['destination'] = hex(dest)
            require(ins.mnemonic == 'call' and token in ref, ref)
            child = fs[ref.removeprefix('.text.')]
            row.update(source_length=len(child[2]), target_length=len(t.body(dest)),
                       qualifies=prior.qualifies(child[2], t.body(dest), child[3]))
        else:
            require(kind == 2 and ins.mnemonic == 'lea', 'data')
            if pos == 0x131:
                obj, idx, off = base.parallel.prior.data(objects, unit[0], *field[3:])
                require(va == 0x93ebae and obj.read(idx)[off:] == b'mid > len' ==
                        t.read(va, 9), 'panic message')
                row['text'] = 'mid > len'
            else:
                require(va == 0x64bcc08, 'location slot')
                bound = base.parallel.bind_constant(t, objects, unit, field, va)
                require(bound['location'].endswith('/rayon/src/slice/mod.rs:984:40'), bound)
                row['location'] = base.parallel.crate_path(bound['location'])
                row['target_path_address'] = hex(t.relative[va])
        links.append(row)
        struct.pack_into('<i', linked, pos, va-ROOT-pos-4)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(ROOT)
    require(unwind.cause(src, dst) == 'equal' and src['lsda'] == dst['lsda'] is None, 'CFI')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')
    twin = base.edges(t, OTHER)
    require(twin.keys() == decoded.keys() and
            [p for p in sorted(twin) if twin[p][1] != decoded[p][1]] == [0x47, 0x11e], 'twin')
    for pos in (0x47, 0x11e):
        corrupt = bytearray(native)
        struct.pack_into('<i', corrupt, pos, twin[pos][1]-ROOT-pos-4)
        require(compare(code, corrupt, relocs)['relocation_qualified'] and linked != corrupt, 'swap')
    return dict(start=ROOT, end=ROOT+len(code), fde=t.fdes[ROOT], symbol=base.parallel.stable(unit[1]),
                source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(native),
                comparison=result, relocations=relocs, bindings=links, source_frame=src, target_frame=dst)


def replay(t, tmp, deps):
    source = (HERE/'visit.rs').read_text()
    image = unwind.Image(t.data)
    routes = [trace(t, route) for route in ROUTES]
    def build(name, text):
        objs, fs = lists.build(tmp/name, deps, text, 8)
        unit, = [u for s, u in fs.items() if 'bridge_producer_consumer6helper17h' in s]
        return objs, fs, unit
    def run(name):
        objs, fs, unit = build(name, source)
        return unit[2], measure(t, image, objs, fs, unit)
    code, row = run('first')
    require((code, row) == run('repeat'), 'repeat')
    hits = sorted(a for a, f in t.fdes.items() if f['end']-a == len(code)
                  and compare(code, t.body(a), row['relocations'])['relocation_qualified'])
    require(hits == [ROOT, OTHER], hits)
    print('hits', list(map(hex, hits)), 'selected', hex(ROOT))
    r = row['comparison']
    print('raw', r['raw_equal_bytes'], '/', len(code), 'outside', r['equal_non_relocation_bytes'],
          'fields', len(row['bindings']), 'CFI equal, no LSDA')
    print('327 one-bit changes and two same-shape destination swaps rejected')
    for b in row['bindings']:
        print(hex(b['offset']), b['target'], b.get('qualifies', b.get('text', b.get('location'))))
    wide = source.replace('[u64; 36]', '[u64; 37]')
    require(wide != source, 'stride control')
    _, _, bad = build('wide', wide)
    require(not prior.qualifies(bad[2], t.body(ROOT), bad[3]), 'wide')
    print('296-byte stride rejected, candidate length', len(bad[2]))
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=[row],
                      hits=hits, routes=routes, wide_length=len(bad[2]))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)

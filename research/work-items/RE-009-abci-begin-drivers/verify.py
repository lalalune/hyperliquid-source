"""RE-009 #3923. Begin-block grouped and flat slice drivers."""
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

spec = importlib.util.spec_from_file_location(
    'visit', 'research/work-items/RE-009-abci-begin-visit/verify.py')
visit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visit)
FLAT, GROUP, OTHER = 0x5b34420, 0x5b35340, 0x5b3d500
LENGTH = {FLAT: 280, GROUP: 651}
TLS = (0x5bbd780, 'FnOnce9call_once')
REGISTRY = (0x64e4e70, 0x5bbc210, 'global_registry')
DIRECT = {
    FLAT: {0x15: TLS, 0xd0: (0x59eef80, 'in_worker17h'), 0xf7: (0x5943f40, '6direct17h')},
    GROUP: {0x43: TLS, 0xd6: (0x59eeab0, 'in_worker17h'), 0x167: (0x5942dc0, '5visit17h'),
            0x18e: TLS, 0x25c: (0x59ee600, 'in_worker17h')},
}
GOT = {FLAT: {0x2b: REGISTRY},
       GROUP: {0x112: REGISTRY, 0x1b2: REGISTRY, 0x287: (0x64df6b8, 0x1680e80, 'panic_fmt')}}


def recursion(t):
    paths = []
    for driver, worker, join in [(GROUP, 0x59ee600, 0x59e2910), (OTHER, 0x59ef100, 0x59e3620)]:
        for a, p, dest in [(driver, 0x25c, worker), (worker, 0x1f, join),
                           (worker, 0x56, join), (join, 0x196, driver)]:
            ins, va = base.edges(t, a)[p]
            require(va == dest and ins.mnemonic == ('jmp' if a == worker else 'call'), hex(a))
            paths.append(dict(start=hex(a), length=len(t.body(a)), site=hex(ins.address),
                              raw=ins.bytes.hex(), dest=hex(dest)))
    return paths


def measure(t, image, objects, fs, unit, a, offset):
    code, fields = unit[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(native) == len(code) == LENGTH[a] and result['relocation_qualified'], result)
    direct, got = DIRECT[a], GOT[a]
    data = {0x275, 0x27c} if a == GROUP else set()
    decoded, linked, links = base.edges(t, a), bytearray(code), []
    require(set(decoded) == set(direct) | set(got) | data ==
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
            if pos == 0x275:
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
        struct.pack_into('<i', linked, pos, va-a-pos-4)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require(unwind.cause(src, dst) == 'equal' and src['lsda'] == dst['lsda'] is None, 'CFI')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')

    hits = sorted(b for b, f in t.fdes.items() if f['end']-b == len(code)
                  and prior.qualifies(code, t.body(b), fields))
    require(hits == ([GROUP, OTHER] if a == GROUP else [FLAT]), hits)
    if a == GROUP:
        twin = base.edges(t, OTHER)
        require(twin.keys() == decoded.keys() and
                [p for p in decoded if twin[p][1] != decoded[p][1]] == [0x25c], 'twin')
        swaps = {0x25c: twin[0x25c][1], 0x167: 0x5943f40}
    else:
        swaps = {0xd0: 0x59eeab0, 0xf7: 0x5942dc0}
    for pos, dest in swaps.items():
        corrupt = bytearray(native)
        struct.pack_into('<i', corrupt, pos, dest-a-pos-4)
        require(compare(code, corrupt, relocs)['relocation_qualified'] and linked != corrupt, 'swap')
    return dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                source_offset=offset, source_body_sha256=sha(code), target_body_sha256=sha(native),
                comparison=result, relocations=relocs, bindings=links, source_frame=src,
                target_frame=dst, hits=hits, swaps={hex(k): hex(x) for k,x in swaps.items()})


def replay(t, tmp, deps):
    source = (HERE/'drive.rs').read_text()
    image = unwind.Image(t.data)
    routes = [visit.trace(t, route) for route in visit.ROUTES]
    paths = recursion(t)
    fold.base.BASE.append('-Cllvm-args=-inline-threshold=1000')

    def build(name, text):
        objects, fs = lists.build(tmp/name, deps, text, 8)
        units = list(prior.functions(objects))
        flat, = [u for u in units if 'ParallelIterator8for_each17h' in u[1]
                 and any('6direct17h' in f[3] for f in u[3])]
        group, = [u for u in units if 'bridge_producer_consumer6helper17h' in u[1]
                  and any('5visit17h' in f[3] for f in u[3])
                  and sum('in_worker17h' in f[3] for f in u[3]) == 2]
        return objects, fs, {FLAT: flat, GROUP: group}

    def run(name):
        objects, fs, units = build(name, source)
        rows, bodies = [], b''
        for a, unit in units.items():
            rows.append(measure(t, image, objects, fs, unit, a, len(bodies)))
            bodies += unit[2]
        return bodies, rows

    bodies, rows = run('first')
    require((bodies, rows) == run('repeat'), 'repeat')
    for row in rows:
        r = row['comparison']
        print('hits', list(map(hex, row['hits'])), 'selected', hex(row['start']))
        print('raw', r['raw_equal_bytes'], '/', row['end']-row['start'], 'outside',
              r['equal_non_relocation_bytes'], 'fields', len(row['bindings']), 'CFI equal, no LSDA')
        for b in row['bindings']:
            print(hex(b['offset']), b['target'], b.get('qualifies', b.get('text', b.get('location'))))
        print('all one-bit changes and swaps rejected after placement', row['swaps'])
    wide = source.split('const _:')[0].replace('[u64; 36]', '[u64; 37]')
    _, _, controls = build('wide', wide)
    lengths = []
    for a, u in controls.items():
        require(not prior.qualifies(u[2], t.body(a), u[3]), 'wide')
        lengths.append(len(u[2]))
    print('296-byte entries rejected, lengths', lengths)
    larger = source.split('const _:')[0].replace('[u64; 61]', '[u64; 62]')
    _, _, controls = build('larger', larger)
    for a, u in controls.items():
        require(prior.qualifies(u[2], t.body(a), u[3]) == (a == FLAT), 'group stride')
    group_length = len(controls[GROUP][2])
    print('520-byte groups rejected, length', group_length, 'flat still qualifies')
    return bodies, dict(larger_group_length=group_length, target_sha256=SHA, source_sha256=sha(source.encode()), records=rows,
                        routes=routes, recursion=paths, wide_lengths=lengths)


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

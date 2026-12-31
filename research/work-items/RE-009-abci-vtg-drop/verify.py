"""Static comparison for #3923, slot 32. Run from the repository root."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items')
shared = runpy.run_path(str(PACKETS/'RE-009-abci-pool-tree/verify.py'))
base, prior, fold = (shared[k] for k in ('base', 'prior', 'fold'))
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
KEY = 0x4df9000
TABLE = 0x915684
ORDERING = PACKETS/'RE-001-node115-alt-vote-ordering'
FILES = {'action.rs': ORDERING/'src/action.rs', 'lib.rs': ORDERING/'base-types/src/lib.rs',
         'l1_map.rs': PACKETS/'RE-001-node115-alt-vote-maps/src/l1_map.rs', 'run.rs': HERE/'key.rs'}
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
         '-Awarnings', '--target', 'x86_64-unknown-linux-gnu', '-Cembed-bitcode=yes']


def build(dst, deps, edits=(), selector='VoteGlobalAction'):
    dst.mkdir()
    for name, path in FILES.items():
        src = path.read_text()
        for key, before, after in edits:
            if key == name:
                require(src.count(before) == 1, str(before))
                src = src.replace(before, after)
        (dst/name).write_text(src)
    alloc, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run([*FLAGS, '--crate-type=rlib', '--crate-name=base_types',
                    'lib.rs', '-o', 'libbase_types.rlib'], cwd=dst, check=True)
    subprocess.run([*FLAGS, '-Ccodegen-units=8', '-Crelocation-model=pie', '--crate-type=bin',
                    '-Clto=thin', '-Csave-temps', '-Clinker=true', '-L', f'dependency={deps}',
                    '--extern', f'tikv_jemallocator={alloc}', '--extern', 'base_types=libbase_types.rlib',
                    'run.rs'], cwd=dst, check=True)
    units = list(prior.functions([prior.read_object(p) for p in sorted(dst.glob('run.run.*.rcgu.o'))]))
    fs = {unit[1]: unit for unit in units}
    require(len(fs) == len(units), 'duplicate symbol')
    root, = [u for s, u in fs.items() if selector in s and 'drop_in_place' in s]
    return root, fs


# Use the wrapper from node115-alt-trading-action-deserialize::vote_global.
WRAPPED = [('action.rs', v+'_(L1Map<Text, Text>)',
            v+'_(L1Map<UnvalidatedString, UnvalidatedString>)') for v in 'UVW']
OPTION, VOTE, OUTCOME = 0x46e91d0, 0x46ee610, 0x46edf20
OPT_EDITS = [('run.rs', 'keep::<VoteGlobalAction>();',
              'keep::<Option<ValidatorL1VoteAction>>(); keep::<OutcomeDeployOperation>();')]
TABLES = {VOTE: (0x7d8c04, 6), OUTCOME: (0x7d8bd4, 12), KEY: (TABLE, 110), 0x4df6ed0: (0x915610, 8),
          0x4dfaa10: (0x915884, 6), 0x4dfa0f0: (0x915854, 12)}
DIRECT = [0x4df2290, 0x4de8bf0, 0x4dedb90, 0x4ded6f0, 0x4df3810, 0x4dfa5a0, 0x4df95c0,
          0x4df1b70, 0x4df1500, 0x524e320, 0x4dfa750, 0x4df8ca0, 0x4df8f70, 0x4df6ed0,
          0x4ded810, 0x4df3160, 0x4dee0f0, 0x4dfaa10, 0x4df0ea0, 0x4de7fa0, 0x4dfa0f0,
          0x4df30f0, 0x4df1500]
STEPS = {0x51db260, 0x51dcbd0, 0x51df460, 0x51e4170, 0x51e7c70, 0x51e83d0, 0x51e8ad0, 0x51ea4a0}


def switch(unit, count):
    obj, name, code, fields = unit
    (_, _, add, _, section, value), = [r for r in fields if r[1] == 2]
    require(add == -4 and value == 0 and obj.read(section) == bytes(4*count), 'table base')
    offsets = []
    for p, kind, addend, ref, index, val in prior.fields(obj, section):
        require(p == 4*len(offsets) and kind == 2 and val == 0 and
                ref.removeprefix('.text.') == name and obj.read(index) == code, 'table relocation')
        offsets.append(addend - p)
    require(len(offsets) == count, 'table count')
    return offsets


def routes(t):
    va = 0x649c858
    require([t.relative[va+i] for i in (0, 24, 32)] == [KEY, 0x4719570, 0x47194f0] and
            struct.unpack('<QQ', t.read(va+8, 16)) == (240, 8), 'descriptor')
    ins, target = base.edges(t, 0x534b990)[0x8d]
    require(target == 0x532e630, 'slot 32 option')
    links = {}
    for site, slot in base.edges(t, target).values():
        if slot in (0x64e69c8, 0x64e69d0):
            links[hex(slot)] = [hex(site.address), site.bytes.hex(), hex(t.relative[slot])]
    require({v[-1] for v in links.values()} == {'0x4719570', '0x47194f0'}, 'visitor pair')
    return dict(descriptor=hex(va), raw=t.read(va, 40).hex(), drop=hex(KEY), layout=[240, 8],
                caller=hex(ins.address), call=ins.bytes.hex(), option=hex(target), pair=links)


def measure(t, image, unit, fs, start=KEY):
    symbols = {}
    def bind(symbol, address):
        symbols.setdefault(symbol, set()).add(address)
        return list(symbols).index(symbol)

    def body(a, u):
        _, name, code, fields = u
        native = t.body(a)
        relocs = prior.rows(fields)
        result = compare(code, native, relocs)
        require(bool(result['relocation_qualified']), str(hex(a)))
        edges = base.edges(t, a)
        require(sorted(edges) == [r[0] for r in fields], 'operand coverage')
        placed, links, table = bytearray(code), [], None
        for p, k, add, ref, *_ in fields:
            ins, v = edges[p]
            sym = ref.removeprefix('.text.')
            require(add == -4 and code[p:p+4] == bytes(4), 'source displacement')
            row = dict(offset=p, site=hex(ins.address), raw=ins.bytes.hex(), target=hex(v),
                       symbol=base.parallel.stable(sym))
            if k == 2:
                address, n = TABLES[a]
                require(v == address and ins.mnemonic == 'lea', 'table address')
                offsets = switch(u, n)
                starts = {i.address-a for i in t.disassemble(a, native)}
                require(set(offsets) <= starts, 'case boundaries')
                data = b''.join(struct.pack('<i', a+x-address) for x in offsets)
                require(data == t.read(address, n*4), 'signed table words')
                table = dict(address=hex(v), offsets=offsets, raw=data.hex())
            elif k == 9:
                dest, tag = shared['GOT'][v]
                require(t.relative[v] == dest and tag in sym, 'GOT')
                row['resolved'] = hex(dest)
            else:
                require(bool(k == 4 and (ins.mnemonic == 'jne' if a == OPTION else ins.mnemonic in ('jmp', 'call'))), 'direct edge')
                if v == shared['RESUME']:
                    require(sym == '_Unwind_Resume' and prior.imports(t)[v] == sym, 'import')
                elif a == OUTCOME:
                    row['transitive'] = 'address only'
                else:
                    b, f = fs[sym][2:]
                    target = t.body(v)
                    row.update(binding=bind(sym, v), source_size=len(b), target_size=len(target),
                               source_sha256=sha(b), target_sha256=sha(target),
                               qualifies=prior.qualifies(b, target, f))
            links.append(row)
            struct.pack_into('<i', placed, p, v-a-p-4)
        require(placed == native and (table is not None) == (a in TABLES), 'placed body')
        src, dst = base.frame(u), image.frame(a)
        if src['personality']:
            require(src['personality'] == 'rust_eh_personality' and
                    dst['personality'] == '0x5cad7b0', 'unwind personality')
            status = unwind.cause(dict(src, personality=dst['personality']), dst)
        else:
            status = unwind.cause(src, dst)
        require(status in ('equal', 'padding'), str((a, status)))
        return dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=base.parallel.stable(name),
                    source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                    relocations=relocs, bindings=links, source_frame=src, target_frame=dst,
                    unwind=status, table=table)

    if start == OPTION:
        opt = body(OPTION, unit)
        opt['source_offset'] = 850
        require(list(symbols.values()) == [{VOTE}], 'vote tail')
        vote = body(VOTE, fs[next(iter(symbols))])
        require(list(symbols.values()) == [{VOTE}, {OUTCOME}], 'outcome tail')
        outcome = body(OUTCOME, fs[list(symbols)[1]])
        return opt, vote, outcome
    root = body(KEY, unit)
    root["source_offset"] = 0
    direct = [r for r in root['bindings'] if 'binding' in r]
    require([int(r['target'], 16) for r in direct] == DIRECT and all(r['qualifies'] for r in direct),
            'first-level helpers')
    require(len(symbols) == 22 and len(set(DIRECT)) == 22, 'direct symbol count')
    helpers = [body(next(iter(targets)), fs[sym]) for sym, targets in list(symbols.items())]
    links = [b for h in helpers for b in h['bindings'] if 'binding' in b]
    missing = {int(b['target'], 16) for b in links if not b['qualifies']}
    require(missing == STEPS and all('dying_next' in b['symbol'] for b in links if not b['qualifies']),
            'second-level differences')
    split = [sorted(map(hex, vs)) for vs in symbols.values() if len(vs) > 1]
    aliases = {hex(a): [i for i, vs in enumerate(symbols.values()) if a in vs]
               for a in sorted(set.union(*symbols.values()))}
    groups = {a: ids for a, ids in aliases.items() if len(ids) > 1}
    return root, helpers, dict(split=split, shared=groups)


def optional(t, image, tmp, deps):
    # The visitor and drop share the same niche, but use distinct vote copies.
    route = {}
    for va, drop, visit, create in [(0x64940f0, OPTION, 0x4513a70, 0x4512af0),
                                    (0x648e990, 0x4535cb0, 0x459d000, 0x459cf50)]:
        require(struct.unpack('<QQ', t.read(va+8, 16)) == (176, 8) and
                [t.relative[va+i] for i in (0, 24, 32)] == [drop, visit, create], 'field descriptor')
        route[hex(va)] = [hex(drop), hex(visit), hex(create), t.read(va, 40).hex()]
    slot = 0x7d972c + 94*4
    arm = 0x7d972c + struct.unpack('<i', t.read(slot, 4))[0]
    require(arm == 0x4719fb1 and any(i.address == arm+27 and v == 0x64940f0
            for i, v in base.edges(t, 0x4719570).values()), 'variant 94')
    marker = struct.pack('<Q', 0x8000000000000014)
    require(t.read(OPTION+2, 8) == marker == t.read(0x4513a79, 8) and
            base.edges(t, 0x4513a70)[57][1] == 0x648e990, 'optional vote niche')
    route.update(arm=t.read(arm, 39).hex(), visitor=t.body(0x4513a70).hex())

    def trial(name):
        unit, fs = build(tmp/name, deps, OPT_EDITS, 'Option$LT$run..action..ValidatorL1VoteAction')
        result = measure(t, image, unit, fs, OPTION)
        return unit[2], result

    code, rows = trial('optional')
    require((code, rows) == trial('optional2'), 'optional repeat')
    root, vote, outcome = rows
    relocs = root['relocations']
    require(len(code) == 20 and relocs == [dict(offset=15, width=4, kind=4, addend=-4)], 'tail field')
    hits = [a for a, r in t.fdes.items() if r['end']-a == 20 and
            compare(code, t.body(a), relocs)['relocation_qualified']]
    require(hits == [OPTION], 'optional census')
    placed = bytearray(code)
    struct.pack_into('<i', placed, 15, VOTE-OPTION-19)
    require(placed == t.body(OPTION), 'vote placement')
    for i in range(20):
        bad = placed.copy()
        bad[i] ^= 1
        require(compare(code, bad, relocs)['relocation_qualified'] == (15 <= i < 19)
                and bad != placed, 'optional mutation')
    twin = placed.copy()
    struct.pack_into('<i', twin, 15, 0x4dfaa10-OPTION-19)
    require(bool(compare(code, twin, relocs)['relocation_qualified'] and twin != placed), 'wrong copy')
    print('optional hits', list(map(hex, hits)), 'mutations 20, rejected 0x4dfaa10',
          [(hex(r['start']), r['comparison']['raw_equal_bytes'],
            r['comparison']['equal_non_relocation_bytes'], r['unwind']) for r in rows])
    return code, root, dict(route=route, hits=hits, edits=OPT_EDITS, helpers=[vote, outcome])


def replay(t, tmp, deps):
    route = routes(t)
    image = unwind.Image(t.data)
    unit, fs = build(tmp/'one', deps, WRAPPED)
    code, fields = unit[2:]
    require(len(code) == 850 and len(fields) == 32, 'extent')
    first = measure(t, image, unit, fs)
    root, helpers, groups = first
    print('aliases', groups)
    print('unwind', [(hex(r['start']), len(r['source_frame']['cfa']), len(r['target_frame']['cfa']))
                     for r in [root, *helpers] if r['unwind'] != 'equal'])
    again, second = build(tmp/'two', deps, WRAPPED)
    require(code == again[2] and first == measure(t, image, again, second), 'repeat')
    hits = [a for a, row in t.fdes.items() if row['end']-a == len(code)
            and prior.qualifies(code, t.body(a), fields)]
    require(hits == [KEY], 'nonunique')
    native = t.body(KEY)
    require(native[:30].hex() == '41565350488b0f4883e914b84d000000480f43c14883f86d0f87ff020000',
            'tag selector')
    def dispatch(tag):
        slot = 77 if tag < 20 else tag-20
        return root['table']['offsets'][slot] if slot <= 109 else 797

    boundary = [0, 19, 20, 97, 129, 130, 133, 134]
    destinations = [dispatch(x) for x in boundary]
    require(destinations == [423, 423, 46, 423, 250, 797, 797, 797], 'dispatch bounds')
    require(native[797:805] == bytes.fromhex('4883c4085b415ec3'), 'default return')
    placed = bytearray(code)
    for link in root['bindings']:
        p = link['offset']
        struct.pack_into('<i', placed, p, int(link['target'], 16)-KEY-p-4)
    require(placed == native, 'reference placement')
    relocs = root['relocations']
    mask = {p+i for p, *_ in fields for i in range(4)}
    for i in range(len(code)):
        bad = bytearray(native)
        bad[i] ^= 1
        require(compare(code, bad, relocs)['relocation_qualified'] == (i in mask)
                and bad != placed, 'mutation')
    swap = bytearray(native)
    for p, (_, v) in base.edges(t, KEY).items():
        if v in DIRECT[:2]:
            struct.pack_into('<i', swap, p, DIRECT[1-DIRECT.index(v)]-KEY-p-4)
    require(bool(swap != placed and compare(code, swap, relocs)['relocation_qualified']), 'swapped calls')
    different, _ = build(tmp/'change', deps, WRAPPED + [
        ('action.rs', 'E_(Unvalidated<u64>),\n    F_(Text),', 'E_(Text),\n    F_(Unvalidated<u64>),')])
    offsets = switch(different, 110)
    original = root['table']['offsets']
    changed = [i for i, (x, y) in enumerate(zip(original, offsets, strict=True)) if x != y]
    print('permuted', len(different[2]), different[2] == code, changed)
    require(different[2] == code and changed == [4, 5] and offsets[4:6] == original[4:6][::-1],
            'wrong table control')
    plain, plain_fs = build(tmp/'plain', deps)
    baseline, _, old = measure(t, image, plain, plain_fs)
    print('plain aliases', old)
    require(plain[2] == code and baseline['table'] == root['table'] and
            old['split'] == [['0x585af80', '0x585c2e0']] and not groups['split'], 'alias control')
    miss, _ = build(tmp/'missing', deps, WRAPPED + [('run.rs', 'keep::<Option<Unvalidated<DurationString>>>();', '')])
    require(not prior.qualifies(miss[2], native, miss[3]), 'duration negative')
    print('without duration', len(miss[2]))
    for rows in ([root], helpers):
        print(len(rows), 'FDEs', sum(r['end']-r['start'] for r in rows), 'bytes',
              sum(r['comparison']['raw_equal_bytes'] for r in rows), 'raw',
              sum(r['comparison']['equal_non_relocation_bytes'] for r in rows), 'outside',
              sum(len(r['relocations']) for r in rows), 'fields')
    print('hits', list(map(hex, hits)), 'mutations', len(code), 'table words',
          sum(n for a, (_, n) in TABLES.items() if a not in (VOTE, OUTCOME)), 'unresolved iterator targets', len(STEPS))
    opt_code, opt, opt_report = optional(t, image, tmp, deps)
    return code+opt_code, dict(target_sha256=SHA, inputs={k: sha(p.read_bytes()) for k, p in FILES.items()},
                      edits=WRAPPED, records=[root, opt], optional=opt_report, helpers=helpers, route=route, hits=hits, aliases=groups,
                      controls=dict(boundary=list(zip(boundary, destinations)), plain=old, permuted_offsets=offsets, missing_duration_size=len(miss[2]),
                                    missing_duration_sha256=sha(miss[2]), swapped_targets=DIRECT[:2]))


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
        require((HERE/name).read_bytes() == raw, str(name))

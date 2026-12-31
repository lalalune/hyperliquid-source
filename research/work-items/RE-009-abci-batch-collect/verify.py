"""RE-009 #3923. Two apply_block Rayon collect_with_consumer instantiations."""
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
    'fold', 'research/work-items/RE-009-node115-abci-batch-fold/record.py')
fold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fold)
from dispatch import Target, compare, operands, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
prior, parallel = fold.prior, fold.parallel
# Collectors, entry, callback, native caller, call instruction, driver, bridge
PATHS = [
    (0x564b5f0, 'collect', 'prepare', 0x5486610, 0x548666b, 0x5b5b8f0, 0x5b38500),
    (0x564bab0, 'second', 'prepare_second', 0x54864a0, 0x5486507, 0x5b5bac0, 0x5b3a2d0),
]
DIRECT = {
    155: (0x5963a10, '7reserve21do_reserve_and_handle'),
    281: (0x563b460, 'drop_in_place$LT$rayon..iter..collect..special_extend'),
    296: (0x5b6d220, 'consumer..CollectResult'),
    309: (0x563b460, 'drop_in_place$LT$rayon..iter..collect..special_extend'),
    317: (0x63f0a50, '_Unwind_Resume'),
}
GOT = {
    180: (0x64df848, 0x1681e40, 'panic_const_sub_overflow'),
    207: (0x64df730, 0x1680e60, 'panicking5panic'),
    225: (0x64df6c8, 0x1689420, '7Display3fmt'),
    268: (0x64df6b8, 0x1680e80, 'panicking9panic_fmt'),
    323: (0x64df4c0, 0x1680cab, 'panic_in_cleanup'),
}
DATA = {174: 0x64bcb18, 189: 0x93ed0f, 196: 0x64bcb30, 252: 0x44e728, 259: 0x64ab210}
parallel.TEXT.add(0x93ed0f)


def build(dst, deps, source):
    dst.mkdir()
    (dst / 'run.rs').write_text(source)
    extern = []
    for name in ('rayon', 'tikv_jemallocator'):
        path, = deps.glob(f'lib{name}-*.rlib')
        extern += ['--extern', f'{name}={path}']
    subprocess.run([*fold.base.BASE, '-Ccodegen-units=8', '-Crelocation-model=pie',
                    '--crate-type=staticlib', '-Csave-temps', '-L', f'dependency={deps}',
                    *extern, '--out-dir', dst, dst/'run.rs', '-Clto=thin'], check=True)
    objects = [prior.read_object(p) for p in sorted(dst.glob('run.*.o'))]
    functions = {u[1]: u for u in prior.functions(objects)}
    return objects, functions


def closure(functions, name):
    pending, seen = [name], set()
    while pending:
        f = pending.pop()
        if f in seen:
            continue
        seen.add(f)
        if f in functions:
            pending.extend(x[3].removeprefix('.text.') for x in functions[f][3])
    return seen


def edges(t, a):
    b = t.body(a)
    return operands(t.disassemble(a, b), a, a+len(b))


def dispatch(t):
    """Recover the driver targets independently of the two collector bodies."""
    slow = {0x5618890: 0x564bc00, 0x5618990: 0x564b740}
    bridges, drivers = {}, {}
    for a, f in t.fdes.items():
        if f['end']-a != 1194:
            continue
        for ins, dest in edges(t, a).values():
            if ins.mnemonic == 'call' and dest in slow:
                require(a not in bridges, 'multiple group calls')
                bridges[a] = (dest, ins.address)
    for a, f in t.fdes.items():
        if f['end']-a != 455:
            continue
        for ins, dest in edges(t, a).values():
            if ins.mnemonic == 'call' and dest in bridges:
                group, site = bridges[dest]
                require(group not in drivers and len(t.body(group)) == 246, 'ambiguous driver')
                nested, = [i for i, target in edges(t, group).values()
                           if i.mnemonic == 'call' and target == slow[group]]
                drivers[group] = dict(driver=a, bridge=dest, driver_call=hex(ins.address),
                                      group_call=hex(site), group=hex(group),
                                      nested_call=hex(nested.address), nested=hex(slow[group]))
    require(drivers.keys() == slow.keys(), 'missing driver')
    return [drivers[group] for group in slow]


def frame(unit):
    obj = unwind.Object(unit[0].data)
    sec, off, n = next((s, p, n) for names, s, p, n in obj.functions() if unit[1] in names)
    require(off == 0 and n == len(unit[2]) and obj.section(sec) == unit[2], 'extent')
    return obj.frame(sec, off)


def measure(t, image, build_output, path, index):
    objects, functions = build_output
    a, entry, callback, caller, site, driver, bridge = path
    symbol, = [s for s in closure(functions, entry) if 'collect_with_consumer' in s]
    unit = functions[symbol]
    reached = closure(functions, symbol)
    require(reached & {'prepare', 'prepare_second'} == {callback}, 'wrong specialization')
    ins, dest = edges(t, caller)[site+1-caller]
    require(ins.address == site and ins.mnemonic == 'call' and dest == a, 'caller')
    require(len(t.body(driver)) == 455 and edges(t, driver)[175][1] == bridge, 'bridge')
    native = t.body(a)
    code, fields = unit[2:]
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(native) == len(code) == 327 and result['relocation_qualified'], result)
    decoded, linked, links = edges(t, a), bytearray(code), []
    direct = {96: (driver, '3run5drive'), **DIRECT}
    require(set(decoded) == set(direct) | set(GOT) | set(DATA) == {f[0] for f in fields}, 'operands')
    for field in fields:
        pos, kind, add, ref, *_ = field
        inst, va = decoded[pos]
        require(add == -4, 'addend')
        row = dict(offset=pos, instruction=hex(inst.address), target=hex(va),
                   symbol=parallel.stable(ref))
        if pos in direct:
            dest, token = direct[pos]
            require(kind == 4 and inst.mnemonic == 'call' and dest == va and token in ref, row)
            if pos == 317:
                require(prior.imports(t)[va] == ref, 'PLT')
            else:
                child = functions[ref]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                require(row['qualifies'] == (pos == 155), 'callee comparison')
        elif pos in GOT:
            slot, dest, token = GOT[pos]
            require(kind == 9 and slot == va and t.relative[slot] == dest and token in ref, row)
            row['destination'] = hex(dest)
        else:
            require(kind == 2 and va == DATA[pos] and inst.mnemonic == 'lea', row)
            row.update(parallel.bind_constant(t, objects, unit, field, va))
            if 'location' in row:
                row['location'] = parallel.crate_path(row['location'])
        links.append(row)
        struct.pack_into('<i', linked, pos, va-a-pos+add)
    require(linked == native and fields[11][3] == fields[13][3], 'placement')
    src, dst = frame(unit), image.frame(a)
    require(src['personality'] == 'rust_eh_personality' and dst['personality'] == '0x5cad7b0', 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')
    other = bytearray(native)
    struct.pack_into('<i', other, 96, PATHS[1-index][5]-a-100)
    require(compare(code, other, relocs)['relocation_qualified'] and linked != other, 'driver swap')
    record = dict(start=a, end=a+327, fde=t.fdes[a], symbol=parallel.stable(symbol),
                  entry=entry, callback=callback, caller=hex(caller), call=hex(site),
                  call_bytes=ins.bytes.hex(), bridge=hex(bridge), source_offset=index*327,
                  source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                  relocations=relocs, bindings=links, source_frame=src, target_frame=dst, unwind=status)
    return code, record, fields[0][3]


def replay(t, tmp, deps):
    source = (HERE/'collect.rs').read_text()
    image = unwind.Image(t.data)
    routes = dispatch(t)
    for path, route in zip(PATHS, routes, strict=True):
        require((route['driver'], route['bridge']) == path[-2:], 'driver assignment')
        print('native dispatch', hex(route['driver']), hex(route['bridge']), route['group'], route['nested'])

    def run(name):
        built = build(tmp/name, deps, source)
        return [measure(t, image, built, p, i) for i, p in enumerate(PATHS)]
    rows = run('first')
    require(rows == run('repeat') and rows[0][2] != rows[1][2], 'repeat and distinct drivers')
    for code, record, _ in rows:
        r = record['comparison']
        print(hex(record['start']), record['entry'], record['callback'], 'raw', r['raw_equal_bytes'],
              '/ 327, outside fields', r['equal_non_relocation_bytes'], '/ 263, placed 327',
              'unwind equal, 327 mutations and driver swap rejected')
        for link in record['bindings']:
            if 'qualifies' in link:
                print(link['target'], link['source_length'], link['target_length'], link['qualifies'])
    records = [row[1] for row in rows]
    require(rows[0][0] == rows[1][0], 'same unplaced text')
    hits = [a for a, f in t.fdes.items() if f['end']-a == 327 and
            compare(rows[0][0], t.body(a), records[0]['relocations'])['relocation_qualified']]
    require(hits == [p[0] for p in PATHS], hits)
    print('all 327-byte FDE hits', [hex(a) for a in hits])
    controls = []
    for name, variant in [
        ('wide', source.replace("(&'a u64, Vec<[String; 6]>)", "(&'a [u64], Vec<[String; 6]>)")
                       .replace('size_of::<Checked>() == 32', 'size_of::<Checked>() == 40')),
        ('inline', source.replace('#[inline(never)]', '#[inline(always)]')),
    ]:
        require(variant != source, 'control')
        _, fs = build(tmp/name, deps, variant)
        candidates = [u for s, u in fs.items() if 'collect_with_consumer' in s]
        require(candidates and not any(prior.qualifies(u[2], t.body(hits[0]), u[3]) for u in candidates), name)
        sizes = sorted(len(u[2]) for u in candidates)
        print('rejected', name, sizes)
        controls.append(dict(name=name, lengths=sizes))
    return b''.join(row[0] for row in rows), dict(target_sha256=SHA, records=records,
            source_sha256=sha(source.encode()), controls=controls, hits=hits, routes=routes)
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

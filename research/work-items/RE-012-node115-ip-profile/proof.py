"""RE-012. Resolve the Linux x86-64 #115 IP timing factory, sampler and constructor cleanup."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
IP = ROOT/'src/net-utils/src/ip_semaphore'
PRUNE = HERE.parent/'RE-012-node115-ip-prune'
DIAG = HERE.parent/'RE-012-node115-admission-diagnostics'
sys.path.insert(0, str(PRUNE))
import registry
from replay import SHA256, Object, Units, compare, displacement, image, require, row, sha, stable, summarize

CTOR, TIMED, NEW, DRAW = 0x47710e0, 0x47849c0, 0x1548bb0, 0x1562120
FACTORY, ONCE, DROP, TABLE = 0x4771660, 0x476fee0, 0x4770550, 0x6496578
BARE, LOCKED, RELEASE = 0x4770730, 0x47702e0, 0x4770650
STR, STRING, UNWIND, FREE = 0x47735c0, 0x476f480, 0x63f0a50, 0x64df4a0
GOT = {
    FREE: ('_rjem_sdallocx', 0x635de30), 0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64df6e8: ('12format_inner', 0x141e3a0), 0x64df720: ('9Formatter3pad', 0x167fa70),
    0x64e1020: ('8Observer3new', NEW),
}
LITERALS = {
    0x43be6f: b'\xc0\r_ip_semaphore\0', 0x438af2: b'\x0fprofiled_mutex/\xc0\x0c/acquire_all\0',
    0x44c834: b'\x0fprofiled_mutex/\xc0\t/compute/\xc0\0', 0x4592b0: struct.pack('<d', 1.0),
}
OPERANDS = {
    FACTORY: [STRING, 0x44c834, 0x64df6e8, 0x4592b0, 0x64e1020, FREE, FREE, FREE, FREE, UNWIND],
    ONCE: [FACTORY, FREE, FREE, UNWIND], DROP: [FREE],
    BARE: [0x4766fc0, 0x476bc90, FREE, FREE, UNWIND],
    LOCKED: [0x4766fc0, 0x476bc90, FREE, FREE, UNWIND],
    RELEASE: [FREE]*3 + [0x4770830]*3 + [UNWIND, 0x64df4c0],
    STR: [0x64df720], STRING: [0x64df720],
}


def native(im):
    edges, sites = [], []
    for pc, slot, target in [
        (0x47711b7, 0x64df6e8, 0x141e3a0), (0x477127b, 0x64e1078, 0x154c700),
        (0x47712b4, 0x64df6e8, 0x141e3a0), (0x47712ee, 0x64e1020, NEW),
        (0x4771349, 0x64df480, 0x6355830), (0x47715b0, None, BARE),
        (0x47715e2, None, RELEASE), (0x4771614, None, LOCKED),
        (0x477169b, 0x64df6e8, 0x141e3a0), (0x47716bf, 0x64e1020, NEW),
        (0x476ff00, None, FACTORY), (0x4784c35, 0x64e1028, DRAW),
        (0x1548bd7, 0x64e0990, 0x1629690), (0x1548c53, 0x64e0990, 0x1629690),
        (0x1548c6b, 0x64e0ab8, 0x1629fb0), (0x1548cb6, 0x64e1008, 0x15474d0),
    ]:
        prefix = b'\xff\x15' if slot else b'\xe8'
        data = im.read(pc, len(prefix)+4)
        require(data.startswith(prefix) and displacement(pc, data, len(prefix)) == (slot or target)
                and (not slot or im.relative()[slot] == target), f'call {pc:#x}')
        edges.append(dict(site=pc, code=data.hex(), caller=im.fde(pc), slot=slot, target=im.exact_fde(target)))
    for pc, target in [(0x4771191, STR), (0x47711a0, 0x43be6f), (0x4771264, 0x6496560),
                       (0x477128e, STRING), (0x477129d, 0x438af2), (0x47714a3, TABLE),
                       (0x4771381, 0x64965a8), (0x4771390, 0x64965b8)]:
        data = im.read(pc, 7)
        require(data[:2] in (b'\x48\x8d', b'\x0f\x10') and displacement(pc, data, 3) == target,
                'constructor reference')
        sites.append(dict(site=pc, code=data.hex(), reference=target))
    for pc, size in [(0x47712df, 59), (0x477131a, 27), (0x4771344, 34), (0x4771366, 27),
                     (0x477149f, 52), (0x47714d3, 63), (0x4774ddc, 11), (0x4774e22, 11),
                     (0x4784c18, 35), (0x1548cbc, 10), (0x1548d2b, 303), (0x15475b1, 20),
                     (0x154770d, 90), (0x1547852, 83), (0x1547bf2, 16)]:
        start, end = im.fde(pc)
        require(pc+size <= end, 'site extent')
        sites.append(dict(site=pc, code=im.read(pc, size).hex(), function=start))
    require(im.read(0x4771302, 8) == struct.pack('<d', 0.8) and
            im.read(0x47716ce, 8) == struct.pack('<d', 0.5) and
            im.read(0x477150a, 8) == bytes.fromhex('41c6861803000001'), 'two settings and flag')
    return dict(edges=edges, sites=sites, location=im.location(0x6496560, im.relative()))


def compile_factory(directory, messages):
    # Compile the same typed initial state separately to retain the external
    # observer call. No replacement implementation or synthetic ABI stub.
    deps = (directory/'release/deps').resolve()
    args = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=lib',
            '-Copt-level=3', '-Ccodegen-units=1', '-Coverflow-checks=yes',
            '-Crelocation-model=pie', '-L', 'dependency='+str(deps)]
    rows = [json.loads(line) for line in messages.read_text().splitlines()]
    for name in ('node115_base', 'chrono', 'tikv_jemallocator', 'parking_lot'):
        lib, = (Path(f).resolve() for r in rows if r['reason'] == 'compiler-artifact'
                and r['target']['name'] == name for f in r['filenames'] if f.endswith('.rlib'))
        require(lib.parent == deps and lib.name.startswith('lib'+name+'-'), name)
        args.extend(['--extern', name+'='+str(lib)])
    lib, out = directory/'libobserver.rlib', directory/'factory.o'
    subprocess.run(args+[str(IP/'observer.rs'), '-o', str(lib)], check=True)
    subprocess.run(args+['--extern', 'observer='+str(lib), '--emit=obj', str(HERE/'factory.rs'),
                         '-o', str(out)], check=True)
    obj = Object(out)
    sym, = (s for s in obj.symbols if s[4] == 2 and '7Profile3new17h' in s[0])
    return obj, sym


def data(u, fn, off, add=-4):
    obj, _, sec, _ = fn
    (_, k, a, sym), = (r for r in obj.rela(sec) if r[0] == off)
    require((k, a) == (2, add), 'data reference')
    return u.data(obj, sym)


def table(im, u, fn, off):
    obj, sec, pos = data(u, fn, off)
    raw = obj.data[sec][pos:]
    require(raw == im.read(TABLE, 48) == struct.pack('<6Q', 0, 24, 8, 0, 0, 0), 'capture layout')
    methods, refs = {}, []
    want = [(0, DROP, 'drop_in_place'), (24, ONCE, 'vtable.shim'),
            (32, FACTORY, 'Profile3new28'), (40, FACTORY, 'Profile3new28')]
    for (o, k, a, s), (at, dest, fragment) in zip(obj.rela(sec), want, strict=True):
        require((o-pos, k, a) == (at, 1, 0) and im.relative()[TABLE+at] == dest, 'table slot')
        child = u.func(obj, s)
        require(fragment in child[1] and methods.setdefault(dest, child) == child, 'vtable target')
        refs.append(dict(offset=at, target=im.exact_fde(dest), method=stable(child[1])))
    require(u.child(methods[ONCE], 33, 'Profile3new28') == methods[FACTORY], 'FnOnce dispatch')
    return methods, dict(reference=off, address=TABLE, bytes=raw.hex(), methods=refs)


def literal(im, u, fn, off, pc):
    obj, sec, pos = data(u, fn, off)
    want = LITERALS[pc]
    require(obj.data[sec][pos:pos+len(want)] == im.read(pc, len(want)) == want, 'literal')
    return dict(offset=off, address=pc, value=want.hex())


def bind(im, u, pc, fn, body, relocation, dest):
    off, k, add, sym = relocation
    name = stable(sym[0])
    require(add == -4 and displacement(pc, body, off) == dest, f'{pc:#x} + {off}')
    out = dict(offset=off, destination=dest, symbol=name)
    if dest in GOT:
        fragment, target = GOT[dest]
        require(k == 9 and fragment in name and im.relative()[dest] == target, 'indirect binding')
        out['target'] = im.exact_fde(target)
    elif dest in LITERALS:
        out.update(literal(im, u, fn, off, dest))
    elif dest == UNWIND:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(k == 4 and stub[:2] == b'\xff\x25' and im.imports[slot] == name == '_Unwind_Resume',
                'unwind PLT')
        out['import_slot'] = slot
    else:
        fragment = {FACTORY: 'Profile3new28', STRING: '6String', 0x4766fc0: 'BTreeMap',
                    0x476bc90: 'VecDeque', 0x4770830: 'daily_liner..DailyLiner'}[dest]
        child = u.child(fn, off, fragment)
        require(k == (2 if dest == STRING else 4), 'local edge')
        out.update(target=im.exact_fde(dest), child_size=len(child[3]), child_sha256=sha(child[3]))
    return out


def checked_sampler(im, u, fn, target):
    # Recover the complete old binding list. Enforce TLS instruction forms
    # and signed displacements with the catalogue's current TPOFF32 validator.
    old = json.loads((DIAG/'records.json').read_text())['sampler']
    require(fn[3].hex() == old['rebuilt'] and target.hex() == old['target'], 'sampler inputs')
    rel = []
    for (off, k, a, sym), ref in zip(fn[0].rela(fn[2]), old['fields'], strict=True):
        require((off, k, a, stable(sym[0])) == tuple(ref[x] for x in ('offset', 'kind', 'addend', 'symbol')),
                'sampler relocation')
        item = dict(offset=off, kind=k, addend=a)
        if k == 23:
            require('THREAD_RNG_KEY' in sym[0] and ref['operand'] == -0x4a8+a, 'TLS key')
            item['tls_offset'] = -0x4a8
        else:
            dest = displacement(DRAW, target, off)
            require(dest == ref['operand'], 'sampler operand')
            if 'target' in ref:
                require(im.relative()[dest] == ref['target'], 'sampler GOT')
            if 'location' in ref:
                require(list(im.location(dest, im.relative())) == ref['location'], 'TLS panic site')
                obj, sec, pos = data(u, fn, off)
                require(obj.data[sec][pos:pos+24] == im.read(dest, 24), 'source location')
        rel.append(item)
    require([r['offset'] for r in rel if r['kind'] == 23] == [16, 39, 396], 'TLS operands')
    return rel, old['fields']


def registry_recheck(im, u, timed):
    now, raw = registry.run(im, u)
    prior = json.loads((PRUNE/'records.json').read_text())
    expected = (PRUNE/'rebuilt.hex').read_text().splitlines()
    before = bytes.fromhex(expected[24])
    require(len(before) == len(timed[3]) == 1289 and before[929:933] == struct.pack('<I', 0x88)
            and timed[3] == before[:929]+struct.pack('<I', 0x310)+before[933:], 'profile flag move')
    expected[24] = timed[3].hex()
    mismatch, = (item for item in prior['unmatched'] if item['start'] == TIMED)
    require(mismatch['source_body_sha256'] == sha(before), 'old attempt digest')
    mismatch['source_body_sha256'] = sha(timed[3])
    require(raw.splitlines() == expected and json.loads(json.dumps(now)) == prior, 'registry replay')
    return dict(summary=now['summary'], controls=now['controls'], changed_offsets=[929, 930])


def run(directory, messages):
    im, u = image(), Units(directory, 'ip-admission')
    result = dict(target_sha256=SHA256, native=native(im), records=[], unmatched=[], cross_checks=[])
    pool, = (u.func(None, (n, '', 0, 0, 2)) for n in u.all if '4Pool3new17h' in n and not n.startswith('.'))
    methods, result['integrated_table'] = table(im, u, pool, 952)
    obj, symbol = compile_factory(directory, messages)
    compiled = u.func(obj, symbol)
    split, result['separate_table'] = table(im, u, compiled, 127)
    require(all(methods[p][3] == split[p][3] for p in (DROP, ONCE)), 'callback adapters')
    require(len(methods[FACTORY][3]) == 238 and
            u.child(methods[FACTORY], 96, '8Observer3new') == u.child(pool, 556, '8Observer3new'),
            'integrated observer calls')
    result['literals'] = [literal(im, u, pool, off, dest) for off, dest in
                          [(219, 0x43be6f), (485, 0x438af2), (544, 0x4592b0)]]
    for off, dest in [(47, 0x44c834), (83, 0x4592b0)]:
        result['literals'].append(literal(im, u, methods[FACTORY], off, dest))
    empty = data(u, pool, 700)
    require(empty == data(u, pool, 715, 12), 'two halves of table')
    obj, sec, pos = empty
    (rel,) = obj.rela(sec)
    owner, s, base = u.data(obj, rel[3])
    group = owner.data[s][base+rel[2]:base+rel[2]+16]
    require(rel[:2] == (0, 1) and obj.data[sec][pos:] == im.read(0x64965a8, 32) == bytes(32)
            and im.relative()[0x64965a8] == 0x450150 and group == im.read(0x450150, 16) == b'\xff'*16,
            'empty hash table')
    result['empty'] = dict(address=0x64965a8, control=0x450150, group=group.hex())
    require(pool[3][574:582] == struct.pack('<d', 0.8) and pool[3][687:691] == struct.pack('<I', 608)
            and all(bytes.fromhex(pattern) in pool[3] for pattern in
                    ['41c6868800000000', '41c686f002000000', '41c6861803000001']), 'pool fields')
    _, _, timed = registry.roots(im, u)
    result['registry'] = registry_recheck(im, u, timed)
    require(timed[3][936:942] == bytes.fromhex('bf32000000e8'), 'post-unlock divisor')
    funcs = {FACTORY: split[FACTORY], ONCE: methods[ONCE], DROP: methods[DROP],
             BARE: u.child(pool, 1214, 'Registry'), LOCKED: u.child(pool, 1309, 'mutex..Mutex'),
             DRAW: u.child(timed, 942, 'sample_one_in'), RELEASE: u.child(pool, 1259, 'observer..Observer'),
             STR: u.child(pool, 204, 'Display'), STRING: u.child(pool, 473, '6String')}
    require(u.child(methods[FACTORY], 25, '6String') == funcs[STRING], 'shared String display')
    for pc in (BARE, LOCKED):
        for off, dest in zip([23, 31 if pc == BARE else 38], [0x4766fc0, 0x476bc90], strict=True):
            previous = json.loads((PRUNE/'records.json').read_text())['records']
            item, = (r for r in previous if r['start'] == dest)
            require(sha(u.child(funcs[pc], off, 'collections')[3]) == item['source_body_sha256'],
                    'registry drop child')
    lines, offset, mutated, redirected = [], 0, 0, 0
    for pc, fn in funcs.items():
        target = im.read(pc, im.exact_fde(pc)[1]-pc)
        if pc == DRAW:
            fields, bindings = checked_sampler(im, u, fn, target)
            info = dict(start=pc, end=pc+len(target), target=target.hex(), target_body_sha256=sha(target),
                        binary=u.binary, symbol=stable(fn[1]), source_offset=offset, source_size=len(fn[3]),
                        source_body_sha256=sha(fn[3]), relocations=fields, bindings=bindings,
                        comparison=compare(fn[3], target, fields))
        else:
            info = row(im, u, pc, fn, offset)
            if pc == FACTORY:
                info['binary'] = 'factory.o'
            pairs = list(zip(fn[0].rela(fn[2]), OPERANDS[pc], strict=True))
            info['bindings'] = [bind(im, u, pc, fn, target, rel, dest) for rel, dest in pairs]
        require(info['comparison']['relocation_qualified'], f'mismatch {pc:#x}')
        fields = info['relocations']
        masked = {j for r in fields for j in range(r['offset'], r['offset']+4)}
        for i in set(range(len(target))) - masked:
            bad = bytearray(target)
            bad[i] ^= 1
            try:
                mismatch = not compare(fn[3], bytes(bad), fields)['relocation_qualified']
            except ValueError as e:
                mismatch = 'TPOFF32' in str(e)
            require(mismatch, 'body mutation')
            mutated += 1
        for i, field in enumerate(fields):
            bad = bytearray(target)
            bad[field['offset']] ^= 1
            try:
                if pc == DRAW:
                    if field['kind'] == 23:
                        compare(fn[3], bytes(bad), fields)
                    else:
                        require(displacement(pc, bad, field['offset']) == bindings[i]['operand'], 'redirect')
                else:
                    bind(im, u, pc, fn, bytes(bad), *pairs[i])
            except ValueError:
                redirected += 1
            else:
                raise ValueError('accepted redirected operand')
        lines.append(fn[3].hex())
        offset += len(fn[3])
        result['cross_checks' if pc in (RELEASE, STR, STRING) else 'records'].append(info)
    for pc, fn in [(CTOR, pool), (TIMED, timed), (NEW, u.child(pool, 556, '8Observer3new')),
                   (FACTORY, methods[FACTORY]), (STRING, u.child(split[FACTORY], 25, '6String'))]:
        info = row(im, u, pc, fn, offset)
        if pc == STRING:
            info['binary'] = 'factory.o'
        require(not (info['comparison'] or {}).get('relocation_qualified'), 'reassess negative')
        result['unmatched'].append(info)
        lines.append(fn[3].hex())
        offset += len(fn[3])
    result.update(summary=summarize([r['comparison'] for r in result['records']]),
                  controls=dict(unmasked=mutated, redirected=redirected))
    return result, '\n'.join(lines)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('messages', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, raw = run(args.directory, args.messages)
    for path, data in [(HERE/'records.json', json.dumps(result, indent=2)+'\n'), (HERE/'rebuilt.hex', raw)]:
        if args.write:
            path.write_text(data)
        else:
            require(path.read_text() == data, path.name+' differs')
    print(SHA256, result['summary'], result['controls'])
    print('registry', result['registry'])
    for r in result['records']+result['cross_checks']+result['unmatched']:
        print(hex(r['start']), r['end']-r['start'], r['source_size'],
              (r['comparison'] or {}).get('raw_equal_bytes', 'extent mismatch'), r['binary'])

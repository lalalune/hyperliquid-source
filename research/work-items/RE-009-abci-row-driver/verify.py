"""RE-009 #3923. Rayon producer callbacks for 20-byte keys."""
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
GOT = {
    0x84: (0x64e4e70, 0x5bbc210, 'registry15global_registry'),
    0xd8: (0x64df4a0, 0x635de30, '_rjem_sdallocx'),
    0x100: (0x64df730, 0x1680e60, 'panicking5panic'),
    0x132: (0x64df4a0, 0x635de30, '_rjem_sdallocx'),
    0x140: (0x64df4c0, 0x1680cab, 'panic_in_cleanup'),
}
DATA = {0xee: 0x93ed0f, 0xf5: 0x64bcb00}


def measure(t, image, objects, functions, unit, path):
    _, _, caller, a, bridge = path
    direct = {0x6e: (0x5bbd780, 'FnOnce9call_once'),
              0xac: (bridge, 'bridge_producer_consumer6helper'),
              0xba: (0x5b20d20, 'rayon..vec..Drain'),
              0x114: (0x5b20d20, 'rayon..vec..Drain'),
              0x13a: (0x63f0a50, '_Unwind_Resume')}
    code, fields = unit[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(native) == len(code) == 324 and result['relocation_qualified'], result)
    decoded, linked, links = base.edges(t, a), bytearray(code), []
    require(set(decoded) == set(direct) | set(GOT) | set(DATA) == {f[0] for f in fields}, 'operands')
    for field in fields:
        pos, kind, add, ref, *_ = field
        inst, va = decoded[pos]
        require(add == -4, 'addend')
        row = dict(offset=pos, instruction=hex(inst.address), target=hex(va),
                   symbol=base.parallel.stable(ref))
        if pos in direct:
            dest, token = direct[pos]
            require(kind == 4 and inst.mnemonic == 'call' and dest == va and token in ref, row)
            if pos == 0x13a:
                require(prior.imports(t)[va] == ref, 'PLT')
            else:
                child = functions[ref]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                if pos == 0x6e:
                    row.update(source_bytes=child[2].hex(), target_bytes=t.body(va).hex(),
                               fields=[(p, k, a, base.parallel.stable(s))
                                       for p, k, a, s, *_ in child[3]])
                if pos in (0xba, 0x114):
                    require(row['qualifies'] and len(child[2]) == 220, 'drain')
        elif pos in GOT:
            slot, dest, token = GOT[pos]
            require(kind == 9 and slot == va and t.relative[slot] == dest and token in ref, row)
            row['destination'] = hex(dest)
        else:
            require(kind == 2 and va == DATA[pos] and inst.mnemonic == 'lea', row)
            row.update(base.parallel.bind_constant(t, objects, unit, field, va))
            if 'location' in row:
                row['location'] = base.parallel.crate_path(row['location'])
        links.append(row)
        struct.pack_into('<i', linked, pos, va-a-pos+add)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require(src['personality'] == 'rust_eh_personality' and dst['personality'] == '0x5cad7b0', 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')
    for _, _, _, _, other in lists.PATHS:
        if other != bridge:
            corrupt = bytearray(native)
            struct.pack_into('<i', corrupt, 0xac, other-a-0xb0)
            require(compare(code, corrupt, relocs)['relocation_qualified'] and linked != corrupt, 'swap')
    return dict(start=a, end=a+324, fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                caller=hex(caller), bridge=hex(bridge), source_offset=0,
                source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                relocations=relocs, bindings=links, source_frame=src, target_frame=dst, unwind=status)


def replay(t, tmp, deps):
    source = (HERE/'driver.rs').read_text()
    image = unwind.Image(t.data)
    routes = lists.routes(t)
    workers = {0x5b355d0: 0x59eeea0, 0x5b3a940: 0x59edf90, 0x5b37760: 0x59ee210}
    reference = base.edges(t, lists.PATHS[0][-1])
    for route, path in zip(routes[:len(lists.PATHS)], lists.PATHS, strict=True):
        bridge = path[-1]
        decoded = base.edges(t, bridge)
        require(set(decoded) == set(reference), 'bridge operand offsets')
        for pos, (ins, dest) in decoded.items():
            expected = workers[bridge] if pos == 0x31e else reference[pos][1]
            require(expected == dest, 'bridge destination')
        ins, worker = decoded[0x31e]
        require(ins.mnemonic == 'call' and len(t.body(worker)) == 215, 'worker edge')
        route.append(dict(start=hex(bridge), call=hex(ins.address),
                          raw=ins.bytes.hex(), dest=hex(worker)))

    def run(name):
        objects, fs = lists.build(tmp/name, deps, source, 2)
        parent, = [u for s, u in fs.items() if 'extend12fast_collect' in s]
        entry, = [f for f in parent[3] if f[0] == 0xab]
        require(entry[1:3] == (4, -4) and 'Addresses' in entry[3] and
                'drive_unindexed' in entry[3], 'callback from fast_collect')
        unit = fs[entry[3]]
        print('fast_collect', len(parent[2]), 'field +0xab -> driver', len(unit[2]))
        rows = [measure(t, image, objects, fs, unit, p) for p in lists.PATHS]
        return unit[2], rows

    code, rows = run('first')
    require((code, rows) == run('repeat'), 'repeat')
    hits = [a for a,f in t.fdes.items() if f['end']-a == 324 and
            compare(code, t.body(a), rows[0]['relocations'])['relocation_qualified']]
    require(sorted(hits) == sorted(r['start'] for r in rows), hits)
    for row in rows:
        r = row['comparison']
        print(hex(row['start']), 'raw', r['raw_equal_bytes'], '/ 324, outside',
              r['equal_non_relocation_bytes'], 'fields', len(row['bindings']),
              'unwind equal; 324 mutations and two swaps rejected')
    controls = []
    for name, variant in [
        ('consumer_first', source.replace('len: usize,\n    consumer: C,',
                                           'consumer: C,\n    len: usize,')),
        ('wide', source.replace('[u8; 20]', '[u8; 24]')),
    ]:
        require(variant != source, name)
        _, fs = lists.build(tmp/name, deps, variant, 2)
        candidates = [u for s,u in fs.items() if 'Addresses' in s and 'drive_unindexed' in s]
        require(candidates and not any(prior.qualifies(u[2], t.body(hits[0]), u[3])
                                       for u in candidates), name)
        sizes = sorted(len(u[2]) for u in candidates)
        print('rejected', name, sizes)
        controls.append(dict(name=name,lengths=sizes))
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=rows,
                      hits=hits, controls=controls, routes=routes)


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

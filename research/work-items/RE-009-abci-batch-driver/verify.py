"""RE-009 #3923. Two exact-length batch drivers and their distinct bridge dispatch."""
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
    'compact', 'research/work-items/RE-009-abci-begin-compact/verify.py')
compact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compact)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = compact.base, compact.fold, compact.prior
lists = compact.lists
PATHS = base.PATHS
DIRECT = {
    0x5bbd780: ('FnOnce9call_once', 17, False),
    0x5b17360: ('vec..Drain$', 455, False),
    0x5b0c670: ('Vec$LT$core..option..Option', 226, True),
    0x5b17c70: ('DrainProducer', 132, True),
    0x5b17860: ('vec..IntoIter', 172, True),
}
EDGES = [0x5bbd780, 0x64e4e70, None, 0x5b17360, 0x5b0c670, 0x64df4a0, 0x93ed0f,
         0x64bcb00, 0x64df730, 0x5b17c70, 0x64df4c0, 0x5b0c670, 0x64df4a0,
         0x63f0a50, 0x64df4c0, 0x5b17360, 0x5b17860, 0x63f0a50, 0x64df4c0, 0x64df4c0]


def measure(t, image, built, path, index):
    objects, fs = built
    collector, entry, callback, caller, site, a, bridge = path
    callers = []
    for start, p, target in [(caller,site+1-caller,collector), (collector,0x60,a)]:
        ins, dest = base.edges(t,start)[p]
        require(ins.mnemonic == 'call' and dest == target, 'call chain')
        callers.append(dict(start=hex(start), call=hex(ins.address),
                            raw=ins.bytes.hex(), destination=hex(dest)))
    symbol, = [s for s in base.closure(fs,entry)
               if '3run5drive' in s and len(fs[s][2]) == 455]
    unit = fs[symbol]
    code, fields = unit[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(native) == len(code) == 455 and result['relocation_qualified'], result)
    decoded, linked, links = base.edges(t,a), bytearray(code), []
    require([decoded[p][1] for p in sorted(decoded)] == [x or bridge for x in EDGES], 'edges')
    require(sorted(decoded) == [f[0] for f in fields], 'coverage')
    direct = {**DIRECT, bridge: ('bridge_producer_consumer6helper', 1150, False)}
    refs = {}
    for f in fields:
        p, k, add, ref, *_ = f
        ins, va = decoded[p]
        require(add == -4 and code[p:p+4] == bytes(4), 'field')
        row = dict(offset=p, instruction=hex(ins.address), raw=ins.bytes.hex(),
                   target=hex(va), symbol=base.parallel.stable(ref))
        if va in direct:
            token, n, hit = direct[va]
            require(k == 4 and ins.mnemonic == 'call' and token in ref, row)
            child = fs[ref.removeprefix('.text.')]
            row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                       qualifies=prior.qualifies(child[2],t.body(va),child[3]))
            require((row['source_length'],row['qualifies']) == (n,hit), row)
            if va == bridge:
                require(p == 0xaf and base.closure(fs,child[1]) & {'prepare','prepare_second'}
                        == {callback}, 'bridge callback')
                row.update(callback=callback)
        elif va == 0x63f0a50:
            require(k == 4 and ins.mnemonic == 'call' and prior.imports(t)[va] == ref, 'PLT')
        elif va in compact.SLOTS:
            dest, token = compact.SLOTS[va]
            require(k == 9 and ins.mnemonic == 'call' and t.relative[va] == dest and token in ref, row)
            row['destination'] = hex(dest)
        else:
            require(k == 2 and ins.mnemonic == 'lea', row)
            if va == 0x93ed0f:
                obj, sec, off = base.parallel.prior.data(objects,unit[0],*f[3:])
                raw = obj.read(sec)[off:]
                require(raw == t.read(va,47) and native[0x12e:0x133].hex() == 'be2f000000', 'assert')
                row['constant'] = raw.decode()
            else:
                loc = base.parallel.bind_constant(t,objects,unit,f,va)
                row['location'] = base.parallel.crate_path(loc['location'])
                require(row['location'] == 'rayon/src/vec.rs:197:9', row)
        refs[p] = ref
        links.append(row)
        struct.pack_into('<i',linked,p,va-a-p+add)
    require(linked == native and refs[0xbd] == refs[0x1a7] and refs[0xee] == refs[0x16d], 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require((src['personality'],dst['personality']) == ('rust_eh_personality','0x5cad7b0'), 'EH')
    status = unwind.cause(dict(src,personality=dst['personality']),dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        bad = bytearray(native)
        bad[pos] ^= 1
        require(compare(code,bad,relocs)['relocation_qualified'] == (pos in mask)
                and linked != bad, 'mutation')
    other = bytearray(native)
    struct.pack_into('<i',other,0xaf,PATHS[1-index][-1]-a-0xb3)
    require(compare(code,other,relocs)['relocation_qualified'] and linked != other, 'swap')
    record = dict(start=a,end=a+455,fde=t.fdes[a],symbol=base.parallel.stable(symbol),
                  entry=entry,callback=callback,callers=callers,bridge=hex(bridge),
                  source_offset=index*455,source_body_sha256=sha(code),target_body_sha256=sha(native),
                  comparison=result,relocations=relocs,bindings=links,source_frame=src,
                  target_frame=dst,unwind=status,mask_survivors=len(mask))
    return code, record, symbol, refs


def replay(t,tmp,deps):
    source = (HERE/'driver.rs').read_text()
    image = unwind.Image(t.data)
    routes = base.dispatch(t)
    for path, route in zip(PATHS,routes,strict=True):
        require((route['driver'], route['bridge']) == path[-2:], 'assignment')
        print('dispatch',hex(route['driver']),hex(route['bridge']),route['group'],route['nested'])

    def run(name):
        built = lists.build(tmp/name,deps,source,4)
        rows = [measure(t,image,built,path,i) for i,path in enumerate(PATHS)]
        first, second = rows
        require(first[2] != second[2] and first[0] == second[0], 'specializations')
        require([p for p,ref in first[3].items() if second[3][p] != ref] == [0xaf], 'only bridge')
        return [(code,record) for code,record,*_ in rows]

    rows = run('first')
    require(rows == run('second'), 'repeat')
    for code, record in rows:
        r = record['comparison']
        print(hex(record['start']),record['entry'],record['callback'],'raw',r['raw_equal_bytes'],
              '/ 455, outside',r['equal_non_relocation_bytes'],'fields',len(record['relocations']),
              'unwind equal, 455 mutations and bridge swap rejected after placement')
        for b in record['bindings']:
            print(hex(b['offset']),b['target'],b.get('source_length',''),b.get('target_length',''),
                  b.get('qualifies',b.get('location',b.get('constant',b['symbol']))))
    hits = [a for a,f in t.fdes.items() if f['end']-a == 455 and
            compare(rows[0][0],t.body(a),rows[0][1]['relocations'])['relocation_qualified']]
    require(hits == [p[-2] for p in PATHS],hits)
    print('hits',[hex(a) for a in hits])
    variant = source.replace('std::hint::black_box(drive::<I, C> as fn(I, C) -> C::Result)', 'drive')
    require(variant != source, 'control')
    _, fs = lists.build(tmp/'direct',deps,variant,4)
    sizes = []
    for _, entry, *_ in PATHS:
        candidates = [fs[s] for s in base.closure(fs,entry) if '3run5drive' in s]
        require(candidates and not any(prior.qualifies(u[2],t.body(hits[0]),u[3]) for u in candidates),
                'direct control')
        sizes.append(sorted(len(u[2]) for u in candidates))
    print('direct-call driver lengths rejected', sizes)
    return b''.join(x[0] for x in rows),dict(target_sha256=SHA,records=[r[1] for r in rows],
                source_sha256=sha(source.encode()),routes=routes,hits=hits,direct_control=sizes)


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

"""RE-009 #3923. Request vector collectors on both ABCI begin-block routes."""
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
SHORT, WIDE = 0x5b8ec40, 0x5b95470
DROP, RESERVE, RESUME = 0x5b1b7f0, 0x5963a10, 0x63f0a50
FREE, ERROR, MALLOC = 0x64df4a0, 0x64df498, 0x64df480
GOT = {FREE:(0x635de30,'_rjem_sdallocx'), ERROR:(0x141e264,'alloc7raw_vec12handle_error'),
       MALLOC:(0x6355830,'_rjem_malloc')}
SYMBOL = {0x5acf840:'4next17h', 0x5ace710:'4next17h', RESUME:'_Unwind_Resume',
          RESERVE:'do_reserve_and_handle', DROP:'drop_in_place'}
EXPECTED = {a:[n,FREE,FREE,FREE,ERROR,MALLOC,n,RESERVE,FREE,FREE,FREE,DROP,FREE,RESUME,DROP,RESUME]
            for a,n in [(SHORT,0x5acf840),(WIDE,0x5ace710)]}


def routes(t):
    rows = []
    for a, pc, target in [
        (0x5a04e40,0x5a04fe9,0x5483850), (0x5483850,0x5483a78,0x54b66b0),
        (0x54b66b0,0x54bb75f,SHORT), (0x5a06600,0x5a067ad,0x5483f50),
        (0x5483f50,0x5484194,0x54a9c70), (0x54a9c70,0x54aeeef,WIDE),
        (0x5acf840,0x5acf975,0x5a16040), (0x5acf840,0x5acf999,0x593a7a0),
        (0x5ace710,0x5ace845,0x5a15290), (0x5ace710,0x5ace869,0x593b2f0),
    ]:
        ins, va = base.edges(t,a)[pc-a+1]
        require(ins.address == pc and va == target and ins.mnemonic == 'call', 'caller')
        rows.append(dict(start=hex(a), end=hex(t.fdes[a]['end']), call=hex(pc),
                         raw=ins.bytes.hex(), target=hex(va)))
        print(hex(pc), 'calls', hex(va))
    return rows


def measure(t, image, a, unit, fs):
    code, fields = unit[2:]
    native = t.body(a)
    require(len(native) == len(code), (hex(a),len(code)))
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(result['relocation_qualified'], (hex(a), result))
    edges = base.edges(t,a)
    require(sorted(edges) == [r[0] for r in fields], 'field coverage')
    require([edges[p][1] for p in sorted(edges)] == EXPECTED[a], 'destinations')
    placed, links = bytearray(code), []
    for p,k,add,ref,*_ in fields:
        ins, va = edges[p]
        require(add == -4 and code[p:p+4] == bytes(4), 'RELA')
        row = dict(offset=p, site=hex(ins.address), target=hex(va), raw=ins.bytes.hex(),
                   symbol=base.parallel.stable(ref))
        if va in GOT:
            dest, token = GOT[va]
            require(k == 9 and token in ref and t.relative[va] == dest, row)
            row['destination'] = hex(dest)
        else:
            require(k == 4 and SYMBOL[va] in ref and ins.mnemonic in ('call','jmp','jne'), row)
            if va == RESUME:
                require(prior.imports(t)[va] == ref, 'import')
            else:
                child = fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2],t.body(va),child[3]))
                require(row['qualifies'] == (va in (DROP,RESERVE)), row)
                if row['qualifies']:
                    require(unwind.cause(base.frame(child),image.frame(va)) == 'equal',row)
                    row['edges'] = []
                    for off,kind,addend,target,*_ in child[3]:
                        _,address = base.edges(t,va)[off]
                        if address == 0x5963650:
                            require(kind == 4 and 'finish_grow' in target, target)
                        else:
                            require(kind == 9 and GOT[address][1] in target
                                    and t.relative[address] == GOT[address][0],target)
                        require(addend == -4,'child addend')
                        row['edges'].append([off,hex(address),base.parallel.stable(target)])
                else:
                    require('FlatMap' in ref and len(t.body(va)) == 1267, row)
        links.append(row)
        struct.pack_into('<i', placed, p, va-a-p-4)
    require(placed == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require((src['personality'],dst['personality']) in
            [(None,None),('rust_eh_personality','0x5cad7b0')], 'personality')
    status = unwind.cause(dict(src,personality=dst['personality']),dst)
    require(status == 'equal' and src['cfa'] == dst['cfa'] and src['lsda'] == dst['lsda'], (hex(a),status))
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(len(native)):
        changed = bytearray(native)
        changed[pos] ^= 1
        require(compare(code,changed,relocs)['relocation_qualified'] == (pos in mask)
                and changed != placed, 'mutation')
    swaps = []
    for p,(_,dest) in edges.items():
        for group in [(0x5acf840,0x5ace710)]:
            if dest not in group:
                continue
            other = group[1-group.index(dest)]
            bad = bytearray(native)
            struct.pack_into('<i',bad,p,other-a-p-4)
            require(compare(code,bad,relocs)['relocation_qualified'] and bad != placed,'swapped path')
            swaps.append([p,hex(other)])
    hits = [hex(x) for x,f in t.fdes.items() if f['end']-x == len(code)
            and prior.qualifies(code,t.body(x),fields)]
    return dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                relocations=relocs, bindings=links, source_frame=src, target_frame=dst,
                unwind=status, swaps=swaps, hits=hits)


def replay(t,tmp,deps):
    trace = routes(t)
    source = (HERE/'collect.rs').read_text()
    image = unwind.Image(t.data)

    def build(name, model):
        _,fs = lists.build(tmp/name,deps,model,4)
        unit, = [u for sym,u in fs.items() if 'SpecFromIterNested' in sym]
        return unit,fs

    def run(name):
        u,fs = build(name,source)
        rows = []
        for a in (SHORT,WIDE):
            r = measure(t,image,a,u,fs)
            require(r['hits'] == [hex(SHORT),hex(WIDE)], 'peers')
            r['source_offset'] = 0
            rows.append(r)
        return u[2],rows

    body,rows = run('first')
    require((body,rows) == run('repeat'),'repeat')
    for row in rows:
        c = row['comparison']
        print(hex(row['start']),'raw',c['raw_equal_bytes'],'/',c['bytes'],'outside',
              c['equal_non_relocation_bytes'],'fields',len(row['relocations']),'unwind',row['unwind'],
              'mutations',c['bytes'],'swaps',row['swaps'],'hits',row['hits'])
    controls = []
    for old,new in [('A,','A, Other,'),('[u8; 68]','[u8; 76]')]:
        require(source.count(old)==1,old)
        model = source.split('const _:')[0].replace(old,new)
        u,_ = build('bad'+str(len(controls)),model)
        for a in (WIDE,SHORT):
            require(not prior.qualifies(u[2],t.body(a),u[3]),old)
        controls.append(dict(before=old,after=new,size=len(u[2]),sha256=sha(u[2])))
        print('rejected',controls[-1])
    return body,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=rows,
                     controls=controls,routes=trace)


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

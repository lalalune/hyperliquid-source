"""RE-009 #3923. Paired result cleanup on both ABCI begin-block routes."""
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
PAIR, NARROW, WIDE = 0x562f0e0, 0x5b0c100, 0x5b0ec10
STATUS, FIRST, SECOND, VECTOR = 0x5b1b250, 0x5b0d550, 0x5b0fc40, 0x5629870
SMALL, LARGE, TREE = 0x5b118c0, 0x5b13310, 0x51dcf80
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = {FREE: (0x635de30, '_rjem_sdallocx'), PANIC: (0x1680cab, 'panic_in_cleanup')}
SYMBOL = {STATUS:'run..Status', NARROW:'run..Narrow', WIDE:'run..Wide', FIRST:'run..First',
          SECOND:'run..Second', VECTOR:'vec..Vec$LT$run..Second', TREE:'10dying_next',
          SMALL:'run..Owned', LARGE:'run..Owned', RESUME:'_Unwind_Resume'}
EXPECTED = {
    PAIR:[STATUS,NARROW,FREE,STATUS,WIDE,FREE,SECOND,FREE,RESUME,PANIC,FIRST,FREE,VECTOR,RESUME,PANIC,PANIC],
    NARROW:[SMALL,FREE,FREE,FREE,TREE,FREE,TREE,FREE],
    WIDE:[LARGE,FREE,FREE,FREE,TREE,FREE,TREE,FREE],
    FIRST:[STATUS,NARROW], SECOND:[STATUS,WIDE],
    VECTOR:[STATUS,WIDE,FREE,SECOND,FREE,RESUME,PANIC],
    SMALL:[FREE]*4, LARGE:[FREE]*4,
}


def routes(t):
    rows = []
    for a, pc, target in [
        (0x5a04e40,0x5a04fe9,0x5483850), (0x5483850,0x5483a78,0x54b66b0),
        (0x54b66b0,0x54bbb99,PAIR), (0x5a06600,0x5a067ad,0x5483f50),
        (0x5483f50,0x5484194,0x54a9c70), (0x54a9c70,0x54af329,PAIR),
    ]:
        ins, va = base.edges(t,a)[pc-a+1]
        require(ins.address == pc and va == target and ins.mnemonic == 'call', 'caller')
        rows.append(dict(start=hex(a), end=hex(t.fdes[a]['end']), call=hex(pc),
                         raw=ins.bytes.hex(), target=hex(va)))
        print(hex(pc), 'calls', hex(va))
    return rows


def build(dst, deps, source, units=3):
    dst.mkdir()
    (dst/'run.rs').write_text(source)
    alloc, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run([*fold.base.BASE, f'-Ccodegen-units={units}', '-Crelocation-model=pie',
                    '--crate-type=rlib', '--emit=obj', '-L', f'dependency={deps}',
                    '--extern', f'tikv_jemallocator={alloc}', '--out-dir', dst, dst/'run.rs',
                    '-Cllvm-args=-inline-threshold=350'], check=True)
    return {u[1]:u for u in prior.functions(
        [prior.read_object(p) for p in sorted(dst.glob('run.*.o'))])}


def find(fs, token):
    unit, = [u for s,u in fs.items() if 'drop_in_place$LT$run..'+token in s and '.llvm.' not in s]
    return unit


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
                require(row['qualifies'] == (va not in (TREE, STATUS)), row)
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
        for group in [(NARROW,WIDE),(FIRST,SECOND),(SMALL,LARGE)]:
            if dest not in group:
                continue
            other = group[1-group.index(dest)]
            bad = bytearray(native)
            struct.pack_into('<i',bad,p,other-a-p-4)
            require(compare(code,bad,relocs)['relocation_qualified'] and bad != placed,'swapped path')
            swaps.append([p,hex(other)])
    hits = [hex(x) for x,f in t.fdes.items() if f['end']-x == len(code)
            and prior.qualifies(code,t.body(x),fields)] if a in (PAIR,NARROW,WIDE) else None
    return dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                relocations=relocs, bindings=links, source_frame=src, target_frame=dst,
                unwind=status, swaps=swaps, hits=hits)


def replay(t,tmp,deps):
    trace = routes(t)
    source = (HERE/'pair.rs').read_text()
    image = unwind.Image(t.data)

    def run(name):
        fs = build(tmp/name,deps,source)
        pair = find(fs,'Pair')
        children = {}

        def follow(a, unit):
            for p,k,_,ref,*_ in unit[3]:
                if k != 4 or ref == '_Unwind_Resume':
                    continue
                va = base.edges(t,a)[p][1]
                child = fs[ref.removeprefix('.text.')]
                if va in children:
                    require(children[va][2] == child[2] and children[va][3] == child[3], 'link')
                children[va] = child

        follow(PAIR,pair)
        rows, helpers, bodies = [], [], b''
        for a in (PAIR,WIDE,NARROW,FIRST,SECOND,VECTOR,SMALL,LARGE):
            unit = pair if a == PAIR else children[a]
            follow(a,unit)
            row = measure(t,image,a,unit,fs)
            if a in (PAIR,WIDE):
                row['source_offset'] = len(bodies)
                bodies += unit[2]
                rows.append(row)
            else:
                helpers.append(row)
        require(rows[0]['hits'] == [hex(PAIR)] and hex(WIDE) in rows[1]['hits']
                and hex(NARROW) not in rows[1]['hits'], 'peer selection')
        return bodies,rows,helpers

    bodies,rows,helpers = run('first')
    require((bodies,rows,helpers) == run('repeat'), 'repeat')
    for r in rows+helpers:
        c = r['comparison']
        print(hex(r['start']), 'raw', c['raw_equal_bytes'], '/', c['bytes'], 'outside',
              c['equal_non_relocation_bytes'], 'fields', len(r['relocations']), 'unwind', r['unwind'],
              'mutations', c['bytes'], 'swaps', len(r['swaps']), 'hits', r['hits'])
    # The cleanup reads a 56-byte prefix. It cannot determine trailing storage.
    extended = source.replace('Vec<Owned<N>>, Index)', 'Vec<Owned<N>>, Index, [u64; 12])')
    extended = extended.replace('== 56', '== 152')
    require(extended != source, 'payload extent control')
    fs = build(tmp/'extended',deps,extended)
    parent = find(fs,'Pair')
    require(prior.qualifies(parent[2], t.body(PAIR), parent[3]), 'extended pair')
    for p,_,_,ref,*_ in parent[3]:
        dest = base.edges(t,PAIR)[p][1]
        if dest in (WIDE,NARROW):
            u = fs[ref.removeprefix('.text.')]
            require(prior.qualifies(u[2],t.body(dest),u[3]), 'extended payload')
    print('both 56 and 152-byte payload layouts qualify for the pair and both payloads')
    controls = []
    for old,new,token,a in [('0x1a1','0x1a0','Pair',PAIR),
                                    ('Second, Wide, 6','Second, Wide, 7','Wide',WIDE)]:
        require(source.count(old)==1, old)
        fs = build(tmp/token,deps,source.replace(old,new))
        u = find(fs,'Pair') if a == PAIR else next(
            u for sym,u in fs.items() if 'run..Wide$u20$as' in sym and '4drop17h' in sym)
        require(not prior.qualifies(u[2],t.body(a),u[3]), token)
        controls.append(dict(before=old,after=new,size=len(u[2]),sha256=sha(u[2])))
        print('rejected', controls[-1])
    return bodies,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=rows,
                       helpers=helpers,controls=controls,routes=trace)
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

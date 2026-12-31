"""RE-009 #3923. Two spot-book sides under the slot 2 visitor."""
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
PROBE = Path('research/work-items/RE-001-node115-paired-level-maps/probe.rs')
MAP = Path('src/node115-base/src/l1_map.rs')
ROOT, DEQUE, TREE, CLEAN, ROW, GUARD = 0x594b050,0x5859230,0x5252e30,0x5946600,0x57d96a0,0x57dfc60
FREE, PANIC, RESUME = 0x64df4a0,0x64df4c0,0x63f0a50
GOT = {FREE:(0x635de30,'_rjem_sdallocx'), PANIC:(0x1680cab,'panic_in_cleanup')}
EDGES = {ROOT:[DEQUE,FREE,TREE,DEQUE,FREE,TREE,FREE,CLEAN,RESUME,PANIC],
         CLEAN:[DEQUE,FREE,TREE,FREE,RESUME],
         DEQUE:[ROW,ROW,ROW,PANIC,ROW,GUARD,RESUME,PANIC,PANIC],
         GUARD:[ROW,ROW,RESUME,PANIC]}
SYMBOL = {DEQUE:'vec_deque..VecDeque', TREE:'btree..map..IntoIter', CLEAN:'probe..l1_map..L1Map',
          ROW:'probe..Row', GUARD:'vec_deque..VecDeque', RESUME:'_Unwind_Resume'}


def routes(t):
    book,table = 0x5968690,0x64b6d30
    require(t.relative[0x64bb350+24] == book and t.relative[0x64bb350] == 0x5b0baa0,'book descriptor')
    ins,d = base.edges(t,book)[25]
    raw = t.read(book+10,19)
    require(ins.address == book+22 and d == table and raw[:12].hex() == '488d8fa800000048894c2408','book +168')
    require(struct.unpack('<5Q',t.read(table,40)) == (0,64,8,0,0),'sides size')
    refs = [t.relative.get(table+i) for i in range(0,40,8)]
    require(refs == [ROOT,None,None,0x5106a30,0x51069e0],'sides slots')
    jump,visitor = base.edges(t,refs[3])[1]
    require(jump.mnemonic == 'jmp' and visitor == 0x5869e80,'array visitor')
    calls = [i for i,v in base.edges(t,visitor).values() if v == 0x4d9e340]
    require([i.address-visitor for i in calls] == [0xdf,0x17b],'map visits')
    return dict(book=hex(book),field=raw.hex(),table=hex(table),raw=t.read(table,40).hex(),refs=refs,
                visitor=hex(visitor),jump=jump.bytes.hex(),map_calls=[[hex(i.address),i.bytes.hex()] for i in calls])


def build(tmp,deps,control=False):
    tmp.mkdir()
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run([*fold.base.BASE,'-Ccodegen-units=3','-Crelocation-model=pie','--crate-type=bin',
                    '-Clto=thin','-Csave-temps','-Clinker=true','-Cllvm-args=-inline-threshold=300',
                    '-L',f'dependency={deps}','--extern',f'tikv_jemallocator={jem}','--out-dir',tmp,
                    *(['--cfg','fields'] if control else []),PROBE],check=True)
    fs = {u[1]:u for u in prior.functions([prior.read_object(p)
          for p in sorted(tmp.glob('probe.probe.*.rcgu.o'))])}
    unit, = [u for k,u in fs.items() if 'place$LT$probe..State' in k]
    return unit,fs


def measure(t,image,unit,fs):
    known = {ROOT:unit}
    rows = []
    for a,expected in EDGES.items():
        obj = known[a]
        code,fields = obj[2:]
        native = t.body(a)
        relocs = prior.rows(fields)
        result = compare(code,native,relocs)
        require(result['relocation_qualified'], (hex(a),result))
        edges = base.edges(t,a)
        require(sorted(edges) == [r[0] for r in fields] and
                [edges[p][1] for p in sorted(edges)] == expected,'destinations')
        placed, links = bytearray(code), []
        for p,k,add,ref,*_ in fields:
            ins,va = edges[p]
            require(add == -4 and code[p:p+4] == bytes(4),'RELA')
            row = dict(offset=p,site=hex(ins.address),target=hex(va),raw=ins.bytes.hex(),
                       symbol=base.parallel.stable(ref))
            if va in GOT:
                dest,token = GOT[va]
                require(k == 9 and token in ref and t.relative[va] == dest,'GOT')
                row['destination'] = hex(dest)
            else:
                require(k == 4 and SYMBOL[va] in ref and ins.mnemonic == 'call',row)
                if va == RESUME:
                    require(prior.imports(t)[va] == ref,'import')
                else:
                    child = fs[ref.removeprefix('.text.')]
                    require(known.setdefault(va,child)[1] == child[1],'one symbol per callee')
                    row.update(source_length=len(child[2]),target_length=len(t.body(va)))
            links.append(row)
            struct.pack_into('<i',placed,p,va-a-p-4)
        require(placed == native,'placement')
        src,dst = base.frame(obj),image.frame(a)
        require((src['personality'],dst['personality']) == ('rust_eh_personality','0x5cad7b0'),'personality')
        status = unwind.cause(dict(src,personality=dst['personality']),dst)
        require(status == ('padding' if a == DEQUE else 'equal') and src['lsda'] == dst['lsda'],'unwind')
        mask = {p+i for p in edges for i in range(4)}
        for pos in range(len(native)):
            changed = bytearray(native)
            changed[pos] ^= 1
            require(compare(code,changed,relocs)['relocation_qualified'] == (pos in mask)
                    and changed != placed,'mutation')
        rows.append(dict(start=a,end=a+len(code),fde=t.fdes[a],symbol=base.parallel.stable(obj[1]),
                         source_body_sha256=sha(code),target_body_sha256=sha(native),comparison=result,
                         relocations=relocs,bindings=links,source_frame=src,target_frame=dst,unwind=status))
    gaps = []
    for a in (TREE,ROW):
        child = known[a]
        require(len(child[2]) != len(t.body(a)),'helper gap')
        gaps.append(dict(start=hex(a),source_length=len(child[2]),target_length=len(t.body(a)),
                         source_sha256=sha(child[2]),target_sha256=sha(t.body(a))))
    return rows,gaps


def replay(t,tmp,deps):
    route = routes(t)
    image = unwind.Image(t.data)
    u,fs = build(tmp/'one',deps)
    rows,gaps = measure(t,image,u,fs)
    other,fs2 = build(tmp/'two',deps)
    require(u[2] == other[2] and (rows,gaps) == measure(t,image,other,fs2),'repeat')
    control,_ = build(tmp/'fields',deps,True)
    require(not prior.qualifies(control[2],t.body(ROOT),control[3]),'two fields')
    hits = [x for x,f in t.fdes.items() if f['end']-x == len(u[2])
            and prior.qualifies(u[2],t.body(x),u[3])]
    require(hits == [0x242d670, ROOT],'twins')
    redirects = []
    for p,(_,dest) in base.edges(t,ROOT).items():
        if dest not in (DEQUE,TREE,CLEAN):
            continue
        wrong = base.edges(t,hits[0])[p][1]
        bad = bytearray(t.body(ROOT))
        struct.pack_into('<i',bad,p,wrong-ROOT-p-4)
        require(bad != t.body(ROOT) and prior.qualifies(u[2],bad,u[3]),'masked redirect')
        redirects.append([p,hex(wrong)])
    for r in rows:
        c = r['comparison']
        print(hex(r['start']),'raw',c['raw_equal_bytes'],'/',c['bytes'],'outside',
              c['equal_non_relocation_bytes'],'fields',len(r['relocations']),'unwind',r['unwind'],
              'mutations',c['bytes'])
    print('rejected separate fields',len(control[2]),'redirects',redirects)
    print('gaps',gaps)
    rows[0]['source_offset'] = 0
    return u[2],dict(target_sha256=SHA,inputs={str(p):sha(p.read_bytes()) for p in (PROBE,MAP)},
                     records=rows[:1],helpers=rows[1:],gaps=gaps,route=route,redirects=redirects,
                     hits=hits,fields_control=dict(size=len(control[2]),sha256=sha(control[2])))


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

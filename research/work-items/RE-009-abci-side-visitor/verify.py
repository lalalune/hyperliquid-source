"""RE-009 #3923. Array of two single-map wrappers under the spot-book root."""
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
ROOT = Path('research/work-items/RE-002-node115-elf-root-lists/root.rs')
ARRAY, THUNK = 0x5869e80, 0x5106a30
CREATE, VISIT = 0x4d9db00, 0x4d9e340
MALLOC, COUNT_NEW, COUNT_VISIT, ERROR = 0x64df480,0x64df560,0x64df538,0x64df498
GOT = {MALLOC:(0x6355830,'_rjem_malloc'), COUNT_NEW:(0x14196d0,'8children17h'),
       COUNT_VISIT:(0x14199b0,'5visit17h'), ERROR:(0x141e264,'handle_error')}
DIRECT = {ARRAY:'5array17h', CREATE:'8children17h', VISIT:'5visit17h'}


def build(tmp,deps,source):
    tmp.mkdir()
    alloc, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run([*fold.base.BASE,'--crate-name=root','--out-dir',tmp,ROOT],check=True)
    (tmp/'run.rs').write_text(source, encoding="utf-8")
    subprocess.run([*fold.base.BASE,'-Ccodegen-units=4','-Crelocation-model=pie',
                    '--emit=obj','-Clto=thin','-Csave-temps','-Clinker=true','-L',f'dependency={deps}',
                    '--extern',f'tikv_jemallocator={alloc}','--extern',f'root={tmp}/libroot.rlib',
                    '--out-dir',tmp,'run.rs','-Cllvm-args=-inline-threshold=400'],check=True,cwd=tmp)
    return {u[1]:u for u in prior.functions([prior.read_object(p)
            for p in sorted(tmp.glob('run.run.*.rcgu.o'))])}


def measure(t,image,fs,a,u,offset,expected):
    code,fields = u[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code,native,relocs)
    require(result['relocation_qualified'], (hex(a),result))
    edges = base.edges(t,a)
    require(sorted(edges) == [r[0] for r in fields] and
            [edges[p][1] for p in sorted(edges)] == expected,'destinations')
    placed,links = bytearray(code),[]
    for p,k,add,ref,*_ in fields:
        ins,va = edges[p]
        require(add == -4 and code[p:p+4] == bytes(4),'RELA')
        row = dict(offset=p,site=hex(ins.address),target=hex(va),raw=ins.bytes.hex(),
                   symbol=base.parallel.stable(ref))
        if va in GOT:
            dest,token = GOT[va]
            require(k == 9 and token in ref and t.relative[va] == dest, row)
            if va in (COUNT_NEW,COUNT_VISIT):
                require('u64$u20$as' in ref,'count receiver')
            row['destination'] = hex(dest)
        else:
            require(k == 4 and DIRECT[va] in ref and ins.mnemonic == ('jmp' if a == THUNK else 'call'),row)
            child = fs[ref.removeprefix('.text.')]
            row.update(source_length=len(child[2]),target_length=len(t.body(va)))
            if va == ARRAY:
                require(prior.qualifies(child[2],t.body(va),child[3]),'thunk destination')
            else:
                require('run..Side' in ref,'map receiver')
        links.append(row)
        struct.pack_into('<i',placed,p,va-a-p-4)
    require(placed == native,'placement')
    src,dst = base.frame(u),image.frame(a)
    require(unwind.cause(src,dst) == 'equal' and src['cfa'] == dst['cfa'] and
            src['lsda'] is None and dst['lsda'] is None,'frame')
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(len(native)):
        changed = bytearray(native)
        changed[pos] ^= 1
        require(compare(code,changed,relocs)['relocation_qualified'] == (pos in mask)
                and changed != placed,'mutation')
    swaps = []
    for p,(_,va) in edges.items():
        if va not in DIRECT:
            continue
        wrong = {CREATE:VISIT,VISIT:CREATE,ARRAY:0x2392310}[va]
        bad = bytearray(native)
        struct.pack_into('<i',bad,p,wrong-a-p-4)
        require(bad != placed and prior.qualifies(code,bad,fields),'masked redirect')
        swaps.append((p,hex(wrong)))
    return dict(start=a,end=a+len(code),fde=t.fdes[a],symbol=base.parallel.stable(u[1]),
                source_offset=offset,source_body_sha256=sha(code),target_body_sha256=sha(native),
                comparison=result,relocations=relocs,bindings=links,source_frame=src,target_frame=dst,
                redirects=swaps)


def replay(t,tmp,deps):
    image = unwind.Image(t.data)
    source = (HERE/'visit.rs').read_text(encoding="utf-8")
    ins,table = base.edges(t,0x5968690)[25]
    require(ins.address == 0x59686a6 and table == 0x64b6d30 and
            t.relative[table+24] == THUNK and t.relative[table+32] == 0x51069e0,'book reference')
    require(struct.unpack('<5Q',t.read(table,40)) == (0,64,8,0,0),'descriptor')
    def run(name):
        fs = build(tmp/name,deps,source)
        u, = [u for k,u in fs.items() if '5array17h' in k]
        hits = [x for x,f in t.fdes.items() if f['end']-x == len(u[2])
                and prior.qualifies(u[2],t.body(x),u[3])]
        require(hits == [0x2392310,ARRAY],('hits',hits))
        thunk = fs['visit']
        expected = [MALLOC,CREATE,VISIT,MALLOC,CREATE,VISIT,COUNT_NEW,COUNT_VISIT,ERROR]
        rows = [measure(t,image,fs,THUNK,thunk,0,[ARRAY]),
                measure(t,image,fs,ARRAY,u,len(thunk[2]),expected)]
        return thunk[2]+u[2],rows,hits

    body,rows,hits = run('first')
    require((body,rows,hits) == run('repeat'),'repeat')
    for r in rows:
        c = r['comparison']
        print(hex(r['start']),'raw',c['raw_equal_bytes'],'/',c['bytes'],'outside',
              c['equal_non_relocation_bytes'],'fields',len(r['relocations']),
              'mutations',c['bytes'],'redirects',r['redirects'])
    controls = []
    for old,new in [('x.len() as u64','1u64'), ('&x[0], &x[1]', '&x[1], &x[0]')]:
        require(source.count(old) == 1,old)
        bad = build(tmp/f'bad{len(controls)}',deps,source.replace(old,new))
        u, = [u for k,u in bad.items() if '5array17h' in k]
        require(not prior.qualifies(u[2],t.body(ARRAY),u[3]),'source control')
        controls.append(dict(before=old,after=new,size=len(u[2]),sha256=sha(u[2])))
        print('rejected',controls[-1])
    return body,dict(target_sha256=SHA,inputs={str(ROOT):sha(ROOT.read_bytes()),
                     'visit.rs':sha(source.encode())},site=hex(ins.address),raw=ins.bytes.hex(),
                     table=hex(table),hits=hits,records=rows,controls=controls)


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
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)

"""RE-009 #3923. Mempool tree in the slot 31 context, static #115 replay."""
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
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = {FREE:(0x635de30,'_rjem_sdallocx'), PANIC:(0x1680cab,'panic_in_cleanup')}
TREE, GUARD, NEXT, TX = 0x524b5d0, 0x51bfb90, 0x51dcf80, 0x5b11010
HITS = {TREE: [0x247ed90,TREE], GUARD: [0x2435500,0x38f5400,GUARD]}
ROLES = {NEXT:'dying_next',TX:'run..Tx',GUARD:'DropGuard',RESUME:'_Unwind_Resume'}
ORDER = {TREE:[NEXT,FREE,NEXT,TX,TX,FREE,GUARD,RESUME,PANIC,PANIC],
         GUARD:[NEXT,FREE,NEXT,TX,TX,FREE,RESUME,PANIC]}


def routes(t):
    refs = []
    for a,v,sites in [
        (0x54423c0,0x64a8520,[0x5442716]),
        (0x5635bb0,0x5638a00,[0x5635bf5,0x5635c01,0x5635e0a,0x5635e16]),
        (0x5638a00,TREE,[0x5638a1a]), (0x48017b0,TREE,[0x4801a1d]),
    ]:
        found = [i for i,dest in base.edges(t,a).values() if dest==v]
        require([i.address for i in found]==sites,'route')
        for i in found:
            require(i.mnemonic==('lea' if a==0x54423c0 else 'call'),'xref')
            refs.append(dict(parent=hex(a),site=hex(i.address),raw=i.bytes.hex(),target=hex(v)))
    for table,size,drop,visit in [(0x64a8520,9944,0x5635bb0,0x566ff20),
                                  (0x64ab778,944,0x5638a00,0x43ca260)]:
        require(t.relative[table]==drop and t.relative[table+24]==visit and
                struct.unpack('<QQ',t.read(table+8,16))==(size,8),'descriptors')
    require(base.edges(t,0x566ff20)[0x49][1]==0x64ab778,'context')
    prefix = t.read(0x5638a08,18)
    require(prefix==bytes.fromhex('31c0483b8778030000710e488dbb80030000'),'context branch')
    return dict(xrefs=refs,context_branch=prefix.hex())


def measure(t,image,a,unit,fs,bindings):
    _,symbol,code,fields = unit
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code,native,relocs)
    require(bool(result['relocation_qualified']),str(hex(a)))
    hits = [v for v,f in t.fdes.items() if f['end']-v==len(code)
            and prior.qualifies(code,t.body(v),fields)]
    require(hits==HITS[a],str(hits))
    edges = base.edges(t,a)
    require(sorted(edges)==[r[0] for r in fields],'coverage')
    placed,links = bytearray(code),[]
    for field,want in zip(fields,ORDER[a],strict=True):
        p,k,add,ref,*_ = field
        ins,v = edges[p]
        sym = ref.removeprefix('.text.')
        require(add==-4 and code[p:p+4]==bytes(4) and want==v,'operand')
        require(bindings.setdefault(v,sym)==sym and list(bindings.values()).count(sym)==1,'symbol')
        row = dict(offset=p,site=hex(ins.address),raw=ins.bytes.hex(),target=hex(v),
                   symbol=base.parallel.stable(ref))
        if v in GOT:
            addr,tag = GOT[v]
            require(k==9 and tag in ref and t.relative[v]==addr,'GOT')
            row['destination'] = hex(addr)
        else:
            require(k==4 and ins.mnemonic=='call' and ROLES[v] in ref,'call')
            if v==RESUME:
                require(prior.imports(t)[v]==ref,'unwind')
            else:
                b,rels = fs[sym][2:]
                row.update(source_size=len(b),target_size=len(t.body(v)),source_sha256=sha(b),
                           target_sha256=sha(t.body(v)),qualifies=prior.qualifies(b,t.body(v),rels))
        links.append(row)
        struct.pack_into('<i',placed,p,v-a-p-4)
    require(placed==native,'placement')
    src,dst = base.frame(unit),image.frame(a)
    require((src['personality'],dst['personality'])==('rust_eh_personality','0x5cad7b0'),'personality')
    status = unwind.cause(dict(src,personality=dst['personality']),dst)
    require(status=='equal' and src['lsda']==dst['lsda'],'unwind')
    mask = {p+i for p in edges for i in range(4)}
    for j in range(len(code)):
        bad = bytearray(native)
        bad[j] ^= 1
        require(compare(code,bad,relocs)['relocation_qualified']==(j in mask) and bad!=placed,'mutation')
    bad = bytearray(native)
    for p,(_,v) in edges.items():
        if v in (NEXT,TX):
            struct.pack_into('<i',bad,p,(NEXT if v==TX else TX)-a-p-4)
    require(bool(compare(code,bad,relocs)['relocation_qualified'] and bad!=placed),'swapped helpers')
    print(hex(a),'size',len(code),'raw',result['raw_equal_bytes'],'outside',
          result['equal_non_relocation_bytes'],'fields',len(fields),'unwind',status,
          'mutations',len(code),'rejected swapped helpers','hits',list(map(hex,hits)))
    return dict(start=a,end=a+len(code),fde=t.fdes[a],symbol=base.parallel.stable(symbol),
                source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(native),
                comparison=result,relocations=relocs,bindings=links,source_frame=src,target_frame=dst,
                unwind=status,hits=hits)


def replay(t,tmp,deps):
    source = (HERE/'pool.rs').read_text(encoding="utf-8")
    path = routes(t)
    image = unwind.Image(t.data)
    def build(name,model):
        dst = tmp/name
        dst.mkdir()
        (dst/'run.rs').write_text(model, encoding="utf-8")
        alloc, = deps.glob('libtikv_jemallocator-*.rlib')
        subprocess.run([*fold.base.BASE,'-Ccodegen-units=8','-Crelocation-model=pie',
                        '--crate-type=bin','-Clto=thin','-Csave-temps','-Clinker=true',
                        '-L',f'dependency={deps}','--extern',f'tikv_jemallocator={alloc}',
                        '--out-dir',dst,'run.rs','-Cllvm-args=-inline-threshold=275'],check=True,cwd=dst)
        return {u[1]:u for u in prior.functions(
            [prior.read_object(p) for p in sorted(dst.glob('run.run.*.rcgu.o'))])}

    def run(name):
        fs = build(name,source)
        tree, = [u for s,u in fs.items() if 'BTreeMap' in s and 'Drop$GT$4drop' in s]
        bindings = {TREE:tree[1]}
        row = measure(t,image,TREE,tree,fs,bindings)
        guard = fs[bindings[GUARD]]
        check = measure(t,image,GUARD,guard,fs,bindings)
        return tree[2],row,check

    code,row,guard = run('first')
    require((code,row,guard)==run('again'),'repeat')
    controls = []
    for old,new in [('u64; 42','u64; 43'),('([u64; 2], Tx)','(Tx, [u64; 2])')]:
        require(source.count(old)==1,'edit')
        fs = build('bad'+str(len(controls)),source.replace(old,new))
        require(not any(prior.qualifies(u[2],t.body(TREE),u[3]) for u in fs.values()),'negative')
        results = [(len(u[2]),sha(u[2])) for s,u in fs.items() if 'BTreeMap' in s]
        require(bool(results),'map control')
        controls.append(dict(before=old,after=new,candidates=results))
        print('rejected',controls[-1])
    return code,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=[row],
                     guard=guard,controls=controls,route=path)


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
        require((HERE/name).read_bytes() == raw, str(name))

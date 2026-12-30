"""Static source-built cleanup comparison for #3921 Slice B; never executes node."""
import argparse, copy, importlib.util, json, os, struct, subprocess, tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
BASE=HERE.parent/'RE-015-i3921-info-api-query-reply-drops-115/verify.py'
spec=importlib.util.spec_from_file_location('query_drops',BASE)
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
h=v.handler
require,sha=h.require,h.sha
STARTS=(0x29e7910,0x29ef680,0x29e2f90)
CALLS=((0x2a4849e,STARTS[0]),(0x2a484b6,STARTS[1]),(0x2a484cb,STARTS[1]),(0x2a484da,STARTS[2]))
PADS=(0x2a48496,0x2a484ae,0x2a484c3,0x2a484d2)
FIELDS=[dict(offset=17,width=4,kind=4,addend=-4),dict(offset=35,width=4,kind=9,addend=-4)]
TREE=0x2470760
DEST=[TREE,v.SLOT]
RUSTC=['rustc','+1.95.0','--edition=2024','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=16','-Clto=thin','-Csave-temps']

def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def witness(n):
    arm=json.loads(v.MAP.read_bytes())['arms'][39]
    require(arm['name']=='borrowLendUserState','arm')
    inner,=arm['inner'];wrapper,=inner['wrappers'];closure,=wrapper['closures']
    require(int(closure['fde'],16)==0x2a47db0,'closure')
    frames={f['start']:f for f in h.eh_frame_records(n.data)[1]}
    sites=h.call_sites(n.read(frames[0x2a47db0]['lsda'],1024))
    for (site,dest),pad in zip(CALLS,PADS):
        require(n.read(site,1)==b'\xe8' and v.rel32(n,site+1)==dest,'call')
        require(any(0x2a47db0+s[2]==pad and s[3]==0 for s in sites),'landing pad')
        require(n.read(pad,3)==b'\x48\x89\xc3','save exception')
    for a in STARTS:
        require(n.fdes[a]==a+40 and frames[a]['lsda'] is None,'FDE')
    return dict(arm=39,name=arm['name'],closure=0x2a47db0,closure_sha256=sha(n.read(0x2a47db0,n.fdes[0x2a47db0]-0x2a47db0)),calls=[list(c) for c in CALLS],pads=list(PADS),call_sites=sites)

def compile_model(deps,control=False,cgu=16):
    lib,=deps.glob('libtikv_jemallocator-*.rlib')
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        source=(HERE/'model.rs').read_text()
        if control:source=source.replace('[u64;6]','[u64;7]')
        Path(tmp,'model.rs').write_text(source)
        args=[a.replace('codegen-units=16',f'codegen-units={cgu}') for a in RUSTC]
        subprocess.run([*args,'-L',f'dependency={deps}','--extern',f'tikv_jemallocator={lib}','model.rs'],cwd=tmp,check=True)
        out=[]
        for obj in sorted(Path(tmp).glob('model.model*.o')):
            raw=obj.read_bytes()
            for names,body,fields in h.object_functions(raw):
                if 'Timed' in names[0] or ('BTreeMap' in names[0] and len(body)>100):
                    out.append(dict(symbol=h.batch9.numbered(names[0],{}),body=bytes(body).hex(),relocations=[dict(offset=o,width=4,kind=k,addend=a) for o,k,a in fields],symbols=h.batch9.relocation_symbols(raw,names[0],{})))
        timed,=[r for r in out if 'Timed' in r['symbol']]
        tree,=[r for r in out if 'BTreeMap' in r['symbol'] and len(bytes.fromhex(r['body']))>100]
        return timed,tree

def metadata():
    paths=[HERE/'model.rs',BASE,v.MAP,v.HARNESS/'harness/Cargo.toml',v.HARNESS/'harness/Cargo.lock']
    return dict(work_item=HERE.name,target=dict(path=h.NODE,sha256=h.SHA),rustc_args=RUSTC,sources={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths})

def generate(n):
    deps=ROOT/'work/target/info-api-query-drops'
    subprocess.run([*v.BUILD,'--target-dir',deps],cwd=v.HARNESS/'harness',env=dict(os.environ,RUSTFLAGS='--cap-lints=allow'),check=True)
    good,tree=compile_model(deps/'release/deps')
    bad,_=compile_model(deps/'release/deps',True)
    single,_=compile_model(deps/'release/deps',cgu=1)
    body=bytes.fromhex(good['body'])
    rows=[]
    for start in STARTS:
        target=n.read(start,40)
        rows.append(dict(start=start,end=start+40,source_offset=0,target_sha256=sha(target),source_body_sha256=sha(body),relocations=good['relocations'],symbols=good['symbols'],destinations=[v.rel32(n,start+r['offset']) for r in FIELDS],comparison=h.compare(body,target,FIELDS)))
    tree['comparison']=h.compare(bytes.fromhex(tree['body']),n.read(TREE,n.fdes[TREE]-TREE),tree['relocations'])
    return dict(**metadata(),witness=witness(n),records=rows,source=good,wrong_stride=bad,single_cgu=single,tree_helper=tree),body

def check(d,body,n):
    require(all(d[k]==x for k,x in metadata().items()),'inputs')
    require(d['witness']==witness(n),'witness')
    require(bytes.fromhex(d['source']['body'])==body and len(body)==40,'source')
    symbols=d['source']['symbols']
    require(len(symbols)==2 and 'BTreeMap' in symbols[0] and symbols[1]=='_rjem_sdallocx','symbols')
    require(d['tree_helper']['symbol']==symbols[0],'tree symbol')
    require(d['source']['relocations']==FIELDS,'source relocations')
    for a,r in zip(STARTS,d['records'],strict=True):
        require((r['start'],r['end'],r['source_offset'])==(a,a+40,0),'bounds')
        require(r['target_sha256']==sha(n.read(a,40)) and r['source_body_sha256']==sha(body),'hashes')
        require(r['relocations']==FIELDS and r['symbols']==symbols,'relocations')
        require(r['destinations']==DEST==[v.rel32(n,a+f['offset']) for f in FIELDS],'destinations')
        c=h.compare(body,n.read(a,40),FIELDS)
        require(c==r['comparison'] and c['relocation_qualified'],'comparison')
    bad=d['wrong_stride'];other=bytes.fromhex(bad['body'])
    require(len(other)==40 and bad['relocations']==FIELDS,'control extent')
    require(not h.compare(other,n.read(STARTS[0],40),FIELDS)['relocation_qualified'],'stride control')
    require(len(bytes.fromhex(d['single_cgu']['body']))==43,'CGU control')
    t=d['tree_helper'];c=h.compare(bytes.fromhex(t['body']),n.read(TREE,n.fdes[TREE]-TREE),t['relocations'])
    require(c==t['comparison'] and c['non_relocation_difference_offsets']==[67,68,69,70,72,73,74,500,501,502,503,505,506,507],'helper gap')

def controls(d,body,n):
    for label,mutate in [('callee',lambda x:x['records'][0]['destinations'].__setitem__(0,TREE+16)),('symbol',lambda x:x['records'][0]['symbols'].__setitem__(0,'unrelated')),('boundary',lambda x:x['records'][0].update(end=STARTS[0]+39)),('pad',lambda x:x['witness']['pads'].pop()),('mask',lambda x:x['records'][0]['relocations'][0].update(width=5))]:
        x=copy.deepcopy(d);mutate(x)
        try:check(x,body,n)
        except ValueError:print('rejected',label)
        else:raise AssertionError(label)
    for i in range(40):
        if i in {f['offset']+j for f in FIELDS for j in range(4)}:continue
        mutated=body[:i]+bytes([body[i]^1])+body[i+1:]
        require(not h.compare(mutated,n.read(STARTS[0],40),FIELDS)['relocation_qualified'],'opcode control')
    print('rejected all 32 non-relocation byte mutations')

def main():
    p=argparse.ArgumentParser();p.add_argument('--generate',action='store_true');p.add_argument('--rebuild',action='store_true');p.add_argument('--self-test',action='store_true');a=p.parse_args()
    n=h.Node();print(HERE.name,h.SHA)
    if a.generate or a.rebuild:
        rebuilt=generate(n);check(*rebuilt,n)
        if a.generate:
            (HERE/'records.json').write_text(json.dumps(rebuilt[0],indent=2)+'\n');(HERE/'bodies.bin').write_bytes(rebuilt[1])
    d=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334);body=(HERE/'bodies.bin').read_bytes();check(d,body,n)
    if a.rebuild:require(rebuilt==(d,body),'rebuild');print('rebuild identical')
    if a.self_test:controls(d,body,n)
    for r in d['records']:print(hex(r['start']),r['comparison'])
    print('PASS 3 FDEs / 120 B / 0 non-relocation differences; helper excluded: 14 non-relocation differences')
if __name__=='__main__':main()

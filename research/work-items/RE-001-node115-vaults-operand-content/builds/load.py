"""load.py REV, from the repository root: shard by shard from git objects of REV (light, no lock) -> rows.json.gz (the 272 rows with every earlier row), slim.json.gz (name of every node115 window)"""
import csv,gc,gzip,io,json,resource,subprocess,sys
sys.path[:0]=['research/work-items/RE-001-node115-five-operand-audit','tools','research/work-items/RE-001-node115-relocation-engine']
import engine as E
rev=subprocess.check_output(['git','rev-parse',sys.argv[1]],text=True).strip()
p=subprocess.Popen(['git','cat-file','--batch'],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
def get(path):
    p.stdin.write(f'{rev}:{path}\n'.encode()); p.stdin.flush(); h=p.stdout.readline().split(); assert len(h)==3,path
    b=p.stdout.read(int(h[2])); p.stdout.read(1); return b
t=get('research/work-items/RE-001-node115-vaults-binary-inventory/inventory.tsv').decode()
own=sorted(int(r['start'],16) for r in csv.DictReader(io.StringIO(t),delimiter='\t') if r['decision']=='vaults'); own=sorted(own+[int(r['start'],16) for r in csv.DictReader(io.StringIO(get('research/work-items/RE-001-node115-vaults-binary-inventory/weak.tsv').decode()),delimiter='\t')]); O=set(own)
W=[]; slim=[]; num=E.number
def eat(path,d):
    for w in d.get('windows') or []:
        if w.get('target')!='node115': continue
        s,e=num(w['start']),num(w['end'])
        slim.append([s,e,w.get('component'),w.get('dependency'),w['label'],w['id'],bool(w.get('relocations')),w.get('comparison_mode')])
        if s in O: W.append([path,w])
root=json.loads(get('research/byte-windows.json')); eat('research/byte-windows.json',root); S=root['shards']; del root
for s in S:
    d=json.loads(get(s)); eat(s,d); del d; gc.collect()
F=E.Files(6); out=[]
for shard,w in W:
    chain=[]
    for r in F.chain(w):
        r=dict(r); r.pop('prior_candidate',None)
        try: rel,owner=F.fields(r.get('relocations'))
        except Exception as x: rel,owner=None,None; r['relerr']=repr(x)
        r['rel']=rel; r['sym']=owner.get('symbol') if owner else None; chain.append(r)
    out.append({'start':num(w['start']),'end':num(w['end']),'shard':shard,'row':w,'chain':chain})
print(rev,len(own),len(W),len(slim),'max MB',resource.getrusage(resource.RUSAGE_SELF).ru_maxrss>>20); print('missing',[hex(a) for a in own if a not in {num(w['start']) for _,w in W}])
D='work/vaults-content/'
gzip.open(D+'rows.json.gz','wt').write(json.dumps({'rev':rev,'own':own,'rows':out}, sort_keys=True)); gzip.open(D+'slim.json.gz','wt').write(json.dumps(slim, sort_keys=True))

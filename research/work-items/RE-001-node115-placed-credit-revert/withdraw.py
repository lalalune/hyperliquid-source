import json,subprocess,sys

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


REV='21befe919'
def show(rev,p):
    r=subprocess.run(['git','show',rev+':'+p],capture_output=True)
    return json.loads(r.stdout, object_pairs_hook=_strict_object_pairs_264_2334) if r.returncode==0 else None
def shards(rev):
    reg=show(rev,'research/byte-windows.json')
    return [s if isinstance(s,str) else s.get('path') for s in reg.get('shards',[])]
def load(rev):
    out={}
    for w in show(rev,'research/byte-windows.json')['windows']: out[w['id']]=('research/byte-windows.json',w)
    for p in shards(rev):
        d=show(rev,p)
        if d:
            for w in d['windows']: out[w['id']]=(p,w)
    return out
a=load(REV+'^1'); b=load(REV)
ch=[i for i in b if i in a and a[i][1]!=b[i][1] and b[i][1].get('source',{}).get('path','').endswith('linked-code.bin')]
removed=[i for i in a if i not in b]
cur={}
for k,w in enumerate(json.load(open('research/byte-windows.json'), object_pairs_hook=_strict_object_pairs_264_2334)['windows']): cur[w['id']]=('research/byte-windows.json',k)
for p in shards('HEAD'):
    for k,w in enumerate(json.load(open(p), object_pairs_hook=_strict_object_pairs_264_2334)['windows']): cur[w['id']]=(p,k)
files={}
def f(p):
    if p not in files: files[p]=json.load(open(p), object_pairs_hook=_strict_object_pairs_264_2334)
    return files[p]
stats={'restored':0,'changed_since':[],'gone':[],'readded':0,'removed_skip':[]}
for i in ch:
    if i not in cur: stats['gone'].append(i); continue
    p,k=cur[i]; w=f(p)['windows'][k]
    if w!=b[i][1]:
        if w.get('source',{}).get('path','').endswith('linked-code.bin'):
            stats['changed_since'].append(i)
        continue
    f(p)['windows'][k]=a[i][1]; stats['restored']+=1
for i in removed:
    if i in cur: stats['removed_skip'].append(i); continue
    p,w=a[i]
    if p!='research/byte-windows.json' and p not in shards('HEAD'): stats['removed_skip'].append(i); continue
    f(p)['windows'].append(w); stats['readded']+=1
newl=[i for i in b if i not in a and b[i][1].get('source',{}).get('path','').endswith('linked-code.bin')]
print('new linked ids',len(newl),newl[:5])
stats['dropped']=0
for i in newl:
    if i not in cur: continue
    p,k=cur[i]; w=f(p)['windows'][k]
    if w==b[i][1]:
        w['__drop']=1; stats['dropped']+=1
for d in files.values(): d['windows']=[w for w in d['windows'] if '__drop' not in w]
print({k:(v if isinstance(v,int) else len(v)) for k,v in stats.items()})
print('changed_since',stats['changed_since'][:10]); print('removed_skip',stats['removed_skip'][:20])
if '--write' in sys.argv:
    for p,d in files.items(): open(p,'w').write(json.dumps(d,separators=(',',':'),ensure_ascii=False)+'\n')

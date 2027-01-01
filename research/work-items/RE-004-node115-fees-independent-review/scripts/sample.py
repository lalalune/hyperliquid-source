import json,random,os,glob
R=json.load(open('work/r/ident.json'))
SEED=3913202612
rng=random.Random(SEED); ids=sorted(r['id'] for r in R)
pick=set(rng.sample(ids,30)); D={r['id']:r for r in R}
for i in sorted(pick,key=lambda i:D[i]['start']):
    r=D[i]; d='research/work-items/'+r['packet']; fs=[f for f in sorted(os.listdir(d))] if os.path.isdir(d) else sorted(os.listdir('work/pr/'+d))
    print(r['start'],r['size'],r['verdict'],r['packet'],'|',r['source_kind'][:40],'|',[f for f in fs if f.endswith(('.sh','.rs','.toml')) or f in('harness','src','build.py','rebuild.py','collect.py','replay')][:10])
json.dump(sorted(pick),open('work/r/sample.json','w'))

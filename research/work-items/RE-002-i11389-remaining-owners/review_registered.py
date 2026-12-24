import sys, json, glob
sys.argv=[sys.argv[0]]
sys.path.insert(0,str(__import__('pathlib').Path(__file__).resolve().parent))
import owners as O
ws={}
for f in sorted(glob.glob(str(O.ROOT / 'research/byte-windows/*.json'))):
    for w in json.load(open(f)).get('windows',[]):
        if w.get('target','node115')=='node115' and w.get('dependency')=='vendored-crates' and isinstance(w.get('start'),int):
            ws[(w['start'],w['end'])]=(w['id'],w.get('component'),f.split('/')[-1],str(w.get('label'))[:80])
print('windows',len(ws),flush=True)
out=open(str(__import__("pathlib").Path(__file__).resolve().parent / "review.tsv"),'w')
for (a,e),(i,c,f,l) in sorted(ws.items()):
    if e-a<16: continue
    locs=O.locations(a,e-a)
    cr=sorted(v for k,v in locs if k=='crate'); fp=sorted(v for k,v in locs if k=='fp')
    if fp:
        out.write('\t'.join([hex(a),str(e-a),i,str(c),f,','.join(cr) or '-',','.join(fp),l])+'\n'); out.flush()
print('done')

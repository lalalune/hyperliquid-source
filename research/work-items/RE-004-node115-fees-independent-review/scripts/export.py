"Write the records of the review packet from work/r."
import json,os,shutil,collections,sys
sys.path.insert(0,'work/r')
from info import *
P='research/work-items/RE-004-node115-fees-independent-review'; os.makedirs(P+'/scripts',exist_ok=True)
R=json.load(open('work/r/ident.json')); S=set(json.load(open('work/r/sample.json')))
B={x[0]:x for x in json.load(open('work/r/rbcheck1.json'))}
for x in json.load(open('work/r/rbcheck2.json')): B[x[0]]=x
with open(P+'/windows.tsv','w') as f:
    f.write('start\tbytes\tresult\tfields\tmasked_bytes\tmasked_bytes_that_differ\tfilled_operands\tpacket\n')
    for r in sorted(R,key=lambda r:int(r['start'],16)):
        f.write('\t'.join(map(str,(r['start'],r['size'],'raw' if r['raw_equal'] else 'outside-fields' if r['verdict']=='reloc-equal' else r['verdict'],r['fields'],r['masked'],r['diff_bytes'],r['unmasked_genuine'],r['packet'])))+'\n')
with open(P+'/rebuild.tsv','w') as f:
    f.write('start\tbytes\tin_sample\tpacket\tresult\tunwind\twhat the fields reach (fields)\n')
    ids={r['start']:r for r in R}
    for a in sorted(B,key=lambda a:int(a,16)):
        x=B[a]; un=next((y[7:] for y in x if isinstance(y,str) and y.startswith('unwind ')),'not compared (object file)')
        f.write('\t'.join(map(str,(a,x[1],'yes' if ids[a]['id'] in S else 'core',x[2],'body found' if str(x[3]).startswith('found') else x[3],un,', '.join(f'{k} {v}' for k,v in sorted(x[-1].items())) if isinstance(x[-1],dict) else '')))+'\n')
shutil.copy('work/r/sample.json',P+'/sample.json')
MISS=[(0x3c1ba40,'in the fees unit 0x3c154d0..0x3c1fd80; third copy of the DayRates JSON writer (twins 0x5497eb0, 0x28b6160)'),(0x44896f0,'perpetual fill: volume and fee ledger writer'),(0x3c10000,'spot fill: volume and fee ledger writer'),(0x44859a0,'perpetual fill: fee pass, calls the quote'),(0x3c0e500,'spot fill: fee pass'),
(0x54c6f10,'daily rate refresh (first exchange type)'),(0x54c7b10,'daily rate refresh (second exchange type)'),(0x297b000,'userFees reader'),(0x2c59480,'uses the 14-day fold 0x2a8ae60; listed by the mapped inventory')]
with open(P+'/missing.tsv','w') as f:
    f.write('start\tbytes\towner in the registry\tcallers\twhat it is\n')
    for a,t in MISS: f.write(f'{a:#x}\t{END[a]-a}\t{"none" if o(a)=="UNREG" else o(a)}\t{" ".join(hex(c)+":"+o(c).replace("UNREG","none") for c in sorted(callers.get(a,()))[:7])}\t{t}\n')
ev={int(k,16):v for k,v in json.load(open('work/r/ev.json')).items()}
A={a for a,v in own.items() if any(c=='fees' and d is None for c,d,e,i in v)}
with open(P+'/own-seeds.tsv','w') as f:
    f.write('start\tbytes\towner in the registry\tcounted for fees\tevidence\n')
    for a in sorted(ev): f.write(f'{a:#x}\t{END[a]-a}\t{"none" if o(a)=="UNREG" else o(a)}\t{"yes" if a in A else "no"}\t{"; ".join(sorted(set(ev[a])))[:200]}\n')
print(sum(END[a]-a for a,_ in MISS),len(MISS))
if os.path.exists('work/r/mutations.json'):
    M=json.load(open('work/r/mutations.json'))
    with open(P+'/mutations.tsv','w') as f:
        f.write('change\tfile\tnoticed\ttests that failed\n')
        for k,v in M.items():
            if k.startswith('baseline'): f.write(f'{k}\t\t{v[0]} passed\t{" ".join(v[1])}\n'); continue
            t=[f'{c}: {x}' for c,l in v['noticed'].items() for x in l]
            f.write(f'{k}\tsrc/{v["file"]}\t{"yes" if t else "build error" if v["error"] else "NO"}\t{"; ".join(t)}\n')
for x in ('elfown.py','graph.py','info.py','denom.py','denom2.py','callees68.py','a.py','ident.py','tgt.py','sample.py','rebuild.sh','rebuild2.sh','rebuild3.sh','rebuild4.sh','rbcheck.py','expect.py','vectors.sh','checklist.py','cmpinv.py','mutate.py','final_tests.sh','now.py','unwown.py','export.py'): shutil.copy('work/r/'+x,P+'/scripts/'+x)

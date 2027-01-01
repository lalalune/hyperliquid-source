import bisect,json,hashlib,gzip,csv,collections,re,subprocess,glob,os,sys
w=[]; dw=[]
m=json.load(open('research/byte-windows.json'))
for p in ['research/byte-windows.json']+m.get('shards',[]):
    d=json.load(open(p)); w+=[(x['start'],x['end'],x.get('component'),x.get('dependency')) for x in d.get('windows',[]) if x.get('target')=='node115']
w.sort(); st=[x[0] for x in w]
def cov(a,b):
    i=bisect.bisect_right(st,a); return bool((i and w[i-1][1]>a) or (i<len(w) and w[i][0]<b))
fde=[l.split('\t') for l in open(sys.argv[1]) if l.startswith('0x')]
fn=[(int(r[0],16),int(r[1],16)) for r in fde]
left=[(a,b) for a,b in fn if not cov(a,b)]
print('functions',len(fn),'uncovered',len(left),'bytes',sum(b-a for a,b in left))
owners={}
for r in csv.reader(gzip.open('research/work-items/RE-001-node115-function-owners/owners.tsv.gz','rt'),delimiter='\t', strict=True):
    if r and r[0].startswith('0x'): owners[int(r[0],16)]=r[1:]
print(open and next(csv.reader(gzip.open('research/work-items/RE-001-node115-function-owners/owners.tsv.gz','rt'),delimiter='\t', strict=True)))
from collections import Counter
import capstone
data=open('artifacts/node/115/hl-node','rb').read()
from elftools.elf.elffile import ELFFile
e=ELFFile(open('artifacts/node/115/hl-node','rb')); t=e.get_section_by_name('.text'); off=t['sh_offset']-t['sh_addr']
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cl=collections.defaultdict(list)
for a,b in left:
    h=hashlib.sha256((' '.join(x[2] for x in md.disasm_lite(data[a+off:b+off],a))).encode()).hexdigest()[:10] if b-a>=200 else 'small'
    cl[(b-a,h)].append(a)
rows=sorted(cl.items(),key=lambda kv:-kv[0][0]*len(kv[1]))
with open('work/residual.tsv','w') as f:
    for (n,h),aa in rows:
        o=owners.get(aa[0],[])
        f.write(f"{n}\t{len(aa)}\t{n*len(aa)}\t{h}\t{','.join(hex(x) for x in aa[:40])}\t{chr(9).join(o)}\n")
hist=Counter(); hb=Counter()
for a,b in left:
    s=b-a; k='<200' if s<200 else '<1k' if s<1000 else '<4k' if s<4000 else '<16k' if s<16000 else '>=16k'; hist[k]+=1; hb[k]+=s
print(dict(hist),dict(hb))

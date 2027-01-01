"""R5: nearest functions with own (non-travelling) first-party lines on both sides; at most 20,000 bytes besides the function; not more than half of the registered first-party functions between have another owner."""
from sel import *
import bisect,fnmatch
P=[(c['id'],p) for c in json.load(open(R+'components.json'))['components'] for p in c['patterns']]
def comp(f):
    p=re.sub(r'^(l1|base)/src/',r'\1/',f); h=[c for c,q in P if fnmatch.fnmatchcase(p,q)]; return h[0] if h else None
T={(r['file'],int(r['line'])) for r in csv.DictReader(open(R+'work-items/RE-001-node115-ownership-rules/travelling-lines.tsv'),delimiter='\t')}
UT=re.compile(r'base/|global_constants/|l1/src/qtys/|l1/src/asset/')
def own(a): return sorted({(x[0],x[1]) for x in fplocs(a) if (x[0],x[1]) not in T and not UT.match(x[0])})
FS=sorted(END); O={}
for a in loads:
    if a and own(a): O[a]=own(a)
OS=sorted(O)
def place(a):
    k=bisect.bisect_left(OS,a); lo=OS[k-1]; hi=OS[k+1] if OS[k:k+1]==[a] else OS[k]
    cl={comp(f) for f,_ in O[lo]}; ch={comp(f) for f,_ in O[hi]}
    b=(hi-END[lo])-(END[a]-a)
    mid=[f for f in FS[bisect.bisect_right(FS,lo):bisect.bisect_left(FS,hi)] if f in reg and not reg[f]['dependency']]
    c=cl&ch
    oth=sum(reg[f]['component'] not in c for f in mid)
    ok=len(cl)==1 and cl==ch and b<=20000 and oth*2<=len(mid)
    return dict(lo=lo,hi=hi,lol=O[lo][0],hil=O[hi][0],cl=cl,ch=ch,b=b,ok=ok,oth=oth,mid=len(mid),lead=next(iter(c)) if ok else None)
if __name__=='__main__':
    assert not any(own(a) for a in G54); print('no non-travelling first-party line in any of the',len(G54))
    for a in G54:
        p=place(a); print(hex(a),'LEAD '+p['lead'] if p['ok'] else 'no',p['cl'],p['ch'],p['b'],f"{p['oth']}/{p['mid']}",hex(p['lo']),p['lol'],hex(p['hi']),p['hil'])

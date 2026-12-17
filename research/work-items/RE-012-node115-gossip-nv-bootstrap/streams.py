"""Synthetic client streams. The last row is the separate live Block."""
from collections import Counter
import sys

from replay import HERE, Replay, load_image, batch, wire, MAX


def sample(n=2,start=41,kind=0,owner='present',pending=0,replies=None,
           proof=True,lengths=(1,2),stop='ok'):
    rows=batch(n,start,kind,lengths=lengths)
    if not proof:
        rows[-1].proof=None
    return dict(rows=rows,start=start,pending=pending,owner=owner,stop=stop,
                replies=[n-1-pending] if replies is None else replies)


def gap(start,difference,replies=(0,),**kw):
    case=sample(1,start+difference,replies=list(replies),proof=False,**kw)
    case['start']=start
    return case


def variants():
    for kind in range(3):
        for owner in ['present','0','1','2']:
            for n in [1,2,3,7]:
                for pending in sorted(set([0,n//2,n-1])):
                    yield sample(n,kind=kind,pending=pending,owner=owner)
            for stop in ['closed','sig1','sig2']:
                yield sample(3,kind=kind,owner=owner,stop=stop)
            for first in (0,1,2,3):
                yield sample(4,kind=kind,owner=owner,replies=[first],proof=False)
            yield sample(3,kind=kind,owner=owner,lengths=())
            yield sample(3,kind=kind,owner=owner,lengths=(0,4,20,0),proof=False)
        for n in (1,2,5,10):
            for reply in ('rpc','peer','other','timeout'):
                yield sample(n+1,kind=kind,replies=[reply])
        for n in (2,3,7):
            for bad in (0,n-2):
                case=sample(n,kind=kind)
                case['rows'][bad].header.selected.fields[2]^=1
                yield case
            # Last returned row closes the proof before the live Block.
            for stop in ('ok','closed','sig1'):
                case=sample(n,kind=kind,stop=stop,proof=False)
                case['rows'][:-1]=batch(n-1,41,kind)
                yield case
                case=sample(n,kind=kind,stop=stop,proof=False)
                case['rows'][:-1]=batch(n-1,41,kind)
                case['rows'][-1].header.selected.fields[2]+=1
                yield case
        for start in (0,1,41,(1<<63)-2,1<<63,MAX-301,MAX-102,MAX-4,MAX-1,MAX):
            for delta in (-1,0,1,2,98,99,100,101,199,200,201,300,29999,30000,30001,30002):
                if 0<=start+delta<=MAX:
                    yield gap(start,delta,[0,0,'peer'],kind=kind,owner='1',lengths=(1,))
            for pending in (0,1):
                case=sample(3,start,kind,pending=pending,replies=[2-pending,0,'peer'],proof=False)
                yield case
    for n in (34,35,36,68,69,70,100,101,102):
        for proof in (False,True):
            # Deliberately sparse pages and exhausted cursors.
            for replies in ([n-1,0,0],[0,n-1,0],[31,0,n-32]):
                yield sample(n,replies=replies,lengths=(),proof=proof)
        yield sample(n,replies=[33,'other'],lengths=())
    for delta in (30000,30001):
        yield gap(0,delta,[0]*301)
        yield gap(MAX-delta,delta,[0]*302)
    for n in (2,4,10):
        case=sample(n,proof=False)
        case['rows'][-1].header.selected.fields[2]-=1
        yield case
        case=sample(n,pending=n-1,owner='0')
        case['rows'][-1].header.selected.fields[2]=41
        yield case


def tables(run):
    seen={}
    counts=Counter()
    seq=[]
    yields=0
    queries=0
    for case in variants():
        data=wire(case['rows'])
        body=seen.setdefault(data,len(seen))
        name=','.join(map(str,case['replies'])) or '-'
        try:
            row=run.check_block(**case)
        except Exception:
            print('case',len(seq),body,case['start'],name,case['owner'],case['stop'])
            raise
        yields+=row[2]
        queries+=0 if row[1]=='-' else row[1].count(',')+1
        counts[row[0].split(':')[0]]+=1
        seq.append((body,case['start'],case['pending'],name,case['owner'],case['stop'],*row))
    header='body start pending replies owner stop result queries yields published retained last lookups'.split()
    files={'bodies.tsv':''.join(blob.hex()+'\n' for blob in seen),
           'decisions.tsv':''.join('\t'.join(map(str,row))+'\n' for row in [header]+seq)}
    for name,text in files.items():
        if sys.argv[1:]==['--write']:
            (HERE/name).write_text(text)
        assert (HERE/name).read_text()==text
    return dict(cases=len(seq),bodies=len(seen),yields=yields,queries=queries,results=dict(counts))


if __name__=='__main__':
    print(tables(Replay(load_image())))

"""#115 execution wait, closure, publication and state updates."""
from collections import Counter
import sys

from delivery import HERE, Delivery, batch, bits, wire, MAX, load_image

S=1_000_000_000
TIMES=(0,60*S,60*S+1,120*S+1,120*S+2,119*S+1)
SETTINGS=(None,bits(0.5),bits(0.55),bits(-0.0),bits(-0.1))


def inputs(n=3,start=2500,committed=22,kind=0,proof=True,wrong=False,**other):
    rows=batch(n,start,kind,lengths=())
    if proof:
        rows[-1].proof[1].fields[2:]=[min(MAX,committed+2),min(MAX,committed+1),committed]
    else:
        rows[-1].proof=None
    if wrong:
        rows[-1].header.selected.fields[2]^=1
    return dict(rows=rows,start=start,**other)


def variants():
    for n in [1,2,4,5,8,9,16,17,32,33,64,65,98,99,100,101]:
        for proof in (False,True):
            yield inputs(n=n,proof=proof)
        if n in (1,2,5,101):
            yield inputs(n=n,proof=False,wrong=True)
            yield inputs(n=n,wrong=True)
    for n in (1,2,3,6,12):
        for kind in range(3):
            for i in range(1,n):
                yield inputs(n=n,kind=kind,stop='after'+str(i))
            for fault in ('closed','sig1','sig'+str(n),'vote'):
                yield inputs(n=n,kind=kind,stop=fault)
            for committed in (40,41,42):
                yield inputs(n=n,kind=kind,start=41,committed=committed)
            yield inputs(n=n,kind=kind,start=41,committed=42,stop='closed')
            yield inputs(n=n,kind=kind,start=MAX-2)

    for base,execution in [(0,0),(500,0),(0,2500),(300,2099),(300,2100),
                           (MAX-2001,0),(MAX-2000,0),(MAX-1999,0),(MAX,MAX),
                           (0,MAX-202),(0,MAX-201),(0,MAX-200)]:
        boundary=max(min(MAX,base+2000),min(MAX,execution+201))
        for c in sorted({boundary-1,boundary,min(MAX,boundary+1)}):
            for after in (1,2,5):
                for stop in ('ok','close'):
                    if c==MAX and stop=='ok':
                        continue
                    yield inputs(start=max(2500,c),committed=c,base=base,execution=execution,
                                 delays=after,settings=SETTINGS,stop=stop,times=TIMES,pending=after-1)
    for pending in (0,1,2,3,8):
        for elapsed in (0,60*S-1,60*S,60*S+1,61*S):
            yield inputs(committed=2000,pending=pending,times=(S,S+elapsed))
    values=[bits(x) for x in (-1.0,-0.0,0.0,0.4,0.7,1.0,1e12,float('inf'),-float('inf'))]
    values+=[1,(1<<63)+1,0x7fefffffffffffff,0x7ff8000000000023,MAX]
    for initial in values:
        for new in (None,*values):
            # Stop on the first signature after observing the fraction.
            yield inputs(n=1,frac=initial,settings=(new,),stop='sig1')


def join(xs):
    return ','.join('-' if x is None else str(x) for x in xs)


def tables(run,write=False):
    decisions=['body\tstart\tbase\texecution\tfraction\tsettings\tstop\tdelays\ttimes\tpending\ttag\tbuffered\tlast\tnew_fraction\tsent\tevents']
    bodies={}
    tags=Counter()
    polls=0
    for i,case in enumerate(variants()):
        try:
            tag,n,last,frac,sent,events=run.feed(**case)
            body=wire(case['rows'])
            number=bodies.setdefault(body,len(bodies))
            values=[number,case['start'],case.get('base',0),case.get('execution',0),
                    case.get('frac',bits(0.7)),join(run.settings),run.stop,run.delays,
                    join(run.times),run.pending,tag,n,last,frac,sent,events]
            decisions.append('\t'.join(map(str,values)))
            tags[tag]+=1
            polls+=run.polls
        except Exception:
            print('case',i,{k:v for k,v in case.items() if k!='rows'},file=sys.stderr)
            raise
    for name,rows in [('bodies',[b.hex() for b in bodies]),('decisions',decisions)]:
        path=HERE/(name+'.tsv')
        data=('\n'.join(rows)+'\n').encode()
        if write:
            path.write_bytes(data)
        assert path.read_bytes()==data
    return dict(cases=len(decisions)-1,unique=len(bodies),timer_polls=polls,
                tags={str(k):v for k,v in sorted(tags.items())})


if __name__=='__main__':
    print(tables(Delivery(load_image()),sys.argv[1:]==['--write']))

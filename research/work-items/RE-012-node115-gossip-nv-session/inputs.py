"""Independent live frames. Expected results come from consumer.Session."""
from collections import Counter
import sys

from consumer import Session, HERE, F, MAX, block_body, batch, v, load_image


def sample(kind=0,start=41,target=None,lengths=(1,2),stale=0,expected=(3,11),
           closed=(),explicit=False):
    row=batch(1,start if target is None else target,kind,lengths=lengths)[0]
    row.proof=None
    return dict(row=row,blobs=[x for _,x in row.attachments],start=start,stale=stale,
                expected=expected,closed=closed,explicit=explicit)


def variants():
    for kind in range(3):
        for lengths in [(),(0,),(1,2),(135,136,137),(250,251,271,272,273)]:
            case=sample(kind,lengths=lengths)
            blobs=case['blobs']
            for i in range(len(blobs)+1):
                yield dict(case,blobs=blobs[:i],stale=i,closed=tuple(range(i)))
            yield dict(case,blobs=[],explicit=True)
            if blobs:
                yield dict(case,blobs=blobs[::-1]+blobs,closed=(0,len(blobs)))
                yield dict(case,blobs=[b'other']+blobs[1:])
        for expected in [(3,11),(3,12),(4,11),(4,12),(MAX,MAX)]:
            for offset in (-1,0,1,30002):
                yield sample(kind,target=41+offset,expected=expected,stale=2,closed=(1,))
        for start in (0,1<<63,MAX-1,MAX):
            for explicit in (False,True):
                yield sample(kind,start=start,stale=1,explicit=explicit)
        for stale in (0,1,100):
            case=sample(kind,stale=stale)
            case['row'].attachments=[]
            yield dict(case,explicit=True,blobs=[])
        case=sample(kind)
        row=case['row']
        row.attachments.extend(row.attachments[::-1])
        row.header.hashes.extend(row.header.hashes[::-1])
        yield case
    for n in (63,64,65,90):
        case=sample()
        first,last=case['blobs']
        values=[first]+[i.to_bytes(4,'big') for i in range(n-2)]+[last]
        yield dict(case,blobs=values+[last,first],closed=(0,n-1,n+1))
        yield dict(case,blobs=values[:-1])


def tx(data):
    return b'\1'+v(len(data))+data


def probes():
    for data in (b'',b'\1',b'\1\0',b'\1\1',b'\1\2a',b'\1\1aextra',b'\2',b'\xfa',
                 b'\xfb',b'\xfc\1',b'\xfb\1\0\1X',b'\xfd',b'\xfe',b'\xff',
                 b'\1\xfb',b'\1\xfe',b'\1\xff'):
        yield data
    for length in (7,8,9,16):
        yield b'\1\xfe'+bytes(length)
        yield b'\1\xff'+bytes(length)
    for n in [0,1,250,251,9_999_987,9_999_988,9_999_989,10_000_000,MAX]:
        yield b'\1'+v(n)
    for kind in range(3):
        row=sample(kind)['row']
        data=block_body(row,True)
        for i in range(len(data)+1):
            yield data[:i]
        yield data+b'extra'
        yield block_body(row)[:-1]+b'\2'
        yield block_body(row)[:-2]+b'\2'
        yield block_body(row)[:-1]+b'\1'+v(250000)
        if kind==1:
            yield block_body(row)[:-3]+b'\2'
        if kind==0:
            body=block_body(row)
            pos=body.index(b'\0\3\13\51\7\5')
            yield body[:pos]+b'\2'
            yield body[:pos]+b'\xfc\x81'
            yield body[:pos]+b'\xff'
            yield body[:pos-6]+b'\xfe'
        row.header.nanos=2_000_000_000
        yield block_body(row)


def produce(run,data):
    run.reset()
    run.top=F+0x9000
    a,b=run.produce(data)
    if a=='error':
        return run.detail
    return 'block' if a else 'tx'


def seq(values):
    return ','.join(map(str,values)) or '-'


def tables(run):
    seen={}
    counts=Counter()
    outcomes=Counter()
    results=[]
    yields=0
    for case in variants():
        frames=list(map(tx,case['blobs']))+[block_body(case['row'],case['explicit'])]
        ids=seq(seen.setdefault(b,len(seen)) for b in frames)
        try:
            row=run.observe(**case)
        except Exception:
            print('case',len(results),ids,case['start'],case['stale'],case['expected'])
            raise
        counts[row[0].split(':')[0]]+=1
        yields+=run.yields
        results.append((ids,case['start'],case['stale'],seq(case['closed']),*case['expected'],*row))
    short=[]
    for data in dict.fromkeys(probes()):
        label=produce(run,data)
        outcomes[label.split(':')[0]]+=1
        short.append((data.hex(),label))
    header='frames start stale closed first second result pending lookups order tx'.split()
    files={'bodies.tsv':''.join(blob.hex()+'\n' for blob in seen),
           'decisions.tsv':''.join('\t'.join(map(str,row))+'\n' for row in [header]+results),
           'prefix.tsv':''.join(f'{raw}\t{result}\n' for raw,result in short)}
    for name,text in files.items():
        if sys.argv[1:]==['--write']:
            (HERE/name).write_text(text)
        assert (HERE/name).read_text()==text
    return dict(cases=len(results),bodies=len(seen),yields=yields,results=dict(counts),
                prefixes=len(short),outcomes=dict(outcomes))


if __name__=='__main__':
    print(tables(Session(load_image())))

"""Synthetic batch cases including competing failure boundaries."""
import sys
from collections import Counter
from rows import HERE, batch, wire, hash32, MAX
from runner import Batch, load_image


def change(buf,index):
    result=bytearray(buf)
    result[index]^=1
    return bytes(result)


def variants():
    for kind in range(3):
        for proof in range(3):
            for n in (1,2,3,4,8):
                yield batch(n,kind=kind,proof_kind=proof),41,'ok'
            for x in (0,1,250,251,65535,65536,2**32,MAX-4,MAX-2,MAX-1,MAX):
                yield batch(2,x,kind,proof),x,'ok'
        for n in (1,3,19,20,21,22,23,65,66,67,68):
            yield batch(1,kind=kind,proof_kind=kind,n=n,lengths=()),41,'ok'
        for time in (-62135596800,-86401,-60,-1,0,1,86400,2147483648,4102444800):
            yield batch(1,kind=kind,time=time,nanos=999999999),41,'ok'
        for n in (0,1,7,8,31,32,33,135,136,137,271,272,273):
            yield batch(2,kind=kind,lengths=(n,)),41,'ok'
    yield [],41,'ok'
    for count in (1,2,3,6):
        for i in range(1,count+2):
            for fault in ('sig','order'):
                yield batch(count),41,fault+str(i)
        for i in range(count):
            rows=batch(count)
            rows[i].header.selected.fields[2]^=1
            yield rows,41,'ok'
            if i<count-1:
                rows[i].proof=rows[-1].proof
                yield rows,41,'ok'
            rows=batch(count)
            rows[i].attachments[0]=(bytes(32),b'')
            rows[i].header.hashes=[]
            yield rows,41,'ok'
            yield rows,41,'sig'+str(i+1)
        rows=batch(count)
        rows[-1].proof=None
        yield rows,41,'ok'
        rows[-1].attachments.reverse()
        yield rows,41,'ok'
        yield batch(count),41,'vote'

    # Both halves of every 32-byte equality, including the final byte.
    for i in range(32):
        rows=batch()
        qc=rows[1].header.selected
        qc.digest=change(qc.digest,i)
        yield rows,41,'sig2'
        rows=batch()
        a=rows[1].attachments
        a[1]=(change(a[1][0],i),a[1][1])
        yield rows,41,'ok'
        rows=batch()
        h=rows[0].header
        h.hashes[1]=change(h.hashes[1],i)
        yield rows,41,'ok'
        rows=batch(1,proof_kind=i%3)
        child,nested=rows[-1].proof
        q=child.selected
        q.digest=change(q.digest,i)
        yield rows,41,'ok'
        yield rows,41,'vote'
        yield rows,41,'sig2'
        rows=batch(1,proof_kind=i%3)
        child,nested=rows[-1].proof
        nested.digest=change(nested.digest,i)
        yield rows,41,'ok'

    for kind in range(3):
        for field in (0,1,2,3,4):
            rows=batch(1,proof_kind=kind)
            child,nested=rows[-1].proof
            nested.fields[field]=0 if field!=3 else MAX
            yield rows,41,'ok'
        for x in (0,40,41,42,43,44,MAX):
            rows=batch(1,proof_kind=kind)
            child,nested=rows[-1].proof
            if kind:
                child.timeout=x
            else:
                child.simple.fields[2]=x
            nested.digest=child.fingerprint()
            yield rows,41,'ok'
        for n in (0,1,3):
            rows=batch(1,kind=kind)
            rows[0].header.hashes=[hash32(b'x')]*n
            yield rows,41,'ok'


def table(run,write=False):
    lines=['start\tfault\trpc_hex\ttag\tadmission']
    counts=Counter()
    for i,(rows,start,fault) in enumerate(variants()):
        try:
            tag,trace=run.check(rows,start,fault)
        except Exception:
            print('failed',i,start,fault,file=sys.stderr)
            raise
        counts[tag]+=1
        lines.append(f'{start}\t{fault}\t{wire(rows).hex()}\t{tag}\t{trace}')
    path=HERE/'cases.tsv'
    data=('\n'.join(lines)+'\n').encode()
    if write:
        path.write_bytes(data)
    assert path.read_bytes()==data
    return {str(k):v for k,v in sorted(counts.items())}


if __name__=='__main__':
    result=table(Batch(load_image()),sys.argv[1:]==['--write'])
    print(result,sum(result.values()))

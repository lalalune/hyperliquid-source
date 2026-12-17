"""Synthetic converter inputs with no signing operation."""
import json
from collections import Counter
from convert import Converter, KEY, NOOP, bundle, span, ROOT, load_image

MAX = 2**64-1


def attachment(seed=0, v=27, value=0, count=1):
    sig = (bytes(65),bytes(range(65)),b'\xff'*65,bytes(31)+b'\1'+bytes(33))[seed%4]
    rows = [span(vault=(seed+i)&1,front=((seed+i)>>1)&1,expiry=((seed+i)>>2)&1,
                 body=NOOP,sig=sig,nonce=value^i) for i in range(count)]
    tail = value.to_bytes(8,'big')+bytes([seed])+bytes(range(1,64))+bytes([v])
    return bundle(*rows)[:-73]+tail


def inputs():
    valid = attachment()
    rich = attachment(7,28,MAX)
    bad = (b'',b'x',b'\x00'*134,b'\x00'*135,attachment(255),
           bundle(span(body=b'\x81\xa4type\xa4NOOP')),
           bundle(span(body=NOOP),span(body=NOOP[:-1])),
           bundle(span(vault=2,body=NOOP)),bundle(span(front=2,body=NOOP)),
           bundle(span(expiry=2,body=NOOP)),bundle(span(kind=3,body=NOOP)))
    yield [(KEY,valid)]
    yield [(KEY,rich)]
    yield [(KEY,blob) for blob in bad]
    yield [(KEY,valid),(KEY,b''),(KEY,rich),(KEY,valid)]
    yield [(bytes(32),bundle(header=b'\x90'.ljust(58,b'\0')))]
    for seed,v in enumerate((0,1,2,26,27,28,29,34,35,36,37,38,234,255)):
        yield [(bytes([seed])*32,attachment(seed,v,0x102030405060708))]
    for i,n in enumerate((0,1,127,128,255,256,65535,65536,2**32-1,2**32,2**63,MAX)):
        yield [(bytes([i])*32,attachment(i,27,n)),(KEY,bad[i%len(bad)]),
               (KEY,attachment(37+i,35,MAX-n))]
    for n in (2,4,5,8,9):
        yield [(KEY,attachment(3*n,0,MAX,n))]
    for n in (4,5,8,9,15,16,17):
        yield [(bytes([j%3])*32,attachment(j,1,MAX-j)) for j in range(n)]


def observe(run,rows,success=0x1a2):
    run.convert(rows,success)
    doc = run.write(True)
    data = run.write()
    return [[[k.hex(),v.hex()] for k,v in rows],run.tags,run.calls,doc.decode(),data.hex()]


def table(run,save=False):
    results = []
    counts = Counter()
    for index,rows in enumerate(inputs()):
        try:
            result = observe(run,rows)
        except Exception:
            print('failure',index,hex(run.pc),run.tags,run.flow)
            raise
        counts.update(run.tags)
        results.append(json.dumps(result,separators=(',',':'))+'\n')
    path = ROOT/'writer.jsonl'
    if save:
        path.write_text(''.join(results))
    assert path.read_text()==''.join(results)
    return dict(cases=len(results),inputs=counts.total(),tags=dict(counts))


if __name__=='__main__':
    print(table(Converter(load_image()),True))

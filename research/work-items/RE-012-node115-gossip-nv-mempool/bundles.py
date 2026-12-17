"""Offline bundle inputs. Output observations come from #115."""
from collections import Counter

from observe import HERE, Mempool, load_image, span, bundle


def messages():
    a = span()
    for blob in (b'',b'x',b'\xff'*134,b'\xff'*135,b'\0'*135,bundle(a),bundle(a,a),
                 bundle(a,span(body=b'wrong')),bundle(a,span(3)),bundle(span(3))):
        for enabled,failed,closed in ((True,False,True),(False,False,False),
                                      (True,False,False),(True,True,False)):
            yield blob,enabled,failed,closed
    for kind in range(3):
        for vault in range(2):
            for front in range(2):
                for expiry in range(2):
                    for i,nonce in enumerate((0,1<<32,(1<<64)-1)):
                        sig = (bytes(65),bytes(range(65)),b'\xff'*65)[i]
                        yield bundle(span(kind,vault,front,expiry,sig=sig,nonce=nonce)),True,False,front==1
    for n in (1,2,3,4,5,7,8,9):
        yield bundle(*(span(i%3,i%2,i%2,(i//2)%2) for i in range(n))),True,False,False
    for i in range(2):
        full = span(1,i,1,1)
        for n in range(len(full)+1):
            yield bundle(a,full[:n]),True,False,n%2==0
    for i in (2,3,127,128,254,255):
        for raw in (span(vault=i),span(front=i),span(expiry=i),span(i)):
            yield bundle(raw),True,False,False
    for k in range(3):
        for body in (b'',b'\0',b'not_valid',b'valid\0'):
            yield bundle(span(k,body=body)),True,False,False
    for head in (b'',b'\x90',b'\x91',b'\x80',b'\xc0',b'\xc1',b'\x91\xff',b'\x91\x80',
                 b'\x91\xc0',b'\x91\xca\0\0\0\0',b'\x91\xcb'+bytes(8),
                 b'\x91\xcc',b'\x91\xce\1',b'\x91\xcf'+b'\xff'*8,b'\x92\xcf'+b'\xff'*8+b'\1',
                 b'\x91\xce\x02\xfa\xf0\x80',b'\x91\xce\x02\xfa\xf0\x81',
                 b'\x91\x01',b'\x92\x01\x02',b'\x91\0'):
        yield bundle(a,header=head),True,False,False
    for prefix in (b'\x91',b'\xdc\0\1',b'\xdd\0\0\0\1'):
        for marker,width in ((0,1),(204,1),(205,2),(206,4),(207,8),
                             (208,1),(209,2),(210,4),(211,8)):
            for extra in (b'',b'another'):
                head = prefix+(bytes([marker]) if marker else b'')+len(a).to_bytes(width,'big')+extra
                yield bundle(a,header=head),True,False,False
    for head in (b'\x90',b'\x80',b'\x91\0',b'\x81\0\0'):
        yield bundle(header=head.ljust(58,b'\0')),True,False,False


def tables(run,write=False):
    out = ['raw\tenabled\tfailed\tclosed\ttag\tdigest\tcallbacks\tline\tflow\tpublication\n']
    counts = Counter()
    for n,(blob,enabled,failed,closed) in enumerate(dict.fromkeys(messages())):
        try:
            result = run.fixture(blob,enabled,failed,closed)
        except Exception:
            print('case',n,len(blob),blob[:18].hex(),run.flow)
            raise
        counts['tag_'+result[0]] += 1
        counts.update(result[4].split(','))
        out.append('\t'.join([blob.hex() or '-',str(int(enabled)),str(int(failed)),
                              str(int(closed)),*result])+'\n')
    f = HERE/'decisions.tsv'
    text = ''.join(out)
    if write:
        f.write_text(text)
    assert f.read_text()==text
    return dict(cases=len(out)-1,**counts)


if __name__=='__main__':
    print(tables(Mempool(load_image()),True))

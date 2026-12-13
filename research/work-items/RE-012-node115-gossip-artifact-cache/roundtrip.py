"""Cache bytes for complete verified envelopes and interrupted reads."""
import sys
from cache import Cache, HERE, load_image
from inputs import sig, packet, BASE, A, B, K, V, dump


def accepted():
    yield dump(packet())
    yield dump(packet(dict(BASE,c={'NodeArtifact':{'vts':{},'hf':0}})))
    yield dump(packet(dict(reversed(BASE.items()))))
    yield dump([BASE,A,B])
    yield dump([[32,BASE['c']],A,B])
    yield dump(dict(packet(),extra='ignored'))
    yield dump(packet()).replace(b'"hf":0.5',b'"hf":1,"hf":0.5')
    yield dump(packet()).replace(b'"c":',b'"f":1,"b":true,"f":2,"c":')
    yield dump(dict(reversed(packet().items())))
    yield dump(packet(first=[['0x01','02',27],['02','0x0002',27]],
                      second=[dict(v=27,s='2',r='0x000B',extra='ignored')]))
    for value in [None,False,True,'','\n"\\/\x00\x1f','Ω→★','\U0001f50b',
                  -2**63,2**64-1,1e-6,0.001,-0.0,0.3333333333333333,
                  [],{},[1,{},None,[1,2,[]]],{'q':True,'a':3,'x':{}},
                  {str(i):i for i in range(15)}]:
        yield dump(packet(dict(BASE,unknown=value)))
    for n in [1,2,3,4,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,1023,1024,1025]:
        yield dump(packet(dict(BASE,long='x'*n)))
    for n in range(1,65):
        x=('ABC013f90'*8)[:n]
        y=('0'*max(0,64-n))+('724ab10'*10)[:n]
        extra=dict(r='0x'+x,s=y,v=(n*33)%256)
        yield dump(packet(first=[extra,*A],second=[*B,extra]))
    for x in ['0','0x0000','0x'+'F'*64,'0x 1','1 ','01 23','0x123 45',
              '00'*16+'ff'*16,'FF'*16+'00'*16,'1'+'0'*63,'1'+'0'*32]:
        yield dump(packet(first=[dict(r=x,s=x,v=255),*A]))
    for n in (4,5,8,9,11,16):
        yield dump(packet(first=A+[sig(0)]*n,second=B+[sig(11)]*n))
    for n in (1,3,8,12,17):
        rows={f'0x{i:040x}':V for i in reversed(range(n))}
        yield dump(packet(dict(BASE,c={'NodeArtifact':{'vts':rows,'hf':0.5}})))


def table(run):
    lines=['download_hex\tcache_hex\tcompact_hex\tdigest\trecoveries']
    for i,raw in enumerate(accepted()):
        try:
            answer=run.save(raw)
            assert answer.startswith('32|'),answer
            assert run.io==['directory','write']
            saved=run.saved
            compact,digest,trace=run.raw,run.digest,run.trace
            assert run.load(saved)==32
            assert run.io==['exists','read']
            assert (run.raw,run.digest,run.trace)==(compact,digest,trace)
        except Exception:
            print('case',i,raw[:150],file=sys.stderr)
            raise
        lines.append('\t'.join([raw.hex(),saved.hex(),compact.hex(),digest.hex(),','.join(trace)]))
    return '\n'.join(lines)+'\n'


def faults(run):
    lines=['cache_hex\tresult']
    assert run.save(dump(packet())).startswith('32|')
    good=run.saved
    cuts=[*range(len(good))]
    for raw in [*(good[:cut] for cut in cuts),good+b'0',b'X'+good,b'{}',b'null',good+b'\0',
                good.replace(b'"0x2"',b'"0xZ"'),good.replace(b'"v": 27',b'"v": 256'),
                good.replace(b'"0x1"',b'"0x3"'),good.replace(b'"0xb"',b'"0xc"'),
                good.replace(b'"hyperliquid_index": 32',b'"hyperliquid_index": 33'),
                good.replace(b'"NodeArtifact"',b'"Other"'),b'\xc2\xa0'+good,good+b' \t\r\n']:
        try:
            result=run.load(raw)
        except Exception:
            print('read',len(lines),raw[:100],file=sys.stderr)
            raise
        lines.append(raw.hex()+'\t'+str(result))
    return '\n'.join(lines)+'\n'


def tables(run,write):
    result={}
    for name,fn in [('cases',table),('reads',faults)]:
        data=fn(run)
        path=HERE/(name+'.tsv')
        if write:
            path.write_bytes(data.encode())
        assert path.read_bytes()==data.encode()
        result[name]=len(data.splitlines())-1
    return result


if __name__=='__main__':
    run=Cache(load_image(),sys.argv[1])
    print(tables(run,sys.argv[2:]==['--write']))


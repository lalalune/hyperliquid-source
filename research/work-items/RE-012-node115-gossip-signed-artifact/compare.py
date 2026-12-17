"""Exercise the #115 signed JSON value checker with synthetic inputs."""
import json
import struct
import sys
from auth import Signed
from payload import HERE, OUTPUT, TAG, load_image

K='0x'+'ab'*20
W='0x'+'12'*20
V='0x'+'Cd'*20
TOP=2**64-1


def node(body,index=32):
    return {'hyperliquid_index':index,'c':{'NodeArtifact':body}}


def cases():
    base={'vts':{K:V,W:K},'hf':0.5,'oqf':0.75}
    normal=node(base)
    for chain in (1,2,3):
        required=3 if chain==3 else 2
        auth=list(range(1,required+1))
        for a in [[],[0],[70,70],[1]*4,auth[:-1],auth,auth[::-1],[0,70,*auth,1,0]]:
            for b in [[],[0,70],[11],[11,11,0]]:
                yield chain,normal,a,b,32
        for value in ({},node({}),node(base,33)):
            for a,b in [([1],[]),(auth,[0]),(auth,[11])]:
                yield chain,value,a,b,32
    first,second=[1,2],[11]
    for found in (0,1,(1<<63)-1,1<<63,TOP):
        for expected in [None,0,1,(1<<63)-1,1<<63,TOP]:
            yield 2,node(base,found),first,second,expected
    def values():
        yield dict(reversed(normal.items()))
        yield node(dict(reversed(base.items())))
        yield node(dict(base,vts={W:K,K:V}))
        yield [32,normal['c']]
        yield [32,normal['c'],7]
        yield [normal['c']]
        yield dict(normal,x=None,y={"S":"\b\t\r\n\f\\\"/\x00\x1a\x1fπ","b":True},z=False)
        yield dict(normal,extra=[True,None,False,[{},[],1,-5,-2**63,TOP,1e-6,1e-5,1e9,1e20]])
        for length in (63,64,65,127,128,129,255,256,257,1023,1024,1025,2049):
            # Exact byte lengths, including opening and closing quotes.
            yield 'x'*(length-2)
        for value in [None,True,12,'NodeArtifact',[],{},['NodeArtifact',base],
                      {'Other':base},{'NodeArtifact':base,'Other':{}},
                      {'NodeArtifact':None}]:
            yield dict(normal,c=value)
        for val in (-1,False,32.0,'32',None):
            yield node(base,val)
        for body in [None,{},False,{'hf':0.25},{'vts':{}},dict(base,hf=None),
                     dict(base,hf='0.5'),dict(base,hf=True),dict(base,oqf='0.5'),
                     dict(base,oqf=False),dict(base,unknown=100),
                     [{},1],[{},1,None],[{},1,0.5],[{},1,0.5,0]]:
            yield node(body)
        for number in [0,-1,1,TOP,0.0,-0.0,1.0,0.125,0.2,0.3333333333333333,
                       0.375,0.75,0.9,1.25,-0.75,0.0078125,1e-7,1e-5,1e15,1e20,1e25]:
            yield node({'vts':{},'hf':number})
            yield node(dict(base,oqf=number))
        for rows in [{},[],{K:W},[[K,V],[W,V]],[[W,V],[K,W]],[[K,V],[K,V]],
                     [[K,V],[K,W]],{K:V,K[2:]:W},{K:V,K[2:].upper():V},
                     {K[2:].upper():W[2:]},{K:V[2:].lower()},[[K,V,1]],[[K]],
                     [{'key':K,'value':V}],None,False,'',0,{K:10},{K:[0]*20}]:
            yield node(dict(base,vts=rows))
        for s in ['0x','0','0'*39,'1'*41,'0X'+K[2:],'0x'+K,'0'*40,'a'*40,'f'*40,
                  '0x'+'Aa'*20,'g'*40,'+'+'0'*39,'é'*20,'\x00'*40,' '*40,'0x'+'\t'*40,
                  '10 '*13+'1','0x'+' ' * 2+'12'*19,'33'*19+'f ', '0x'+'01'*20+' ',
                  *(x+'3'*39 for x in '\t\n\r \v\f_')]:
            yield node(dict(base,vts={K:s}))
            yield node(dict(base,vts={s:K}))
        for count in (3,8,12,17,32,64):
            yield node(dict(base,vts={f'{i:040x}':V for i in reversed(range(count))}))
    for value in values():
        yield 2,value,first,second,32


def evaluate(run,case):
    chain,value,first,second,expected=case
    trace,tag,reason=run.check(*case)
    assert tag in (0,1,2) and (tag==2)==bool(reason)
    raw=run.memory.bytes_at(OUTPUT,64)
    if tag==2:
        answer=reason
    else:
        status,oqf,cap,ptr,head,n,hf,index=struct.unpack('<8Q',raw)
        assert status==tag and cap!=TAG and n<=cap
        rows=[]
        for i in range(n):
            row=run.memory.bytes_at(ptr+(head+i)%cap*40,40)
            rows.append(row[:20].hex()+'='+row[20:].hex())
        assert rows==sorted(rows)
        answer='|'.join([str(index),f'{hf:016x}',f'{oqf:016x}' if tag else '',','.join(rows)])
    return trace,answer


def table(run):
    rows=['chain\tpayload\tfirst\tsecond\texpected\trecoveries\tcompact\tdigest\ttrace\tresult']
    csv=lambda xs:','.join(map(str,xs))
    for i,case in enumerate(cases()):
        chain,value,first,second,expected=case
        try:
            trace,answer=evaluate(run,case)
        except Exception:
            print(i,str(case)[:190],file=sys.stderr)
            raise
        mapping=csv(f'{x}={run.lookup[x].hex() if run.lookup[x] else "-"}'
                    for x in sorted(set(first+second)))
        payload=json.dumps(value,ensure_ascii=True,allow_nan=False)
        rows.append('\t'.join([str(chain),payload,csv(first),csv(second),
                        str(expected) if expected is not None else '',mapping,
                        run.raw.decode(),run.digest.hex(),csv(trace),answer]))
    return '\n'.join(rows)+'\n'


if __name__=='__main__':
    run=Signed(load_image(),sys.argv[1])
    doc=table(run)
    path=HERE/'cases.tsv'
    if sys.argv[2:]==['--write']:
        path.write_bytes(doc.encode())
    assert path.read_bytes()==doc.encode()
    print(len(doc.splitlines())-1,'cases',len(run.hashes_by_input),'digests')


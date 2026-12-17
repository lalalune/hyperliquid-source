"""Raw JSON fixtures. Export the native recovery order and outcomes."""
import json
import sys
from envelope import HERE, Envelope, load_image


def sig(i):
    return dict(r=hex(i),s='0x2',v=27)


def dump(value):
    return json.dumps(value,separators=(',',':')).encode()


K='0x'+'12'*20
V='0x'+'fA'*20
BASE={'hyperliquid_index':32,'c':{'NodeArtifact':{'vts':{K:V},'hf':0.5,'oqf':1}}}
A=[sig(1),sig(2)]
B=[sig(11)]


def packet(value=BASE,first=A,second=B):
    return dict(hvs=value,a=first,b=second)


def cases():
    full=dump(packet())
    for i in range(len(full)):
        yield full[:i],32,2
    for chain in (1,2,3):
        for ids in ([],[1],[1,2],[2,1,1],[2,3,1],[1,2,3,4],[0,1,2,1,2,0]):
            for other in ([],[0],[11],[11,12,11]):
                yield dump(packet(first=list(map(sig,ids)),second=list(map(sig,other)))),32,chain
    for index in [0,32,2**63,2**64-1]:
        for expected in (0,1,32,2**63,2**64-1):
            yield dump(packet(dict(BASE,hyperliquid_index=index))),expected,2
    for extra in (b' ',b'\t\r\n',b'0',b'{}',b' null',b'\x00',b'\xff'):
        yield full+extra,32,2
    for ch in ('\v','\f','\u00a0','\u2002','\u3000','\u200b','\ufeff'):
        yield ch.encode()+full+ch.encode(),32,2
    for bad in (b'\xc0\x80',b'\xed\xa0\x80',b'\xf5\x80\x80\x80',b'\xe2\x82',b'\x80'):
        yield full.replace(b'"c":',b'"m":"'+bad+b'","c":'),32,2
    for raw in (b'\t\n '+full,full.replace(b'0.5',b'5.0e-1'),
                full.replace(b'"hvs"',b'"\\u0068vs"'),
                full.replace(b'"a"',b'"\\u0061"'),
                full.replace(b'"v":27',b'"v":-0'),
                full.replace(b'"r":"0x1"',b'"r":"1","r":"1"'),
                full.replace(b'"hf":0.5',b'"hf":1,"hf":0.5'),
                full.replace(b'"hyperliquid_index":32',b'"hyperliquid_index":12,"hyperliquid_index":32'),
                full.replace(b'"c":',b'"meta":"\\u221e","nested":{"z":[],"a":false,"z":null},"c":'),
                full.replace(b'"c":',b'"meta":"\xff","c":'),
                full.replace(b'"c":',b'"meta":"\\uD83D\\uDD0B","c":'),
                full.replace(b'"c":',b'"meta":"\\uD800","c":')):
        yield raw,32,2
    for name in ('hvs','a','b'):
        yield dump({k:v for k,v in packet().items() if k!=name}),32,2
        yield b'{'+dump(name)+b':'+dump(packet()[name])+b','+full[1:],32,2
    for doc in [None,'',0,[],{},[BASE,A],[BASE,A,B],[BASE,A,B,0],[A,B,BASE],
                dict(reversed(packet().items())),dict(packet(),comment='ignored'),
                packet(dict(BASE,unknown=['\t','a','Ω',None,[False,123,1e-5]])),
                packet(dict(BASE,extra={str(i):i for i in range(9)})),
                packet(dict(BASE,extra={"z":1,"a":2,"unknown":"✓"})),
                packet([32,BASE['c']]),packet(None),packet({}),packet(1),packet('hello'),
                packet(dict(BASE,c=dict(NodeArtifact=dict(hf=0,vts=[])))),
                packet(dict(BASE,c=dict(NodeArtifact=dict(hf=0,vts=[[K,V],[K,V]]))))]:
        yield dump(doc),32,2
    for invalid in [None,{},True,1,'abc']:
        yield dump(packet(first=invalid)),32,2
        yield dump(packet(second=invalid)),32,2
    for row in [0,None,{},[],[1,2,27],['0x1','0x2',27],['1','2',27,0],['1','2'],
                '0x'+'1'*130,{'r':'1','v':27},{'s':'2','v':27},{'r':'1','s':'2'},
                dict(sig(1),note=False),dict(reversed(sig(1).items()))]:
        yield dump(packet(first=[row,sig(2)])),32,2
    for key in ['r','s']:
        for x in [0,1,None,True,[],'','0x','0X01','0x0','0x1','1','f','10','123','Ff12a','abcDEF',
                  '0x'+'0'*64,'0x'+'f'*64,'0x'+'0'*65,'0x'+'1'*65,'0' * 63+'1','0'*64+'1',
                  '0x'+bytes(range(32)).hex(),'0x'+'a5'*33,'0x0000001234567890abcdef','0xé',
                  '0x+1','-1','0x1g','0xg1','\0',' ','0x ','0x01 23','0x1\t23\n4','0x12 3',
                  '0x12 34','0x 234','\r01','\f1','\v2','0x01\n','0x1_2']:
            yield dump(packet(first=[dict(sig(1),**{key:x}),sig(2)])),32,2
    for v in [None,False,-1,0,1,2,26,27,28,35,36,255,256,2**64-1,1.0,'27','0x1',[]]:
        yield dump(packet(second=[dict(sig(11),v=v)])),32,2
    for count in [4,5,8,9,16,17,33]:
        yield dump(packet(first=[sig(i%7) for i in range(count)])),32,2


def table(run):
    lines=['chain\texpected\tjson_hex\tcompact_hex\tdigest\trecovered\tanswer']
    for i,(raw,expected,chain) in enumerate(cases()):
        try:
            answer=run.download(raw,expected,chain)
        except Exception:
            print('case',i,raw[:260],file=sys.stderr)
            raise
        lines.append('\t'.join([str(chain),str(expected),raw.hex(),(run.raw or b'').hex(),
                                (run.digest or b'').hex(),','.join(run.trace),answer]))
    return '\n'.join(lines)+'\n'


if __name__=='__main__':
    run=Envelope(load_image(),sys.argv[1])
    doc=table(run)
    path=HERE/'cases.tsv'
    if sys.argv[2:]==['--write']:
        path.write_bytes(doc.encode())
    assert path.read_bytes()==doc.encode()
    print(len(doc.splitlines())-1,'downloads',len(run.hashes_by_input),'distinct inputs')


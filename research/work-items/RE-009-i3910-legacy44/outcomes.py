"""Independent structural and expected-output checks for these synthetic cases."""
from collections import Counter
from fixtures import SEED, OTHER, fixtures
from sections import require

# Only the header forms used in this corpus. Return first-frame compressed
# extent, optional first decoded length, and whole-buffer upper bound.
def scan(src):
    first=None
    fcs='unknown'
    bound=0
    while src:
        if src.startswith(bytes.fromhex("28b52ffd2003190000414243")):
            consumed=12
            if first is None:
                fcs='3'
            bound+=3
        elif src.startswith(bytes.fromhex("502a4d1803000000616263")):
            consumed=11
        else:
            magic=int.from_bytes(src[:4],"little")
            v=1 if magic==0x1eb52ffd else magic-0xfd2fb520
            if v not in range(1,8) or magic==0xfd2fb521:
                return first or "error-72",fcs,"error"
            consumed=4
            if v in (4,5):
                consumed+=1
            elif v==6:
                width=(0,1,2,8)[src[4]>>6]
                require(width<2,"unexpected v6 descriptor")
                consumed+=1+width
                if first is None and width and src[5]:
                    fcs=str(src[5])
            elif v==7:
                flag=src[4]
                require(flag<64,"unexpected v7 descriptor")
                consumed+=1+int(not bool(flag&32))+(0,1,2,4)[flag&3]
                if flag&32:
                    if first is None and src[consumed]:
                        fcs=str(src[consumed])
                    consumed+=1
            while True:
                if len(src)-consumed<3:
                    return first or 'error-72',fcs,'error'
                t=int.from_bytes(src[consumed:consumed+3],"big")
                consumed+=3
                kind=t>>22
                if kind==3:
                    break
                consumed+=1 if kind==2 else t&0x7ffff
                bound+=1<<17
        first=first or str(consumed)
        src=src[consumed:]
    return first,fcs,str(bound)


def expected(v,name):
    a,b=SEED,OTHER
    rep=a[-4:]*4 if v in (3,4,7) else a[-1:]*16
    alt=b+b[-1:]*16
    short=4 if v<=5 else 3
    direct=bytes([0,1])*32
    split=((bytes([0,1])*8+bytes([1,0])*8)*2 if v!=1 else
           (bytes([0,1])*2+bytes([1,0])*2)*8)
    if name.startswith('dict-magic-'):
        return 20 if v==int(name[-1]) else a*2
    if name.endswith('-short'):
        return 70
    if name in ('partial-frame','trailing','bad-following','modern-first-bad-following',
                'prior-tables','missing-tables'):
        return 72
    if name in ('external-none','separate-frames','size-23','size-25','dict-table-none',
                'id-absent','id-raw','id-mismatch','dict-rep-zero','missing-tables-long',
                'reset-tables-long','long-huffman-7680'):
        return 20
    if name in ('same-frame','same-frame-dict','compressed','compressed-spare','compressed-dict',
                'size-0','size-24','checksum-zero','checksum-other'):
        return a*3
    return {
        'raw':a,'raw-dict':a,'empty':b'','all-generations':a*21,
        'compressed-twice':a*3+b*3,'compressed-tail':a*3+b,
        'distance-3':a+(a[-3:]*6)[:16],'literal-rle':b'!'*16,'literal-raw':a,
        'block-rle':b'!'*16 if v==7 else 1,
        'repeat-initial':a+rep,'repeat-after-match':a*3+(a[-1:]*16 if v==7 else rep),
        'repeat-literals':a+a[-1:]*16,'two-frames':a*4,'mixed':b'ABC'+a*4+b'ABC',
        'separate-frames-dict':a+b*2 if v>=5 else 20,
        'external':a*2 if v>=5 else 20,'external-alt':b*2 if v>=5 else 20,
        'reserved':14 if v<=5 else 20,
        'dict-trained':a*2,'dict-trained-alt':b*2,'id-correct':a*2,
        'dict-rep':a*2 if v==7 else rep,'raw-rep':rep,
        'dict-table-use':(a[:short] if v==7 else rep[:short])+b,
        'dynamic-fse':a+rep[:short]+b,'prior-tables-long':a*15 if v==7 else 20,
        'huffman-4':split,'huffman-1':direct,'huffman-dict':direct,
        'huffman-reuse':20 if v==7 else 30,'huffman-missing':30,
        'repeat-later':a*3+(b*3 if v==7 else alt),
        'repeat-later-reset':a*3+alt,'repeat-later-dict':b+b[-2:]*8 if v==7 else alt,
        'long-huffman-7936':direct*125,
    }[name]


def check(cases):
    source=list(fixtures())
    require(len(cases)==len(source)==314,'case count')
    accepted=[]
    errors=Counter()
    by_version=Counter()
    for row,values in zip(cases,source):
        v,name,body,dic,cap=values
        w=row.split()
        require(len(w)==12 and w[:6]==['legacy',str(v),name,body,dic,str(cap)],'fixture '+name)
        data=bytes.fromhex(body)
        remaining=size=0
        for i,x in enumerate(data):
            size+=(x&127)<<(i*7)
            if x<128:
                remaining=i+1
                break
        require(cap==size and 0<remaining<=5,'capacity '+name)
        src=data[remaining:]
        require(tuple(w[9:])==scan(src),'scan '+name)
        result=expected(v,name)
        if isinstance(result,int):
            require(w[6:9]==['codec-error',str(result),'-'],'error '+name)
            errors[result]+=1
        else:
            require(len(result)<=cap and w[6:9]==['ok','0',result.hex() or '-'],'plain '+name)
            accepted.append(f'accepted {v} {name} {len(result)} 12')
            by_version[v]+=1
    require(errors=={1:6,14:2,20:49,30:5,70:28,72:32} and len(accepted)==192,'counts')
    return accepted,dict(sorted(errors.items())),dict(sorted(by_version.items()))


def controls(cases):
    for name,at,replace in [('external',8,'00'),('compressed',5,'9'),('size-24',10,'unknown'),
                            ('partial-frame',7,'0'),('two-frames',11,'131072'),
                            ('prior-tables-long',6,'ok'),('dict-trained',4,'-'),
                            ('raw',3,'ff'),('huffman-4',9,'8')]:
        bad=cases.copy()
        i=next(i for i,s in enumerate(bad) if s.split()[2]==name and
               (name!='external' or s.startswith('legacy 5 ')))
        fields=bad[i].split()
        require(fields[at]!=replace,'vacuous mutation')
        fields[at]=replace
        bad[i]=' '.join(fields)
        try:
            check(bad)
        except ValueError:
            continue
        raise ValueError('accepted corruption '+name)

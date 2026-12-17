"""Cross-check actual files with the two static paths and controls."""
import json
import random
import struct
import subprocess
import sys
import tempfile
from datetime import datetime,timedelta
from publication import HERE, Publication, require, x
from byte_progress import digest
sys.path.insert(0,str(HERE.with_name('RE-012-node115-abci-latency-windows')))
from cases import timestamp

U64=(1<<64)-1
EDGES=[0,1,9,10,11,98,99,100,101,999,1000,9998,9999,10000,10001,99999999,
       10**8,10**12,1<<32,(1<<63)-1,1<<63,10**19,U64-1,U64]
NORMAL=['daily','hourly','read','prepare','move','clock','append',[5,0],'repeat']


def cases():
    rng=random.Random(115)
    base=datetime(2024,3,1)
    leap=datetime(2016,12,31,23,59,59)
    short=[timestamp(base+timedelta(seconds=d),ns)
           for d in (-86401,-3600,-1,0,1,3599,3600,86400)
           for ns in (0,1,1000,1000000,123456789,999999999)]
    short.extend(timestamp(leap,ns) for ns in (10**9,1250000000,1999999999))
    for i in range(192):
        def numeral(k):
            return EDGES[(i+k)%len(EDGES)] if i<96 else rng.getrandbits(64)
        def date(k):
            if i<96:
                return short[(i+k)%len(short)]
            return timestamp(base+timedelta(seconds=rng.randrange(-10**10,10**11)),rng.randrange(10**9))
        version,initial,height,freeze=[numeral(k) for k in (0,5,13,22)]
        present=i%3!=0
        consensus,wall,stamp=date(0),date(7),date(20)
        raw=struct.pack('<5Q',present,freeze,version,initial,height)+consensus[1]+wall[1]
        text=f"{version} {initial} {height} {freeze if present else '-'} {consensus[0]} {wall[0]} {stamp[0]}"
        yield text,(raw,{buf:v.encode() for v,buf in (consensus,wall,stamp)},stamp[1])


def controls(im,rows,expected):
    changes={
        0x5a396f8:(0x85,0x84), 0x5a39722:(5,6),0x5a39776:(4,3),
        0x50e50ef:(0x5b,0x7b),0x50e5140:(0x2c,0x20),0x50e51d7:(0x5d,0x7d),
        0x50e521f:(10,13),0x510d27b:(10,13),0x51adfb3:(0x10,0x18),
        0x51ae084:(0x34,0x28),0x51ade46:(0x20,0x18),0x509b669:(0x6e,0x4e),
        0x5088fe3:(0x6e,0x4e),0x50fc019:(0x10,0x11),0x50de17f:(0x80,0x81),
        0x5a3975e:(1,0),0x5a396b1:(15,16),
    }
    result={}
    for pc,(before,after) in changes.items():
        require(im.blob[im.offset(pc)]==before, f'control byte {pc:#x}')
        pub=Publication(im,{pc:after})
        for i,(_,case) in enumerate(rows):
            reason='output'
            try:
                if pub.tick(case,retries=[(1,10)])==expected[i]:
                    continue
            except (ValueError,x.Halt) as exc:
                reason=str(exc)
            result[hex(pc)]=dict(before=before,after=after,first_case=i,reason=reason)
            break
        require(hex(pc) in result, f'undetected change {pc:#x}')
    return result


def check(im,dirs):
    rows=list(cases())
    pub=Publication(im)
    expected=[]
    out=bytearray()
    lines=['input\tpretty_hex\tcompact_hex']
    for i,(text,case) in enumerate(rows):
        raw,line,events=pub.tick(case)
        require(events==NORMAL,'tick order')
        for value in (raw,line):
            out.extend(struct.pack('<I',len(value)))
            out.extend(value)
        lines.append(text+'\t'+raw.hex()+'\t'+line.hex())
        retry=pub.tick(case,retries=[(1,10)])
        require(retry==(raw,line,NORMAL[:-1]+[[1,10],'repeat']),'retry')
        expected.append(retry)
    inputs=('\n'.join(text for text,case in rows)+'\n').encode()
    for root in dirs:
        with tempfile.TemporaryDirectory(dir=root) as home:
            actual=subprocess.check_output([root/'visor_publication',home],input=inputs)
            require(actual==out,'different on-disk bytes')
    first=rows[0][1]
    special={}
    for failure,end in [('prepare',4),('move',5),('sleep',8)]:
        raw,line,events=pub.tick(first,error=failure)
        require(events==NORMAL[:end]+['sleep panic' if failure=='sleep' else 'panic'],'failure order')
        require((raw,line)==(expected[0][:2] if failure=='sleep' else (None,None)),'failure output')
        special[failure]=events
    for remaining in [[(0,0)],[(4,0),(0,11),(0,0)],[(2,3),(2,0),(1,20)]]:
        events=pub.tick(first,retries=remaining)[2]
        require(events==NORMAL[:-1]+[list(t) for t in remaining if any(t)]+['repeat'],'interrupt')
        special[str(remaining)]=events
    mutations=controls(im,rows,expected)
    info=dict(cases=len(rows),output_bytes=len(out),steps=pub.steps,sites=len(pub.seen),
              input_sha256=digest(inputs),output_sha256=digest(out),controls=len(mutations))
    return info,dict(events=special,mutations=mutations), ('\n'.join(lines)+'\n')

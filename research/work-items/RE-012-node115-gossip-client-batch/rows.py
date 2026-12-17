"""Independent wire rows and normalized signing preimages for #115."""
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'tools'))
from action_wire_usd_send_digest_115 import keccak256

hash32=lru_cache(maxsize=5000)(keccak256)
MAX=(1<<64)-1
ADDRESS=bytes(range(1,21))
DOMAIN=b'Hyperliquid Consensus Payload\0'


def v(x):
    if x<251:
        return bytes([x])
    for tag,n in [(251,2),(252,4),(253,8)]:
        if x<1<<(8*n):
            return bytes([tag])+x.to_bytes(n,'little')
    raise ValueError(x)


def sig(i):
    return (i,250,251,65535,65536,(1<<32)-1,1<<32,MAX,27+i%2)


def signature(words):
    return b''.join(v(x) for x in words[:8])+bytes([words[8]])


def voting(n,tc=False):
    def keys():
        for j in range(n-1,-1,-1):
            yield (j%max(1,n-2)).to_bytes(20,'big')
    return [(key,(v(65535+i) if tc else b'')+signature(sig(i+1))) for i,key in enumerate(keys())]


def votes(rows,canonical):
    if canonical:
        rows=sorted(dict(rows).items())
    return v(len(rows))+b''.join(k+b for k,b in rows)


@dataclass
class Quorum:
    fields:list
    digest:bytes
    rows:list=field(default_factory=list)

    def encode(self,canonical):
        return b''.join(map(v,self.fields))+self.digest+votes(self.rows,canonical)


@dataclass
class Header:
    number:int
    simple:Quorum
    timeout:int|None
    extra:Quorum|None
    hashes:list
    time:int
    nanos:int
    rows:list

    @property
    def selected(self):
        return self.extra or self.simple

    @property
    def successor(self):
        return min(MAX,1+(self.simple.fields[2] if self.timeout is None else self.timeout))

    def encode(self,canonical=False):
        out=ADDRESS+v(len(self.hashes))+b''.join(self.hashes)
        out+=v((self.time<<1)^(self.time>>63))+v(self.nanos)
        if self.timeout is None:
            return out+b'\0'+self.simple.encode(canonical)
        out+=b'\1'+v(self.timeout)+self.simple.encode(canonical)+votes(self.rows,canonical)
        return out+(b'\1'+self.extra.encode(canonical) if self.extra else b'\0')

    def fingerprint(self):
        return hash32(DOMAIN+self.encode(True))

    def wire(self):
        return signature(sig(self.number))+self.encode()


@dataclass
class Row:
    header:Header
    attachments:list
    proof:tuple|None=None

    def encode(self):
        blob=self.header.wire()
        if self.proof:
            child,nested=self.proof
            blob+=b'\1'+child.wire()+nested.encode(False)
        else:
            blob+=b'\0'
        return blob+v(len(self.attachments))+b''.join(h+v(len(x))+x for h,x in self.attachments)


def header(i,kind,identity,digest,hashes,n=0,time=-1,nanos=123456789):
    primary=Quorum([3,11,identity,7,5],digest,voting(n))
    extra=None
    if kind==2:
        extra=primary
        primary=Quorum([4,12,88,13,10],bytes([0xc1])*32,voting(n))
    timeout=None if kind==0 else min(MAX,identity+3)
    return Header(i,primary,timeout,extra,hashes,time,nanos,voting(n,True))


def batch(count=2,start=41,kind=0,proof_kind=0,n=0,lengths=(1,2),time=-1,nanos=123456789):
    rows=[]
    identity=start
    digest=bytes(range(32))
    for i in range(count):
        attachments=[]
        for j,length in enumerate(lengths):
            blob=bytes((i+j+k+3)%256 for k in range(length))
            attachments.append((hash32(blob),blob))
        h=header(i+1,(kind+i)%3,identity,digest,[x[0] for x in attachments],n,time,nanos)
        rows.append(Row(h,attachments))
        identity,digest=h.successor,h.fingerprint()
    if rows:
        child=header(count+1,proof_kind,identity,digest,[],n,time,nanos)
        if proof_kind:
            child.timeout=identity
        nested=Quorum([3,11,88,55,22],child.fingerprint(),[(ADDRESS,signature(sig(90)))])
        rows[-1].proof=(child,nested)
    return rows


def wire(rows):
    return b'\0\0'+v(len(rows))+b''.join(r.encode() for r in rows)

"""RE-010. Both outputs of perpetual trade capacity on Linux node #115."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-rest-risk"/"verify.py"
spec=importlib.util.spec_from_file_location("rest_risk",SOURCE)
ar=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ar
spec.loader.exec_module(ar)
p,x,ROOT,WORK,OUT=ar.p,ar.x,ar.ROOT,ar.WORK,ar.WORK/"perp-trade-limits"
require,digest,blob,put=ar.require,ar.digest,ar.blob,ar.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ar.TARGET,"node #115")
STATE,ARG,USER=ar.STATE,ar.ARG,ar.USER
LIMIT,MAX,HI=ar.LIMIT,ar.MAX,ar.HI
MAIN=0x447fe90
SLOTS={0x64e7b48:0x42051d0,0x64e9500:0x38b4f80,0x64e94f8:0x38b4e20,0x64e6d20:0x3beb980,
       0x64e8bb0:0x3beb700,0x64e0058:0x14ca350,0x64eaac8:0x63eff80,0x64e8b38:0x4483920,
       0x64e8ba8:0x38b54b0,0x64e9508:0x38b5300,0x64e95d8:0x448b800,0x64e5ae8:0x421a520,
       0x64e6dc0:0x3c43150,0x64e4ea8:0x4524e40}
REAL={0x4716be0,0x47171f0,0x455cb20,0x3ed2d10,0x420adb0,0x35be560,0x37c5ba0,0x3cd80d0,0x4550ee0,
      0x4717440,0x45927a0,0x3ee6af0,0x47172c0}|(set(SLOTS.values())-{0x4524e40})
CH,META,PRICES,ACCOUNT,POSITIONS,TABLES,TIERS,INDEX,USERS,ASSET_CTRL,ENTRY = [
    STATE+i for i in (0x6000,0x6800,0x6900,0x6a00,0x7000,0x7500,0x7900,0x7a00,0x7c00,0x7e00,0x8000)]
ADDRESS,hash_map=ar.ADDRESS,ar.hash_map


@dataclass(frozen=True)
class Fixture:
    asset:int=0
    side:int=0
    kind:int=1
    reduce:int=0
    quantity:int=1000
    price:int=50000
    oracle:int=50000
    pos:int=-20
    leverage:int=10
    isolated:int=0
    raw:int=1200000
    cash:int=3000000
    tier:int=25
    cap:int=10000000
    tier2:int=0
    threshold:int=500000
    cap2:int=-1
    deduction:int=0
    old_mark:int=48000
    bid:int=1200000
    ask:int=1800000
    bids:int=25
    asks:int=40
    old_pos:int=5
    old_lev:int=15
    aggregate:int=300000
    present:int=1
    fee:float=0.
    extra:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Replay(ar.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        del self.slots[MAIN]

    def step_vector(self,row,op):
        if row.va in (0x448071c,0x4480853):
            r=x.RAX if row.va==0x448071c else x.RCX
            require(self.read_code(row.va,4)==bytes.fromhex("f20f2ac0" if r==x.RAX else "f20f2ac1"),"tier cast")
            self.set_low(0,x.to_bits(float(self.regs[r]&0xffffffff)))
            return
        super().step_vector(row,op)

    def step(self,row):
        if row.va==0x44808ad:
            require(self.read_code(0x44808b1,5)==bytes.fromhex("f20fc2c003"),"unordered mask")
            super().step(row)
            v=x.to_float(self.xmm[0]&MAX)
            self.set_low(0,MAX if v!=v else 0)
            return 0x44808b6
        if row.va==MAIN:
            self.xmm[0]=x.to_bits(float(self.f.fee))
        return super().step(row)

    def probe(self,f):
        m=self.memory
        self.logs=[]
        self.f=f
        m.reset(0xa000)
        m.put_bytes(STATE,bytes(0x8400))
        key=f.asset
        dex,local=divmod(key,10000)
        put(m,CH,2,META,2)
        put(m,CH+0x50,dex)
        put(m,CH+0x148,2,PRICES,2)
        put(m,PRICES+96*local+32,f.oracle)
        m.write(META+32*local+0x18,4,50)
        m.write(META+32*local+0x1c,1,f.isolated)
        put(m,CH+0x30,LIMIT,TABLES,0,1)
        m.write(TABLES+0x2f6,2,1)
        m.write(TABLES+0x2c8,4,50)
        n=1+int(f.tier2>0)
        put(m,TABLES+0x18,n,TIERS,0,n)
        put(m,TIERS,0,int(f.cap>=0),max(0,f.cap),0,f.tier)
        put(m,TIERS+40,f.threshold,int(f.cap2>=0),max(0,f.cap2),f.deduction,f.tier2)
        put(m,CH+0x60,1,ACCOUNT,int(f.leverage!=-2))
        m.put_bytes(ACCOUNT+0x80,ADDRESS)
        found=int(f.leverage>=0)
        put(m,ACCOUNT,4,POSITIONS,0,found)
        put(m,POSITIONS,key,(f.leverage<<32)|f.isolated,f.raw,f.pos,0,0,0,0,50)
        put(m,ACCOUNT+0x48,f.cash)
        hash_map(m,CH+0xa8,INDEX,USERS,self.user_hash if f.present>=0 else None)
        m.put_bytes(INDEX+0x58,ADDRESS)
        hash_map(m,INDEX,ENTRY,ASSET_CTRL,self.keys[key] if f.present>0 else None)
        put(m,INDEX+0x48,f.aggregate if f.present>=0 else 0)
        if f.present>0:
            put(m,ENTRY,f.old_mark,f.bid,f.ask,f.bids,f.asks,f.old_pos,f.old_lev,self.keys[key],key)
        m.put_bytes(USER,ADDRESS)
        put(m,ARG,f.kind|(f.reduce<<8),f.quantity)
        result=self.run(MAIN,{x.RDI:CH,x.RSI:key,x.RDX:USER,x.RCX:f.side,x.R8:f.price,x.R9:ARG},
                        (int(f.extra!=0),f.extra))
        return f"{result} {self.regs[x.RDX]}"

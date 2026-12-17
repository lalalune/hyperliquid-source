"""Interpret the user, reduction, residual adjustment and size-update paths of node #115."""
from pathlib import Path
import math
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT / "tools"))
import x86_115 as x

BASE = x.HEAP_BASE
CH, OUT, ROWS, USERS = BASE, BASE+0x600, BASE+0x10000, BASE+0x20000
RATES, ORACLE, TIME, TOTALS = BASE+0x9000, BASE+0x9300, BASE+0x9600, BASE+0x9700
FLAT = BASE+0x70000
ENV, VEC, MAPPED, FILTER = BASE+0x9900, BASE+0x9a00, BASE+0x80000, BASE+0x9c00
MAX = (1<<63)-1
MIN = -(1<<63)
STAMP = (0xfd0016, 59, 501)


def check(ok, label):
    if not ok:
        raise ValueError(label)


def double(v):
    return struct.unpack('<Q',struct.pack('<d',v))[0]


def examples():
    # Each account contains (cross, [(asset, tag, isolated, size, acc0, acc1, acc2)]).
    def one(size, tag=0, balance=100, asset=0):
        return balance, [(asset, tag, balance, size, 0, 0, 0)]
    # The distribution probe recovers the rate for samples [0.0002, 0.0004].
    yield [0x3eea36e2eb1c432c], [1_000_000], [0], [one(3),one(-2,1)]
    for sizes in [[], [1], [1,-1], [2,2], [1,-1,2], [2,1,2], [1,2,2,2],
                  [0,0,0,0,0], [3,7,5,7,-2,1], [-1,-1,-1], [1,1,1]]:
        rows = [one(size,i%2) for i,size in enumerate(sizes)]
        yield [double(0.5)], [5], [0], rows
    # Both signs of overflow during the sum and final balance subtraction.
    for sign in (1,-1):
        for tag in (0,1):
            yield [double(1e24)],[1],[MIN],[one(sign,tag) for _ in range(4)]
            yield [double(0.5)],[1],[MIN], [one(3*sign,tag,MAX*sign),one(2*sign)]
    rng = random.Random(11544770)
    def value():
        return rng.choice([MIN, MIN+1, MAX, -3, 0, 7, rng.randint(-10000,10000)])
    pool = [-1e20, -0.25, -0.01, -0., 0.0, 1e-4, 0.3, 2.5, 1e20, math.nan, math.inf]
    for n in range(600):
        k = rng.randrange(1,5)
        prices = [rng.choice([0,1,2,7,10000,10**9]) for _ in range(k)]
        rates = [double(rng.choice(pool)) for _ in range(k)]
        totals = [value() for _ in range(k)]
        users = []
        for _ in range(n%8):
            positions = [(a,rng.randrange(2),value(),rng.randrange(-25,26),value(),value(),value())
                         for a in sorted(rng.sample(range(k),rng.randrange(k+1)))]
            users.append((value(),positions))
        yield rates,prices,totals,users
    for count in range(8,129):
        yield [double(0.125)], [17], [count], [one(1, j%2) for j in range(count)]


    # Signed saturation makes reduction order observable independently of ties.
    for count in (21,32,33,48,64,65,96,128):
        yield [double(1e24)], [1], [MIN], [one(rng.choice([-1,1]),j%2) for j in range(count)]
        yield [double(-0.25)], [1000], [0], [one(rng.randint(-100,100), j%2) for j in range(count)]


def fields(words):
    return ' '.join(map(str,words))


def account(i):
    return USERS + i*0x98


def pos_base(i):
    return BASE+0x30000+i*0x200


def interpret(img,patches=None, *, start=0, coverage=None, stale=None):
    class Observed(x.Machine):
        def step(self, row):
            self.at = row.va
            if coverage is not None and phase!="setup" and row.va in entries:
                coverage[row.va]+=1
            if row.va == 0x44774c1:
                user = mem.bytes_at(self.regs[x.RDX],20)
                check(user == bytes([user[0]])*20 and 0 < user[0] <= len(users),"selected user")
                selected.append(ids.index(user[0]))
            if row.va == 0x44774fc:
                check(self.regs[x.RAX]!=0,"lost existing account")
            if row.va == 0x4477546:
                check(self.regs[x.RAX]==account(selected[0]),"account slot")
            if row.va == 0x3708fc0:
                touched.append(ids[selected[0]])
            if row.va == 0x3cd25c0:
                check(self.regs[x.RSI]==account(selected[0]),"selected account")
                chosen.append(self.regs[x.RDX])
            if row.va == 0x4203e80:
                index=selected[0]
                offset=[p[0] for p in users[index][1]].index(chosen[0])
                check(self.regs[x.R15]==pos_entry(index,offset)+8,"position slot")
            if row.va == 0x4206ff2:
                check(self.regs[x.RAX]==total_entry(chosen[0])+8,"asset total slot")
            if row.va == 0x44831a0:
                check(self.regs[x.RDI]==CH+0xa8 and self.regs[x.RDX]==chosen[0],"leverage key")
                check(mem.bytes_at(self.regs[x.RSI],20)==bytes([ids[selected[0]]])*20,"leverage user")
                check(self.regs[x.RCX]==0,"leverage value")
                notified.append(chosen[0])
            if row.va == 0x3d6fbe0:
                it = self.regs[x.RSI]
                observed_totals.append(signed(self.regs[x.RDI]-0x60))
                check(mem.read(it,8) in (8,ROWS) and mem.read(it+24,8)==mem.read(it,8)+80*count,
                      "flatten bounds")
            return super().step(row)
    cpu = Observed(img,patches)
    mem = cpu.memory
    cpu.step_limit = 1000000
    cpu.real = {0x4717440,0x45927a0,0x3ee6740,0x4717ed0,0x3708fc0,0x3506430,
                0x44831a0, 0x4717860, 0x3cd25c0, 0x455cb20, 0x3ccaf90, 0x45547e0, 0x3f15db0,
                0x3e72a20, 0x36ec440, 0x3656700, 0x3d75ee0, 0x3552dd0, 0x43ba110,
                0x435e900, 0x387b6d0, 0x3907410, 0x36eff20, 0x3e03bd0, 0x4290f90,
                0x4205370, 0x3c6d940, 0x436fbd0, 0x3d992b0, 0x4566c00, 0x3d73430,
                0x45050e0, 0x4203d00, 0x4206f70, 0x3d6fbe0, 0x3d73d00}
    entries=cpu.real | {0x3914040,0x44770f0}
    for slot,addr in ((0x64e9160,0x36ec440),(0x64e91f8,0x36eff20),(0x64e9968,0x4290f90),(0x64e8c80,0x43bc210),(0x64df588,0x635a7a0),(0x64df480,0x6355830),(0x64df4a0,0x635de30),
                      (0x64ea690,0x43bc2f0),(0x64e4ea8,0x4524e40)):
        check(img.relative()[slot] == addr, "wrong relocation")
        mem.statics[slot]=addr
    mem.statics[0x64f01d8]=0  # initialized global, no lazy-init call

    mem.statics[0x64dfb50]=0x64dfb50

    mem.statics[0x64df508]=0x64df508
    mem.statics[0x64df568]=0x64df568
    def memcpy(c, *, overlap=False):
        dst,src,n=(c.regs[r] for r in (x.RDI,x.RSI,x.RDX))
        check(overlap or abs(dst-src)>=n, "overlapping memcpy")
        mem.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def memcmp(c):
        check(c.regs[x.RDX]==20,"memcmp length")
        a,b=(mem.bytes_at(c.regs[reg],20) for reg in (x.RDI,x.RSI))
        c.regs[x.RAX]=((a>b)-(a<b)) & x.MASK[8]

    def resize(c):
        c.regs[x.RAX]=c.regs[x.RDI]

    def put(addr, *words):
        for i,w in enumerate(words):
            mem.write(addr + 8*i,8,w)

    def signed(addr):
        return int.from_bytes(mem.bytes_at(addr,8),'little',signed=True)

    def grow(c):
        vec = c.regs[x.RDI]
        check(mem.read(vec,8) == 0,"only first reserve")
        put(vec,4,BASE+0x50000+len(grown)*0x200)
        grown.append(vec)

    def log(c):
        if phase == 'outer':
            loc = c.regs[x.RSI]
            check(loc in (0x648b9c0,0x6483e50,0x6482770,0x6483e38),f"outer log at {loc:#x}")
            logs.append(loc)

    def parallel(c):
        # 0x3d9cb20 returns the mapped chunk prepared by 0x3914040. Verify the actual closure words.
        env = mem.read(c.regs[x.RSI]+16,8)
        check([mem.read(env+8*i,8) for i in range(5)] ==
              [CH+0x110,CH+0x140,TIME,CH+0x148,RATES],"closure")
        mem.copy(c.regs[x.RDI],VEC,24)

    def alloc(c):
        check(0 < c.regs[x.RDI] <= 0x10000, "record allocation")
        if c.at in (0x36eff8e,0x36ec4ae):
            check(c.regs[x.RDI]==104*max(count,48),"sort scratch")
            scratch.append(c.at)
            c.regs[x.RAX]=BASE+0x90000
        elif c.regs[x.RDI] in (0xe8,0x148):
            check(len(set_nodes)<2,"address tree height")
            c.regs[x.RAX]=LEAF+0x200*(len(set_nodes)+1)
            set_nodes.append(c.regs[x.RDI])
        elif c.regs[x.RDI] in (0x458,0x4b8):
            check(count>64 and len(nodes)<32, "tree nodes")
            c.regs[x.RAX]=BASE+0xa0000+len(nodes)*0x500
            nodes.append(c.regs[x.RDI])
        else:
            c.regs[x.RAX]=ROWS if not observed_totals else FLAT

    def reserve(c):
        vec,n,extra,align,size=(c.regs[r] for r in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8))
        check(align==8 and size in (72,80) and n+extra<=256, "record reserve")
        where=FLAT if size==72 else ROWS
        check(mem.read(vec+8,8)==where, "reserve old pointer")
        put(vec,256,where)

    def ignore(c):
        pass

    # Physical account table for the selected key. The synthetic inputs
    # have a 256-bucket index and a 16-byte control group at each probe.
    CTRL,LEAF=BASE+0x1800,BASE+0x2000
    seeds=(0x12345678,0xabcdef)
    hashes={}
    def accounts():
        tags=bytearray([255]*256)
        for j,key in enumerate(ids):
            if key not in hashes:
                hashes[key]=cpu.run(0x4717440,{x.RDI:seeds[0],x.RSI:seeds[1],x.RDX:account(j)+0x80})
            value=hashes[key]
            pos=value & 255
            while tags[pos]!=255:
                pos=(pos+1)&255
            tags[pos]=value>>57
            put(CTRL-8*(pos+1),j)
        mem.put_bytes(CTRL,tags+tags[:16])
        put(CH+0x60,128,USERS,len(ids),CTRL,255,224-len(ids),len(ids),*seeds)

    def keys(node,depth):
        check(0<=depth<=1,"address tree depth")
        n=mem.read(node+0xe6,2)
        check(n<=11,"address tree split")
        for j in range(n+1):
            if depth:
                yield from keys(mem.read(node+0xe8+j*8,8),depth-1)
            if j<n:
                yield mem.bytes_at(node+8+j*20,20)

    def address(key):
        return bytes([key])*20

    # Deques with both contiguous and wrapped keys. Interpret the native
    # searches and independently verify the resulting physical addresses.
    def pos_entry(i,j):
        return pos_base(i)+72*((ordinal+i+j)%5)

    def total_entry(j):
        return TOTALS+16*((ordinal+j)%5)

    cpu.slots={0x64df568:lambda c:memcpy(c,overlap=True),0x64df508:memcpy,0x64dfb50:memcmp,0x635a7a0:resize,0x6355830:alloc,0x635de30:ignore,0x43bc2f0:grow,0x4524e40:log}
    cpu.calls={0x3d9cb20:parallel,0x43bd910:reserve,0x3d8e4e0:ignore}
    rng=random.Random(1153914)
    for ordinal,(rates,prices,totals,users) in enumerate(examples()):
        ids=list(range(1,len(users)+1))
        if ordinal > 1:
            rng.shuffle(ids)
        if ordinal>=741:
            ids.sort(reverse=bool(ordinal%2))
        restrict=20<=ordinal<620 and ordinal%3==0
        allowed=sorted(rng.sample(ids, rng.randint(0,len(ids)))) if restrict else ids
        if ordinal < start:
            continue
        mem.reset(0xb0000)
        mem.put_bytes(BASE,bytes(0xb0000))
        args=[len(rates),*rates,*prices,*totals,len(users),int(restrict),len(allowed),*allowed]
        before=([],[1],[0,200],list(range(2,24,2)))[ordinal%4]
        args.extend([len(before),*before])
        set_nodes=[]
        if before:
            put(CH+0x128,LEAF,0,len(before))
            mem.write(LEAF+0xe6,2,len(before))
            mem.put_bytes(LEAF+8,b''.join(map(address,before)))
        mem.write(CH+0x140,1,int(not restrict))
        if restrict and allowed:
            put(CH+0x110,FILTER,0,len(allowed))
            mem.write(FILTER+0xe6,2,len(allowed))
            for j,key in enumerate(allowed):
                mem.put_bytes(FILTER+8+j*20,bytes([key])*20)
        # Alternate zero/nonzero position leverage. The secondary store
        # is empty or has an existing user 1, asset 0 at the same leverage.
        leverage=ordinal%2
        notified=[]
        secondary,row=BASE+0x400,BASE+0x500
        if ordinal%4<2:
            put(CH+0xa8,1,secondary,1)
            put(secondary,1,row,1)
            put(secondary+0x48,1000)
            mem.put_bytes(secondary+0x58,bytes([1])*20)
            put(row,1,1234,1234,0,0,1,leverage if stale is None else 7,0,0)
        original=mem.bytes_at(secondary,0x150)
        grown=[]
        scratch=[]
        nodes=[]
        logs,selected,touched,chosen=[],[],[],[]
        observed_totals=[]
        root=RATES+0x80
        put(RATES,1<<63,root,0,len(rates))
        mem.write(root+0xba,2,len(rates))
        put(root+8,*range(len(rates)))
        put(root+0x60,*rates)
        put(CH+0xf0,5,TOTALS,ordinal%5,len(totals))
        for j,value in enumerate(totals):
            put(total_entry(j),j,value)
        put(ORACLE,len(prices),ORACLE+0x20,len(prices))
        for j,price in enumerate(prices):
            put(ORACLE+0x20+j*96,price)
        mem.put_bytes(TIME,struct.pack('<III',*STAMP))
        for i,(cross,positions) in enumerate(users):
            current=account(i)
            put(current,5,pos_base(i),(ordinal+i)%5,len(positions),sum(p[3]!=0 for p in positions))
            put(current+0x48,cross)
            mem.put_bytes(current+0x80,bytes([ids[i]])*20)
            args.extend([ids[i],cross,len(positions)])
            for j,(asset,mode,isolated,size,*acc) in enumerate(positions):
                put(pos_entry(i,j),asset,(leverage<<32)|mode,isolated,size,*acc)
                args.extend([asset,mode,isolated,size,*acc])
        phase="setup"
        accounts()
        phase="user"
        put(ENV,CH+0x110,CH+0x140,TIME,CH+0x148,RATES)
        mem.copy(CH+0x148,ORACLE,24)
        put(ENV+0x40,ENV)
        put(ENV+0x50,128,MAPPED,0,ENV+0x40,0)
        res=cpu.run(0x3914040,{x.RDI:VEC,x.RSI:USERS,x.RDX:len(users),x.RCX:ENV+0x50})
        count=mem.read(VEC+16,8)
        check(res==VEC and count==len(allowed),"serial map count")
        check([mem.read(MAPPED+104*j,1) for j in range(count)]==[v for v in ids if v in allowed],"serial map order")
        phase='outer'
        try:
            res=cpu.run(0x44770f0,{x.RDI:OUT,x.RSI:CH,x.RDX:0,x.RCX:TIME,x.R8:RATES})
        except x.Halt as exc:
            if stale is None or str(exc)!="division by zero at 0x44833fd":
                raise
            check(ordinal==0 and notified==[0],"unexpected leverage fault")
            stale.update(fault=str(exc),before=7,after=mem.read(row+0x30,4),
                         aggregate=mem.read(secondary+0x48,8),cross=signed(account(0)+0x48),
                         isolated=signed(pos_entry(1,0)+16))
            return
        check(notified==(chosen if leverage==0 else []),"leverage branch")
        check(mem.bytes_at(secondary,0x150)==original,"secondary store changed")
        check(res==OUT and mem.read(OUT+8,8) in (8,FLAT),"outer result")
        check(scratch==[0x36eff8e]*int(count>=21)+[0x36ec4ae]*int(count>64),"sort count")
        check(bool(nodes)==(count>64),"tree boundary")
        check(len(chosen)==len(selected)<=1,"adjustment count")
        added=[ids[i] for i in selected if ids[i] not in before]
        check(touched==added,"address insertion")
        all_keys=sorted(set(before+added))
        root,depth,n=(mem.read(CH+0x128+8*j,8) for j in range(3))
        actual=list(keys(root,depth)) if root else []
        check(n==len(all_keys) and actual==list(map(address,all_keys)),"touched set")
        n=mem.read(OUT+16,8)
        check(len(observed_totals)==1,"sum observation")
        values=[*observed_totals,len(logs),*([ids[selected[0]],chosen[0]] if selected else [0,0]),n]
        for j in range(n):
            at=FLAT+j*72
            values.extend([mem.read(at,8),signed(at+8),signed(at+16),mem.read(at+24,8),
                           signed(at+32),mem.read(at+40,1)])
            check(mem.bytes_at(at+60,12)==struct.pack('<III',*STAMP),"timestamp")
        for i,(_,positions) in enumerate(users):
            values.append(signed(account(i)+0x48))
            for j in range(len(positions)):
                at=pos_entry(i,j)+8
                values.extend(signed(at+delta) for delta in (8,24,32,40))
        values.extend(signed(total_entry(j)+8) for j in range(len(rates)))
        values.extend([len(actual),*(a[0] for a in actual)])
        yield fields(args),fields(values)

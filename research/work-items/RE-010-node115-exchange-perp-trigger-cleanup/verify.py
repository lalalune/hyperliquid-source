"""RE-010. Order-map cleanup after position changes on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-margin"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-trigger-cleanup"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
MAIN=0x23ebea0
START,END=0x23efa2b,0x23f011a
CANCEL,REMOVE,COUNT=0x23cdb30,0x23ce3e0,0x23f6680
LOOKUP,ENTRY,ERASE=0x2dbb380,0x2422cd0,0x2dca280
REAL={CANCEL,LOOKUP,ENTRY,0x24c6ea0,0x24c68e0}
FLAT={REMOVE,COUNT,ERASE,0x24d9e10,0x23d4140}
SLOTS={0x64df480:0x6355830,0x64e4e80:0x44895f0,0x64df508:0x64df508,
       0x64e5048:0x43bbcd0,0x64df4a0:0x635de30,0x64df568:0x64df568,
       0x64dfb50:0x64dfb50,0x64e5a40:0x434dca0}
BOOK,SET,USERS,CH,ACCOUNTS,DIFF,IDS,SCRATCH,DATA=(
    STATE+i*0x1000 for i in [1,2,3,4,5,6,7,8,16])
RECORDS=STATE+0x60000


def address(i):
    return bytes([i//10])+bytes(18)+bytes([i%10])


@dataclass(frozen=True)
class Fixture:
    # Owner id, signed size, open count, order records in ascending ID order.
    owners:tuple
    preset:int=-1
    tree:bool=False
    head:int=14
    asset:int=10001

    def line(self):
        out=[self.asset,self.preset,int(self.tree),len(self.owners)]
        for user,pos,opened,rows in self.owners:
            out.extend([user,pos,opened,len(rows)])
            for row in rows:
                out.extend(row)
        return " ".join(map(str,out))


class Done(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.memory.statics.update(SLOTS)
        self.slots={0x6355830:self.allocate,0x44895f0:self.position,0x64df508:self.copy,
                    0x43bbcd0:self.grow,0x635de30:lambda c:None,0x64df568:self.copy,
                    0x64dfb50:self.compare,0x434dca0:lambda c:None}
        self.calls={0x44e0810:self.drop,0x23de9f0:self.describe,0x23ddd90:self.describe,
                    0x2b6e540:lambda c:None,0x26fe6d0:lambda c:None,0x26f6bd0:self.account,
                    0x2db7db0:lambda c:None,0x2423be0:self.other,0x26d4e50:lambda c:None}
        self.step_limit=500000

    def allocate(self,c):
        n=c.regs[x.RDI]
        require(0<n<=256,"child storage")
        c.regs[x.RAX]=self.top
        self.top+=n
        require(self.top<DATA,"child allocation")

    def position(self,c):
        user=c.memory.bytes_at(c.regs[x.RSI],20)
        require(c.regs[x.RDX]==self.f.asset and c.regs[x.RDI]==CH+0x510*(self.f.asset//10000),
                "position arguments")
        c.regs[x.RAX]=self.sizes[user] & MAX

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def compare(self,c):
        left,right,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n==20,"address")
        a,b=(c.memory.bytes_at(k,n) for k in (left,right))
        c.regs[x.RAX]=((a>b)-(a<b))&MAX

    def grow(self,c):
        put(c.memory,c.regs[x.RDI],32,IDS)

    def drop(self,c):
        require(c.memory.read(c.regs[x.RDI],2)==0x156,"marker")

    def describe(self,c):
        shifted=c.regs[x.RSI]==BOOK
        oid=c.regs[x.R8 if shifted else x.RCX]
        require(oid==self.out[-2] and shifted==(self.tags[oid]==2),"description variant")
        c.memory.put_bytes(c.regs[x.RDI],bytes(0xa8))

    def account(self,c):
        c.regs[x.RAX]=self.accounts[self.owner]

    def other(self,c):
        c.regs[x.RAX]=ACCOUNTS+0xd00

    def finalized(self):
        user=self.memory.bytes_at(self.regs[x.RDX],20)
        self.owner=user
        require([self.regs[r] for r in (x.RDI,x.RCX,x.R8)]==[BOOK,STATE,DIFF],"finalizer")
        self.out.extend([self.users[user],self.regs[x.RSI],self.regs[x.R9]])

    def step(self,row):
        pc,m,r=row.va,self.memory,self.regs
        if pc==START:
            r[x.RSP]=s=r[x.RSP]-0x1100
            put(m,s+0x18,BOOK)
            put(m,s+0x28,STATE)
            put(m,s+0xd8,int(self.f.preset>=0))
            put(m,s+0x2d0,self.f.preset if self.f.preset>=0 else 24)
            put(m,s+0x768,SET if self.f.owners else 0,int(len(self.f.owners)>11),len(self.f.owners))
            put(m,s+0xf80,DIFF)
        if pc==REMOVE:
            self.finalized()
        if pc==COUNT:
            require(m.bytes_at(r[x.RSI],20)==self.owner and r[x.RDX]==self.f.asset,"count arguments")
        if pc==END:
            raise Done
        return super().step(row)

    def probe(self,f):
        self.f=f
        self.real=REAL if f.tree else REAL|FLAT
        if f.tree:
            self.calls[REMOVE]=lambda c:self.finalized()
        else:
            self.calls.pop(REMOVE,None)
        self.top=SCRATCH
        self.sizes={}
        self.accounts={}
        self.users={}
        self.out=[]
        self.tags={}
        m=self.memory
        m.reset(0x80000)
        m.put_bytes(STATE,bytes(0x80000))
        put(m,STATE+0x7c8,CH,3)
        put(m,BOOK+0xe8,24,USERS,f.head,len(f.owners))
        put(m,BOOK+0x110,f.asset)
        put(m,DIFF,160,RECORDS,0)
        def owners(node,indices,parent=0,edge=0):
            put(m,node,parent)
            m.write(node+0xe4,2,edge)
            m.write(node+0xe6,2,len(indices))
            for i,j in enumerate(indices):
                m.put_bytes(node+8+20*i,address(f.owners[j][0]))
        def orders(node,indices,parent=0,edge=0):
            put(m,node,parent)
            m.write(node+0x9a8,2,edge)
            m.write(node+0x9aa,2,len(indices))
            for i,j in enumerate(indices):
                put(m,node+8+i*8,rows[j][0])
                body(node+0x60+0xd8*i,rows[j])
        def body(at,row):
            oid,tag,side,reduce,parent,peer=row
            self.tags[oid]=tag
            kids=[k[0] for k in rows if k[4]==oid]
            children=base+0x3000+0x80*rows.index(row)
            if tag==2:
                put(m,at,2)
                at+=8
            put(m,at,int(tag==1),5,int(parent!=0),parent,int(peer!=0),peer,len(kids),children,len(kids))
            put(m,children,*kids)
            put(m,at+0x58,LIMIT)
            m.write(at+0xa0,1,reduce)
            m.write(at+0xb2,1,side)
        n=len(f.owners)
        if n>11:
            owners(SET,[6])
            put(m,SET+0xe8,SET+0x200,SET+0x400)
            owners(SET+0x200,range(6),SET)
            owners(SET+0x400,range(7,n),SET,1)
        else:
            owners(SET,range(n))
        self.maps=[]
        for i,(user,pos,opened,rows) in enumerate(f.owners):
            key=address(user)
            self.users[key]=user
            self.sizes[key]=pos
            self.accounts[key]=ACCOUNTS+i*0x80
            put(m,self.accounts[key]+0x20,opened)
            u=USERS+0x70*((i+f.head)%24)
            m.put_bytes(u,key)
            base=DATA+i*0x4000
            at=u+0x18+0x20
            self.maps.append(at)
            count=len(rows)
            if f.tree:
                put(m,at,LIMIT,base if count else 0,int(count>11),count)
                if count>11:
                    orders(base,[6])
                    put(m,base+0x9b0,base+0x1000,base+0x2000)
                    orders(base+0x1000,range(6),base)
                    orders(base+0x2000,range(7,count),base,1)
                else:
                    orders(base,range(count))
            else:
                put(m,at,20,base,f.head,count)
                for j,row in enumerate(rows):
                    ptr=base+0xe0*((j+f.head)%20)
                    put(m,ptr,row[0])
                    body(ptr+8,row)
        try:
            self.run(START,{x.R15:BOOK})
        except Done:
            pass
        else:
            raise ValueError("missing order-map join")
        out=[len(self.out)//3,*self.out]
        if not f.tree:
            n=m.read(DIFF+16,8)
            require(n==out[0],"one event per cancellation")
            for i in range(n):
                record=RECORDS+0x2b8*i
                require(m.read(record,8)==3 and m.read(record+0x110,1)==out[3+3*i]
                        and m.bytes_at(record+0xfc,20)==address(out[1+3*i]),"type-3 header")
            for (user,*_),at in zip(f.owners,self.maps):
                cap,ptr,head,count=(m.read(at+8*j,8) for j in range(4))
                out.extend([m.read(self.accounts[address(user)]+0x20,8),count])
                for i in range(count):
                    ptr2=ptr+0xe0*((head+i)%cap)
                    body=ptr2+8+8*(m.read(ptr2+8,4)==2)
                    out.extend([m.read(ptr2,8),m.read(body+0x18,8) if m.read(body+0x10,1) else 0,
                                m.read(body+0x28,8) if m.read(body+0x20,1) else 0])
        return " ".join(map(str,out))


def cases():
    rows=((19,0,1,1,0,0),(20,1,0,1,0,24),(21,2,0,1,0,0),
          (22,2,1,0,0,0),(23,1,1,1,19,0),(24,0,1,1,0,20))
    yield Fixture(((3,0,6,rows),),24)
    yield Fixture(((3,3,2,rows),))
    yield Fixture(((3,-9,0,rows),))
    yield Fixture(((3,0,9,rows),),tree=True)
    yield Fixture(())
    yield Fixture(((2,0,4,()),))
    yield Fixture(((3,0,4,rows),),head=19)
    yield Fixture(((2,0,3,((11,2,1,1,0,0),)),(4,-1,7,rows)),head=19)
    large=tuple((i,2,i%2,1,0,0) for i in range(1,18))
    yield Fixture(((2,-LIMIT,17,large),),tree=True)
    yield Fixture(tuple((i,0,2,((i+13,1,0,1,0,0),)) for i in range(13)))
    rng=random.Random(START)
    pick=rng.choice
    for _ in range(480):
        owners=[]
        keys=rng.sample(range(1,10**8),96)
        tree=pick([0,0,0,1])
        for user in sorted(rng.sample(range(50),pick([1,1,1,2,3,4]))):
            n=pick([0,1,2,3,5,6,8,10,11,14,16])
            ids=sorted(keys.pop() for _ in range(n))
            peers={}
            for a,b in zip(ids[::2],ids[1::2]):
                if rng.randrange(4)==0:
                    peers[a],peers[b]=b,a
            rows=tuple((oid,rng.randrange(3),rng.randrange(2),pick([0,1,1,1]),
                        pick(ids[:i]) if i and rng.randrange(4)==0 else 0,
                        peers.get(oid,0)) for i,oid in enumerate(ids))
            owners.append((user,pick([0,0,-LIMIT,LIMIT-1,-1,1]),pick([0,1,2,n,MAX]),rows))
        present=[r[0] for o in owners for r in o[-1]]
        preset=pick(present) if present and rng.randrange(2)==0 else -1
        yield Fixture(tuple(owners),preset,bool(tree),rng.randrange(20),pick([0,9999,10000,20001]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    expected=[cpu.probe(f) for f in tasks]
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    for addr in sorted(REAL|FLAT|{MAIN}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    count=sum(len(rows) for f in tasks for *_,rows in f.owners)
    stats={}
    for tree,name in [(False,"flat"),(True,"tree")]:
        pairs=[(f,row) for f,row in zip(tasks,expected) if f.tree==tree]
        stats[name]=dict(cases=len(pairs),removals=sum(int(row.split()[0]) for _,row in pairs),
            users=sum(len(f.owners) for f,_ in pairs),
            orders=sum(len(o[-1]) for f,_ in pairs for o in f.owners),
            height_one=sum(len(o[-1])>11 for f,_ in pairs for o in f.owners) if tree else 0)
    print(hex(MAIN),len(tasks),"passes,",count,"IDs",stats,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                cases=len(tasks),layouts=stats,ids=count,outputs=digest(raw)),{"perp":expected}


def compare(expected):
    lib = WORK/"build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    binary = OUT/"compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "--extern",
                    f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE/"compare.rs", "-o", binary], check=True)
    return {name: run(binary,name,rows) for name,rows in expected.items()}


def run(binary,name,expected):
    actual = subprocess.check_output([binary,name],input=(OUT/f"{name}.inputs").read_bytes())
    (OUT/f"{name}.rust").write_bytes(actual)
    for i, (a, b) in enumerate(zip(actual.decode().splitlines(), expected, strict=True)):
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)




def bindings(image):
    rel=image.relative()
    require(all(rel.get(k,k)==v for k,v in SLOTS.items()),"slots")
    edges=[]
    for parent,pc,dest in [
        (MAIN,0x23edae8,0x64df508),(MAIN,0x23edbde,0x64df508),
        (MAIN,0x23efc4b,LOOKUP),(MAIN,0x23efc53,ENTRY),(MAIN,0x23f0030,0x64e4e80),
        (MAIN,0x23f00eb,CANCEL),(CANCEL,0x23cde1b,0x24c68e0),
        (CANCEL,0x23cdee2,CANCEL),(CANCEL,0x23cdf16,REMOVE),
        (REMOVE,0x23ce773,0x23d4140),(REMOVE,0x23cf295,ERASE),
        (REMOVE,0x23cf3bb,0x23de9f0),(REMOVE,0x23cf3e1,0x23ddd90),
        (REMOVE,0x23cf78c,0x64e5a40),(REMOVE,0x23cf7d9,COUNT),
        (ERASE,0x2dca44e,0x24d9e10),(COUNT,0x23f673a,0x26f6bd0),
    ]:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"order-map edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges)


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23eff49,0,2,3),(0x23eff63,0,1,0),(0x23eff65,0,0x85,0x84),
        (0x23eff6a,0,0x22,0x0a),(0x23eff72,0,0x85,0x84),
        (0x23eff7a,1,0x10,0x20),(0x23eff7d,0,0x85,0x84),
        (0x23f0048,1,0x74,0x75),(0x23f004b,2,0x9e,0x9f),
        (0x23f0052,2,0x85,0x84),(0x23f00e7,0,10,9),
        (0x23cde70,0,0x40,0x48),(0x23d4745,0,0,1),
        (0x23f6746,0,0x74,0x75),(0x23f674a,0,0xc9,0xc1),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} {i} {changed}")
        records.append(dict(at=hex(pc),index=i,original=old,replacement=new,before=outputs[i],after=changed))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    checked=bindings(image)
    result,expected=target(image)
    result.update(checked)
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    print(TARGET,len(expected["perp"]),"order-map passes,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()

"""RE-010 #3919. Index growth under the node #115 resting-margin update 0x4483bb0.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import random
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-rest-risk"/"verify.py"
spec=importlib.util.spec_from_file_location("rest_risk",SOURCE)
rr=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=rr
spec.loader.exec_module(rr)
x,p,require,digest,blob,put=rr.x,rr.p,rr.require,rr.digest,rr.blob,rr.put
ROOT,WORK=rr.ROOT,rr.WORK
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==rr.TARGET,"node #115")
STATE,ARG,RESULT,USER=rr.STATE,rr.ARG,rr.RESULT,rr.USER
CH,TABLES,TIERS=rr.CH,rr.TABLES,rr.TIERS
MAIN,UPDATE,LIMIT,MAX,SEEDS=rr.MAIN,0x4483bb0,rr.LIMIT,rr.MAX,rr.SEEDS
USER_INSERT,ASSET_INSERT,REHASH,USER_REHASH,GROW,TABLE_FREE=(
    0x3ec8f90,0x3ec5ea0,0x3edd8e0,0x3ee4340,0x43bd550,0x3ddd030)
FUNCTIONS=(MAIN,UPDATE,USER_INSERT,ASSET_INSERT,REHASH,USER_REHASH,GROW,TABLE_FREE)
USER_HASH,ASSET_HASH=0x4717440,0x47172c0
# Entries reached through R_X86_64_RELATIVE slots.
MALLOC,REALLOC,SDALLOC,GROW_ONE,USER_REHASH_SLOT,USER_GROW_ONE=(
    0x64df480,0x64df588,0x64df4a0,0x64e6348,0x64e6250,0x64e6248)
EMPTY_GROUP=0x450150
ASSETS=40
USERS=40
# Private areas above the parent's 0xa000 bytes of state.
META,PRICES,OUTER,OUTER_SLOTS,ARENA,END=[STATE+i for i in (
    0x10000,0x11000,0x30000,0x38000,0x40000,0x100000)]
ROW,ACCOUNT_ROW=72,0x70
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
TEST="perp_rest_index_growth_115"
STOPS=(x.Halt,x.EvidenceError,ValueError,KeyError,IndexError,StopIteration)


def address(i):
    return bytes((7*i+j)&255 for j in range(20))


def capacity(slots):
    """Rows a slot table holds before it must grow."""
    return 0 if not slots else slots-1 if slots<8 else slots//8*7


def mark(tags,slot,tag):
    tags[slot]=tag
    tags[((slot-16)&(len(tags)-17))+16]=tag


def lay(m,owner,entries,ctrl,cap,slots,rows,stride=ROW):
    """Write an insertion-ordered index: a row vector and an open-addressed slot table.

    `rows` are (bytes, hash). Returns the control bytes for further edits.
    """
    mask=slots-1
    tags=bytearray([255]*(slots+16))
    for i,(raw,hashed) in enumerate(rows):
        require(len(raw)==stride,"row size")
        m.put_bytes(entries+stride*i,raw)
        pos,step=hashed&mask,0
        while True:
            free=[j for j in range(16) if tags[pos+j]==255]
            if free:
                slot=(pos+free[0])&mask
                if tags[slot]!=255:
                    slot=next(j for j in range(16) if tags[j]==255)
                break
            step+=16
            pos=(pos+step)&mask
        mark(tags,slot,hashed>>57)
        m.write(ctrl-8*(slot+1),8,i)
    m.put_bytes(ctrl,bytes(tags))
    put(m,owner,cap,entries,len(rows),ctrl,mask,capacity(slots)-len(rows),len(rows))
    return tags


def view(m,owner,stride=ROW):
    cap,entries,count,ctrl,mask,left,items=(m.read(owner+8*i,8) for i in range(7))
    return dict(cap=cap,entries=entries,count=count,ctrl=ctrl,mask=mask,left=left,items=items,
                rows=[m.bytes_at(entries+stride*i,stride) for i in range(count)])


def find(m,v,hashed,match):
    """Follow the slot table the way the lookup does; return the row number or None."""
    mask,ctrl=v["mask"],v["ctrl"]
    pos,step=hashed&mask,0
    for _ in range(mask+2):
        tags=m.bytes_at(ctrl+pos,16)
        for j,tag in enumerate(tags):
            if tag==hashed>>57:
                i=m.read(ctrl-8*(((pos+j)&mask)+1),8)
                if i<v["count"] and match(v["rows"][i]):
                    return i
        if 255 in tags:
            return None
        step+=16
        pos=(pos+step)&mask
    return None


def by_asset(asset):
    return lambda raw: raw[64:72]==asset.to_bytes(8,"little")


def by_user(user):
    return lambda raw: raw[0x58:0x6c]==user


def clean(raw):
    """A row with the four padding bytes after its u32 leverage zeroed; 0x4483dfa never writes them."""
    return raw[:52]+bytes(4)+raw[56:]


def row_bytes(price,values,quantities,size,leverage,hashed,asset):
    out=b"".join(v.to_bytes(8,"little") for v in (price,*values,*quantities,size&MAX))
    return out+leverage.to_bytes(8,"little")+hashed.to_bytes(8,"little")+asset.to_bytes(8,"little")


def shape(v):
    return f"{v['cap']} {v['count']} {v['mask']+1 if v['ctrl']!=EMPTY_GROUP else 0} {v['left']} {v['items']}"


def schedule(count):
    """Vector capacity and slot count after `count` single insertions from empty."""
    cap=slots=0
    for have in range(count):
        if capacity(slots)==have:
            slots=max(4,2*slots)
        if cap==have:
            cap=max(1,2*have)
    return cap,slots


class Growth(rr.Replay):
    """The parent replay on a state that persists across calls, with a recording allocator."""

    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.targets={slot:relative[slot] for slot in (
            MALLOC,REALLOC,SDALLOC,GROW_ONE,USER_REHASH_SLOT,USER_GROW_ONE)}
        require(self.targets[MALLOC]==0x6355830 and self.targets[USER_REHASH_SLOT]==USER_REHASH,"slots")
        m=self.memory
        m.statics.update({slot:self.targets[slot] for slot in (REALLOC,SDALLOC,USER_REHASH_SLOT)})
        self.slots.update({self.targets[MALLOC]:self.allocate,self.targets[REALLOC]:self.move,
                           self.targets[SDALLOC]:self.release,0x447fe90:self.admit})
        self.real=rr.REAL|{TABLE_FREE,USER_REHASH}
        self.asset_hashes={}

    # Allocator model: bump allocation, a move for realloc, and a log of every call.
    def take(self,size):
        at=self.arena
        self.arena+=(size+63)&-64
        require(self.arena<=END,"arena")
        self.sizes[at]=size
        return at

    def allocate(self,c):
        size=c.regs[x.RDI]
        c.regs[x.RAX]=self.take(size)
        self.events.append(f"alloc:{size}")

    def move(self,c):
        old,size=c.regs[x.RDI],c.regs[x.RSI]
        have=self.sizes.get(old)
        require(have is not None and size>have,"realloc of a tracked block")
        new=self.take(size)
        self.memory.put_bytes(new,self.memory.bytes_at(old,have))
        self.memory.put_bytes(old,bytes([0xdd])*have)
        del self.sizes[old]
        c.regs[x.RAX]=new
        self.events.append(f"realloc:{have}>{size}")

    def release(self,c):
        at,size=c.regs[x.RDI],c.regs[x.RSI]
        require(self.sizes.get(at)==size,f"free of a tracked block {at:#x} {size}")
        self.memory.put_bytes(at,bytes([0xdd])*size)
        del self.sizes[at]
        self.events.append(f"free:{size}")

    def step(self,row):
        if row.va==0x4483d1e:
            # movups xmm0,fs:[rbp]; inc qword fs:[rbp]. The parent skips the
            # increment for its single new user. Here each new user's map
            # takes the next first seed, as the two instructions do.
            pc=super().step(row)
            self.xmm[0]=(SEEDS[0]+self.maps)|(SEEDS[1]<<64)
            self.maps+=1
            return pc
        return super().step(row)

    def admit(self,c):
        r,m=self.regs,self.memory
        user,asset,side,price,lots=self.call
        require(r[x.RDI]==CH and r[x.RSI]==asset and m.bytes_at(r[x.RDX],20)==user,"account")
        require(r[x.RCX]==side and r[x.R8]==price,"side and limit")
        require(m.read(r[x.R9],2)==1 and m.read(r[x.R9]+8,8)==lots,"type and lots")
        # Wide enough to cover every request here; the products stay below 2**63.
        r[x.RAX]=10**9
        r[x.RDX]=10**9
        self.keep_rdx=True
        self.called+=1

    def begin(self,assets=ASSETS,tier=25):
        """A clearinghouse with `assets` perpetuals, no accounts and an empty user index."""
        m=self.memory
        m.reset(END-x.HEAP_BASE)
        m.put_bytes(STATE,bytes(END-STATE))
        self.arena=ARENA
        self.sizes={}
        self.events=[]
        self.logs=[]
        self.maps=0
        self.oracles=[50000+137*i for i in range(assets)]
        put(m,CH,assets,META,assets)
        put(m,CH+0x50,0)
        put(m,CH+0x148,assets,PRICES,assets)
        for i,oracle in enumerate(self.oracles):
            put(m,PRICES+96*i+32,oracle)
            m.write(META+32*i+0x18,4,50)
        put(m,CH+0x30,LIMIT,TABLES,0,1)
        m.write(TABLES+0x2f6,2,1)
        m.write(TABLES+0x2c8,4,50)
        put(m,TABLES+0x18,1,TIERS,0,1)
        m.write(TIERS+8+0x18,1,tier)
        put(m,CH+0x60,1,0,0)
        put(m,CH+0xa8,0,8,0,EMPTY_GROUP,0,0,0,*SEEDS)
        self.leverage=min(tier,20)

    def rest(self,user,asset,side,price,lots):
        m=self.memory
        self.call=(user,asset,side,price,lots)
        self.called=0
        self.events=[]
        put(m,ARG,lots,lots,price)
        m.put_bytes(ARG+24,user+bytes([side,0]))
        result=self.run(MAIN,{x.RDI:RESULT,x.RSI:CH,x.RDX:asset,x.RCX:ARG})
        require(result==RESULT and self.called==1 and not self.logs,"return")
        return m.read(RESULT,8)

    def hash_user(self,user):
        self.memory.put_bytes(USER,user)
        return self.run(USER_HASH,{x.RDI:SEEDS[0],x.RSI:SEEDS[1],x.RDX:USER})

    def asset_hash(self,seed,asset):
        if (seed,asset) not in self.asset_hashes:
            self.asset_hashes[seed,asset]=self.run(ASSET_HASH,{x.RDI:seed,x.RSI:SEEDS[1],x.RDX:asset})
        return self.asset_hashes[seed,asset]

    def users(self):
        return view(self.memory,CH+0xa8,ACCOUNT_ROW)

    def account(self,number):
        return self.memory.read(CH+0xb0,8)+ACCOUNT_ROW*number

    def model(self,status,user):
        """What a keyed reconstruction can compare: reply, user count, this
        user's row count and aggregate, and a fingerprint of every user and row
        in key order (FNV-1a 64 over little-endian words)."""
        m=self.memory
        outer=self.users()
        people=[]
        for i,raw in enumerate(outer["rows"]):
            inner=view(m,self.account(i))
            rows=sorted((int.from_bytes(r[64:72],"little"),r) for r in inner["rows"])
            words=[int.from_bytes(raw[0x48:0x50],"little"),len(rows)]
            for asset,r in rows:
                words+=[asset]+[int.from_bytes(r[j:j+8],"little") for j in range(0,48,8)]
                words.append(int.from_bytes(r[48:52],"little"))
            people.append((raw[0x58:0x6c],words))
        mine=next(w for u,w in people if u==user)
        h=0xcbf29ce484222325
        for who,words in sorted(people):
            for byte in who+b"".join(w.to_bytes(8,"little") for w in words):
                h=((h^byte)*0x100000001b3)&MAX
        return f"{status} {len(people)} {mine[1]} {mine[0]} {h:016x}"


def one_user(cpu,order,label):
    """One new user rests on every asset in `order`, then again on each."""
    cpu.begin()
    m=cpu.memory
    user=address(1)
    lines=[]
    total=0
    for turn,asset in enumerate(order):
        side,price,lots=turn&1,49000+91*asset,10+asset
        before=view(m,cpu.account(0)) if turn else None
        status=cpu.rest(user,asset,side,price,lots)
        require(status==LIMIT+27,"admitted")
        outer=cpu.users()
        require(outer["count"]==1 and outer["rows"][0][0x58:0x6c]==user,"one user")
        v=view(m,cpu.account(0))
        values=[0,0]
        quantities=[0,0]
        values[side]=price*lots
        quantities[side]=lots
        want=row_bytes(cpu.oracles[asset],values,quantities,0,cpu.leverage,cpu.asset_hash(SEEDS[0],asset),asset)
        require(v["count"]==turn+1 and clean(v["rows"][turn])==want,f"appended row {turn}")
        if before:
            require(v["rows"][:turn]==before["rows"],f"earlier rows moved intact {turn}")
        for i,key in enumerate(order[:turn+1]):
            require(find(m,v,cpu.asset_hash(SEEDS[0],key),by_asset(key))==i,f"lookup {key}")
        total+=price*lots//cpu.leverage
        require(m.read(cpu.account(0)+0x48,8)==total,"aggregate")
        cap,slots=schedule(turn+1)
        require((v["cap"],v["mask"]+1,v["left"],v["items"])==(cap,slots,capacity(slots)-turn-1,turn+1),
                f"schedule {turn} {shape(v)}")
        lines.append(f"{label}\t{turn}\t{user.hex()} {asset} {side} {price} {lots}\t"
                     f"{shape(v)} {','.join(cpu.events) or '-'}\t{cpu.model(status,user)}")
    final=view(m,cpu.account(0))
    for turn,asset in enumerate(order):
        side,price,lots=1-(turn&1),51000+13*asset,3+asset
        status=cpu.rest(user,asset,side,price,lots)
        v=view(m,cpu.account(0))
        require(status==LIMIT+27 and not cpu.events and shape(v)==shape(final),"second pass adds nothing")
        old=final["rows"][turn]
        values=[int.from_bytes(old[8:16],"little"),int.from_bytes(old[16:24],"little")]
        quantities=[int.from_bytes(old[24:32],"little"),int.from_bytes(old[32:40],"little")]
        was=max(values)//cpu.leverage
        values[side]+=price*lots
        quantities[side]+=lots
        want=row_bytes(cpu.oracles[asset],values,quantities,0,cpu.leverage,cpu.asset_hash(SEEDS[0],asset),asset)
        require(clean(v["rows"][turn])==want,f"second pass row {turn}")
        require(v["rows"][:turn]+v["rows"][turn+1:]==final["rows"][:turn]+final["rows"][turn+1:],"other rows")
        total+=max(values)//cpu.leverage-was
        require(m.read(cpu.account(0)+0x48,8)==total,"second pass aggregate")
        final["rows"][turn]=v["rows"][turn]
        lines.append(f"{label}-again\t{turn}\t{user.hex()} {asset} {side} {price} {lots}\t"
                     f"{shape(v)} -\t{cpu.model(status,user)}")
    return lines


def many_users(cpu,count,label,again=True):
    """`count` new users each rest on asset 0, then each on asset 1."""
    cpu.begin()
    m=cpu.memory
    lines=[]
    people=[address(i) for i in range(count)]
    hashes=[cpu.hash_user(u) for u in people]
    for turn,user in enumerate(people):
        price,lots=50000+turn,5+turn
        before=cpu.users() if turn else None
        status=cpu.rest(user,0,0,price,lots)
        require(status==LIMIT+27,"admitted")
        outer=cpu.users()
        require(outer["count"]==turn+1,"appended user")
        if before:
            require(outer["rows"][:turn]==before["rows"],f"earlier users moved intact {turn}")
        raw=outer["rows"][turn]
        require(raw[0x48:0x50]==(price*lots//cpu.leverage).to_bytes(8,"little")
                and raw[0x50:0x58]==hashes[turn].to_bytes(8,"little") and raw[0x58:0x6c]==user
                and raw[0x38:0x48]==(SEEDS[0]+turn).to_bytes(8,"little")+SEEDS[1].to_bytes(8,"little"),
                f"user row {turn}")
        inner=view(m,cpu.account(turn))
        want=row_bytes(cpu.oracles[0],[price*lots,0],[lots,0],0,cpu.leverage,cpu.asset_hash(SEEDS[0]+turn,0),0)
        require([clean(r) for r in inner["rows"]]==[want] and shape(inner)=="1 1 4 2 1","first asset row")
        for i,key in enumerate(people[:turn+1]):
            require(find(m,outer,hashes[i],by_user(key))==i,f"user lookup {i}")
        cap,slots=schedule(turn+1)
        require((outer["cap"],outer["mask"]+1,outer["left"],outer["items"])==
                (cap,slots,capacity(slots)-turn-1,turn+1),f"user schedule {turn} {shape(outer)}")
        lines.append(f"{label}\t{turn}\t{user.hex()} 0 0 {price} {lots}\t"
                     f"{shape(outer)} {','.join(cpu.events) or '-'}\t{cpu.model(status,user)}")
    final=cpu.users()
    for turn,user in enumerate(people if again else []):
        price,lots=60000+turn,2
        status=cpu.rest(user,1,1,price,lots)
        outer=cpu.users()
        inner=view(m,cpu.account(turn))
        require(status==LIMIT+27 and shape(outer)==shape(final) and inner["count"]==2
                and cpu.events==["realloc:72>144"],"second asset touches one user only")
        base=int.from_bytes(final["rows"][turn][0x48:0x50],"little")
        require(m.read(cpu.account(turn)+0x48,8)==base+price*lots//cpu.leverage,"second asset aggregate")
        require(outer["rows"][:turn]+outer["rows"][turn+1:]==final["rows"][:turn]+final["rows"][turn+1:],"other users")
        final["rows"][turn]=outer["rows"][turn]
        lines.append(f"{label}-again\t{turn}\t{user.hex()} 1 1 {price} {lots}\t"
                     f"{shape(outer)} {','.join(cpu.events)}\t{cpu.model(status,user)}")
    return lines


# (label, rows, vector capacity, slots, layout, expected allocator calls, expected index)
# Layout "plain" leaves unused slots empty. "deleted-home" marks the new key's
# first slot deleted. "empty-home" keeps that slot empty and marks other unused
# slots deleted until rows plus deleted slots fill the table's capacity. Both
# then set the slots-left counter to zero.
BOUNDS=[
    ("room-in-both",5,8,8,"plain","","8 6 8 1 6"),
    ("vector-full",2,2,16,"plain","realloc:144>288","4 3 16 11 3"),
    ("vector-one-below",2,3,16,"plain","","3 3 16 11 3"),
    ("vector-full-one-row",1,1,4,"plain","realloc:72>144","2 2 4 1 2"),
    ("vector-full-13",13,13,16,"plain","realloc:936>1872","26 14 16 0 14"),
    ("table-full-4",3,4,4,"plain","alloc:88,free:52","4 4 8 3 4"),
    ("table-one-below-4",2,4,4,"plain","","4 3 4 0 3"),
    ("table-full-8",7,8,8,"plain","alloc:160,free:88","8 8 16 6 8"),
    ("table-one-below-8",6,8,8,"plain","","8 7 8 0 7"),
    ("table-full-16",14,16,16,"plain","alloc:304,free:160","16 15 32 13 15"),
    ("table-one-below-16",13,16,16,"plain","","16 14 16 0 14"),
    ("table-full-32",28,32,32,"plain","alloc:592,free:304","32 29 64 27 29"),
    ("table-one-below-32",27,32,32,"plain","","32 28 32 0 28"),
    ("both-full-3",3,3,4,"plain","alloc:88,free:52,realloc:216>432","6 4 8 3 4"),
    ("both-full-7",7,7,8,"plain","alloc:160,free:88,realloc:504>1008","14 8 16 6 8"),
    ("both-full-14",14,14,16,"plain","alloc:304,free:160,realloc:1008>2016","28 15 32 13 15"),
    ("both-full-28",28,28,32,"plain","alloc:592,free:304,realloc:2016>4032","56 29 64 27 29"),
    ("deleted-home-8",6,8,8,"deleted-home","","8 7 8 0 7"),
    ("deleted-home-16",13,16,16,"deleted-home","","16 14 16 0 14"),
    ("empty-home-8-3-rows",3,8,8,"empty-home","alloc:160,free:88","8 4 16 10 4"),
    ("empty-home-16-7-rows",7,16,16,"empty-home","alloc:304,free:160","16 8 32 20 8"),
    ("empty-home-8-2-rows",2,8,8,"empty-home","stop",""),
    ("empty-home-16-6-rows",6,16,16,"empty-home","stop",""),
]


def bounds(cpu,only=None):
    """One call each on a laid-out index for one user: at each limit and one below it."""
    lines=[]
    user=address(1)
    for label,count,cap,slots,mode,calls,expected in BOUNDS:
        if only and label!=only:
            continue
        cpu.begin()
        m=cpu.memory
        keys=[100+3*i for i in range(count)]
        rows=[(row_bytes(40000+i,[11*i,13*i],[i,2*i],-i,5+i,cpu.asset_hash(SEEDS[0],k),k),
               cpu.asset_hash(SEEDS[0],k)) for i,k in enumerate(keys)]
        entries=cpu.take(ROW*cap)
        block=cpu.take(9*slots+16)
        ctrl=block+8*slots
        tags=lay(m,OUTER,entries,ctrl,cap,slots,rows)
        asset=7
        if mode!="plain":
            asset=next(a for a in range(ASSETS) if tags[cpu.asset_hash(SEEDS[0],a)&(slots-1)]==255)
            home=cpu.asset_hash(SEEDS[0],asset)&(slots-1)
            # Rows plus deleted slots never exceed what the table holds.
            spare=capacity(slots)-count
            for slot in range(slots):
                if spare and tags[slot]==255 and (slot==home)==(mode=="deleted-home"):
                    mark(tags,slot,0x80)
                    spare-=1
            require(sum(t==0x80 for t in tags[:slots])==(1 if mode=="deleted-home" else capacity(slots)-count),
                    f"{label} layout")
            m.put_bytes(ctrl,bytes(tags))
            m.write(OUTER+40,8,0)
        put(m,OUTER+0x38,*SEEDS)
        total=sum(max(11*i,13*i)//(5+i) for i in range(count))
        put(m,OUTER+0x48,total,cpu.hash_user(user))
        m.put_bytes(OUTER+0x58,user)
        lay(m,CH+0xa8,OUTER,OUTER_SLOTS,2,16,[(m.bytes_at(OUTER,ACCOUNT_ROW),cpu.hash_user(user))],
            stride=ACCOUNT_ROW)
        put(m,CH+0xa8+0x38,*SEEDS)
        inputs=f"{count} {cap} {slots} {mode} {asset}"
        if calls=="stop":
            # The rehash that keeps the table size is entered and not replayed.
            try:
                cpu.rest(user,asset,0,50000,9)
            except x.EvidenceError as stop:
                at=int(str(stop).split()[-1],16)
                require("undecodable opcode" in str(stop) and REHASH<at<0x3eddcdf and not cpu.events,
                        f"{label}: {stop}")
                lines.append(f"bound\t{label}\t{inputs}\tstopped {at:#x}\t-")
                continue
            require(False,f"{label} returned")
        status=cpu.rest(user,asset,0,50000,9)
        v=view(m,OUTER)
        require(status==LIMIT+27 and ",".join(cpu.events)==calls and shape(v)==expected,
                f"{label}: {cpu.events} {shape(v)}")
        want=row_bytes(cpu.oracles[asset],[450000,0],[9,0],0,cpu.leverage,cpu.asset_hash(SEEDS[0],asset),asset)
        require(v["rows"][:-1]==[r for r,_ in rows] and clean(v["rows"][-1])==want,f"{label} rows")
        for i,key in enumerate(keys+[asset]):
            require(find(m,v,cpu.asset_hash(SEEDS[0],key),by_asset(key))==i,f"{label} lookup {key}")
        left=sum(t==255 for t in m.bytes_at(v["ctrl"],v["mask"]+1))
        dead=sum(t==0x80 for t in m.bytes_at(v["ctrl"],v["mask"]+1))
        require(left+dead+v["items"]==v["mask"]+1 and (not calls.startswith("alloc:") or dead==0),
                f"{label} slot census")
        require(m.read(OUTER+0x48,8)==total+450000//cpu.leverage,f"{label} aggregate")
        lines.append(f"bound\t{label}\t{inputs}\t{shape(v)} {calls or '-'}\t{cpu.model(status,user)}")
    return lines


def target(cpu):
    order=list(range(ASSETS))
    random.Random(UPDATE).shuffle(order)
    return one_user(cpu,order,"assets")+many_users(cpu,USERS,"users")+bounds(cpu),order


# (address, byte offset, original, replacement, vector, change)
MUTATIONS=[
    (0x3ec6096,3,0x1b,0x03,"vector-full","lea rax,[rbx+rbx] -> [rbx+rax]: twice the row count"),
    (0x3ec60c6,2,0x48,0x40,"vector-full","row size 72 -> 64 in the grow call"),
    (0x3ec60b1,3,0x01,0x02,"vector-full","cmp rax,1 -> cmp rax,2 at the exact-fit test"),
    (0x3ec60b5,1,0x86,0x87,"vector-full","jbe -> ja at the exact-fit test"),
    (0x3edd92d,2,0xe9,0xe1,"table-full-8","shr rcx,1 -> shl rcx,1: half the capacity"),
    (0x3edd9e4,3,0xed,0xad,"table-full-8","lea rsi,[r13*8+15] -> [r13*4+15]: bytes of row numbers"),
    (0x3edde76,3,0x39,0x38,"table-full-8","shr r10,57 -> shr r10,56: the slot tag"),
    (0x3edde12,4,0x38,0x30,"table-full-8","mov r10,[r15+rax*8+0x38] -> +0x30: the stored hash"),
    (0x3ddd071,3,0x11,0x10,"table-full-8","add rsi,17 -> add rsi,16: freed size"),
    (0x3edd949,3,0x04,0x08,"table-full-4","add r13,4 -> add r13,8: smallest tables"),
    (0x3ec916c,3,0x70,0x68,"users","imul rax,rbp,0x70 -> 0x68: user row size on append"),
    (0x3ee438d,2,0xe9,0xe1,"users","shr rcx,1 -> shl rcx,1: half the capacity"),
    (0x3ee48d6,3,0x39,0x38,"users","shr r10,57 -> shr r10,56: the slot tag"),
    (0x3ee486e,3,0x70,0x68,"users","imul rax,rax,0x70 -> 0x68: user row size on rehash"),
]
SITES=[
    (0x3ec6096,"488d041b","lea rax,[rbx+rbx]: twice the row count"),
    (0x3ec609a,"49bfc7711cc7711cc701","movabs r15,0x1c71c71c71c71c7: most 72-byte rows"),
    (0x3ec60b1,"4883f801","cmp rax,1: one row or none takes the exact-fit arm"),
    (0x3ec60b5,"0f8617010000","jbe 0x3ec61d2"),
    (0x3ec60c0,"41b808000000","mov r8d,8: row alignment"),
    (0x3ec60c6,"41b948000000","mov r9d,0x48: row size"),
    (0x3ec60d5,"e876744f00","call 0x43bd550"),
    (0x3ec6117,"ff152b026202","call [0x64e6348]"),
    (0x43bd5cb,"ff15b71f1202","call [0x64df588]"),
    (0x3ddd096,"ff2504247002","jmp [0x64df4a0]"),
    (0x3ec9064,"ff15e6d16102","call [0x64e6250]"),
]


def bindings(image,cpu):
    functions={}
    for addr in FUNCTIONS:
        a,b=image.exact_fde(addr)
        require(a==addr,f"FDE start {addr:#x}")
        functions[hex(addr)]=dict(end=hex(b),sha256=digest(blob(image,a,b-a)))
    sites={}
    for va,raw,note in SITES:
        require(blob(image,va,len(raw)//2).hex()==raw,f"bytes at {va:#x}")
        sites[hex(va)]=dict(bytes=raw,meaning=note)
    return dict(functions=functions,sites=sites,slots={hex(k):hex(v) for k,v in sorted(cpu.targets.items())})


def controls(image,lines):
    """Each one-byte change to a growth instruction must change the replay or stop it."""
    records=[]
    for va,offset,old,new,vector,note in MUTATIONS:
        pc=va+offset
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        cpu=Growth(image,{pc:new})
        if vector=="users":
            before=[v for v in lines if v.startswith("users\t")][:16]
            run=lambda: many_users(cpu,16,"users",again=False)
        else:
            before=[v for v in lines if v.split("\t")[1]==vector]
            run=lambda: bounds(cpu,vector)
        try:
            after=run()
            outcome="changed"
        except STOPS as stop:
            after=None
            outcome="stopped: "+str(stop)[:90]
        require(after!=before,f"undetected {pc:#x}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,vector=vector,outcome=outcome))
    return records


def rust():
    """Replay the two chains of vectors.tsv in the Rust reconstruction."""
    run=subprocess.run(["cargo","+1.95.0","test","--locked","--offline","--release","-j3",
                        "--manifest-path","src/exchange/Cargo.toml","--target-dir",WORK/"build",
                        "--test",TEST],cwd=ROOT,capture_output=True,text=True)
    lines=[v for v in run.stdout.splitlines() if v.startswith("test ")]
    require(run.returncode==0 and any(v.startswith("test result: ok.") for v in lines),
            "Rust replay\n"+run.stdout[-4000:]+run.stderr[-2000:])
    return sorted(v.split(";")[0] for v in lines)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    parser.add_argument("--target-only",action="store_true",help="skip the Rust replay")
    args=parser.parse_args()
    image=p.load()
    cpu=Growth(image)
    checked=bindings(image,cpu)
    lines,order=target(cpu)
    body="".join(v+"\n" for v in lines)
    native=[v.split("\t")[3] for v in lines]
    calls=Counter(e.split(":")[0] for v in native if not v.startswith("stopped")
                  for e in v.split()[-1].split(",") if e!="-")
    stopped=sorted({v.split()[1] for v in native if v.startswith("stopped")})
    reached=sorted(hex(a) for a in FUNCTIONS if a in cpu.seen)
    require(len(reached)==len(FUNCTIONS),"every function reached")
    result=dict(sha256=TARGET,**checked,vectors=len(lines),asset_order=order,
                allocator_calls=dict(sorted(calls.items())),reached=reached,
                arms_not_entered=sorted(hex(a) for a in (0x3ec6117,0x3ec61d2,0x3ec933a,0x3ec934e) if a not in cpu.seen),
                same_size_rehash_stops=stopped,
                vectors_sha256=digest(body.encode()),steps=cpu.steps,mutations=controls(image,lines))
    text=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text==RECORDS.read_text(),"record drift")
    print(TARGET)
    print("vectors",len(lines),"allocator calls",dict(sorted(calls.items())))
    print("functions reached",*reached)
    print("arms not entered",*result["arms_not_entered"])
    print("same-size rehash entered and not replayed, stops at",*stopped)
    print("instruction mutations detected",len(result["mutations"]))
    for row in result["mutations"]:
        print(" ",row["at"],row["vector"],row["outcome"])
    print("vectors.tsv sha256",result["vectors_sha256"])
    if not args.target_only:
        for line in rust():
            print("rust:",line)


if __name__=="__main__":
    main()

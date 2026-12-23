"""RE-010 #3919. Row removal from the node #115 resting-margin index (0x4718140, 0x4718230).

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
MAIN,RELEASE,UPDATE,LIMIT,MAX,SEEDS=rr.MAIN,0x4487db0,0x4483bb0,rr.LIMIT,rr.MAX,rr.SEEDS
ASSET_ERASE,USER_ERASE,ASSET_SWAP,USER_SWAP,TABLE_FREE=0x4718140,0x4718230,0x3ec9970,0x3ec9730,0x3ddd030
USER_REHASH=0x3ee4340
FUNCTIONS=(RELEASE,UPDATE,ASSET_ERASE,USER_ERASE,ASSET_SWAP,USER_SWAP,TABLE_FREE)
USER_HASH,ASSET_HASH=0x4717440,0x47172c0
# Entries reached through R_X86_64_RELATIVE slots.
MALLOC,REALLOC,SDALLOC,USER_REHASH_SLOT=0x64df480,0x64df588,0x64df4a0,0x64e6250
EMPTY_GROUP=0x450150
# bsr with a zero source, after `mov r11w,0x1f`, in the two erase routines.
BLIND={0x471818b:"asset",0x471827b:"user"}
ASSETS=40
COUNT=28
# First user number of the many-user chain, chosen so that its releases reach
# all three erase outcomes; numbers 0..27 only reach EMPTY.
USER_BASE=754
META,PRICES,ARENA,END=[STATE+i for i in (0x10000,0x11000,0x40000,0x100000)]
ROW,ACCOUNT_ROW=72,0x70
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
TEST="perp_rest_row_removal_115"
STOPS=(x.Halt,x.EvidenceError,ValueError,KeyError,IndexError,StopIteration,AssertionError)


def address(i):
    return bytes((7*i+j)&255 for j in range(20))


def capacity(slots):
    """Rows a slot table holds before it must grow."""
    return 0 if not slots else slots-1 if slots<8 else slots//8*7


def view(m,owner,stride=ROW):
    cap,entries,count,ctrl,mask,left,items=(m.read(owner+8*i,8) for i in range(7))
    slots=mask+1 if ctrl!=EMPTY_GROUP else 0
    return dict(cap=cap,entries=entries,count=count,ctrl=ctrl,mask=mask,left=left,items=items,slots=slots,
                rows=[m.bytes_at(entries+stride*i,stride) for i in range(count)],
                tags=m.bytes_at(ctrl,slots+16) if slots else b"",
                numbers=[m.read(ctrl-8*(s+1),8) for s in range(slots)])


def find(v,hashed,match):
    """Follow the slot table the way the lookup does; return the row number or None."""
    if not v["slots"]:
        return None
    mask,tags=v["mask"],v["tags"]
    group=lambda pos: bytes(tags[(pos+j)&mask] if pos+j>=len(tags) else tags[pos+j] for j in range(16))
    pos,step=hashed&mask,0
    for _ in range(mask+2):
        now=group(pos)
        for j,tag in enumerate(now):
            if tag==hashed>>57:
                i=v["numbers"][(pos+j)&mask]
                if i<v["count"] and match(v["rows"][i]):
                    return i
        if 255 in now:
            return None
        step+=16
        pos=(pos+step)&mask
    return None


def by_asset(asset):
    return lambda raw: raw[64:72]==asset.to_bytes(8,"little")


def by_user(user):
    return lambda raw: raw[0x58:0x6c]==user


def shape(v):
    return f"{v['cap']} {v['count']} {v['slots']} {v['left']} {v['items']}"


def erased(before,row):
    """Predict the erase of `row` from the index as it stood: (slot, tag written, spare gained).

    The rule of 0x4718153..0x47181ab: count the bytes that are not EMPTY
    directly before the slot (within the 16 control bytes before it) and from
    the slot onward (within the 16 at it). A run of 16 or more means some
    probe may have passed over this slot while it was full, so it is marked
    DELETED; a shorter run lets it become EMPTY again and returns one spare.
    """
    mask,tags=before["mask"],before["tags"]
    slot=next(s for s in range(before["slots"]) if tags[s]<0x80 and before["numbers"][s]==row)
    ahead=tags[(slot-16)&mask:][:16]
    here=tags[slot:slot+16]
    require(len(ahead)==16 and len(here)==16,"two whole groups")
    leading=next((i for i in range(16) if ahead[15-i]==255),16)
    trailing=next((i for i in range(16) if here[i]==255),16)
    if leading+trailing>=16:
        return slot,0x80,0,255 not in ahead
    return slot,255,1,255 not in ahead


def check_removal(before,after,row,stride,what):
    """Everything the removal of `row` may and may not change in one index. Returns the erase record."""
    last=before["count"]-1
    slot,tag,gain,blind=erased(before,row)
    rows=list(before["rows"])
    rows[row]=rows[last]
    require(after["rows"]==rows[:last],f"{what}: the last row fills the gap, the rest stay")
    require((after["cap"],after["entries"],after["ctrl"],after["mask"])==
            (before["cap"],before["entries"],before["ctrl"],before["mask"]),f"{what}: nothing shrinks or moves")
    require(after["count"]==last and after["items"]==before["items"]-1
            and after["left"]==before["left"]+gain,
            f"{what}: counters {shape(before)} -> {shape(after)} slot {slot} tag {tag:#x} row {row} "
            f"{before['tags'].hex()} {after['tags'].hex()}")
    tags=bytearray(before["tags"])
    tags[slot]=tag
    tags[((slot-16)&before["mask"])+16]=tag
    require(after["tags"]==bytes(tags),f"{what}: one control byte and its mirror")
    numbers=list(before["numbers"])
    if row!=last:
        moved=next(s for s in range(before["slots"]) if before["tags"][s]<0x80 and numbers[s]==last)
        numbers[moved]=row
    require(after["numbers"]==numbers,f"{what}: one slot renumbered")
    return ("empty" if tag==255 else "deleted")+("*" if blind else "")


class Removal(rr.Replay):
    """The parent replay on a state that persists across calls, with a recording allocator."""

    def __init__(self,image,patches=None):
        self.blind=Counter()
        super().__init__(image,patches)
        relative=image.relative()
        self.targets={slot:relative[slot] for slot in (MALLOC,REALLOC,SDALLOC,USER_REHASH_SLOT)}
        require(self.targets[MALLOC]==0x6355830 and self.targets[USER_REHASH_SLOT]==USER_REHASH,"slots")
        m=self.memory
        m.statics.update({slot:self.targets[slot] for slot in (REALLOC,SDALLOC,USER_REHASH_SLOT)})
        self.slots.update({self.targets[MALLOC]:self.allocate,self.targets[REALLOC]:self.move,
                           self.targets[SDALLOC]:self.release,0x447fe90:self.admit})
        self.real=rr.REAL|{TABLE_FREE,USER_REHASH,ASSET_ERASE,USER_ERASE,ASSET_SWAP,USER_SWAP}
        self.asset_hashes={}
        self.last_rows=Counter()
        self.freed={}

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
        self.freed[at]=self.memory.bytes_at(at,size)
        self.memory.put_bytes(at,bytes([0xdd])*size)
        del self.sizes[at]
        self.events.append(f"free:{size}")

    def step(self,row):
        if row.va==0x4483d1e:
            # movups xmm0,fs:[rbp]; inc qword fs:[rbp]. Each new user's map
            # takes the next first seed, as the two instructions do.
            pc=super().step(row)
            self.xmm[0]=(SEEDS[0]+self.maps)|(SEEDS[1]<<64)
            self.maps+=1
            return pc
        if row.va in BLIND and not self.regs[x.RDI]&0xffff:
            # bsr r11w,di with di == 0. The interpreter refuses this case. The
            # instruction before it loads 0x1f into r11w and nothing tests for
            # zero, so the code depends on the destination being left alone.
            # Modelled here as exactly that: r11 keeps its value.
            self.blind[BLIND[row.va]]+=1
            return row.next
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
        self.book={}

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

    def give(self,user,asset,side,price,lots):
        """Release `lots` at `price` through 0x4487db0, the entry the cancel path calls."""
        m=self.memory
        self.events=[]
        self.freed={}
        m.put_bytes(ARG+24,user+bytes([side,0]))
        self.run(RELEASE,{x.RDI:CH,x.RSI:asset,x.RDX:ARG+24,x.RCX:side,x.R8:price,x.R9:lots})
        require(not self.logs,"no report")

    def hash_user(self,user):
        self.memory.put_bytes(USER,user)
        return self.run(USER_HASH,{x.RDI:SEEDS[0],x.RSI:SEEDS[1],x.RDX:USER})

    def asset_hash(self,seed,asset):
        if (seed,asset) not in self.asset_hashes:
            self.asset_hashes[seed,asset]=self.run(ASSET_HASH,{x.RDI:seed,x.RSI:SEEDS[1],x.RDX:asset})
        return self.asset_hashes[seed,asset]

    def users(self):
        return view(self.memory,CH+0xa8,ACCOUNT_ROW)

    def account(self,user):
        """(row number, address of the row) of `user` in the user index, or (None, None)."""
        outer=self.users()
        for i,raw in enumerate(outer["rows"]):
            if raw[0x58:0x6c]==user:
                return i,outer["entries"]+ACCOUNT_ROW*i
        return None,None

    def model(self,status,user):
        """What a keyed reconstruction can compare: reply, user count, this
        user's row count and aggregate, and a fingerprint of every user and row
        in key order (FNV-1a 64 over little-endian words)."""
        m=self.memory
        outer=self.users()
        people=[]
        for i,raw in enumerate(outer["rows"]):
            inner=view(m,outer["entries"]+ACCOUNT_ROW*i)
            rows=sorted((int.from_bytes(r[64:72],"little"),r) for r in inner["rows"])
            words=[int.from_bytes(raw[0x48:0x50],"little"),len(rows)]
            for asset,r in rows:
                words+=[asset]+[int.from_bytes(r[j:j+8],"little") for j in range(0,48,8)]
                words.append(int.from_bytes(r[48:52],"little"))
            people.append((raw[0x58:0x6c],words))
        mine=next((w for u,w in people if u==user),[0,0])
        h=0xcbf29ce484222325
        for who,words in sorted(people):
            for byte in who+b"".join(w.to_bytes(8,"little") for w in words):
                h=((h^byte)*0x100000001b3)&MAX
        return f"{status} {len(people)} {mine[1]} {mine[0]} {h:016x}"

    # One step of a chain, with the harness's own ledger of what rests where.
    def ledger(self,user):
        """Margin the ledger expects for `user`: per asset, the larger side value over leverage."""
        return sum(max(values)//self.leverage for (who,_),(values,_) in self.book.items() if who==user)

    def checked(self,user,seed,keys):
        """Every asset in `keys` is found at its row number and the aggregate equals the ledger."""
        m=self.memory
        number,at=self.account(user)
        if number is None:
            require(not keys,"user present")
            return None
        v=view(m,at)
        require([int.from_bytes(r[64:72],"little") for r in v["rows"]]==keys,"row order")
        for i,key in enumerate(keys):
            require(find(v,self.asset_hash(seed,key),by_asset(key))==i,f"lookup {key}")
            values,quantities=self.book[user,key]
            raw=v["rows"][i]
            require([int.from_bytes(raw[j:j+8],"little") for j in (8,16,24,32)]==values+quantities,f"row {key}")
        require(m.read(at+0x48,8)==self.ledger(user),"aggregate")
        return v

    def place(self,label,turn,user,seed,keys,asset,side,price,lots):
        """Rest one order. Returns a vector line."""
        at=self.account(user)[1]
        before=view(self.memory,at) if at else None
        status=self.rest(user,asset,side,price,lots)
        require(status==LIMIT+27,"admitted")
        values,quantities=self.book.setdefault((user,asset),([0,0],[0,0]))
        values[side]+=price*lots
        quantities[side]+=lots
        kind="-"
        if asset not in keys:
            keys.append(asset)
            kind="new"
        v=self.checked(user,seed,keys)
        if kind=="new" and before and not self.events:
            # A new row with no allocator call: it took an EMPTY slot and one
            # spare, or a DELETED slot and no spare.
            dead=lambda t: sum(b==0x80 for b in t[:v["slots"]])
            took=(before["left"]-v["left"],dead(before["tags"])-dead(v["tags"]))
            require(took in ((1,0),(0,1)),f"slot taken {took}")
            kind="new-deleted" if took[1] else "new-empty"
        return (f"{label}\t{turn}\trest {user.hex()} {asset} {side} {price} {lots}\t"
                f"{shape(v)} {kind} {','.join(self.events) or '-'}\t{self.model(status,user)}")

    def lift(self,label,turn,user,seed,keys,asset,side,price,lots):
        """Release one order's lots. Returns a vector line."""
        m=self.memory
        number,at=self.account(user)
        outer=self.users()
        before=view(m,at)
        values,quantities=self.book[user,asset]
        require(quantities[side]>=lots and values[side]>=price*lots,"a release the ledger can follow")
        values[side]-=price*lots
        quantities[side]-=lots
        gone=values==[0,0] and quantities==[0,0]
        self.give(user,asset,side,price,lots)
        kind="-"
        if gone:
            row=keys.index(asset)
            del self.book[user,asset]
            keys[row]=keys[-1]
            keys.pop()
        if gone and not keys:
            # The user's last row: the user leaves the user index, and both of
            # its allocations are returned.
            after=self.users()
            kind="user-"+check_removal(outer,after,number,ACCOUNT_ROW,"user index")
            require(self.events==[f"free:{9*before['slots']+16}",f"free:{ROW*before['cap']}"],
                    f"freed {self.events}")
            # The user's last asset row went through 0x4718140 first. Its
            # table is freed in the same call, so the erase is read from the
            # freed bytes: the control bytes follow the row numbers.
            slot,tag,_,blind=erased(before,0)
            tags=bytearray(before["tags"])
            tags[slot]=tag
            tags[((slot-16)&before["mask"])+16]=tag
            table=self.freed[before["ctrl"]-8*before["slots"]]
            require(before["count"]==1 and table[8*before["slots"]:]==bytes(tags),"last asset row erased")
            self.last_rows[("empty" if tag==255 else "deleted")+("*" if blind else "")]+=1
            require(self.account(user)==(None,None) and
                    find(after,self.hash_user(user),by_user(user)) is None,"user gone")
            v=after
            state=f"{shape(after)} {kind} {','.join(self.events)}"
        else:
            now=self.users()
            require(not self.events and (now["tags"],now["numbers"],shape(now))==
                    (outer["tags"],outer["numbers"],shape(outer)),"user index untouched")
            v=self.checked(user,seed,keys)
            if gone:
                kind=check_removal(before,v,row,ROW,"asset index")
                require(find(v,self.asset_hash(seed,asset),by_asset(asset)) is None,"asset gone")
            else:
                require((v["tags"],v["numbers"],shape(v))==(before["tags"],before["numbers"],shape(before)),
                        "a row that still holds lots stays")
            state=f"{shape(v)} {kind} -"
        return f"{label}\t{turn}\tgive {user.hex()} {asset} {side} {price} {lots}\t{state}\t{self.model('-',user)}"


def terms(asset,side=None):
    side=asset&1 if side is None else side
    return side,49000+91*asset+7*side,10+asset+side


def assets(cpu,label="assets",count=COUNT):
    """One user rests on `count` assets, then every order is released in a shuffled order."""
    cpu.begin()
    user,seed,keys,lines=address(1),SEEDS[0],[],[]
    for asset in range(count):
        lines.append(cpu.place(label,len(lines),user,seed,keys,asset,*terms(asset)))
    order=list(range(count))
    random.Random(ASSET_ERASE).shuffle(order)
    for asset in order:
        lines.append(cpu.lift(label,len(lines),user,seed,keys,asset,*terms(asset)))
    require(cpu.users()["count"]==0 and not cpu.sizes.keys()-{cpu.users()["entries"],
            cpu.users()["ctrl"]-8*cpu.users()["slots"]},"only the user index remains allocated")
    return lines


def users(cpu,label="users",count=COUNT):
    """`count` users each rest on asset 0, then every order is released in a shuffled order."""
    cpu.begin()
    people=[address(USER_BASE+i) for i in range(count)]
    lines=[]
    for i,user in enumerate(people):
        lines.append(cpu.place(label,len(lines),user,SEEDS[0]+i,[],0,0,50000+i,5+i))
    order=list(range(count))
    random.Random(USER_ERASE).shuffle(order)
    for done,i in enumerate(order):
        lines.append(cpu.lift(label,len(lines),people[i],SEEDS[0]+i,[0],0,0,50000+i,5+i))
        outer=cpu.users()
        for j in order[done+1:]:
            require(find(outer,cpu.hash_user(people[j]),by_user(people[j])) is not None,f"user lookup {j}")
    outer=cpu.users()
    require(shape(outer).split()[:3]==["32","0","32"] and outer["items"]==0,"an empty user index keeps its storage")
    return lines


def sides(cpu,label="sides"):
    """Two users with bids and asks on the same assets: a row leaves only when both sides are zero."""
    cpu.begin()
    first,second=address(3),address(9)
    seeds={first:SEEDS[0],second:SEEDS[0]+1}
    keys={first:[],second:[]}
    lines=[]
    step=lambda f,user,asset,side,price,lots: lines.append(
        f(label,len(lines),user,seeds[user],keys[user],asset,side,price,lots))
    for asset in range(6):
        for side in (0,1):
            step(cpu.place,first,asset,*terms(asset,side))
    for asset in (0,2,4):
        step(cpu.place,second,asset,*terms(asset,0))
    for asset in range(6):
        side,price,lots=terms(asset,0)
        step(cpu.lift,first,asset,side,price,lots-4)      # part of the bid: the row stays
        step(cpu.lift,first,asset,side,price,4)           # the rest of the bid: the ask keeps the row
    step(cpu.lift,second,2,*terms(2,0))                   # another user's row for the same asset
    for asset in (3,0,5):
        step(cpu.lift,first,asset,*terms(asset,1))        # the ask too: the row leaves
    # A second bid at another price on a row that is still present.
    step(cpu.place,first,1,0,48000,3)
    step(cpu.lift,first,1,*terms(1,1))
    step(cpu.lift,first,1,0,48000,3)
    for asset in (4,2):
        step(cpu.lift,first,asset,*terms(asset,1))
    for asset in (4,0):
        step(cpu.lift,second,asset,*terms(asset,0))
    require(cpu.users()["count"]==0,"both users gone")
    return lines


def churn(cpu,label="churn"):
    """Rows leave and new rows arrive in the same index: freed slots are taken again."""
    cpu.begin()
    user,seed,keys,lines=address(5),SEEDS[0],[],[]
    place=lambda asset: lines.append(cpu.place(label,len(lines),user,seed,keys,asset,*terms(asset)))
    lift=lambda asset: lines.append(cpu.lift(label,len(lines),user,seed,keys,asset,*terms(asset)))
    for asset in range(COUNT):
        place(asset)
    gone=[7,0,11,3,19,4,22,13,16,9]
    for asset in gone:
        lift(asset)
    arrive=[30,3,31,0,32,33,34,35]
    for asset in arrive:
        place(asset)
    rest=[a for a in list(range(COUNT))+arrive if a not in gone or a in arrive]
    random.Random(ASSET_SWAP).shuffle(rest)
    for asset in dict.fromkeys(rest):
        lift(asset)
    require(cpu.users()["count"]==0,"user gone")
    return lines


CHAINS=dict(assets=assets,users=users,sides=sides,churn=churn)


def target(cpu):
    return [line for chain in CHAINS.values() for line in chain(cpu)]


# (address, byte offset, original, replacement, chain, change)
MUTATIONS=[
    (0x4718186,3,0x1f,0x0f,"assets","mov r11w,0x1f -> 0x0f: the count used when no EMPTY byte lies before the slot"),
    (0x47181a6,4,0x0f,0x1f,"assets","cmp r10w,0xf -> 0x1f: the EMPTY-or-DELETED threshold"),
    (0x47181a3,2,0x80,0x81,"assets","mov dil,0x80 -> 0x81: the DELETED control byte"),
    (0x47181be,2,0xff,0x80,"assets","mov dil,0xff -> 0x80: the EMPTY control byte"),
    (0x47181b7,2,0xc7,0xcf,"assets","inc rdi -> dec rdi: spare slots after an EMPTY erase"),
    (0x47181d9,2,0xca,0xc2,"assets","dec rdx -> inc rdx: the item count"),
    (0x3ec99c3,2,0xce,0xc6,"assets","dec rsi -> inc rsi: the last row's number"),
    (0x3ec9a11,1,0x83,0x82,"assets","jae -> jb: whether a moved row needs its slot renumbered"),
    (0x3ec9a1e,4,0x38,0x30,"assets","mov r8,[r8+r9*8+0x38] -> +0x30: the moved row's stored hash"),
    (0x3ec9a2d,3,0x39,0x38,"assets","shr r10,57 -> shr r10,56: the moved row's slot tag"),
    (0x3ec9acd,4,0xf8,0xf0,"assets","mov [rax+r11*8-8],rdx -> -16: which slot is renumbered"),
    (0x4484277,0,0x75,0x74,"sides","jne -> je at the second half of the all-zero test"),
    (0x44842a1,3,0x30,0x28,"assets","cmp qword [rax+0x30],0 -> +0x28: the count that lets a user leave"),
    (0x4718276,3,0x1f,0x0f,"users","mov r11w,0x1f -> 0x0f in the user erase"),
    (0x4718296,4,0x0f,0x1f,"users","cmp r10w,0xf -> 0x1f in the user erase"),
    (0x47182a7,2,0xc7,0xcf,"users","inc rdi -> dec rdi in the user erase"),
    (0x47182c9,2,0xca,0xc2,"users","dec rdx -> inc rdx in the user erase"),
    (0x3ec97a6,3,0x70,0x68,"users","imul r10,rsi,0x70 -> 0x68: user row size at the last row"),
    (0x3ec9818,4,0x50,0x48,"users","mov r8,[rcx+r8+0x50] -> +0x48: the moved user's stored hash"),
    (0x3ec98d3,4,0xf8,0xf0,"users","mov [rcx+r14*8-8],rdx -> -16: which user slot is renumbered"),
]
SITES=[
    (0x4484266,"488b4500490b07","mov rax,[rbp]; or rax,[r15]: both side values"),
    (0x448426d,"7524","jne 0x4484293"),
    (0x448426f,"488b4720480b4718","mov rax,[rdi+0x20]; or rax,[rdi+0x18]: both side quantities"),
    (0x4484277,"751a","jne 0x4484293"),
    (0x4484289,"e8b23e2900","call 0x4718140"),
    (0x4484293,"4885db","test rbx,rbx: the user's aggregate"),
    (0x44842a1,"4883783000","cmp qword [rax+0x30],0: the user's remaining rows"),
    (0x44842bc,"e86f3f2900","call 0x4718230"),
    (0x4718186,"6641bb1f00","mov r11w,0x1f"),
    (0x471818b,"66440fbddf","bsr r11w,di"),
    (0x4718190,"4183f30f","xor r11d,0xf"),
    (0x4718194,"4181ca00000100","or r10d,0x10000"),
    (0x471819b,"f3450fbcd2","tzcnt r10d,r10d"),
    (0x47181a3,"40b780","mov dil,0x80"),
    (0x47181a6,"664183fa0f","cmp r10w,0xf"),
    (0x47181be,"40b7ff","mov dil,0xff"),
    (0x47181f6,"e875177bff","call 0x3ec9970"),
    (0x4718276,"6641bb1f00","mov r11w,0x1f"),
    (0x471827b,"66440fbddf","bsr r11w,di"),
    (0x47182e6,"e845147bff","call 0x3ec9730"),
    (0x3ec9a0e,"4839f20f83bb000000","cmp rdx,rsi; jae 0x3ec9ad2: the last row needs no renumbering"),
    (0x3ec9acd,"4a8954d8f8","mov [rax+r11*8-8],rdx"),
]


def bindings(image,cpu):
    functions={}
    for addr in FUNCTIONS:
        a,b=image.exact_fde(addr)
        require(a==addr,f"FDE start {addr:#x}")
        functions[hex(addr)]=dict(end=hex(b),sha256=digest(blob(image,a,b-a)))
    sites={}
    for va,raw,note in SITES:
        require(blob(image,va,len(raw)//2).hex()==raw,f"bytes at {va:#x}: {blob(image,va,len(raw)//2).hex()}")
        sites[hex(va)]=dict(bytes=raw,meaning=note)
    return dict(functions=functions,sites=sites,slots={hex(k):hex(v) for k,v in sorted(cpu.targets.items())})


def controls(image,lines):
    """Each one-byte change to a removal instruction must change the replay or stop it."""
    records=[]
    for va,offset,old,new,chain,note in MUTATIONS:
        pc=va+offset
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        cpu=Removal(image,{pc:new})
        before=[v for v in lines if v.startswith(chain+"\t")]
        try:
            after=CHAINS[chain](cpu)
            outcome="changed"
        except STOPS as stop:
            after=None
            outcome="stopped: "+" ".join(str(stop).split())[:90]
        require(after!=before,f"undetected {pc:#x}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,chain=chain,outcome=outcome))
    return records


def rust():
    """Replay the chains of vectors.tsv in the Rust reconstruction."""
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
    cpu=Removal(image)
    checked=bindings(image,cpu)
    lines=target(cpu)
    body="".join(v+"\n" for v in lines)
    kinds=Counter(v.split("\t")[3].split()[5] for v in lines if v.split("\t")[2].startswith("give"))
    frees=Counter(e for v in lines for e in v.split("\t")[3].split()[6].split(",") if e.startswith("free"))
    reached=sorted(hex(a) for a in FUNCTIONS if a in cpu.seen)
    require(len(reached)==len(FUNCTIONS),f"every function reached {reached}")
    last_rows=dict(sorted(cpu.last_rows.items()))
    starred=sum(n for k,n in list(kinds.items())+list(last_rows.items()) if k.endswith("*"))
    require(starred==sum(cpu.blind.values()) and all("deleted" in k for k in list(kinds)+list(last_rows) if k.endswith("*")),
            "every zero-source bsr is predicted, and each ends in DELETED")
    require(sum(last_rows.values())==sum(n for k,n in kinds.items() if k.startswith("user-")),"one last row per user")
    result=dict(sha256=TARGET,**checked,vectors=len(lines),
                chains={name:sum(v.startswith(name+"\t") for v in lines) for name in CHAINS},
                releases=dict(sorted(kinds.items())),last_row_erases=last_rows,frees=dict(sorted(frees.items())),
                zero_source_bsr=dict(sorted(cpu.blind.items())),reached=reached,
                vectors_sha256=digest(body.encode()),steps=cpu.steps,mutations=controls(image,lines))
    text=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text==RECORDS.read_text(),"record drift")
    print(TARGET)
    print("vectors",len(lines),result["chains"])
    print("releases by outcome",result["releases"])
    print("  '-' leaves the row; 'user-' also removes the user; '*' had no EMPTY byte before the slot")
    print("last asset row of a leaving user, erased before its table is freed",last_rows)
    print("zero-source bsr modelled",result["zero_source_bsr"])
    print("frees",result["frees"])
    print("functions reached",*reached)
    print("instruction mutations detected",len(result["mutations"]))
    for row in result["mutations"]:
        print(" ",row["at"],row["chain"],row["outcome"])
    print("vectors.tsv sha256",result["vectors_sha256"])
    if not args.target_only:
        for line in rust():
            print("rust",line)


if __name__=="__main__":
    main()

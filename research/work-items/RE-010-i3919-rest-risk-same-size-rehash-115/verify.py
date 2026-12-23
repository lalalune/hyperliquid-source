"""RE-010 #3919. The same-size rehash of the node #115 resting-margin index (0x3edd8e0, 0x3ee4340).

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
ASSET_REHASH,USER_REHASH=0x3edd8e0,0x3ee4340
FUNCTIONS=(MAIN,RELEASE,UPDATE,ASSET_REHASH,USER_REHASH,ASSET_ERASE,USER_ERASE,ASSET_SWAP,USER_SWAP)
USER_HASH,ASSET_HASH=0x4717440,0x47172c0
# Entries reached through R_X86_64_RELATIVE slots.
MALLOC,REALLOC,SDALLOC,USER_REHASH_SLOT,MEMMOVE_SLOT=0x64df480,0x64df588,0x64df4a0,0x64e6250,0x64df568
MEMMOVE=0x7700000200
# pcmpgtb xmm,m128 (66 0f 64 /r) in the two rehash functions. tools/x86_115.py
# has no row for it; see Rehash.read_code and Rehash.step.
GREATER={0x3edda34:"asset",0x3edda46:"asset",0x3edda69:"asset",0x3ee4494:"user",0x3ee44a6:"user",0x3ee44c9:"user"}
EMPTY_GROUP=0x450150
# bsr with a zero source, after `mov r11w,0x1f`, in the two erase routines.
BLIND={0x471818b:"asset",0x471827b:"user"}
ASSETS=200
# First user number of the many-user chain; numbers 0..27 leave no DELETED slot.
USER_BASE=754
META,PRICES,ARENA,END=[STATE+i for i in (0x10000,0x14000,0x40000,0x100000)]
ROW,ACCOUNT_ROW=72,0x70
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
TEST="perp_rest_same_size_rehash_115"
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


def probe(tags,mask,hashed):
    """The slot a new entry with this hash takes: the first EMPTY or DELETED byte on its probe path."""
    pos,step=hashed&mask,0
    while True:
        for j in range(16):
            if tags[pos+j]>=0x80:
                return (pos+j)&mask
        step+=16
        pos=(pos+step)&mask


def settle(before,hashes,arriving):
    """Predict a same-size rehash followed by one insert, from the table as it stood.

    The steps of `rehash_in_place` in the vendored hashbrown 0.15.2
    (`src/raw/mod.rs`): every full byte becomes DELETED and every other byte
    EMPTY; then each DELETED slot's row number is placed again by its stored
    hash, staying put when its old and new slots fall in the same probe group.
    Returns (control bytes, row numbers, spare slots, how each slot was settled).
    """
    mask,slots=before["mask"],before["slots"]
    require(slots>=16,"whole groups")
    tags=bytearray(0x80 if t<0x80 else 255 for t in before["tags"][:slots])
    tags+=tags[:16]
    numbers=list(before["numbers"])
    ways=Counter()

    def mark(slot,tag):
        tags[slot]=tag
        tags[((slot-16)&mask)+16]=tag

    for i in range(slots):
        while tags[i]==0x80:
            hashed=hashes[numbers[i]]
            new=probe(tags,mask,hashed)
            start=hashed&mask
            if ((i-start)&mask)//16==((new-start)&mask)//16:
                mark(i,hashed>>57)
                ways["stays"]+=1
                break
            previous=tags[new]
            mark(new,hashed>>57)
            if previous==255:
                mark(i,255)
                numbers[new]=numbers[i]
                ways["moves"]+=1
                break
            numbers[i],numbers[new]=numbers[new],numbers[i]
            ways["swaps"]+=1
    slot=probe(tags,mask,arriving)
    require(tags[slot]==255,"the new entry takes an EMPTY slot")
    mark(slot,arriving>>57)
    numbers[slot]=before["count"]
    return bytes(tags),numbers,capacity(slots)-before["items"]-1,ways


def check_rehash(before,after,hashes,arriving,what):
    """Everything a same-size rehash plus one insert may and may not change in one index."""
    tags,numbers,left,ways=settle(before,hashes,arriving)
    full=[s for s in range(before["slots"]) if tags[s]<0x80]
    require(after["tags"]==tags,f"{what}: every control byte")
    require([after["numbers"][s] for s in full]==[numbers[s] for s in full],f"{what}: every row number")
    require((after["ctrl"],after["mask"],after["left"],after["items"])==
            (before["ctrl"],before["mask"],left,before["items"]+1),f"{what}: same table, counters")
    require(0x80 not in after["tags"] and sorted(after["numbers"][s] for s in full)==list(range(after["count"])),
            f"{what}: no DELETED byte, each row once")
    return {way:ways[way] for way in ("stays","moves","swaps")}


class Rehash(rr.Replay):
    """The parent replay on a state that persists across calls, with a recording allocator."""
    # Control only: run the six compares as the equality compare the decoder names.
    as_equal=False

    def __init__(self,image,patches=None):
        self.blind=Counter()
        super().__init__(image,patches)
        relative=image.relative()
        self.targets={slot:relative[slot] for slot in (MALLOC,REALLOC,SDALLOC,USER_REHASH_SLOT)}
        require(MEMMOVE_SLOT not in relative,"memmove is an import, not a local entry")
        self.greater=Counter()
        self.sites=Counter()
        require(self.targets[MALLOC]==0x6355830 and self.targets[USER_REHASH_SLOT]==USER_REHASH,"slots")
        m=self.memory
        m.statics.update({slot:self.targets[slot] for slot in (REALLOC,SDALLOC,USER_REHASH_SLOT)})
        m.statics[MEMMOVE_SLOT]=MEMMOVE
        self.slots[MEMMOVE]=self.shift
        self.slots.update({self.targets[MALLOC]:self.allocate,self.targets[REALLOC]:self.move,
                           self.targets[SDALLOC]:self.release,0x447fe90:self.admit})
        self.real=rr.REAL|{TABLE_FREE,USER_REHASH,ASSET_ERASE,USER_ERASE,ASSET_SWAP,USER_SWAP}
        self.moved=[]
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

    def shift(self,c):
        to,source,size=c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX]
        self.memory.put_bytes(to,self.memory.bytes_at(source,size))
        c.regs[x.RAX]=to
        self.events.append(f"memmove:{size}")

    def read_code(self,va,count):
        # 66 0f 64 /r (pcmpgtb) has the operand layout of 66 0f 74 /r (pcmpeqb),
        # which the decoder knows. Present that opcode byte at the six known
        # addresses so the operands are decoded; step() supplies the compare.
        data=super().read_code(va,count)
        for index in range(count):
            if va+index-2 in GREATER:
                require(data[index]==0x64,"pcmpgtb opcode byte")
                data[index]=0x74
        return data

    def step(self,row):
        if row.va in GREATER:
            # pcmpgtb: each byte of the destination becomes 0xff where it is
            # greater than the source byte as a signed value, else 0.
            require(row.op=="pcmpeqb" and row.a[0]=="x","operand shape")
            signed=lambda b: b-256 if b>127 else b
            left=self.xmm[row.a[1]].to_bytes(16,"little")
            right=self.vector(row.b).to_bytes(16,"little")
            self.xmm[row.a[1]]=int.from_bytes(bytes(255 if signed(a)>signed(b) else 0 for a,b in zip(left,right)),"little")
            self.greater[GREATER[row.va]]+=1
            self.sites[row.va]+=1
            if self.as_equal:
                return super().step(row)
            return row.next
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
        outer=self.users()
        ran=Counter(self.greater)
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
        ran=self.greater-ran
        if ran:
            # The compare ran: one of the two indices was rehashed in place.
            # Two groups at a time, so half as many compares as groups.
            which,=ran
            was,now=(before,v) if which=="asset" else (outer,self.users())
            # A new user also allocates its own first table and row; the rehash itself allocates nothing.
            calls=["memmove:16"]+(["alloc:52","alloc:72"] if which=="user" else [])
            require(ran[which]==was["slots"]//16 and self.events==calls,f"rehash calls {ran} {self.events}")
            hashes=[int.from_bytes(r[56:64] if which=="asset" else r[0x50:0x58],"little") for r in was["rows"]]
            arriving=self.asset_hash(seed,asset) if which=="asset" else self.hash_user(user)
            ways=check_rehash(was,now,hashes,arriving,f"{which} index")
            self.moved.append(dict(index=which,slots=was["slots"],rows=was["count"],
                                   deleted=sum(t==0x80 for t in was["tags"][:was["slots"]]),**ways))
            require(now["rows"][:was["count"]]==was["rows"] and (now["cap"],now["entries"])==(was["cap"],was["entries"]),
                    "rows untouched")
            kind=f"{which}-rehash"
        elif kind=="new" and before and not self.events:
            # A new row with no allocator call: it took an EMPTY slot and one
            # spare, or a DELETED slot and no spare.
            dead=lambda t: sum(b==0x80 for b in t[:v["slots"]])
            took=(before["left"]-v["left"],dead(before["tags"])-dead(v["tags"]))
            require(took in ((1,0),(0,1)),f"slot taken {took}")
            kind="new-deleted" if took[1] else "new-empty"
        shown=self.users() if kind=="user-rehash" else v
        return (f"{label}\t{turn}\trest {user.hex()} {asset} {side} {price} {lots}\t"
                f"{shape(shown)} {kind} {','.join(self.events) or '-'}\t{self.model(status,user)}")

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


def lands(v,hashed):
    """Control byte of the slot a new entry with this hash would take."""
    return v["tags"][probe(v["tags"],v["mask"],hashed)]


def asset_chain(cpu,label,fill,leave,shuffle):
    """One user fills an asset table, releases all but `leave` rows, then rests on new
    perpetuals whose slot is EMPTY until no spare slot is left and one more arrives."""
    cpu.begin()
    user,seed,keys,lines=address(1),SEEDS[0],[],[]
    inner=lambda: view(cpu.memory,cpu.account(user)[1])
    for asset in range(fill):
        lines.append(cpu.place(label,len(lines),user,seed,keys,asset,*terms(asset)))
    order=list(range(fill))
    random.Random(shuffle).shuffle(order)
    for asset in order[:fill-leave]:
        lines.append(cpu.lift(label,len(lines),user,seed,keys,asset,*terms(asset)))
    for asset in range(fill,ASSETS):
        if lands(inner(),cpu.asset_hash(seed,asset))!=255:
            continue
        lines.append(cpu.place(label,len(lines),user,seed,keys,asset,*terms(asset)))
        if lines[-1].split("\t")[3].split()[5]=="asset-rehash":
            break
    require(lines[-1].split("\t")[3].split()[5]=="asset-rehash","reached the rehash")
    # Two more rows and one release on the rehashed table.
    for asset in (fill-1 if fill-1 not in keys else fill-2,ASSETS-1):
        lines.append(cpu.place(label,len(lines),user,seed,keys,asset,*terms(asset)))
    lines.append(cpu.lift(label,len(lines),user,seed,keys,keys[0],*terms(keys[0])))
    return lines


def user_chain(cpu,label="users-32",fill=28,leave=6,shuffle=USER_REHASH):
    """The same for the user index: users rest on perpetual 0, most leave, new users arrive."""
    cpu.begin()
    lines=[]
    number=lambda i: (address(USER_BASE+i),SEEDS[0]+i)
    for i in range(fill):
        user,seed=number(i)
        lines.append(cpu.place(label,len(lines),user,seed,[],0,0,50000+i,5+i))
    order=list(range(fill))
    random.Random(shuffle).shuffle(order)
    for i in order[:fill-leave]:
        user,seed=number(i)
        lines.append(cpu.lift(label,len(lines),user,seed,[0],0,0,50000+i,5+i))
    # Each new user's map takes the next seed in turn, whoever it is.
    for i in range(fill,256-fill):
        user=address(USER_BASE+i)
        if lands(cpu.users(),cpu.hash_user(user))!=255:
            continue
        lines.append(cpu.place(label,len(lines),user,SEEDS[0]+cpu.maps,[],0,0,50000+i,5+i))
        if lines[-1].split("\t")[3].split()[5]=="user-rehash":
            break
    require(lines[-1].split("\t")[3].split()[5]=="user-rehash","reached the rehash")
    outer=cpu.users()
    for raw in outer["rows"]:
        require(find(outer,int.from_bytes(raw[0x50:0x58],"little"),by_user(raw[0x58:0x6c])) is not None,"user lookup")
    return lines


def small(cpu,label,rows):
    """A table of 16 slots or fewer filled to its `rows` rows and emptied: no release leaves a DELETED byte."""
    cpu.begin()
    user,seed,keys,lines=address(1),SEEDS[0],[],[]
    for asset in range(rows):
        lines.append(cpu.place(label,len(lines),user,seed,keys,asset,*terms(asset)))
    require(view(cpu.memory,cpu.account(user)[1])["left"]==0,"a full table")
    order=list(range(rows))
    random.Random(rows).shuffle(order)
    for asset in order:
        lines.append(cpu.lift(label,len(lines),user,seed,keys,asset,*terms(asset)))
    kinds={v.split("\t")[3].split()[5] for v in lines if v.split("\t")[2].startswith("give")}
    require(kinds<={"empty","user-empty"},f"only EMPTY in a small table {kinds}")
    return lines


CHAINS={
    "assets-32":lambda cpu: asset_chain(cpu,"assets-32",28,6,7),
    "assets-64":lambda cpu: asset_chain(cpu,"assets-64",56,16,3),
    "users-32":user_chain,
    "users-64":lambda cpu: user_chain(cpu,"users-64",56,16,2),
    "assets-4":lambda cpu: small(cpu,"assets-4",3),
    "assets-8":lambda cpu: small(cpu,"assets-8",7),
    "assets-16":lambda cpu: small(cpu,"assets-16",14),
}
SMALL=("assets-4","assets-8","assets-16")


def target(cpu):
    return [line for chain in CHAINS.values() for line in chain(cpu)]


# First instruction of each way a row number is settled, per rehash function.
ARMS={"asset":dict(stays=0x3eddae1,moves=0x3eddc60,swaps=0x3eddc2a),
      "user":dict(stays=0x3ee4541,moves=0x3ee46c0,swaps=0x3ee468a)}
# (address, byte offset, original, replacement, chain, change)
MUTATIONS=[
    (0x3edd933,0,0x76,0x77,"assets-32","jbe -> ja: in place only when the rows fit in half the capacity"),
    (0x3edda56,3,0x20,0x10,"assets-64","add rdi,0x20 -> 0x10: the two-group step of the conversion"),
    (0x3eddad0,3,0xf0,0xe0,"assets-32","lea rax,[r10-0x10] -> -0x20: where the mirror byte is"),
    (0x3eddae1,3,0x39,0x38,"assets-32","shr rdx,57 -> 56: the tag written back where a row number stays"),
    (0x3eddc10,3,0x39,0x38,"assets-64","shr rdx,57 -> 56: the tag written where a row number goes"),
    (0x3eddc25,2,0xff,0x80,"assets-64","cmp cl,0xff -> 0x80: move or swap"),
    (0x3ee4530,3,0xf0,0xe0,"users-32","lea rax,[r10-0x10] -> -0x20 in the user rehash"),
    (0x3ee4541,3,0x39,0x38,"users-32","shr rdx,57 -> 56 in the user rehash"),
    (0x3ee4670,3,0x39,0x38,"users-64","shr rdx,57 -> 56 where a user's row number goes"),
]
SITES=[
    (0x3edd92d,"48d1e9","shr rcx,1: half the capacity"),
    (0x3edd930,"4839ce","cmp rsi,rcx: rows needed against it"),
    (0x3edd933,"761d","jbe 0x3edd952: rehash in place"),
    (0x3edda34,"660f640c3e","pcmpgtb xmm1,[rsi+rdi]"),
    (0x3edda46,"660f644c3e10","pcmpgtb xmm1,[rsi+rdi+0x10]"),
    (0x3edda56,"4883c720","add rdi,0x20"),
    (0x3edda69,"660f64043e","pcmpgtb xmm0,[rsi+rdi]: the odd last group"),
    (0x3edda92,"ff15d01a6002","call [0x64df568]: memmove"),
    (0x3eddae1,"48c1ea39","shr rdx,57"),
    (0x3ee4494,"660f640c3e","pcmpgtb xmm1,[rsi+rdi]"),
    (0x3ee44a6,"660f644c3e10","pcmpgtb xmm1,[rsi+rdi+0x10]"),
    (0x3ee44c9,"660f64043e","pcmpgtb xmm0,[rsi+rdi]: the odd last group"),
    (0x3ee44f2,"ff1570b05f02","call [0x64df568]: memmove"),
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


def attempt(cpu,chain,before,what=""):
    try:
        after=CHAINS[chain](cpu)
        outcome="changed"
    except STOPS as stop:
        after=None
        outcome="stopped: "+" ".join(str(stop).split())[:90]
    require(after!=before,f"undetected in {chain} {what}")
    return outcome


def controls(image,lines):
    """Each one-byte change to a rehash instruction must change the replay or stop it."""
    records=[]
    for va,offset,old,new,chain,note in MUTATIONS:
        pc=va+offset
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        outcome=attempt(Rehash(image,{pc:new}),chain,[v for v in lines if v.startswith(chain+"\t")],hex(pc))
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,chain=chain,outcome=outcome))
    return records


def compare_control(image,lines):
    """The harness-supplied compare decides the result: as an equality compare the replay fails."""
    out={}
    for chain in ("assets-32","users-32"):
        cpu=Rehash(image)
        cpu.as_equal=True
        out[chain]=attempt(cpu,chain,[v for v in lines if v.startswith(chain+"\t")])
    return out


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
    cpu=Rehash(image)
    checked=bindings(image,cpu)
    lines=target(cpu)
    body="".join(v+"\n" for v in lines)
    kinds=Counter(v.split("\t")[3].split()[5] for v in lines)
    reached=sorted(hex(a) for a in FUNCTIONS if a in cpu.seen)
    require(len(reached)==len(FUNCTIONS),f"every function reached {reached}")
    require(len(cpu.moved)==len(CHAINS)-len(SMALL),"one rehash per chain but the small ones")
    arms={name:{way:(hex(at),at in cpu.seen) for way,at in ways.items()} for name,ways in ARMS.items()}
    for index,ways in ARMS.items():
        for way in ways:
            require(arms[index][way][1]==any(r[way] for r in cpu.moved if r["index"]==index),
                    f"{index} {way}: the model and the executed arm agree")
    result=dict(sha256=TARGET,**checked,vectors=len(lines),
                chains={name:sum(v.startswith(name+"\t") for v in lines) for name in CHAINS},
                outcomes=dict(sorted(kinds.items())),rehashes=cpu.moved,
                arms={i:{w:dict(at=a,executed=e) for w,(a,e) in ways.items()} for i,ways in arms.items()},
                compares={hex(a):cpu.sites.get(a,0) for a in sorted(GREATER)},
                zero_source_bsr=dict(sorted(cpu.blind.items())),reached=reached,
                vectors_sha256=digest(body.encode()),steps=cpu.steps,
                mutations=controls(image,lines),compare_as_equal=compare_control(image,lines))
    text=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text==RECORDS.read_text(),"record drift")
    print(TARGET)
    print("vectors",len(lines),result["chains"])
    print("same-size rehashes replayed",len(cpu.moved))
    for row in cpu.moved:
        print(" ",row["index"],"index,",row["slots"],"slots,",row["rows"],"rows,",row["deleted"],
              "DELETED bytes before, 0 after; row numbers that stay",row["stays"],"move to an EMPTY slot",
              row["moves"],"swap with another",row["swaps"])
    for index,ways in arms.items():
        print(" ",index,"arms executed:",*(f"{way} {at} {'yes' if ran else 'no'}" for way,(at,ran) in ways.items()))
    print("every control byte and row number equals the model of the vendored algorithm",len(cpu.moved),"of",len(cpu.moved))
    print("pcmpgtb supplied by the harness, executions",result["compares"])
    print("zero-source bsr modelled on the way to these states",result["zero_source_bsr"])
    small=[v.split("\t")[3].split()[5] for v in lines if v.split("\t")[0] in SMALL and v.split("\t")[2].startswith("give")]
    print("releases from full tables of 4, 8 and 16 slots that left a DELETED byte",
          sum("deleted" in k for k in small),"of",len(small))
    print("instruction mutations detected",len(result["mutations"]))
    for row in result["mutations"]:
        print(" ",row["at"],row["chain"],row["outcome"])
    print("with the compare run as equality",result["compare_as_equal"])
    print("vectors.tsv sha256",result["vectors_sha256"])
    if not args.target_only:
        for line in rust():
            print("rust",line)


if __name__=="__main__":
    main()

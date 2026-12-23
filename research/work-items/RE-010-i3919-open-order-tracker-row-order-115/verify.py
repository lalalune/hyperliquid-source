"""RE-010 #3919. Row order of the node #115 resting-margin index in its MessagePack bytes.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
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
STATE,ARG,RESULT=rr.STATE,rr.ARG,rr.RESULT
CH,TABLES,TIERS=rr.CH,rr.TABLES,rr.TIERS
MAIN,RELEASE,LIMIT,MAX,SEEDS=rr.MAIN,0x4487db0,rr.LIMIT,rr.MAX,rr.SEEDS
# The writer of the field and everything it calls for these states.
WRITER=0x4158510
CALLEES=(0x3d4f9a0,0x3d50540,0x3d51450,0x3d52310,0x41662e0,0x419ac10,0x41a1450,0x41acd70,0x41bea30,
         0x41c2e00,0x41c6610,0x41ce910,0x41cfc10,0x41d4150,0x4484a00,0x4484fc0,0x2eabb50)
# The index's own functions entered by the chains.
INDEX=(0x4718140,0x4718230,0x3ec9970,0x3ec9730,0x3ddd030,0x3ee4340)
# Entries reached through relocation slots.
MALLOC,REALLOC,SDALLOC,USER_REHASH_SLOT,HEX_SLOT,MEMCPY_SLOT=(
    0x64df480,0x64df588,0x64df4a0,0x64e6250,0x64e4d08,0x64df508)
MEMCPY=0x7700000100
EMPTY_GROUP=0x450150
ZERO_BSR=(0x471818b,0x471827b)
ASSETS=16
META,PRICES,ARENA,END=[STATE+i for i in (0x10000,0x11000,0x40000,0x100000)]
ROW,ACCOUNT_ROW=72,0x70
BUFFER=1<<14
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
TEST="perp_rest_row_order_115"
STOPS=(x.Halt,x.EvidenceError,ValueError,KeyError,IndexError,StopIteration,AssertionError)


def address(i):
    return bytes((7*i+j)&255 for j in range(20))


def unpack(raw):
    """Decode the MessagePack subset this writer emits. Maps come back as lists of pairs."""
    def item(at):
        b=raw[at]
        if b<0x80:
            return b,at+1
        if 0x90<=b<0xa0 or b in (0xdc,0xdd):
            n,at=(b&15,at+1) if b<0xa0 else (int.from_bytes(raw[at+1:at+3],"big"),at+3) if b==0xdc else (
                int.from_bytes(raw[at+1:at+5],"big"),at+5)
            out=[]
            for _ in range(n):
                v,at=item(at)
                out.append(v)
            return out,at
        if 0x80<=b<0x90:
            out=[]
            at+=1
            for _ in range(b&15):
                k,at=item(at)
                v,at=item(at)
                out.append((k,v))
            return out,at
        if 0xa0<=b<0xc0:
            return raw[at+1:at+1+(b&31)].decode(),at+1+(b&31)
        if b==0xd9:
            return raw[at+2:at+2+raw[at+1]].decode(),at+2+raw[at+1]
        size={0xcc:1,0xcd:2,0xce:4,0xcf:8}.get(b)
        require(size is not None,f"MessagePack byte {b:#x} at {at}")
        return int.from_bytes(raw[at+1:at+1+size],"big"),at+1+size
    value,end=item(0)
    require(end==len(raw),"trailing bytes")
    return value


class Order(rr.Replay):
    """The parent replay on a state that persists across calls, plus the field writer."""

    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.targets={slot:relative[slot] for slot in (MALLOC,REALLOC,SDALLOC,USER_REHASH_SLOT,HEX_SLOT)}
        require(self.targets[MALLOC]==0x6355830 and self.targets[HEX_SLOT]==0x2eabb50,"slots")
        require(MEMCPY_SLOT not in relative,"memcpy is an import, not a local entry")
        m=self.memory
        m.statics.update({slot:self.targets[slot] for slot in (REALLOC,SDALLOC,USER_REHASH_SLOT,HEX_SLOT)})
        m.statics[MEMCPY_SLOT]=MEMCPY
        self.slots.update({self.targets[MALLOC]:self.allocate,self.targets[REALLOC]:self.move,
                           self.targets[SDALLOC]:self.release,0x447fe90:self.admit,MEMCPY:self.copy})
        self.real=rr.REAL|set(INDEX)|set(CALLEES)

    # Allocator model: bump allocation, a move for realloc, a size-checked free.
    def take(self,size):
        at=self.arena
        self.arena+=(size+63)&-64
        require(self.arena<=END,"arena")
        self.sizes[at]=size
        return at

    def allocate(self,c):
        c.regs[x.RAX]=self.take(c.regs[x.RDI])
        self.calls+=1

    def move(self,c):
        old,size=c.regs[x.RDI],c.regs[x.RSI]
        have=self.sizes.pop(old)
        require(size>have,"realloc grows")
        new=self.take(size)
        self.memory.put_bytes(new,self.memory.bytes_at(old,have))
        self.memory.put_bytes(old,bytes([0xdd])*have)
        c.regs[x.RAX]=new
        self.calls+=1

    def release(self,c):
        at,size=c.regs[x.RDI],c.regs[x.RSI]
        require(self.sizes.pop(at)==size,"free of a tracked block")
        self.memory.put_bytes(at,bytes([0xdd])*size)
        self.calls+=1

    def copy(self,c):
        to,source,size=c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX]
        self.memory.put_bytes(to,self.memory.bytes_at(source,size))
        c.regs[x.RAX]=to

    def step(self,row):
        if row.va==0x4483d1e:
            # movups xmm0,fs:[rbp]; inc qword fs:[rbp]. Each new user's map
            # takes the next first seed, as the two instructions do.
            pc=super().step(row)
            self.xmm[0]=(SEEDS[0]+self.maps)|(SEEDS[1]<<64)
            self.maps+=1
            return pc
        require(row.va not in ZERO_BSR or self.regs[x.RDI]&0xffff,"no erase here needs a zero-source bsr")
        return super().step(row)

    def admit(self,c):
        r=self.regs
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
        self.logs=[]
        self.maps=0
        self.calls=0
        for i in range(assets):
            put(m,PRICES+96*i+32,50000+137*i)
            m.write(META+32*i+0x18,4,50)
        put(m,CH,assets,META,assets)
        put(m,CH+0x50,0)
        put(m,CH+0x148,assets,PRICES,assets)
        put(m,CH+0x30,LIMIT,TABLES,0,1)
        m.write(TABLES+0x2f6,2,1)
        m.write(TABLES+0x2c8,4,50)
        put(m,TABLES+0x18,1,TIERS,0,1)
        m.write(TIERS+8+0x18,1,tier)
        put(m,CH+0x60,1,0,0)
        put(m,CH+0xa8,0,8,0,EMPTY_GROUP,0,0,0,*SEEDS)

    def apply(self,op,user,asset,side,price,lots):
        m=self.memory
        m.put_bytes(ARG+24,user+bytes([side,0]))
        if op=="rest":
            self.called=0
            put(m,ARG,lots,lots,price)
            result=self.run(MAIN,{x.RDI:RESULT,x.RSI:CH,x.RDX:asset,x.RCX:ARG})
            require(result==RESULT and self.called==1 and m.read(RESULT,8)==LIMIT+27,"admitted")
        else:
            self.run(RELEASE,{x.RDI:CH,x.RSI:asset,x.RDX:ARG+24,x.RCX:side,x.R8:price,x.R9:lots})
        require(not self.logs,"no report")

    def rows(self):
        """The index as it lies in memory: [(address, aggregate, [(asset, row words)])] in row order."""
        m=self.memory
        entries,count=m.read(CH+0xb0,8),m.read(CH+0xb8,8)
        out=[]
        for i in range(count):
            at=entries+ACCOUNT_ROW*i
            inner,n=m.read(at+8,8),m.read(at+0x10,8)
            assets=[]
            for j in range(n):
                raw=m.bytes_at(inner+ROW*j,ROW)
                words=[int.from_bytes(raw[k:k+8],"little") for k in range(0,48,8)]
                assets.append((int.from_bytes(raw[64:72],"little"),words+[int.from_bytes(raw[48:52],"little")]))
            out.append((m.bytes_at(at+0x58,20),m.read(at+0x48,8),assets))
        return out

    def write(self,named=False):
        """Run the field writer 0x4158510 on clearinghouse +0xa8 into a fresh, large enough buffer."""
        m=self.memory
        marks=(self.arena,dict(self.sizes),self.calls)
        buffer,writer,out=self.take(BUFFER),self.take(64),self.take(64)
        put(m,writer,BUFFER,buffer,0,0)
        # Byte +0x1b selects names for struct fields; 0x448161a tests the same byte.
        m.write(writer+0x1b,1,int(named))
        self.run(WRITER,{x.RDI:out,x.RSI:writer,x.RDX:CH+0xa8})
        require(m.read(out,8)==(1<<63)+4,"writer returned Ok")
        require(m.read(writer,8)==BUFFER and m.read(writer+8,8)==buffer and self.calls==marks[2],
                "the buffer never grows and nothing is allocated")
        raw=m.bytes_at(buffer,m.read(writer+0x10,8))
        self.arena,self.sizes=marks[0],marks[1]
        return raw


def expected(rows,named=False):
    """The decoded value the writer must produce for an index lying as `rows`."""
    out=[]
    for who,aggregate,assets in rows:
        listed=[]
        for asset,(price,bid,ask,bids,asks,size,leverage) in assets:
            require(size==0,"no position in these chains")
            fields=[("n",[bid,ask]),("s",[bids,asks]),("p",price),("l",leverage)]
            listed.append([asset,fields if named else [v for _,v in fields]])
        fields=([("e",aggregate)] if aggregate else [])+([("a",listed)] if listed else [])
        out.append(["0x"+who.hex(),fields if named else [v for _,v in fields]])
    return out


def terms(asset,side=0):
    return side,49000+91*asset+7*side,10+asset+side


A,B,C=address(1),address(2),address(3)
# name -> [(op, user, asset)]; every order rests or releases terms(asset).
HISTORIES={
    # Three histories that end with user A resting on perpetuals 1, 2 and 9.
    "ascending":[("rest",A,1),("rest",A,2),("rest",A,9)],
    "descending":[("rest",A,9),("rest",A,2),("rest",A,1)],
    "after-release":[("rest",A,5),("rest",A,1),("rest",A,2),("rest",A,9),("give",A,5)],
    # Three that end with users A, B and C each resting on perpetual 0.
    "users-ascending":[("rest",A,0),("rest",B,0),("rest",C,0)],
    "users-descending":[("rest",C,0),("rest",B,0),("rest",A,0)],
    "users-after-release":[("rest",B,3),("rest",A,0),("rest",B,0),("rest",C,0),("give",B,3)],
    # A longer mixed chain: two users, rows leaving from the middle, a user leaving and returning.
    "mixed":[("rest",B,4),("rest",A,7),("rest",B,1),("rest",A,3),("rest",A,5),("rest",B,6),("rest",A,0),
             ("give",A,7),("give",B,4),("rest",A,7),("give",B,1),("give",B,6),("rest",C,2),("rest",B,6),
             ("give",A,3),("give",A,0)],
}
SAME=(("ascending","descending","after-release"),("users-ascending","users-descending","users-after-release"))


def by_key(rows):
    return sorted((who,aggregate,sorted(assets)) for who,aggregate,assets in rows)


def model(rows,user):
    """What a keyed reconstruction holds: user count, this user's row count and
    aggregate, and a fingerprint of every user and row in key order (FNV-1a 64
    over little-endian words)."""
    h=0xcbf29ce484222325
    mine=(0,0)
    for who,aggregate,assets in by_key(rows):
        if who==user:
            mine=(len(assets),aggregate)
        words=[aggregate,len(assets)]+[w for asset,row in assets for w in [asset]+row]
        for byte in who+b"".join(w.to_bytes(8,"little") for w in words):
            h=((h^byte)*0x100000001b3)&MAX
    return f"{len(rows)} {mine[0]} {mine[1]} {h:016x}"


def history(cpu,name):
    """Replay one history; after every call write the field and check it against memory."""
    cpu.begin()
    lines=[]
    for turn,(op,user,asset) in enumerate(HISTORIES[name]):
        side,price,lots=terms(asset)
        cpu.apply(op,user,asset,side,price,lots)
        rows=cpu.rows()
        raw=cpu.write()
        require(unpack(raw)==expected(rows),f"{name} {turn}: bytes follow the rows as they lie")
        require(unpack(cpu.write(named=True))==expected(rows,named=True),f"{name} {turn}: named bytes")
        order=";".join(who.hex()[:4]+":"+",".join(str(a) for a,_ in assets) for who,_,assets in rows)
        keyed=rows==by_key(rows)
        lines.append(f"{name}\t{turn}\t{op} {user.hex()} {asset} {side} {price} {lots}\t{order or '-'}\t"
                     f"{'key-order' if keyed else 'other-order'}\t{model(rows,user)}\t{raw.hex()}")
    return lines,cpu.rows()


def target(cpu):
    lines,final=[],{}
    for name in HISTORIES:
        out,final[name]=history(cpu,name)
        lines+=out
    return lines,final


# (address, byte offset, original, replacement, history, change)
MUTATIONS=[
    (0x41585d7,3,0x70,0x68,"users-ascending","imul rbx,r13,0x70 -> 0x68: bytes of user rows to walk"),
    (0x4158620,3,0x70,0x68,"users-ascending","add r14,0x70 -> 0x68: step to the next user row"),
    (0x4158600,3,0x58,0x50,"ascending","lea rsi,[r14+0x58] -> +0x50: where the address key is"),
    (0x41663e0,3,0x40,0x38,"ascending","lea rsi,[r14+0x40] -> +0x38: where the asset key is"),
    (0x4166400,3,0x48,0x40,"ascending","add r14,0x48 -> 0x40: step to the next asset row"),
]
SITES=[
    (0x448161a,"41807e1b00","cmp byte [r14+0x1b],0: names wanted"),
    (0x4481621,"488d353d0035fc","lea rsi,[0x7d1665]: \"open_order_tracker\""),
    (0x4481628,"ba12000000","mov edx,18"),
    (0x448163f,"488d15ea55fdfb","lea rdx,[0x456c30]: \"OpenOrderTracker\""),
    (0x4481674,"488d35b10e35fc","lea rsi,[0x7d252c]: \"user_to_data\""),
    (0x448167b,"ba0c000000","mov edx,12"),
    (0x448169b,"498d97a8000000","lea rdx,[r15+0xa8]"),
    (0x44816a8,"e8636ecdff","call 0x4158510"),
    (0x4158527,"4c8b72084c8b6a10","mov r14,[rdx+8]; mov r13,[rdx+0x10]: row pointer and count"),
    (0x41585d7,"496bdd70","imul rbx,r13,0x70"),
    (0x4158600,"498d7658","lea rsi,[r14+0x58]"),
    (0x415860d,"e81e640600","call 0x41bea30"),
    (0x4158620,"4983c670","add r14,0x70"),
]
NAMES=[(0x7d1665,b"open_order_tracker"),(0x456c30,b"OpenOrderTracker"),(0x7d252c,b"user_to_data")]


def bindings(image,cpu):
    functions={}
    for addr in (0x4481380,WRITER)+CALLEES:
        a,b=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(b),sha256=digest(blob(image,a,b-a)))
    sites={}
    for va,raw,note in SITES:
        require(blob(image,va,len(raw)//2).hex()==raw,f"bytes at {va:#x}: {blob(image,va,len(raw)//2).hex()}")
        sites[hex(va)]=dict(bytes=raw,meaning=note)
    for va,text in NAMES:
        require(blob(image,va,len(text))==text,f"name at {va:#x}")
    return dict(functions=functions,sites=sites,slots={hex(k):hex(v) for k,v in sorted(cpu.targets.items())})


def controls(image,lines):
    """Each one-byte change to the walk must change the bytes or stop the replay."""
    records=[]
    for va,offset,old,new,name,note in MUTATIONS:
        pc=va+offset
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        before=[v for v in lines if v.startswith(name+"\t")]
        try:
            after=history(Order(image,{pc:new}),name)[0]
            outcome="changed"
        except STOPS as stop:
            after=None
            outcome="stopped: "+" ".join(str(stop).split())[:80]
        require(after!=before,f"undetected {pc:#x}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,history=name,outcome=outcome))
    return records


def rust():
    """Replay the histories in the Rust reconstruction."""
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
    cpu=Order(image)
    checked=bindings(image,cpu)
    lines,final=target(cpu)
    body="".join(v+"\n" for v in lines)
    last={name:[v for v in lines if v.startswith(name+"\t")][-1].split("\t") for name in HISTORIES}
    groups=[]
    for names in SAME:
        require(len({json.dumps(by_key(final[n]),default=bytes.hex) for n in names})==1,"one content")
        require(len({last[n][6] for n in names})==len(names),"different bytes for every history")
        groups.append({n:dict(order=last[n][3],sha256=digest(bytes.fromhex(last[n][6]))) for n in names})
    reached=sorted(hex(a) for a in (WRITER,)+CALLEES+INDEX if a in cpu.seen)
    idle=sorted(hex(a) for a in (WRITER,)+CALLEES+INDEX if a not in cpu.seen)
    other=sum(v.split("\t")[4]=="other-order" for v in lines)
    result=dict(sha256=TARGET,**checked,vectors=len(lines),other_order=other,same_content=groups,
                reached=reached,not_reached=idle,vectors_sha256=digest(body.encode()),steps=cpu.steps,
                mutations=controls(image,lines))
    text=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text==RECORDS.read_text(),"record drift")
    print(TARGET)
    print("states written by 0x4158510 and decoded",len(lines),"both with and without field names")
    print("bytes list users and assets exactly as the rows lie in memory",len(lines),"of",len(lines))
    print("states whose row order is not key order",other,"of",len(lines))
    for group in groups:
        print("same content, different bytes:")
        for name,row in group.items():
            print(" ",name,row["order"],row["sha256"][:16])
    print("functions not reached",*idle or ["none"])
    print("instruction mutations detected",len(result["mutations"]))
    for row in result["mutations"]:
        print(" ",row["at"],row["history"],row["outcome"])
    print("vectors.tsv sha256",result["vectors_sha256"])
    if not args.target_only:
        for line in rust():
            print("rust",line)


if __name__=="__main__":
    main()

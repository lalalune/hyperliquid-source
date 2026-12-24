"""RE-010 #3919. The Rust resting-margin index keeps node #115's row order and writes its bytes.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-i3919-open-order-tracker-row-order-115"/"verify.py"
spec=importlib.util.spec_from_file_location("row_order",SOURCE)
ro=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ro
spec.loader.exec_module(ro)
x,p,require,digest,blob=ro.x,ro.p,ro.require,ro.digest,ro.blob
ROOT,WORK,CH,MAX=ro.ROOT,ro.WORK,ro.CH,ro.MAX
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ro.TARGET,"node #115")
# The signed-integer writer the row field `P` goes through, and what it calls.
SIGNED=(0x3d50f20,0x3d984d0,0x3d51be0,0x3d51c70,0x3d51ea0,0x3d52270)
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
TESTS=("perp_rest_index_bytes_115","perp_rest_row_order_115","perp_rest_row_removal_115",
       "perp_rest_index_growth_115","perp_rest_same_size_rehash_115")
# Row word -> (offset in the 72-byte row, width).
WORDS=dict(price=(0,8),bid_value=(8,8),ask_value=(16,8),bid_lots=(24,8),ask_lots=(32,8),size=(40,8),
           leverage=(48,4))
A,B,C=ro.A,ro.B,ro.C
EDGES=(1,-1,-32,-33,127,128,-128,-129,255,256,-32768,-32769,65535,65536,-2**31,-2**31-1,2**31-1,
       2**32-1,2**32,2**63-1,-2**63)
# A state with two users and three rows, then one stored word changed at a
# time. The words are written into the interpreter's memory; no #115 function
# is claimed to store these values.
WORDS_HISTORY=[("rest",A,1),("rest",A,2),("rest",B,0)]
SETS=([(A,2,"size",v) for v in EDGES]+[(A,2,"size",0),(A,1,"size",-7),(B,0,"size",9)]
      +[(A,1,"price",v) for v in (0,0x7f,0x80,0xff,0x100,0xffff,0x10000,2**32-1,2**32,MAX)]
      +[(B,0,"leverage",v) for v in (0,0x7f,0x80,0xff,0x100,0xffff,0x10000,2**32-1)]
      +[(A,2,name,MAX) for name in ("bid_value","ask_value","bid_lots","ask_lots")])
SUMS=[(A,0),(B,MAX),(A,0x80),(B,0)]
# Then the asset key of one row (row +0x40) is changed in place, A's row 2
# becoming each of these in turn.
KEYS=(127,128,255,256,65535,65536,2**32-1,2**32,MAX)
# Last, user B's rows are dropped by zeroing both counts of the inner map (rows
# at +0x10, table items at +0x30), then B's aggregate is set again.
LAST=[("none",B,0),("sum",B,77)]


class Rows(ro.Order):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|set(SIGNED)

    def find(self,user,asset=None):
        m=self.memory
        entries,count=m.read(CH+0xb0,8),m.read(CH+0xb8,8)
        for i in range(count):
            at=entries+ro.ACCOUNT_ROW*i
            if m.bytes_at(at+0x58,20)==user:
                if asset is None:
                    return at
                inner,n=m.read(at+8,8),m.read(at+0x10,8)
                for j in range(n):
                    if m.read(inner+ro.ROW*j+64,8)==asset:
                        return inner+ro.ROW*j
        raise KeyError("no such row")

    def store(self,user,asset,name,value):
        offset,width=WORDS[name]
        self.memory.write(self.find(user,asset)+offset,width,value&((1<<8*width)-1))

    def total(self,user,value):
        self.memory.write(self.find(user)+0x48,8,value)

    def rename(self,user,asset,value):
        self.memory.write(self.find(user,asset)+64,8,value)

    def drop(self,user):
        at=self.find(user)
        self.memory.write(at+0x10,8,0)
        self.memory.write(at+0x30,8,0)


def signed(value):
    return value-(1<<64) if value>>63 else value


def unpack(raw):
    """ro.unpack plus the negative MessagePack integers."""
    def item(at):
        b=raw[at]
        if b>=0xe0:
            return b-256,at+1
        if b in (0xd0,0xd1,0xd2,0xd3):
            size=1<<(b-0xd0)
            return int.from_bytes(raw[at+1:at+1+size],"big",signed=True),at+1+size
        if 0x90<=b<0xa0 or b==0xdc:
            n,at=(b&15,at+1) if b<0xa0 else (int.from_bytes(raw[at+1:at+3],"big"),at+3)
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
        if b<0x80:
            return b,at+1
        size={0xcc:1,0xcd:2,0xce:4,0xcf:8}.get(b)
        require(size is not None,f"MessagePack byte {b:#x} at {at}")
        return int.from_bytes(raw[at+1:at+1+size],"big"),at+1+size
    value,end=item(0)
    require(end==len(raw),"trailing bytes")
    return value


def expected(rows,named=False):
    """The decoded value for an index lying as `rows`, with `P` present when the size is not zero."""
    out=[]
    for who,aggregate,assets in rows:
        listed=[]
        for asset,(price,bid,ask,bids,asks,size,leverage) in assets:
            fields=[("n",[bid,ask]),("s",[bids,asks])]+([("P",signed(size))] if size else [])+[
                ("p",price),("l",leverage)]
            listed.append([asset,fields if named else [v for _,v in fields]])
        fields=([("e",aggregate)] if aggregate else [])+([("a",listed)] if listed else [])
        out.append(["0x"+who.hex(),fields if named else [v for _,v in fields]])
    return out


def line(cpu,name,turn,text):
    rows=cpu.rows()
    plain,named=cpu.write(),cpu.write(named=True)
    require(unpack(plain)==expected(rows),f"{name} {turn}: bytes follow the rows as they lie")
    require(unpack(named)==expected(rows,named=True),f"{name} {turn}: named bytes")
    order=";".join(who.hex()[:4]+":"+",".join(str(a) for a,_ in assets) for who,_,assets in rows)
    return f"{name}\t{turn}\t{text}\t{order or '-'}\t{plain.hex()}\t{named.hex()}"


def orders(cpu,name,chain,lines):
    cpu.begin()
    for op,user,asset in chain:
        side,price,lots=ro.terms(asset)
        cpu.apply(op,user,asset,side,price,lots)
        lines.append(line(cpu,name,len(lines),f"{op} {user.hex()} {asset} {side} {price} {lots}"))


def words(cpu):
    lines=[]
    orders(cpu,"words",WORDS_HISTORY,lines)
    for user,asset,name,value in SETS:
        cpu.store(user,asset,name,value)
        lines.append(line(cpu,"words",len(lines),f"set {user.hex()} {asset} {name} {value}"))
    old=2
    for value in KEYS:
        cpu.rename(A,old,value)
        lines.append(line(cpu,"words",len(lines),f"key {A.hex()} {old} {value}"))
        old=value
    for op,user,value in [("sum",)+v for v in SUMS]+LAST:
        if op=="sum":
            cpu.total(user,value)
        else:
            cpu.drop(user)
        lines.append(line(cpu,"words",len(lines),f"{op} {user.hex()} {value}"))
    return lines


# Lists of 15, 16 and 17: one user on perpetuals 16 down to 0, then 17 users on perpetual 0.
LONG={
    "many-rows":[("rest",A,i) for i in range(16,-1,-1)],
    "many-users":[("rest",ro.address(i),0) for i in range(17,0,-1)],
}


def long(cpu):
    out=[]
    for name,chain in LONG.items():
        lines=[]
        cpu.begin(assets=17)
        for op,user,asset in chain:
            side,price,lots=ro.terms(asset)
            cpu.apply(op,user,asset,side,price,lots)
            lines.append(line(cpu,name,len(lines),f"{op} {user.hex()} {asset} {side} {price} {lots}"))
        out+=lines
    return out


def target(cpu):
    out=[]
    for name,chain in ro.HISTORIES.items():
        lines=[]
        orders(cpu,name,chain,lines)
        out+=lines
    return out+words(cpu)+long(cpu)


# (address, byte offset, original, replacement, change)
MUTATIONS=[
    (0x3d50f2c,3,0xdf,0xde,"cmp rdx,-33 -> -34: where the one-byte negative form ends"),
    (0x3d50f7e,4,0xd0,0xd1,"mov byte [rcx+r9],0xd0 -> 0xd1: marker of the int8 form"),
    (0x3d50f61,3,0x7f,0x7e,"cmp rdx,-129 -> -130: where the int8 form ends"),
    (0x3d50fcb,4,0xd1,0xd2,"mov byte [rdi+r9],0xd1 -> 0xd2: marker of the int16 form"),
    (0x3d51028,4,0xd2,0xd3,"mov byte [rdi+r9],0xd2 -> 0xd3: marker of the int32 form"),
    (0x3d5107c,4,0xd3,0xd2,"mov byte [rdi+r9],0xd3 -> 0xd2: marker of the int64 form"),
    (0x3d510b4,3,0x80,0x81,"cmp rdx,128 -> 129: where the one-byte positive form ends"),
]
STOPS=ro.STOPS


def bindings(image):
    functions={}
    for addr in SIGNED:
        a,b=image.exact_fde(addr)
        require(a==addr,f"entry {addr:#x}")
        functions[hex(addr)]=dict(end=hex(b),sha256=digest(blob(image,a,b-a)))
    return functions


def controls(image,lines):
    before=[v for v in lines if v.startswith("words\t")]
    records=[]
    for va,offset,old,new,note in MUTATIONS:
        pc=va+offset
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        try:
            after=words(Rows(image,{pc:new}))
            outcome="changed" if after!=before else "same"
        except STOPS as stop:
            outcome="stopped: "+" ".join(str(stop).split())[:80]
        require(outcome!="same",f"undetected {pc:#x}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,outcome=outcome))
    return records


def rust():
    """Replay every vector in the Rust reconstruction and rerun the earlier index replays."""
    out=[]
    for test in TESTS:
        run=subprocess.run(["cargo","+1.95.0","test","--locked","--offline","--release","-j3",
                            "--manifest-path","src/exchange/Cargo.toml","--target-dir",WORK/"build",
                            "--test",test],cwd=ROOT,capture_output=True,text=True)
        lines=[v for v in run.stdout.splitlines() if v.startswith("test ")]
        require(run.returncode==0 and any(v.startswith("test result: ok.") for v in lines),
                test+"\n"+run.stdout[-4000:]+run.stderr[-2000:])
        out+=[test+" "+v.split(";")[0] for v in sorted(lines)]
    run=subprocess.run(["cargo","+1.95.0","test","--locked","--offline",
                        "--manifest-path","src/node115-leverage-aggregate/Cargo.toml",
                        "--target-dir",WORK/"leaf"],cwd=ROOT,capture_output=True,text=True)
    lines=[v for v in run.stdout.splitlines() if v.startswith("test ")]
    require(run.returncode==0,"leaf crate\n"+run.stdout[-4000:]+run.stderr[-2000:])
    return out+["node115-leverage-aggregate "+v.split(";")[0] for v in sorted(lines)]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    parser.add_argument("--target-only",action="store_true",help="skip the Rust replay")
    args=parser.parse_args()
    image=p.load()
    cpu=Rows(image)
    lines=target(cpu)
    body="".join(v+"\n" for v in lines)
    # The earlier packet's bytes for the same 38 states are these bytes.
    earlier=[v.split("\t") for v in ro.VECTORS.read_text().splitlines()]
    mine=[v.split("\t") for v in lines if v.split("\t")[0] in ro.HISTORIES]
    require([(v[0],v[1],v[2],v[3],v[6]) for v in earlier]==[tuple(v[:5]) for v in mine],"earlier vectors")
    other=sum(v[4]=="other-order" for v in earlier)
    reached=sorted(hex(a) for a in SIGNED if a in cpu.seen)
    require(len(reached)==len(SIGNED),"every signed writer entered")
    count=sum(v.startswith("words\t") for v in lines)
    many=len(lines)-len(mine)-count
    require(any(v.split("\t")[4].startswith("dc0010") for v in lines),"a 16-user list")
    result=dict(sha256=TARGET,functions=bindings(image),vectors=len(lines),order_states=len(mine),
                other_order=other,word_states=count,long_states=many,vectors_sha256=digest(body.encode()),
                steps=cpu.steps,mutations=controls(image,lines))
    text=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text==RECORDS.read_text(),"record drift")
    print(TARGET)
    print("states written by 0x4158510, with and without field names",len(lines))
    print("  rest and release histories of the earlier packet",len(mine),"of them not in key order",other)
    print("  stored words changed one at a time",count)
    print("  lists growing to 17 rows and to 17 users",many)
    print("signed writers entered",*reached)
    print("instruction mutations detected",len(result["mutations"]))
    for row in result["mutations"]:
        print(" ",row["at"],row["outcome"])
    print("vectors.tsv sha256",result["vectors_sha256"])
    if not args.target_only:
        for v in rust():
            print("rust",v)


if __name__=="__main__":
    main()

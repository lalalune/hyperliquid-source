"""RE-010 #3919. The `open_order_tracker` field of node #115's Clearinghouse writer 0x4481380.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-i3919-margin-index-rows-115"/"verify.py"
spec=importlib.util.spec_from_file_location("rows",SOURCE)
rw=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=rw
spec.loader.exec_module(rw)
ro,x,p,require,digest,blob=rw.ro,rw.x,rw.p,rw.require,rw.digest,rw.blob
ROOT,WORK,CH=rw.ROOT,rw.WORK,rw.CH
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==rw.TARGET,"node #115")
WRITER=0x4481380
# The field: from the name test at 0x448161a to the instruction after the
# result check of the call to 0x4158510.
FIELD=(0x448161a,0x44816ba)
# The struct around it: from the name test before `user_states` to the
# instruction after the result check of its sixth field.
STRUCT=(0x448144e,0x44816d9)
NAME,OPEN,DATA=0x41c6610,0x4199f80,0x4158510
# What the five other fields of the struct call, directly or not, on this fixture.
OTHERS=(0x416a630,0x4152580,0x37c5980,0x4199740,0x3c6e260,0x418c070,0x44f84f0)
OK=(1<<63)+4
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
PLAIN=bytes([0x91])
NAMED=bytes([0xb2])+b"open_order_tracker"+bytes([0x81,0xac])+b"user_to_data"


class Field(rw.Rows):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|{NAME,OPEN,DATA}

    def window(self,span,named):
        """Run the writer's instructions from span[0] until span[1] is the next one."""
        m=self.memory
        marks=(self.arena,dict(self.sizes),self.calls)
        buffer,writer,out=self.take(ro.BUFFER),self.take(64),self.take(64)
        ro.put(m,writer,ro.BUFFER,buffer,0,0)
        m.write(writer+0x1b,1,int(named))
        # The registers the prologue 0x4481380..0x44813a1 leaves: the result
        # slot, the Clearinghouse, the writer and the Ok word.
        self.regs=[x.POISON]*16
        self.regs[x.RBX],self.regs[x.R15],self.regs[x.R14],self.regs[x.R12]=out,CH,writer,OK
        top=self.regs[x.RSP]=x.STACK_TOP-0x400
        a,b=self.image.exact_fde(WRITER)
        pc,limit=span[0],self.step_limit
        while pc!=span[1]:
            limit-=1
            if limit<0:
                raise x.Halt("step limit")
            if a<=pc<b and not span[0]<=pc<span[1]:
                raise x.Halt(f"left the window at {pc:#x}")
            row=self.cache.get(pc)
            if row is None:
                row=self.cache[pc]=x.decode(self.read_code,pc)
            self.seen.add(pc)
            self.steps+=1
            pc=self.step(row)
        require(self.regs[x.RSP]==top,"stack")
        require(self.regs[x.R15]==CH and self.regs[x.R14]==writer and self.regs[x.R12]==OK,"registers kept")
        require(m.read(writer,8)==ro.BUFFER and m.read(writer+8,8)==buffer and self.calls==marks[2],
                "the buffer never grows and nothing is allocated")
        raw=m.bytes_at(buffer,m.read(writer+0x10,8))
        self.arena,self.sizes=marks[0],marks[1]
        return raw

    def field(self,named=False):
        return self.window(FIELD,named)


class Struct(Field):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|set(OTHERS)


def line(cpu,name,turn,text):
    """One state: the field is the fixed head plus the bytes of 0x4158510 alone."""
    plain,named=cpu.field(),cpu.field(named=True)
    require(plain==PLAIN+cpu.write(),f"{name} {turn}: field")
    require(named==NAMED+cpu.write(named=True),f"{name} {turn}: named field")
    return f"{name}\t{turn}\t{plain.hex()}\t{named.hex()}"


def target(cpu):
    """The 136 states of the rows packet, each written as the whole field."""
    keep=rw.line
    rw.line=line
    try:
        return rw.target(cpu)
    finally:
        rw.line=keep


def empty(cpu):
    cpu.begin()
    require(cpu.rows()==[],"no users")
    return [cpu.field().hex(),cpu.field(named=True).hex()]


def struct(image):
    """The six-field struct `user_states` around the field. Observation only: on
    this fixture the four collections beside the tracker are empty, and the
    flag at +0x140 is written into the interpreter's memory."""
    cpu=Struct(image)
    out=[]
    for rested in (False,True):
        cpu.begin()
        if rested:
            for op,user,asset in rw.WORDS_HISTORY:
                side,price,lots=ro.terms(asset)
                cpu.apply(op,user,asset,side,price,lots)
        for flag in (0,1):
            cpu.memory.write(CH+0x140,1,flag)
            for named in (False,True):
                raw=cpu.window(STRUCT,named)
                tracker=cpu.field(named)
                at=raw.find(tracker)
                require(at>0 and raw.count(tracker)==1,"the field lies once in the struct")
                head,tail=raw[:at],raw[at+len(tracker):]
                if named:
                    want=(bytes([0xab])+b"user_states"+bytes([0x86,0xad])+b"user_to_state"+bytes([0x90,0xb4])
                          +b"users_with_positions"+bytes([0x90,0xd9,0x21])+b"check_all_users_for_liquidatables"
                          +bytes([0xc2+flag,0xaf])+b"asset_to_oi_szi"+bytes([0x90]))
                    require(head==want and tail==bytes([0xa2])+b"ar"+bytes([0x90]),"named struct")
                else:
                    require(head==bytes([0x96,0x90,0x90,0xc2+flag,0x90]) and tail==bytes([0x90]),"plain struct")
                out.append(dict(rested=rested,flag=flag,named=named,bytes=raw.hex(),field_at=at))
        cpu.memory.write(CH+0x140,1,0)
    require(all(a in cpu.seen for a in OTHERS),"every other callee entered")
    return out


# (address, byte offset, original, replacement, change)
MUTATIONS=[
    (0x448161f,0,0x74,0x75,"je -> jne: the test that skips the name `open_order_tracker`"),
    (0x4481628,1,0x12,0x11,"mov edx,18 -> 17: length of the name `open_order_tracker`"),
    (0x448164e,2,0x01,0x02,"mov r8d,1 -> 2: field count of the struct"),
    (0x4481672,0,0x75,0x74,"jne -> je: the test that skips the name `user_to_data`"),
    (0x448167b,1,0x0c,0x0b,"mov edx,12 -> 11: length of the name `user_to_data`"),
    (0x448169e,0,0xa8,0xf0,"lea rdx,[r15+0xa8] -> +0xf0: which Clearinghouse field is written"),
]
# Changed and still the same bytes: the struct's type name is not written.
SILENT=[(0x448164a,0,0x10,0x0f,"mov ecx,16 -> 15: length of the type name `OpenOrderTracker`")]


def sample(image,patches=None):
    cpu=Field(image,patches)
    cpu.begin()
    out=[cpu.field().hex(),cpu.field(named=True).hex()]
    for op,user,asset in rw.WORDS_HISTORY:
        side,price,lots=ro.terms(asset)
        cpu.apply(op,user,asset,side,price,lots)
        out+=[cpu.field().hex(),cpu.field(named=True).hex()]
    return out


def controls(image):
    before=sample(image)
    records=[]
    for va,offset,old,new,note in MUTATIONS+SILENT:
        pc=va+offset
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        try:
            after=sample(image,{pc:new})
            outcome="changed" if after!=before else "same"
        except rw.STOPS as stop:
            outcome="stopped: "+" ".join(str(stop).split())[:80]
        require((outcome=="same")==((va,offset,old,new,note) in SILENT),f"mutation {pc:#x}: {outcome}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,outcome=outcome))
    return records


def rust():
    out=[]
    run=subprocess.run(["cargo","+1.95.0","test","--locked","--offline","--release","-j3",
                        "--manifest-path","src/exchange/Cargo.toml","--target-dir",WORK/"build",
                        "--test","perp_rest_index_bytes_115"],cwd=ROOT,capture_output=True,text=True)
    lines=[v for v in run.stdout.splitlines() if v.startswith("test ")]
    require(run.returncode==0 and any(v.startswith("test result: ok.") for v in lines),
            run.stdout[-4000:]+run.stderr[-2000:])
    out+=["perp_rest_index_bytes_115 "+v.split(";")[0] for v in sorted(lines)]
    run=subprocess.run(["cargo","+1.95.0","test","--locked","--offline",
                        "--manifest-path","src/node115-leverage-aggregate/Cargo.toml",
                        "--target-dir",WORK/"leaf","--test","row_map"],cwd=ROOT,capture_output=True,text=True)
    lines=[v for v in run.stdout.splitlines() if v.startswith("test ")]
    require(run.returncode==0,"leaf crate\n"+run.stdout[-4000:]+run.stderr[-2000:])
    return out+["node115-leverage-aggregate "+v.split(";")[0] for v in sorted(lines)]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    parser.add_argument("--target-only",action="store_true",help="skip the Rust replay")
    args=parser.parse_args()
    image=p.load()
    a,b=image.exact_fde(WRITER)
    require((a,b)==(WRITER,0x4481b3a),"writer FDE")
    cpu=Field(image)
    lines=target(cpu)
    require(len(lines)==len(rw.VECTORS.read_text().splitlines()),"one line per state of the rows packet")
    body="".join(v+"\n" for v in lines)
    none=empty(cpu)
    require(none==[(PLAIN+b"\x90").hex(),(NAMED+b"\x90").hex()],"the field without users")
    require(all(v in cpu.seen for v in (NAME,OPEN,DATA)),"every callee entered")
    result=dict(sha256=TARGET,writer=dict(start=hex(a),end=hex(b),sha256=digest(blob(image,a,b-a))),
                field=[hex(v) for v in FIELD],field_sha256=digest(blob(image,FIELD[0],FIELD[1]-FIELD[0])),
                struct=[hex(v) for v in STRUCT],vectors=len(lines),vectors_sha256=digest(body.encode()),
                without_users=none,user_states=struct(image),mutations=controls(image))
    text=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text)
    require(VECTORS.read_text()==body and RECORDS.read_text()==text,"saved files")
    print(f"node #115 {TARGET}")
    print(f"writer {a:#x}..{b:#x}, field window {FIELD[0]:#x}..{FIELD[1]:#x}")
    print(f"{len(lines)} states: field == head + bytes of {DATA:#x}, plain and named")
    print(f"without users: {none[0]} / {none[1]}")
    print(f"user_states struct {STRUCT[0]:#x}..{STRUCT[1]:#x}: {len(result['user_states'])} observations")
    for m in result["mutations"]:
        print(f"mutation {m['at']} {m['change']}: {m['outcome']}")
    if not args.target_only:
        for v in rust():
            print(v)
    print("ok")


if __name__=="__main__":
    main()

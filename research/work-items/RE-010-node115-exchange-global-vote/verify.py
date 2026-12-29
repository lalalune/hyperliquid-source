"""RE-010. Trace the #115 VoteGlobal caller, both routes, support and removal."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/"work/exchange115"
OUTDIR = WORK/"global"
spec = importlib.util.spec_from_file_location(
    "outcome", HERE.parent/"RE-010-node115-exchange-outcome/verify.py")
o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(o)
x, check, digest = o.x, o.check, o.digest
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
check(o.TARGET == TARGET, "target")
ENTRY, RECORD, CLEAR, GROUP = 0x2bf00f0, 0x28b02b0, 0x28abef0, 0x14cf1d0
BASE = x.HEAP_BASE
ROUND, SNAP, OUT, ACTION, USER, EPOCH, ROWS = (
    BASE+n for n in (0x3d58,0x3f08,0x5000,0x5100,0x5200,0x5300,0x5400))
WEIGHTS = BASE+0x7000
TABLES = [(0x64dfff8,0x64efc80,0x14c4570,BASE+0x8000),
          (0x64e0000,0x64efcb0,0x14c4020,BASE+0x8100)]
SLOTS = {0x64df480:0x6355830, 0x64e6478:0x36ca5b0, 0x64e6ac0:0x37141b0,
         0x64e0160:GROUP}
REAL = {ENTRY, RECORD, CLEAR, GROUP, 0x2420b60, 0x2420c90, 0x2699750, 0x28a9b70,
        0x149e4b0, 0x2463400, 0x24726c0, 0x2dccdf0,  0x156ea10, 0x148aae0,
        0x36ca5b0, 0x4551810, 0x37141b0, 0x4559a60, 0x36c7f70, 0x422e0f0,
        0x4351520, 0x37c9490, 0x455abb0, 0x24c7fa0, 0x24cd870, 0x24c58a0,
        0x2db0e70,0x2422a40,0x26dd5f0,0x1c9f620,0x2dbb700,0x2421da0,0x26d93a0,0x1c74ff0,
        0x238f770,0x238eed0,0x26e0340,0x1d5dbc0,0x1d5b770,0x2dc6e60,0x2dc4330,
        0x24bf0e0,0x24c06d0,0x24dce70,0x24e1590,0x1d68ec0,0x1d6a050,0x26c2640,0x23885b0,0x2939bb0,0x26b7e30,0x2937a80}
DI, SI, DX = x.RDI, x.RSI, x.RDX
OK = 0x1a2


def header(mem, at, pointer, size, capacity=None):
    mem.put_bytes(at, struct.pack("<4Q",size if capacity is None else capacity,pointer,0,size))


def ring(mem, addr, width):
    cap, ptr, start, n = struct.unpack("<4Q", mem.bytes_at(addr,32))
    check(n <= cap < 10000 and start <= cap, f"ring {addr:#x} {cap} {ptr} {start} {n}")
    return [mem.bytes_at(ptr+((start+i)%cap)*width,width) for i in range(n)]


def iterator(mem, at, width):
    tag, first, end, second, stop = struct.unpack("<5Q", mem.bytes_at(at,40))
    check(tag == 2 and (end-first) % width == 0 and (stop-second) % width == 0, "compact iterator")
    return [mem.bytes_at(i,width) for i in [*range(first,end,width),*range(second,stop,width)]]


class Trace(x.Machine):
    def __init__(self, img, patch=None):
        super().__init__(img, patch)
        self.real = REAL
        m = self.memory
        self.alloc = BASE+0x9000
        self.events = []
        self.counts = Counter()
        for slot, dest in SLOTS.items():
            check(img.relative()[slot] == dest, f"slot {slot:#x}")
            m.statics[slot] = dest
        free = img.relative()[0x64df4a0]
        m.statics[0x64df4a0] = free
        for slot in (o.MEMCPY,o.MEMMOVE,o.MEMCMP,0x64df9f8):
            m.statics[slot] = slot

        def compare(c):
            size = c.regs[DX]
            check(size in (0,20,32), f"key size {size}")
            if not size:
                c.regs[x.RAX] = 0
                return
            a,b = (m.bytes_at(c.regs[r],size) for r in (DI,SI))
            c.regs[x.RAX] = ((a>b)-(a<b)) & x.MASK[8]

        def move(c):
            dst,src,n = (c.regs[r] for r in (DI,SI,DX))
            check(n <= 0x4000, "copy size")
            m.copy(dst,src,n)
            c.regs[x.RAX] = dst

        def collect(c,width):
            values = iterator(m,c.regs[SI],width)
            table = c.regs[DI]
            check(len(values) <= 11 and values == sorted(set(values)), "set order")
            node = self.allocate(0xe8 if width == 20 else 0x170) if values else 0
            m.put_bytes(table,struct.pack("<3Q",node,0,len(values)))
            if node:
                m.put_bytes(node+(8 if width == 20 else 0), b"".join(values))
                m.write(node+(0xe6 if width == 20 else 0x16a),2,len(values))
            c.regs[x.RAX] = table

        def weights(c):
            values = iterator(m,c.regs[SI],0x68)
            check(len(values) == len(self.weights), "epoch")
            header(m,c.regs[DI],WEIGHTS,len(values))
            for i,record in enumerate(values):
                m.put_bytes(WEIGHTS+40*i,record[:32]+struct.pack("<Q",self.weights[i]))
            c.regs[x.RAX] = c.regs[DI]

        def clone(c,n):
            m.copy(c.regs[DI],c.regs[SI],n)
            c.regs[x.RAX] = c.regs[DI]

        def empty(c):
            check(m.read(c.regs[SI]+24,8)==0, "empty tree conversion")
            m.put_bytes(c.regs[DI],bytes(24))
            c.regs[x.RAX] = c.regs[DI]

        def grow(c,width):
            at = c.regs[DI]
            check(m.read(at,8) == 0, "first allocation")
            header(m,at,self.allocate(width*8),0,8)

        def apply(c):
            check(c.regs[DX] == BASE, "apply owner")
            action = c.regs[SI]
            self.applied.append((m.read(action,8),m.read(action+8,1),m.read(ROUND+24,8)))
            m.write(c.regs[DI],2,self.response)
            c.regs[x.RAX] = c.regs[DI]

        def ignore(c):
            pass

        self.slots = {0x6355830:lambda c:c.regs.__setitem__(x.RAX,self.allocate(c.regs[DI])),
                      free:ignore, 0x64df9f8:compare, o.MEMCMP:compare, o.MEMCPY:move, o.MEMMOVE:move}
        self.calls = {
            0x2c94f00:ignore,0x36dae30:ignore,0x29329b0:ignore,0x2c9de10:ignore,
            0x2936420:lambda c:clone(c,240),0x246cb80:lambda c:clone(c,24),
            0x2ce2ce0:lambda c:clone(c,176),
            0x23aa6a0:empty,0x23b53b0:empty,0x24fd190:ignore,0x24fc440:ignore,0x247fd40:ignore,
            0x2dfd700:ignore,0x24385a0:ignore,
            0x22c0240:lambda c:collect(c,32),0x22bc500:lambda c:collect(c,20),
            0x3bcb550:weights,0x246fa80:ignore,0x24f52a0:lambda c:clone(c,32),
            0x24ec130:lambda c:clone(c,32),0x292fdd0:ignore,0x28cd7a0:apply,
        }
        for slot,width in [(0x64e5ea0,20),(0x64e5f38,32)]:
            addr = img.relative()[slot]
            m.statics[slot] = addr
            self.slots[addr] = lambda c,w=width:grow(c,w)
        self.members = []
        for slot,obj,entry,at in TABLES:
            check(img.relative()[slot] == obj and img.relative()[obj] == entry, "builder")
            m.statics[slot] = at
            self.run(entry,{DI:at})
            m.write(at+40,4,0)
            self.members.append([bytes.fromhex(a) for a in o.keys(m,at)])
            check((m.read(at+24,8),m.read(at+32,8)) == (1,1), "builder words")
        self.cursor = self.alloc

    def allocate(self,size):
        at = self.alloc
        self.alloc += (size+15)&~15
        self.memory.put_bytes(at,bytes(size))
        return at

    def step(self,row):
        if row.va in (RECORD,CLEAR):
            arg = self.regs[x.R9 if row.va == RECORD else DX]
            members = o.keys(self.memory,arg)
            self.events.append((row.va,len(members),self.memory.read(arg+24,8),
                                self.memory.read(arg+32,8)))
        if row.va in REAL:
            self.counts[hex(row.va)] += 1
        return super().step(row)

    def reset(self,chain):
        self.alloc = self.cursor
        self.memory.reset(0x8000)
        self.memory.put_bytes(BASE,bytes(0x8000))
        self.memory.write(BASE+0xb9a,1,chain)
        self.memory.write(SNAP+0x58,8,11)
        header(self.memory,ROUND,8,0,0)

    def submit(self,signers,weights,who,tag,aux,response=OK,large=False):
        m = self.memory
        self.applied = []
        self.response = response
        self.weights = weights
        header(m,SNAP,EPOCH,int(bool(weights)))
        m.write(EPOCH,8,11)
        header(m,EPOCH+8,ROWS,len(weights))
        for i,user in enumerate(signers):
            m.put_bytes(ROWS+i*104,bytes([1+i])*32)
            m.put_bytes(ROWS+i*104+64,user)
        m.put_bytes(USER,who)
        m.put_bytes(ACTION,struct.pack("<QQ",tag,aux)+bytes(224))
        self.seen.clear()
        ret = self.run(ENTRY,{DI:OUT,SI:BASE,DX:USER,x.RCX:ACTION})
        check(ret == OUT, "result pointer")
        status = m.read(OUT,2)
        result = [status,m.read(OUT+2,1) if status == OK else 0,len(self.applied)]
        for event in self.applied:
            result.extend(event)
        n = m.read(ROUND+24,8)
        bucket = m.read(ROUND+8,8)
        count = m.read(bucket+264,8) if n else 0
        result.append(count)
        if large:
            check(status == OK and not self.applied and n == 1, "cap result")
            return count
        if n:
            check(n == 1 and m.read(ROUND,8) == 1<<63 and m.read(bucket+0xbba,2)==1, "outer tree")
            node = m.read(bucket+248,8)
            check(m.read(node+0xd1a,2)==count<=11,"inner leaf")
            for i in range(count):
                result.extend(struct.unpack("<QQ",m.bytes_at(node+0x2c0+240*i,16)))
                for offset,width in [(0,32),(32,20)]:
                    ids = ring(m,node+64*i+offset,width)
                    result.extend([len(ids),*(v.hex() for v in ids)])
        return " ".join(map(str,result))


def build():
    builddir = WORK/"build"
    run = subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release",
                          "--manifest-path","src/exchange/Cargo.toml", "--target-dir",builddir,
                          "--message-format=json","-j3"], cwd=ROOT,check=True,stdout=subprocess.PIPE)
    artifacts = [json.loads(line) for line in run.stdout.splitlines()]
    opts = []
    for name in ("exchange","node115_staking"):
        path, = [path for row in artifacts if row["reason"]=="compiler-artifact" and
                 row["target"]["name"]==name for path in row["filenames"] if path.endswith(".rlib")]
        opts.extend(["--extern",f"{name}={path}"])
    exe = OUTDIR/"compare"
    subprocess.run(["rustc","+1.95.0","--edition=2021","-O","-Coverflow-checks=yes",
                    HERE/"compare.rs",*opts,"-L",f"dependency={builddir}/release/deps","-o",exe],
                   cwd=ROOT,check=True)
    return exe


def sequences(members):
    a,b,d = (bytes([i])*20 for i in (1,2,3))
    maximum = 2**64-1
    for chain in (3,0,1,2,4,255):
        own = members[int(chain!=3)]
        other = members[int(chain==3)]
        for tag,aux in [(29,1),(30,0),(31,17),(51,8),(93,0),(93,1),(104,0)]:
            def vote(who,weights=(2,1),signers=(a,b),response=OK):
                return signers,weights,who,tag,aux,response
            yield chain,[vote(d),vote(other[0]),vote(a),vote(a),vote(b),vote(own[0]),vote(own[0])]
            yield chain,[vote(own[0]),vote(own[0]),vote(a),vote(b,response=0x158)]
            yield chain,[vote(own[0],(),()),vote(a,(),()),vote(a,(0,0)),vote(b,(1,2))]
            yield chain,[vote(a,(2,1)),vote(b,(3,1)),vote(own[0],(3,1))]
            yield chain,[vote(a,(maximum,1)),vote(b,(maximum,1)),vote(own[0],(maximum,1))]
            for key in own:
                yield chain,[vote(key,(3,1),(key,b),0x155)]
                yield chain,[vote(key,(1,2),(key,key)),vote(a,(1,3),(a,key))]
        for key in own:
            yield chain, [
                ((a,b),(3,1),key,31,6,OK),
                ((a,b),(3,1),a,31,4,OK),
                ((a,b),(3,1),a,31,5,OK),
                ((a,b),(3,1),a,31,6,0x158),
                ((a,b),(3,1),key,31,4,OK),
                ((a,b),(3,1),a,31,4,OK),
            ]
        for key in own+other:
            for j in range(20):
                changed = bytearray(key)
                changed[j] ^= 0x80
                yield chain,[((a,b),(2,1),bytes(changed),29,1,OK)]
    for chain in range(256):
        yield chain,[((a,), (1,), members[0][0],93,0,OK), ((a,), (1,), a,93,0,OK)]


def compare_cases(trace):
    for index,(chain,seq) in enumerate(sequences(trace.members)):
        trace.reset(chain)
        for j,case in enumerate(seq):
            signers,weights,caller,tag,aux,response = case
            parts = [int(j==0),chain,caller.hex(),tag,aux,response]
            for who,w in zip(signers,weights,strict=True):
                parts.extend([who.hex(),w])
            want = trace.submit(*case)
            yield " ".join(map(str,parts)),want,index,j


def run_rust(binary,rows):
    paths = [OUTDIR/(s+".txt") for s in ("inputs","target","rust")]
    for i,file in enumerate(paths[:2]):
        file.write_text("".join(row[i]+"\n" for row in rows), encoding="utf-8")
    with paths[0].open() as src, paths[2].open("w") as dst:
        subprocess.run([binary],stdin=src,stdout=dst,check=True)
    actual = paths[2].read_text(encoding="utf-8").splitlines()
    for i,(got,(line,want,seq,step)) in enumerate(zip(actual,rows,strict=True),1):
        check(got==want,f"{i}, seq {seq}, step {step} {line}: {want} vs {got}")
    return {path.name:digest(path.read_bytes()) for path in paths}


def cap_case(t, prior, listed=False, foreign=0, existing=False):
    # A single round, one 272-byte outer value, four levels of 304-byte
    # candidates. Keys use word 31 and increasing u64 payloads.
    t.reset(3)
    t.step_limit = 2000000
    m = t.memory
    signer = bytes([1])*20
    caller = t.members[0][0] if listed else signer
    bucket = t.allocate(0xbc0)
    m.put_bytes(ROUND,struct.pack("<4Q",1<<63,bucket,0,1))
    m.write(bucket,8,0x86)
    m.write(bucket+0xbba,2,1)
    ordinal = 0

    def subtree(height,size,parent=0,edge=0):
        nonlocal ordinal
        node = t.allocate(0xd80 if height else 0xd20)
        n = (size//(12**height)) if height else size
        check((1 if not parent else 5)<=n<=11, "fanout")
        m.put_bytes(node+0xd10,struct.pack("<QHH",parent,edge,n))
        for i in range(n+1):
            if height:
                per, extra = divmod(size-n,n+1)
                child = subtree(height-1,per+int(i<extra),node,i)
                m.write(node+0xd20+8*i,8,child)
            if i<n:
                m.put_bytes(node+0x2c0+240*i,struct.pack("<QQ",31,ordinal))
                value = node+64*i
                header(m,value,1,0)
                header(m,value+32,1,0)
                key = caller if listed else bytes([1])*32
                if ordinal<foreign:
                    key = t.members[0][1] if listed else bytes([0x7f])*len(key)
                at = t.allocate(len(key))
                m.put_bytes(at,key)
                header(m,value+int(listed)*32,at,1)
                ordinal += 1
        return node

    size = prior+foreign
    root = subtree(3,size)
    check(ordinal == size, "tree size")
    m.put_bytes(bucket+240,struct.pack("<4Q",1<<63,root,3,size))
    aux = size-1 if existing else size
    count = t.submit([signer],[1],caller,31,aux,large=True)
    return dict(prior=prior,listed=listed,foreign=foreign,existing=existing,before=size,after=count,
                reached_entry=0x28b133f in t.seen, checked_count=0x28b1330 in t.seen)


def exercise_limit(trace,binary):
    outcomes = [cap_case(trace,n,listed,k,exists)
                for listed in [False,True]
                for n,k,exists in [(2200,0,True),(2200,0,False),(2199,1,False),(2199,0,False)]]
    raw = subprocess.check_output([binary,"census"],text=True)
    (OUTDIR/"census.txt").write_text(raw, encoding="utf-8")
    for row,n in zip(outcomes,raw.splitlines(),strict=True):
        check(row["after"] == int(n), f"limit {row} vs {n}")
        check(row["checked_count"] != row["existing"], "candidate hit bypasses count")
        row["rust"] = int(n)
    return outcomes


def controls(img,members):
    a,b = bytes([1])*20, bytes([2])*20
    listed = members[0][0]
    # Each test compares a full return/state trace with one changed byte.
    tests = [
        (0x2bf0463,0x95,0x94,31,1,[bytes(20)]),
        (0x2bf0144,3,2,31,1,[listed]),
        (0x2bf023d,10,11,30,0,[a]),
        (0x2bf0247,31,32,51,1,[a]),
        (0x2bf034d,84,85,104,0,[a]),
        (0x2bf0475,1,0,93,1,[a]),
        (0x2bf0475,1,0,93,0,[a]),
        (0x14cf4e3,0x93,0x97,31,1,[listed,a]),
        (0x422e24e,3,4,51,1,[a]),
        (0x28b150e,0x85,0x84,51,1,[a]),
        (0x28b152d,0x84,0x85,51,1,[a]),
        (0x2bf0547,1,0,51,1,[a]),
        (0x2420b6a,3,2,51,1,[a]),
    ]
    for at,old,new,tag,aux,users in tests:
        check(img.blob[img.offset(at)]==old,f"edit at {at:#x}")
        results = []
        for patch in (None,{at:new}):
            trace = Trace(img,patch)
            trace.reset(3)
            weights = (2,1) if at==0x422e24e else (3,1)
            rows = [trace.submit((a,b),weights,u,tag,aux) for u in users]
            results.append(dict(rows=rows,events=trace.events))
        check(results[0]!=results[1],f"unchanged mutation {at:#x}")
        yield dict(at=hex(at),old=old,new=new,tag=tag,aux=aux,original=results[0],mutant=results[1])
    at = 0x28b1335
    check(img.blob[img.offset(at)]==0x97,"cap control")
    result = cap_case(Trace(img,{at:0x98}),2200)
    check(result["after"]==2201,"cap mutation")
    yield dict(at=hex(at),old=0x97,new=0x98,mutant=result)


def bindings(img,trace):
    imports = o.bindings(img)["imports"]
    for slot,k,value,index in img.relocations():
        if slot == 0x64df9f8:
            pos = img.named[".dynsym"]["offset"]+index*24
            a = img.named[".dynstr"]["offset"]+struct.unpack_from("<I",img.blob,pos)[0]
            check(k==6 and value==0 and img.blob[a:a+5]==b"bcmp\0","bcmp slot")
            imports[slot] = [k,value,index]
    check(0x64df9f8 in imports,"bcmp")
    def raw(pc,n):
        start = img.offset(pc)
        return img.blob[start:start+n]
    sites = []
    for pc in [0x642fa38,0x642fa50]:
        n,line,col = struct.unpack("<QII",raw(pc+8,16))
        path = raw(img.relative()[pc],n).decode()
        check(path.endswith("/exchange/impl_global.rs"), "caller location")
        sites.append([hex(pc),path,line,col])
    check(sites[1][-2:] == [970,46], "cleanup location")
    bodies = []
    for addr in sorted(REAL | {entry for _,_,entry,_ in TABLES}):
        a,b = img.exact_fde(addr)
        bodies.append(dict(start=hex(a),end=hex(b),sha256=digest(raw(a,b-a)),file_offset=img.offset(a)))
    slots = {s:img.relative()[s] for s in [*SLOTS,0x64df4a0,0x64e5ea0,0x64e5f38]}
    for slot,obj,entry,_ in TABLES:
        slots[slot],slots[obj] = obj,entry
    return dict(target=TARGET,imports=imports,relative={hex(s):hex(t) for s,t in slots.items()},
                sites=sites,bodies=bodies,listed=[[a.hex() for a in group] for group in trace.members],
                sources={hex(pc):raw(pc,n).hex() for pc,n in
                         [(0x2bf0218,54),(0x2bf0340,20),(0x2bf0472,15),(0x2420b60,296),
                          (0x28b1330,31),(0x28b1482,176),(0x14cf4d9,17),(0x422e23d,38)]})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    img = o.elf.load_image(expected=TARGET)
    OUTDIR.mkdir(exist_ok=True,parents=True)
    trace = Trace(img)
    record = bindings(img,trace)
    binary = build()
    record["controls"] = list(controls(img,trace.members))
    print(len(record["controls"]), "mutation checks passed",flush=True)
    rows = list(compare_cases(trace))
    record["streams"] = run_rust(binary,rows)
    record.update(submissions=len(rows),sequences=1+rows[-1][2],mismatches=0,
                  returns=dict(Counter(" ".join(y.split()[:3]) for _,y,_,_ in rows)),
                  events=dict(Counter(f"{pc:#x} {n} {first} {second}" for pc,n,first,second in trace.events)),
                  calls=dict(trace.counts))
    print(record["submissions"],"submissions in",record["sequences"],"sequences, zero differences",flush=True)
    print("Status, selected byte, apply count:",record["returns"])
    print("Handler, members, trailing words:",record["events"],flush=True)
    record["limits"] = exercise_limit(trace,binary)
    print(len(record["limits"]),"large-tree cases, zero differences",flush=True)
    text = json.dumps(record,indent=2)+"\n"
    dest = HERE/"records.json"
    if args.save:
        dest.write_text(text, encoding="utf-8")
    check(dest.read_text(encoding="utf-8")==text,"archive")
    print(TARGET)


if __name__ == "__main__":
    main()

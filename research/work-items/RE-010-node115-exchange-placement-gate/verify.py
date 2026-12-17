"""RE-010. Per-order counters, spot gate and observer in #115."""
import argparse
from collections import Counter
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/"RE-010-node115-exchange-perp-orders"/"verify.py"
spec = importlib.util.spec_from_file_location("perp_cases", SOURCE)
p = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = p
spec.loader.exec_module(p)
x, ROOT, WORK, OUT = p.x, p.ROOT, p.WORK, p.WORK/"placement-gate"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
STATE, ARG, USER, ROWS, RESULT = p.STATE, p.ARG, p.USER, p.ROWS, p.RESULT
# Collector, call, state shift, placement call, placement, book lookup, top.
PATHS = {
    0x2c6a640:(0x2703230,0x270354a,0,0x2c6a905,0x2c3a010,0x276e000,0x22f6370),
    0x55f7090:(0x5862ea0,0x58631ee,0,0x55f7355,0x5593810,0x5b03ae0,0x50eaf10),
    0x55f7e00:(0x5864200,0x586454e,0xb70,0x55f80c5,0x5591630,0x5b03a10,0x50eaf10),
    0x2c6b3b0:(0x2703da0,0x27040d3,0,0x2c6b675,0x22e7ad0,0,0x22f6860),
    0x55f9290:(0x58655d0,0x586592c,0,0x55f9555,0x5af0be0,0,0x50eb1a0),
    0x55f8b70:(0x5864c60,0x5864fbc,0xb70,0x55f8e35,0x5af0760,0,0x50eb1a0),
}
SLOTS = {0x64e1028:0x1562120}
REAL = {0x455be80,0x35bd800} | {va for path in PATHS.values() for va in path[-2:] if va}
MAX = (1<<64)-1
OK = 0x1a2
ADDRESS = bytes(range(20))
INDEX,BID,PAIRS,DEXES,BOOKS,LEVELS,KEYS,VTABLE = [STATE+i for i in (
    0x5800,0x5810,0x6000,0x7000,0x8000,0x9000,0xa000,0xb000)]
SUCCESS,FAILURE = VTABLE+0x80,VTABLE+0x88


@dataclass(frozen=True)
class Fixture:
    key: int = 0
    quote: int = 0
    keys: tuple = ()
    layout: int = 0
    attempts: int = 4
    successes: int = 3
    status: int = OK
    side: int = 0
    lots: int = 71
    price: int = 300
    bid: int = 257
    ask: int = 302
    observer: int = 1

    def line(self):
        return " ".join(map(str,(self.key,self.quote,self.attempts,self.successes,self.status,
                                self.side,self.lots,self.price,self.bid,self.ask,self.observer,*self.keys)))


def put(m,addr,*words):
    for i,v in enumerate(words):
        m.write(addr+8*i,8,v)


class Replay:
    def __init__(self,image,patches=None):
        self.cpu = c = x.Machine(image,patches)
        self.mem = m = c.memory
        c.real = REAL
        m.statics.update(SLOTS)

        def feature(cpu):
            require(cpu.regs[x.RDI]==50,"feature")
            cpu.regs[x.RAX] = 0

        def clock(cpu):
            require(cpu.regs[x.RDI]==1,"monotonic")
            cpu.regs[x.RAX],cpu.regs[x.RDX],cpu.keep_rdx = 131,733,True

        def drop(cpu):
            require(m.read(cpu.regs[x.RDI],2)==0x156,"empty error")

        def place(cpu):
            ptr,state,user,a,b,desc = (cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9))
            if self.perp:
                require(a==0 and b==self.f.key//10000 and m.read(desc,8)==2,"perp location")
                arg = m.read(cpu.regs[x.RSP]+8,8)
                extra = arg+72
                ptr += 16
            else:
                arg,extra,state = state,a,b
            require(m.bytes_at(arg,72)==m.bytes_at(ARG,72) and state==STATE,"row and state")
            require(m.bytes_at(user,20)==ADDRESS and m.read(extra+80,8)==m.read(BID,8)
                    and m.read(extra+88,8)==m.read(INDEX,8),"owner and priority")
            self.calls.append((m.read(self.counters,8),m.read(self.counters+8,8)))
            m.put_bytes(ptr,b"\x00"*112)
            m.write(ptr,2,self.f.status)
            m.write(ptr+8,8,0 if self.f.status==OK else 11)
            m.write(ptr+64,8,77)
            cpu.regs[x.RAX] = cpu.regs[x.RDI]

        def observe(cpu,success):
            receiver,user,a,b,sec,nanos = (cpu.regs[r] for r in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9))
            require(receiver==VTABLE+8 and m.bytes_at(user,20)==ADDRESS,"observer arguments")
            if success:
                event = [a,b,cpu.xmm[0]&MAX,cpu.xmm[1]&MAX if b else 0]
            else:
                event = [m.read(a,2),m.read(a+8,8)]
                sec,nanos = b,sec
            require(sec==131 and nanos==733,"event clock")
            require(not self.event,"duplicate observer")
            self.event = event

        c.calls = {0x42320d0:drop,0x44e0810:drop,0x5c842e0:clock}
        c.calls.update({vs[4]:place for vs in PATHS.values()})
        c.slots = {0x1562120:feature,SUCCESS:lambda cpu:observe(cpu,True),FAILURE:lambda cpu:observe(cpu,False)}

    def run(self,entry,f):
        c,m = self.cpu,self.mem
        m.reset(0xc000)
        m.put_bytes(STATE,bytes(0xc000))
        m.put_bytes(USER,ADDRESS)
        self.f = f
        self.calls,self.event = [],[]
        _,_,shift,_,_,selector,_ = PATHS[entry]
        self.perp = bool(selector)
        core = STATE+shift
        self.counters = core+0xb60
        put(m,self.counters,f.attempts,f.successes)
        put(m,ARG,int(f.lots!=0),f.lots,2,0x200,f.price,f.key,f.side)
        put(m,ARG+72,p.LIMIT)
        put(m,ARG+0x98,INDEX,BID,USER)
        put(m,INDEX,9)
        put(m,BID,(11<<32)|1)
        if f.observer:
            put(m,core+0x4278,VTABLE+8,VTABLE)
            put(m,VTABLE+40,SUCCESS,FAILURE)
        if self.perp:
            d,i = divmod(f.key,10000)
            put(m,core+0x7c0,2,DEXES,2)
            put(m,core+0x3ac0,2,DEXES,2)
            put(m,DEXES+d*0x200,4,BOOKS,4)
        else:
            i = f.key
            put(m,STATE+0x90,4,PAIRS,4)
            put(m,PAIRS+32*i,i+1,f.quote)
            put(m,core+0x3ad8,4,BOOKS,4)
            at = core+0x3fc8
            if f.layout<2:
                start = 7 if f.layout else 0
                put(m,at,8,KEYS,start,len(f.keys))
                for j,key in enumerate(f.keys):
                    put(m,KEYS+40*((start+j)%8),key)
            else:
                height = int(f.layout==3 and len(f.keys)>=3)
                put(m,at,p.LIMIT,KEYS if f.keys else 0,height,len(f.keys))
                def node(ptr,keys):
                    put(m,ptr+0x168,*keys)
                    m.write(ptr+0x1c2,2,len(keys))
                if height:
                    cut = len(f.keys)//2
                    node(KEYS,[f.keys[cut]])
                    node(KEYS+0x300,f.keys[:cut])
                    node(KEYS+0x600,f.keys[cut+1:])
                    put(m,KEYS+0x1c8,KEYS+0x300,KEYS+0x600)
                else:
                    node(KEYS,f.keys)
        for side,level in enumerate([f.bid,f.ask]):
            at = LEVELS+side*0x200
            put(m,BOOKS+i*0x120+0xa8+side*32,2,at,0,int(bool(level)))
            put(m,at,level if side else -level)
        c.run(entry,{x.RDI:RESULT,x.RSI:STATE,x.RDX:ARG})
        status = m.read(RESULT,2)
        return " ".join(map(str,[m.read(self.counters,8),m.read(self.counters+8,8),
                status,m.read(RESULT+(64 if status==OK else 8),8),len(self.calls),
                *(v for pair in self.calls for v in pair),*self.event]))


def cases(perp):
    yield Fixture()
    yield Fixture(key=1,keys=(1,3,5))
    yield Fixture(key=2,quote=1)
    yield Fixture(key=1,quote=1,status=0x6c)
    yield Fixture(key=3,quote=1,attempts=MAX,successes=MAX)
    yield Fixture(key=1,keys=(0,1,3),layout=3,side=1,ask=0)
    for layout in range(4):
        for key in ([0,1,10000,10003] if perp else range(4)):
            for keys in [(),(0,),(1,2,4),(0,2,3,7,8)]:
                for quote in (0,1):
                    for status in (0x64,OK):
                        yield Fixture(layout=layout,key=key,keys=keys,quote=quote,status=status)
    rng = random.Random(0x2c6b3b0)
    for _ in range(640):
        key = rng.randrange(4)+(rng.randrange(2)*10000 if perp else 0)
        levels = sorted(rng.sample(range(1,10**15+1),2))
        price = rng.randint(1,1<<48)
        yield Fixture(key=key,quote=rng.choice([0,0,1,MAX]),keys=tuple(sorted(rng.sample(range(7),rng.randrange(7)))),
                      layout=rng.randrange(4),attempts=rng.choice([0,MAX-1,MAX,rng.getrandbits(64)]),
                      successes=rng.choice([0,MAX-1,MAX,rng.getrandbits(64)]),side=rng.randrange(2),
                      lots=rng.randrange(1<<14),price=price,bid=rng.choice([0,*levels[:1]]),
                      ask=rng.choice([0,levels[1]]),status=rng.choice([OK,OK,0x6c,0x64]),
                      observer=rng.randrange(2))
    for price in [1,2**53-1,2**53,2**53+1,2**63-2]:
        for lots in [0,1]:
            yield Fixture(key=2,keys=(2,),price=price,lots=lots,bid=10**15-3,ask=10**15)


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    result = dict(sha256=TARGET,paths={})
    expected = {}
    observed = set()
    for entry,vs in PATHS.items():
        perp = bool(vs[-2])
        name = "perp" if perp else "spot"
        tasks = list(cases(perp))
        raw = "".join(f.line()+"\n" for f in tasks).encode()
        (OUT/f"{name}.inputs").write_bytes(raw)
        r = Replay(image)
        replies = []
        for i,f in enumerate(tasks):
            try:
                replies.append(r.run(entry,f))
            except Exception:
                print(hex(entry),i,f,[hex(a) for a in list(r.cpu.cache)[-6:]],flush=True)
                raise
        observed.update(r.cpu.cache)
        data = "".join(row+"\n" for row in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        counts = Counter(int(row.split()[2]) for row in replies)
        result["paths"][hex(entry)] = dict(statuses=sorted(counts.items()),sha256=digest(data),
            inputs=digest(raw),steps=r.cpu.steps,fixtures=len(tasks))
        print(hex(entry),len(tasks),dict(counts),flush=True)
        if name in expected:
            for i,(a,b) in enumerate(zip(expected[name],replies,strict=True)):
                require(a==b,f"case {i}: layouts differ {a} vs {b}")
        expected[name] = replies
    require(REAL <= observed, f"unreached helpers {list(map(hex, REAL-observed))}")
    result["functions"] = {}
    for addr in sorted(observed & (REAL | PATHS.keys())):
        start,end = image.exact_fde(addr)
        result["functions"][hex(addr)] = dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    return result,expected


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
    require(all(image.relative()[s] == addr for s, addr in SLOTS.items()), "slot mismatch")
    sites = []
    for entry,(parent,pc,_,call,engine,select,top) in PATHS.items():
        sites.extend([(parent,pc,entry),(entry,entry+0x1f,0x64e1028),
                      (entry,call,engine),(entry,call+(0x10f if select else 0xad),top)])
        if select:
            sites.append((entry,call+0xfc,select))
        else:
            sites.extend([(entry,entry+0x19a,0x35bd800),(entry,entry+0x1b7,0x455be80)])
    edges = []
    for parent, pc, dest in sites:
        require(image.fde(pc)[0]==parent, f"caller {pc:#x}")
        n = 6 if dest in SLOTS else 5
        raw = blob(image,pc,n)
        require(raw[:-4] == (b"\xff\x15" if n==6 else b"\xe8") and
                pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(SLOTS.get(dest,dest))])
    constants = {0x458dc8:-1.0,0x458cd0:1e8,0x4599a0:1e6}
    for addr,value in constants.items():
        require(struct.unpack("<d",blob(image,addr,8))[0]==value,"constant")
    return dict(edges=edges,constants={hex(k):v for k,v in constants.items()})


def controls(image,expected):
    records = []
    for entry,vs in PATHS.items():
        perp = bool(vs[-2])
        outputs = expected["perp" if perp else "spot"]
        tasks = list(cases(perp))
        # INC overflow selects MAX. Reversing the move gives zero.
        tests = [(0xec if perp else 0xf6,4,0x45,0x44),
                 (0x35a if perp else 0x2ed,4,0x45,0x44),
                 (0x33f if perp else 0x2d2,1,0xa2,0xa1),
                 (0x41a if perp else 0x3b8,5,0x44,0x45),
                 (0x421 if perp else 0x3bf,1,0x44,0x45)]
        if not perp:
            tests.extend([(0x1a7,5,0x75,0x74),(0x1c4,1,0x74,0x75),
                          (0x1eb,0,0x84,0x85),(0x472,0,0x66,0x67)])
        for offset,i,old,new in tests:
            pc = entry+offset
            require(blob(image,pc,1)[0]==old, f"mutation source {pc:#x} {blob(image,pc,1).hex()}")
            changed = Replay(image,{pc:new}).run(entry,tasks[i])
            require(changed != outputs[i], f"undetected {pc:#x} {changed}")
            records.append(dict(entry=hex(entry),at=hex(pc),index=i,original=old,
                                replacement=new,before=outputs[i],after=changed))
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = p.load()
    checked = bindings(image)
    result, expected = target(image)
    result.update(checked)
    result["rust"] = compare(expected)
    result["mutations"] = controls(image,expected)
    print(TARGET, sum(v["fixtures"] for v in result["paths"].values()),
          "matches,", len(result["mutations"]), "changes detected")
    path = HERE/"records.json"
    body = json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()

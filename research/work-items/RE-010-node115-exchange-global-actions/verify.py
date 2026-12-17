"""RE-010. Static #115 global action paths, directly and after vote selection."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "votes", HERE.parent/"RE-010-node115-exchange-global-vote/verify.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
x, o, check, digest = g.x, g.o, g.check, g.digest
sys.path.insert(0, str(HERE.parent/"RE-010-node115-exchange-transitions"))
from stake import date_from_day, year_start

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
check(g.TARGET == TARGET, "target")
OUTDIR = g.WORK/"applied"
BASE, ACTION, OUT = g.BASE, g.ACTION, g.OUT
APPLY = 0x28cd7a0
SLOTS = {0x64e0b20:0x1560a40, 0x64e6b70:0x469b7e0}
REAL = {APPLY,*SLOTS.values(),0x243cc80,0x243f0e0,0x243cfc0,0x243e300,0x26dc590,
        0x26dbe30,0x1c64f90,0x1d5d520,0x1d51f20,0x1cc8ce0,0x1cbd770,0x1cc4410}
LIMIT = 0xccccccccccccccc
MAX = 2**64-1
ZERO = bytes(20)
DATE = (0xfd0016,59,123456789)
NAMES = [b"",b"hYPE",b"HyPE",b"HYpE",b"HYPe",b"HYP",b"HYPE2",b"HYPE",b"HYPE"]
FLAGS = {43:0x42ac,49:0x3e8,73:0x42ad,77:0x37d9,93:0xb98,94:0x42ae,96:0x42af,
         103:0x2a8,111:0x2a9,123:0x39fc,131:0xa72,132:0x37db,67:0x10e4}
WORDS = {21:0x948,33:0x3f58,79:0x780,80:0x4128,108:0x4270,128:0x39c8,66:0x1090}
OPTIONS = {127:0x2fc0,61:0xd88,65:0x80}
SETS = {45:0xb78,47:0x41e8,48:0x930,68:0x1098}
PERIODS = {70:0x1030,71:0x1050}
FIELDS = FLAGS | WORDS | OPTIONS | SETS | PERIODS


class Trace(g.Trace):
    def __init__(self,img,patch=None):
        super().__init__(img,patch)
        self.real = g.REAL | REAL
        del self.calls[APPLY]
        for slot, dest in SLOTS.items():
            check(img.relative()[slot] == dest, "slot")
            self.memory.statics[slot] = dest
        # Already initialized lazy word pair. The return is unused at 0x28d0568.
        self.memory.statics.update({0x64f01d8:0,0x64f01c8:1,0x64f01d0:2})
        self.applied = Counter()

    def step(self,row):
        if row.va == APPLY:
            check(self.regs[g.DX] == BASE, "owner")
            pc = self.regs[g.SI]
            check(self.memory.bytes_at(pc,self.width) == self.payload[:self.width], "handoff")
            check(self.memory.read(g.ROUND+24,8) == 0, "round still active")
            self.applied[self.tag] += 1
        if row.va in REAL:
            self.counts[hex(row.va)] += 1
        return super().step(row)

    def reset(self,chain):
        super().reset(chain)
        m = self.memory
        tokens = self.allocate(0x158*len(NAMES))
        m.put_bytes(BASE+0xb0,struct.pack("<QQ",tokens,len(NAMES)))
        for i,name in enumerate(NAMES):
            ptr = self.allocate(16)
            m.put_bytes(ptr,name)
            m.put_bytes(tokens+i*0x158+0x38,struct.pack("<QQ",ptr,len(name)))
        g.header(m,g.SNAP,g.EPOCH,1)
        m.write(g.EPOCH,8,11)
        g.header(m,g.EPOCH+8,g.ROWS,1)
        m.put_bytes(g.ROWS,bytes([1])*32)
        self.weights = [1]

    def apply(self,chain,mode,tag,v,aux=0,who=ZERO,date=DATE):
        m = self.memory
        self.tag = tag
        m.put_bytes(BASE+0x60,struct.pack("<3I",*date))
        m.put_bytes(OUT,bytes([0xcd])*112)
        self.payload = struct.pack("<Q",tag)
        if tag in SETS:
            self.payload += bytes([v])+who
        elif tag in (61,127):
            self.payload += struct.pack("<QQ",v,aux)
        elif tag in FLAGS:
            self.payload += bytes([v])
        else:
            self.payload += struct.pack("<Q",v)
        self.width = len(self.payload)
        m.put_bytes(ACTION,self.payload.ljust(240,b'\0'))
        self.seen.clear()
        if mode:
            listed = self.members[int(chain!=3)][0]
            signer = listed if mode == 1 else bytes([1])*20
            m.put_bytes(g.ROWS+64,signer)
            m.put_bytes(g.USER,{1:signer,2:signer,3:listed,4:ZERO}[mode])
            pc,args = g.ENTRY,{g.DI:OUT,g.SI:BASE,g.DX:g.USER,x.RCX:ACTION}
        else:
            pc,args = APPLY,{g.DI:OUT,g.SI:ACTION,g.DX:BASE}
        try:
            result = self.run(pc,args)
            check(result == OUT, "result address")
            status = m.read(OUT,2)
        except x.Halt as e:
            if str(e) not in ("division by zero at 0x28cde54","division by zero at 0x28cdf77"):
                raise
            status = -1
        detail = m.read(OUT+8,8) if status in (0xfa,0x154) else 0
        success = int(status==g.OK and (not mode or m.read(OUT+2,1)==1))
        result = [status,detail,success,int(0x28cfc0a in self.seen),m.read(g.ROUND+24,8)]
        result.extend(m.read(BASE+k,1) for k in FLAGS.values())
        result.extend(m.read(BASE+k,8) for k in WORDS.values())
        for k in OPTIONS.values():
            present = m.read(BASE+k,8)
            result.extend((present,m.read(BASE+k+8,8) if present else 0))
        for k in PERIODS.values():
            result.extend(struct.unpack("<QQ",m.bytes_at(BASE+k,16)))
        for k in SETS.values():
            keys = o.keys(m,BASE+k)
            result.extend([len(keys),*keys])
        return " ".join(map(str,result))


def blocks():
    for mode in [0,1]:
        for chain in (3,2):
            yield chain,mode,[(tag,v) for v in (1,1,0,0,1) for tag in FLAGS]
            for tag in WORDS.keys() | PERIODS.keys():
                yield chain,mode,[(tag,v) for v in [1,0,2,3,4,5,7,10,99,100,101,125,9999,10000,
                    10001,172799,172800,172801,299999,300000,300001,2**32-1,2**32,LIMIT-1,LIMIT,LIMIT+1,MAX]]
            for tag in [61,127]:
                yield chain,mode,[(tag,p,v) for v in [0,1,2**32,LIMIT-1,LIMIT,LIMIT+1,MAX] for p in [1,0]]
            yield chain,mode,[(66,9),(67,1),(61,1,0),(67,1),(65,9),(65,MAX),
                              *((65,i) for i in range(9)),(65,9),(66,0),(67,1),(66,3),
                              (67,1),(61,0),(67,0),(61,1,1),(67,0),(66,LIMIT)]
            for tag in SETS:
                values = [ZERO,bytes([255])*20]+[bytes(i)+b'\x80'+bytes(19-i) for i in range(20)]
                yield chain,mode,[(tag,p,0,a) for p in (0,1,1,0,0) for a in values]
    for chain in range(256):
        yield chain,0,[(80,100),(80,MAX)]
    rng = random.Random(11528)
    for tag in SETS:
        rows = [rng.randbytes(20) for _ in range(40)]
        seq = [(tag,1,0,a) for a in rows]
        rng.shuffle(rows)
        yield 3,0,seq+[(tag,0,0,a) for a in rows]
    yield 3,0,[(128,v) for v in range(10002)]
    for year in (-100,0,1969,1970,1971,2000,2024,2100,262142):
        for second,nanos in [(0,0),(59,999999999),(59,1000000000),(86399,1999999999)]:
            date = (date_from_day(year_start(year)),second,nanos)
            yield 3,0,[(71,secs,0,ZERO,date) for secs in (1,2,60,3600,86400,172800)]
    for tag in sorted(FIELDS):
        args = (tag,1,17,bytes([0x72])*20)
        for modes in ([4,2,3],[3,2]):
            yield 3,modes,[args]*len(modes)


def cases(trace):
    for index,(chain,mode,seq) in enumerate(blocks()):
        trace.reset(chain)
        for i,case in enumerate(seq):
            kind = mode if isinstance(mode,int) else mode[i]
            tag,value,aux,who,date = [*case,*(0,ZERO,DATE)[len(case)-2:]]
            args = (int(i==0),chain,kind,*date,tag,value,aux,who.hex())
            try:
                result = trace.apply(chain,kind,tag,value,aux,who,date)
            except Exception:
                print(index,i,args,flush=True)
                raise
            yield " ".join(map(str,args)),result,index,i


def controls(img):
    samples = [
        (0x28cda02,0xa8,0xa9,[(103,1)]),
        (0x28cda14,0xa9,0xa8,[(111,1)]),
        (0x28cfd9d,0xdb,0xd9,[(132,1)]),
        (0x28cedd2,0x85,0x84,[(45,1)]),
        (0x28ce6cd,0x85,0x84,[(47,1)]),
        (0x28d019d,0x84,0x85,[(48,1)]),
        (0x28cea83,0x84,0x85,[(68,1)]),
        (0x28cf166,0x84,0x85,[(21,0)]),
        (0x28cf6a4,0x83,0x87,[(33,LIMIT)]),
        (0x28d0146,0xcc,0xcd,[(79,LIMIT)]),
        (0x28d1454,1,2,[(127,1,LIMIT)]),
        (0x28cf3ec,0x83,0x87,[(61,1,LIMIT)]),
        (0x28cfbf3,0x83,0x87,[(65,7),(65,9)]),
        (0x28cfc1e,4,5,[(65,6)]),
        (0x28cfc2e,0x48,0x68,[(65,1)]),
        (0x28d0563,0x85,0x84,[(66,5)]),
        (0x28ce485,0x84,0x85,[(61,1,0),(67,1)]),
        (0x28ce497,0x84,0x85,[(65,7),(66,3),(67,1)]),
        (0x28cec96,3,2,[(80,100)]),
        (0x28d126b,0x1f,0x1e,[(80,100)]),
        (0x28cde39,0,1,[(70,172801)]),
        (0x28cde4c,0xb1,0xb0,[(70,1)]),
        (0x28d0756,0xff,0xfe,[(71,1)]),
        (0x28d33c4,0xe8,0xe9,[(71,60)]),
        (0x469b884,0xe8,0xe9,[(71,60)]),
        (0x28cdf71,0x10,0x11,[(128,125)]),
        (0x28d5e0a,0xa2,0xa1,[(108,32)]),
    ]
    trace = Trace(img)
    for at,old,new,seq in samples:
        check(img.blob[img.offset(at)] == old, f"mutation {at:#x}")
        outputs = []
        for patch in ({},{at:new}):
            trace.patches = patch
            trace.cache.clear()
            trace.reset(2)
            outputs.append([trace.apply(2,1,*args) for args in seq])
        check(outputs[0]!=outputs[1],f"insensitive {at:#x}")
        yield dict(va=hex(at),old=old,new=new,actions=seq,clean=outputs[0],changed=outputs[1])


def checkpoint_names(img):
    def raw(pc,n):
        start = img.offset(pc)
        return img.blob[start:start+n]
    def rip(pc,prefix):
        op = bytes.fromhex(prefix)
        check(raw(pc,len(op)) == op, f"prefix {pc:#x}")
        return pc+len(op)+4+struct.unpack("<i",raw(pc+len(op),4))[0]
    bindings = []
    for word,pc,label in [(47,0x5480ed6,"allowed_liquidators"),(43,0x548112a,"spot_disabled"),
                          (73,0x548136e,"evm_enabled"),(94,0x548148b,"hip3_no_cross"),
                          (96,0x548152c,"dex_abstraction_enabled"),(108,0x54815d4,"pmn")]:
        op,writer = {47:("4d8d87",0x5677400),108:("4d8b87",0x56736b0)}.get(word,("450fb687",0x56783a0))
        load = bytes.fromhex(op)+struct.pack("<I",FIELDS[word])
        check(raw(pc,len(load)) == load, "owner field")
        lea = pc+len(load)
        label_at = rip(lea,"488d15")
        check(raw(label_at,len(label)) == label.encode(), "field name")
        check(raw(lea+10,5)==b'\xb9'+struct.pack("<I",len(label)), "length")
        check(rip(lea+18,"e8")==writer, "writer")
        bindings.append(dict(word=word,label=label,address=hex(label_at),writer=hex(writer),
                             start=hex(pc),bytes=raw(pc,len(load)+23).hex()))
    check(raw(0x5481635,16)==bytes.fromhex("4981c7083900004889e74c89f64c89fa") and
          rip(0x5481645,"e8")==0x5675850 and raw(0x567585e,3)==bytes.fromhex("4989d7"),"misc owner")
    for word,pc,op,lea,key_op,n,call,writer,label in [
        (123,0x5675b3d,"410fb6af",0x5675b4c,"488d35",0x5675b53,0x5675b76,0x52eff10,"tde"),
        (128,0x5675c69,"498b97",0x5675dae,"488d05",0x5675db8,0x5675ddf,0x57d00b0,"aci")]:
        load = bytes.fromhex(op)+struct.pack("<I",FIELDS[word]-0x3908)
        check(raw(pc,len(load))==load and rip(call,"e8")==writer,"misc field")
        if word==128:
            check(rip(0x5675c78,"e8")==0x5675d90,"aci writer")
        address = rip(lea,key_op)
        check(raw(address,3)==label.encode() and raw(n,5)==bytes.fromhex("ba03000000"),"misc name")
        bindings.append(dict(word=word,label=label,address=hex(address),writer=hex(writer),
                             start=hex(pc),bytes=raw(pc,call+5-pc).hex()))
    return bindings


def bindings(img,trace):
    def raw(pc,n):
        start = img.offset(pc)
        return img.blob[start:start+n]
    routes = []
    for word in sorted(FIELDS):
        starts = []
        for table in (0x60a558,0x5fc024):
            entry = table+4*(word-20)
            dest = table+struct.unpack("<i",raw(entry,4))[0]
            check(dest in trace.cache, f"unvisited {word} {dest:#x}")
            starts.append(dict(at=hex(entry),bytes=raw(entry,4).hex(),target=hex(dest)))
        routes.append(dict(word=word,owner=hex(FIELDS[word]),copy=starts[0],apply=starts[1]))
    check(raw(0x2bf0528,1)==b'\xe8' and
          0x2bf052d+struct.unpack("<i",raw(0x2bf0529,4))[0] == APPLY,"handler")
    check(img.exact_fde(APPLY)==(APPLY,0x28d8ac4),"apply FDE")
    bodies = []
    for pc in sorted(REAL | {g.ENTRY,0x2c71250,0x2c269b0,img.fde(0x5480ed6)[0],0x5675850,0x5675d90}):
        a,b = img.exact_fde(pc)
        bodies.append(dict(start=hex(a),end=hex(b),file_offset=img.offset(a),sha256=digest(raw(a,b-a))))
    spans = []
    for pc in sorted(trace.cache):
        if not any(a<=pc<b for a,b in [(APPLY,0x28d8ac4),(g.ENTRY,0x2bf1e87),
                                        (0x469b7e0,0x469b8b9)]):
            continue
        if spans and spans[-1][1]==pc:
            spans[-1][1] = trace.cache[pc].next
        else:
            spans.append([pc,trace.cache[pc].next])
    return dict(target=TARGET, routes=routes, bodies=bodies, checkpoint_names=checkpoint_names(img),
                calls=dict(sorted(trace.counts.items())),
                slots={hex(k):hex(v) for k,v in SLOTS.items()},
                imports=g.bindings(img,trace)["imports"],
                paths={hex(a):raw(a,b-a).hex() for a,b in spans},
                consumers={hex(pc):raw(pc,n).hex() for pc,n in
                           [(0x2c7187e,41),(0x2c71930,65),(0x2c269d9,8),(0x2c26a37,7)]})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    img = o.elf.load_image(expected=TARGET)
    g.HERE, g.OUTDIR = HERE, OUTDIR
    OUTDIR.mkdir(parents=True,exist_ok=True)
    binary = g.build()
    trace = Trace(img)
    rows = list(cases(trace))
    streams = g.run_rust(binary,rows)
    modes = dict(Counter(line.split()[2] for line,*_ in rows))
    results = dict(Counter(row.split()[0] for _,row,*_ in rows))
    record = bindings(img,trace)
    record.update(streams=streams,comparisons=len(rows),sequences=1+rows[-1][2],
                  modes=modes,results=results,applications=dict(sorted(trace.applied.items())),mismatches=0)
    print(len(rows),"transitions in",record["sequences"],"sequences, zero differences",flush=True)
    print(len(trace.applied),"selectors, submissions by mode",modes,flush=True)
    print("Returns incl. -1 for division fault",results,flush=True)
    record["controls"] = list(controls(img))
    print(len(record["controls"]),"single-byte controls detected",flush=True)
    text = json.dumps(record,indent=2)+"\n"
    dest = HERE/"records.json"
    if args.save:
        dest.write_text(text)
    check(dest.read_text()==text,"archive")
    print(TARGET)


if __name__ == "__main__":
    main()

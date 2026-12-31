"""RE-012 #3927. The votes that fill the two sets read by node_disabler."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import random
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "actions", HERE.parent/"RE-010-node115-exchange-global-actions/verify.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
g, x, check, digest = a.g, a.x, a.check, a.digest
BASE, OUT, ACTION = g.BASE, g.OUT, g.ACTION
KEYS, IPS = 68, 69
# Exchange offset, bytes of a member, insert, remove.
ARMS = {KEYS:(0x1098,20,0x243cfc0,0x243e300), IPS:(0x10b0,4,0x243d310,0x243e810)}
REAL = {0x243d310,0x243e810,0x26d8650,0x1cb9350,0x1d65160,0x1d58000,0x1cbfbe0,0x1cc5870,0x1cca840}
# The dispatchers of VoteGlobalAction, and what each adds to its state pointer.
DISPATCHERS = {0x28cd7a0:(0x1098,0x10b0), 0x538cd30:(0x1098,0x10b0), 0x5397b50:(0x1c08,0x1c20)}
CHECK = 0x4faca70  # node_disabler
STATE = 0xb70      # of the Exchange in the abci state
OK = 0x1a2
ME = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)


class Trace(a.Trace):
    def __init__(self,img,patch=None):
        super().__init__(img,patch)
        self.real = self.real | REAL

    def rows(self,tag):
        """In-order members of the B-tree. A leaf has 11 keys at +8 and its count behind them."""
        at,width,*_ = ARMS[tag]
        m = self.memory
        count,edges = (0xe6,0xe8) if width == 20 else (0x36,0x38)
        def walk(node,level):
            n = m.read(node+count,2)
            check(n <= 11,"node overflow")
            for i in range(n+1):
                if level:
                    yield from walk(m.read(node+edges+8*i,8),level-1)
                if i<n:
                    yield m.bytes_at(node+8+width*i,width)
        root,height,size = (m.read(BASE+at+8*i,8) for i in range(3))
        rows = list(walk(root,height)) if root else []
        check(len(rows) == size,"set size")
        return rows

    def vote(self,chain,direct,signer,tag,on,member):
        m = self.memory
        self.tag = tag
        self.payload = struct.pack("<QB",tag,on)+member
        self.width = len(self.payload)
        m.put_bytes(OUT,bytes([0xcd])*112)
        m.put_bytes(ACTION,self.payload.ljust(240,b"\0"))
        m.put_bytes(g.USER,signer)
        args = {g.DI:OUT,g.SI:ACTION,g.DX:BASE} if direct else {
            g.DI:OUT,g.SI:BASE,g.DX:g.USER,x.RCX:ACTION}
        check(self.run(a.APPLY if direct else g.ENTRY,args) == OUT,"result address")
        status = m.read(OUT,2)
        out = [status,int(status == OK and (direct or m.read(OUT+2,1) == 1)),m.read(g.ROUND+24,8)]
        for word in ARMS:
            rows = self.rows(word)
            # The ABI word of an Ipv4Addr is its four octets in order.
            check(rows == sorted(set(rows)),"set order")
            out.extend([len(rows),*(row.hex() for row in rows)])
        return " ".join(map(str,out))


def blocks(trace):
    """(chain, direct, votes). Votes are (signer, choice, on, member)."""
    own = bytes([1])*20
    rng = random.Random(3927)
    pool = {KEYS:[rng.randbytes(20) for _ in range(30)]+[bytes(20),bytes([255])*20],
            IPS:[rng.randbytes(4) for _ in range(30)]+[bytes(4),bytes([255])*4,bytes([127,0,0,1]),
                 bytes([1,0,0,127])]}
    for tag,members in pool.items():
        seq = [(own,tag,1,v) for v in members]*2
        rng.shuffle(seq)
        gone = [(own,tag,0,v) for v in members]*2
        rng.shuffle(gone)
        yield 3,1,seq+gone
    mixed = [(own,tag,on,rng.choice(pool[tag][:12])) for tag in ARMS for on in (0,1) for _ in range(60)]
    rng.shuffle(mixed)
    yield 2,1,mixed
    for chain in (3,2):
        listed,other = trace.members[int(chain!=3)][:2]
        for tag in ARMS:
            v = pool[tag][0]
            # The stake alone, then with one address of the list. Then in the other order.
            yield chain,0,[(own,tag,1,v),(own,tag,1,v),(listed,tag,1,v),(listed,tag,0,v),
                           (other,tag,0,v),(bytes(20),tag,0,v),(own,tag,0,v)]


def cases(trace):
    for index,(chain,direct,votes) in enumerate(blocks(trace)):
        trace.reset(chain)
        trace.memory.put_bytes(g.ROWS+64,bytes([1])*20)
        for i,(signer,tag,on,member) in enumerate(votes):
            line = " ".join(map(str,(int(i==0),chain,direct,signer.hex(),tag,on,member.hex())))
            yield line,trace.vote(chain,direct,signer,tag,on,member),index,i


def raw(img,pc,n):
    at = img.offset(pc)
    return img.blob[at:at+n]


def arms(img):
    """Each arm up to its call or jump, in all three dispatchers."""
    out = []
    for fn,offsets in DISPATCHERS.items():
        lea = next(i for i in ME.disasm(raw(img,fn,0x60),fn) if i.mnemonic == "lea" and "rip" in i.op_str)
        table = lea.address+7+struct.unpack("<i",lea.bytes[3:])[0]
        for word,offset in zip(ARMS,offsets,strict=True):
            start = table+struct.unpack("<i",raw(img,table+4*(word-20),4))[0]
            text, targets, pc = [], [], start
            for _ in range(2):
                for i in ME.disasm(raw(img,pc,96),pc):
                    text.append(f"{i.address:x} {i.mnemonic} {i.op_str}".strip())
                    if i.mnemonic == "je":
                        removal = int(i.op_str,16)
                    if i.mnemonic == "call":
                        targets.append(i.op_str)
                    if i.mnemonic == "jmp":
                        end = int(i.op_str,16)
                        break
                pc = removal
            check(sum(f", {offset:#x}" in t and " add " in t for t in text) == 1,"owner of the set")
            check(sum("cmp byte ptr [r15 + 8], 0" in t for t in text) == 1 and len(targets) == 2,"flag")
            tail = [f"{i.mnemonic} {i.op_str}" for i in ME.disasm(raw(img,end,16),end)][1]
            check(tail.startswith("mov word ptr") and tail.endswith(", 0x1a2"),"status")
            out.append(dict(dispatcher=hex(fn),word=word,start=hex(start),offset=hex(offset),
                            insert=targets[0],remove=targets[1],end=hex(end),code=text))
    return out


def census(img):
    """Functions with one of the four offsets as a displacement or an addend."""
    start,data = img.text_bytes()
    found = {}
    for offset in (0x1098,0x10b0,0x1c08,0x1c20):
        needle = struct.pack("<I",offset)
        at,hits = data.find(needle),set()
        while at >= 0:
            fde = img.fde(start+at)
            if fde and fde[0] <= start+at < fde[1]:
                hits.add(tuple(fde[:2]))
            at = data.find(needle,at+1)
        for lo,hi in sorted(hits):
            for i in ME.disasm(raw(img,lo,hi-lo),lo):
                text = f"{i.mnemonic} {i.op_str}"
                if "rsp" in text or "rbp" in text or "rip" in text:
                    continue
                if f" + {offset:#x}]" in text or i.mnemonic == "add" and text.endswith(f", {offset:#x}"):
                    found.setdefault(hex(lo),[]).append(f"{i.address:x} {text}")
    return found


CONTROLS = [  # byte, old, new
    (0x28cea82+1,0x84,0x85),   # je of Z
    (0x28cebe6+1,0x84,0x85),   # je of aa
    (0x28cea79,0x98,0xb0),     # set of Z
    (0x28cebdd,0xb0,0x98),     # set of aa
    (0x28cebcf+3,9,10),        # octets of aa
]


def controls(img):
    sample = [(1,IPS,1,bytes([1,2,3,4])),(1,IPS,1,bytes([9,2,3,4])),(1,KEYS,1,bytes([7])*20),
              (1,IPS,0,bytes([1,2,3,4])),(1,KEYS,0,bytes([7])*20)]
    def run(patch):
        t = Trace(img,patch)
        t.reset(3)
        try:
            return [t.vote(3,1,bytes([1])*20,*vote[1:]) for vote in sample]
        except Exception as error:  # The two node layouts differ, so a wrong set can also fault.
            return [type(error).__name__]
    clean = run({})
    out = []
    for at,old,new in CONTROLS:
        check(raw(img,at,1) == bytes([old]),f"control {at:#x}")
        changed = run({at:new})
        check(changed != clean,f"insensitive {at:#x}")
        out.append(dict(va=hex(at),old=old,new=new,result=changed))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    img = a.o.elf.load_image(expected=a.TARGET)
    g.HERE, g.OUTDIR = HERE, g.WORK/"disabler"
    g.OUTDIR.mkdir(parents=True,exist_ok=True)
    trace = Trace(img)
    rows = list(cases(trace))
    statuses = dict(Counter(row[1].split()[0] for row in rows))
    streams = g.run_rust(g.build(),rows)
    print(len(rows),"votes, statuses",statuses,"zero differences",flush=True)
    code = arms(img)
    print(len(code),"arms in",len(DISPATCHERS),"dispatchers",flush=True)
    readers = census(img)
    print(len(readers),"functions use an offset")
    record = dict(target=a.TARGET,votes=len(rows),statuses=statuses,streams=streams,arms=code,
                  census=readers,controls=controls(img))
    print(len(record["controls"]),"byte patches each change the result")
    text = json.dumps(record,indent=1, sort_keys=True)+"\n"
    path = HERE/"records.json"
    if args.save:
        path.write_text(text)
    check(path.read_text() == text,"records differ")


if __name__ == "__main__":
    main()

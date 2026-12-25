# SPDX-License-Identifier: MIT
"""Resolve compiled deque operands and trace both restart callers statically."""
import json
import sys
from pathlib import Path
from hashlib import sha256
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_RIP
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "restart-optional-tree"))
from check import image, decode, report, mutate, owners, slot, owner, stack, release, digest

mask = (1<<64)-1
base = 0x100000


def compare(im,h):
    root = Path('research/work-items/RE-001-node115-p06-l1map-readers')
    census = json.loads((root/'census.json').read_text())
    assert census['target_sha256'] == digest
    w, = [v for v in census['windows'] if v['start'] == h]
    assert w['end'] == h+273 and w['offset'] == 3578
    src = (root/'bodies.bin').read_bytes()[3578:3851]
    assert sha256(src).hexdigest() == w['body_sha256'] == 'a2e398764aa5b767677d9d3b3f455980b2fa3409ff8fbe35ff341ba280bc213b'
    tgt = im.body(h,273)
    assert sha256(tgt).hexdigest() == w['target_body_sha256']
    assert w['relocations'] == [dict(offset=k,type=9,addend=-4) for k in (109,267)]
    print(w)
    print("source",src.hex())
    print("target",tgt.hex())
    print("raw differences",[k for k,(x,y) in enumerate(zip(src,tgt)) if x!=y])

    def matches(address, body):
        # Compare separately, without changing the compiler or target bytes.
        start = 0
        for rel in w['relocations']:
            k = rel['offset']
            if src[start:k] != body[start:k] or src[k:k+4] != bytes(4):
                return False
            if int.from_bytes(body[k:k+4],'little',signed=True) != address+rel['addend']-(h+k):
                return False
            start = k+4
        return src[start:] == body[start:]

    assert matches(slot,tgt) and not matches(slot+8,tgt)
    for k in range(len(tgt)):
        buf = bytearray(tgt)
        buf[k] ^= 1
        assert not matches(slot,buf)
    print("resolved 273/273, rejected 273 byte mutations and adjacent slot")


# Extend the restart-ring-order arithmetic walk across an actual direct call.
def trace(a,h,code,row,seen):
    cap,head,length,phase = row
    pc, stop = a+995,a+1264
    r = dict(rbp=owner,rsp=stack,r12=1<<63)
    mem = {owner+0x24a8+8*j:v for j,v in enumerate((cap,base,head,length))}
    mem[slot] = release
    for j in range(cap):
        q = base+40*j+8
        mem[q] = (1<<63,0,1,7,mask)[(j+phase)%5]
        if mem[q] not in (1<<63,0):
            mem[q+8] = 0x400000+256*j
    events = []
    cf = zf = None
    returned = False
    for _ in range(400):
        if pc == stop:
            assert returned and r["rbp"] == owner and r["rsp"] == stack
            return events
        seen.add(pc)
        i = code[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands
        def key(x):
            if x.type == X86_OP_REG:
                name = i.reg_name(x.reg)
                return "r"+name[1:] if name.startswith("e") else name
            m = x.mem
            b = pc if m.base == X86_REG_RIP else r[i.reg_name(m.base)]
            return (b+m.disp+(r[i.reg_name(m.index)]*m.scale if m.index else 0)) & mask

        def read(x):
            if x.type == X86_OP_IMM:
                return x.imm
            k = key(x)
            if isinstance(k, str):
                return r[k]
            if base <= k < base+40*cap and (k-base)%40 == 8:
                events.append(f"v{k}")
            return mem[k]

        if op.startswith("j"):
            if dict(je=zf,jne=not zf,jbe=cf or zf,jmp=True)[op]:
                pc = args[0].imm
            continue
        if op == "push":
            r["rsp"] -= 8
            mem[r["rsp"]] = r.get(key(args[0]),0)
            continue
        if op == "call" and i.address == a+1085:
            assert read(args[0]) == h and r["rdi"] == owner+0x24a8
            r["rsp"] -= 8
            mem[r["rsp"]] = pc
            pc = h
            continue
        if op in ("call","ret"):
            if op == "ret":
                pc = mem[r["rsp"]]
                r["rsp"] += 8
                assert pc == a+1090 and r["r15"] == owner+0x24a8 and r["r12"] == 1<<63
                returned = True
            else:
                assert read(args[0]) == release and r["rdx"] == 0
                events.append(f'r{r["rdi"]},{r["rsi"]}')
            for name in ("rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11"):
                r.pop(name,None)
            cf = zf = None
            continue
        dst = key(args[0])
        if op == "pop":
            v = mem[r["rsp"]]
            r["rsp"] += 8
        elif op in ("mov","movabs"):
            v = read(args[1])
        elif op == "lea":
            v = key(args[1])
        elif op == "xor":
            assert dst == key(args[1])
            v, cf, zf = 0, False, True
        elif op in ("cmova","cmovb"):
            if not (cf if op == "cmovb" else not cf and not zf):
                continue
            v = read(args[1])
        elif op in ("cmp","sub","test"):
            x, y = map(read,args)
            v = x & y if op == "test" else x-y
            cf, zf = v < 0, v == 0
            if op != "sub":
                continue
        elif op == "dec":
            v = read(args[0])-1
            zf = v == 0
        elif op in ("add","shl"):
            x,y = map(read,args)
            v = x+y if op == "add" else x << y
        else:
            raise ValueError(op)
        (r if isinstance(dst,str) else mem)[dst] = v & mask
    raise AssertionError("loop bound")


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError("requires assertions")
    im = image()
    cases = {}
    for line in sys.stdin:
        fields = line.split()
        cases[tuple(map(int,fields[:4]))] = fields[4:]
    assert len(cases) == 1425
    for a,h in zip(owners,(0x24fe430,0x585ed10)):
        code = decode(im,a,h,273)
        compare(im,h)
        seen = {a+809}
        results = sha256()
        for row,expected in cases.items():
            actual = trace(a,h,code,row,seen)
            assert actual == expected, (row,actual,expected)
            results.update(repr((row,actual)).encode())
            if row[:3] == (5,3,5):
                print(row,actual)
        print("matched",len(cases),results.hexdigest())
        report(code,seen,h)
        for addr,i in sorted(code.items()):
            if h <= addr < h+273 and addr not in seen:
                print("unvisited",hex(addr),i.bytes.hex(),i.mnemonic)
                assert i.mnemonic == "nop"
        for p in [a+k for k in (1085,1109,1113,1119)] + [
                h+k for k in (11,106,128,144,154,192,224,237,244,255,265)]:
            alt = mutate(code,p)
            for phase in range(5):
                row = (8,8 if p == h+192 else 5,7,phase)
                try:
                    assert trace(a,h,alt,row,set()) == cases[row]
                except (KeyError,AssertionError):
                    print("rejected",hex(p),row)
                    break
            else:
                raise AssertionError(hex(p))

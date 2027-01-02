"""Resolve direct WireQty caller exception entries in the authenticated ELF."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'i17906-writer-growth'))
if not __debug__:
    raise RuntimeError('assertions required')
from growth import Image,cs,unpack_from
from collections import Counter
from hashlib import sha256
import re,bisect
im=Image('node')
sec=im.elf.get_section_by_name('.text')
b=sec.data()
v=sec['sh_addr']
keys=sorted(im.index)
calls={}
for m in re.finditer(b'[\xe8\xe9]',b[:-4]):
    k=m.start()
    pc=v+k
    if pc+5+unpack_from('<i',b,k+1)[0]==0x41c57f0:
        calls.setdefault(keys[bisect.bisect_right(keys,pc)-1],[]).append(pc)
def uleb(it):
    n=0
    for j in range(5):
        x=next(it)
        n|=(x&127)<<(7*j)
        if x<128:return n
    raise ValueError


def covers(row, pc):
    return row[0] <= pc and pc + 5 <= row[1]


def releases_first(pair, pad):
    from capstone.x86 import X86_REG_RSP
    first, call1, second, source, call2 = pair
    if not (call1.mnemonic == call2.mnemonic == 'call'):
        raise AssertionError()
    if not (source.mnemonic == 'mov' and source.op_str in {
        'rsi, rbx', 'rsi, r15', 'rsi, r13', 'rsi, rbp'}):
        raise AssertionError()
    for op, prefix in zip((first, second, pad[1], pad[4]), (
            'lea rdi, [', 'lea rdi, [', 'mov rsi, qword ptr [', 'mov rdi, qword ptr [')):
        if not ((op.mnemonic + ' ' + op.op_str).startswith(prefix)):
            raise AssertionError()
        mem = op.operands[1].mem
        if not (mem.base == X86_REG_RSP and not mem.index):
            raise AssertionError()
    if not (abs(first.disp - second.disp) >= 24):
        raise AssertionError()
    if not (pad[1].disp == first.disp and pad[4].disp == first.disp + 8):
        raise AssertionError()


counts=Counter()
for a,sites in sorted(calls.items()):
    f=im.index[a]
    h=im.get('.eh_frame',f,21)
    cie=f+4-unpack_from('<i',h,4)[0]
    if not (im.get('.eh_frame',cie,25)[8:19]==bytes.fromhex('017a504c5200017810079b')):
        raise AssertionError()
    if not (im.get('.eh_frame',cie,25)[23:25]==b'\x1b\x1b'):
        raise AssertionError()
    off,n=unpack_from('<iI',h,8)
    if not (f+8+off==a and h[16]==4):
        raise AssertionError()
    body=im.get('.text',a,n)
    code={i.address:i for i in cs.disasm(body,a)}
    if not (sum(i.size for i in code.values())==n):
        raise AssertionError()
    l=f+17+unpack_from('<i',h,17)[0]
    raw=im.get(".gcc_except_table",l,12)
    if not (raw[0]==255 and raw[1] in [255,155]):
        raise AssertionError(raw.hex())
    pos=2
    if raw[1]!=255:
        while raw[pos]>=128:pos+=1
        pos+=1
    if not (raw[pos]==1):
        raise AssertionError(raw.hex())
    it=iter(raw[pos+1:]); length=uleb(it)
    header=raw[:12-it.__length_hint__()]
    data=im.get(".gcc_except_table",l+len(header),length)
    it=iter(data)
    rows=[]
    while it.__length_hint__():
        start,size,pad,act=[uleb(it) for _ in range(4)]
        if not (start+size<=n and (not pad or a+pad in code)):
            raise AssertionError()
        rows.append((a+start,a+start+size,pad,act))
    print(hex(a),hex(f),n,sha256(body).hexdigest(),hex(l),(header+data).hex())
    for j,pc in enumerate(sites):
        i=code[pc]
        if not (i.mnemonic=='call' and i.operands[0].imm==0x41c57f0):
            raise AssertionError()
        row,=[r for r in rows if covers(r,pc)]
        if not (row[3]==0):
            raise AssertionError()
        if row[2]:
            cur=a+row[2]; seq=[]
            for _ in range(12):
                op=code[cur];seq.append(op.mnemonic+" "+op.op_str);cur+=op.size
                if op.mnemonic in ("jmp","call"):break
            if not (op.bytes[:2]==bytes.fromhex("ff15") and cur+op.disp==0x64df4a0):
                raise AssertionError()
            if not (im.rel[cur+op.disp]==(8,0x635de30)):
                raise AssertionError()
            if not (len(seq)==7 and seq[2]=="test rsi, rsi" and seq[3]=="je "+hex(cur) and seq[5]=="xor edx, edx"):
                raise AssertionError()
            pcs=list(code)
            pair=[code[x] for x in pcs[pcs.index(sites[0])-1:pcs.index(pc)+1]]
            start=a+row[2]
            pad=list(cs.disasm(body[start-a:cur-a],start))
            releases_first(pair,pad)
            if not (row[0]==sites[0]+5 and row[1]==pc+5):
                raise AssertionError()
            if not (not covers(row,pc+1) and not covers(row,sites[0])):
                raise AssertionError()
            print("pair",hex(pair[0].address),body[pair[0].address-a:pc+5-a].hex(),pair[0].disp,pair[2].disp)
            print("landing",hex(start),body[start-a:cur-a].hex())
            bad=bytearray(pad[1].bytes)
            bad[pad[1].disp_offset]^=8
            pad[1]=next(cs.disasm(bytes(bad),pad[1].address))
            try:
                releases_first(pair,pad)
            except AssertionError:
                print("rejected capacity displacement",bad.hex())
            else:
                raise ValueError("accepted changed cleanup source")
            print("free",hex(op.address),op.bytes.hex(),hex(cur+op.disp))
            print("pad",hex(a)," | ".join(seq))
        counts[(len(sites),j+1,bool(row[2]))]+=1
        print(hex(pc),i.bytes.hex(),hex(row[0]),hex(row[1]),hex(a+row[2]) if row[2] else '-')
print(len(calls),sum(counts.values()),counts)
if not (counts == {(1,1,False):28, (2,1,False):20, (2,2,True):20}):
    raise AssertionError()

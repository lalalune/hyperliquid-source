import capstone as cs
import sys
from struct import pack

data = open(sys.argv[1], 'rb').read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
body = {i.address:i for i in md.disasm(data[0x446af60:0x446b1fa],0x446bf60)}
assert sum(i.size for i in body.values()) == 666
for a,i in body.items():
    print(hex(a),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
print('capstone',cs.__version__,'constant',data[0x7bd538:0x7bd544].hex())
def immediate(a):
    return body[a].operands[-1].imm
magic, shift, stride = map(immediate,[0x446c0c1,0x446c0d1,0x446c0d5])
assert body[0x446c0f9].mnemonic == 'jne' and immediate(0x446c0f9)==0x446c1dc
assert immediate(0x446c1b5)==0x3cdfaa0
# Recover all initialized bytes from destination displacements and source loads.
stores = {}
for a,i in body.items():
    if not 0x446c120 <= a < 0x446c173:
        continue
    dst,src=i.operands
    assert i.mnemonic=='mov'
    if dst.type==cs.CS_OP_REG:
        m=src.mem
        if i.reg_name(m.base)=='rip':
            p=a+i.size+m.disp
            loaded=data[p:p+src.size]
        else:
            assert i.reg_name(m.base)=='rbp'
            loaded=b'abcdefghijkl'[m.disp:m.disp+src.size]
    else:
        stores[dst.mem.disp]=None if i.reg_name(src.reg)=='r14' else loaded
assert len(stores)==12
bad_stride=bad_tag=bad_stamp=count=0
for line in open(sys.argv[2]):
    fields=line.split()
    key,tag,flags,n,after,tracked,mapped=map(int,fields[:7])
    idx=key-((key*magic)>>(64+shift))*stride
    ok=idx==n
    assert after==n+ok and tracked==flags&1
    update=ok and flags&3==3
    assert mapped==(55 if update and tag==immediate(0x446c17d) else 7 if flags&2 else 0)
    bad_tag+=bool(update and tag>1)
    bad_stride+=(key%9999==n)!=ok
    raw=b''.join(stores[k] or pack('<Q',key^((1<<64)-1)) for k in sorted(stores))
    assert fields[7:]==([raw.hex()] if ok else [])
    bad_stamp+=ok and raw[-12:]!=raw[16:28]
    count+=1
assert count==20002 and min(bad_stride,bad_tag,bad_stamp)>0
print(dict(cases=count,mismatches=0,mod9999=bad_stride,nonzero_tag=bad_tag,third_live_stamp=bad_stamp))

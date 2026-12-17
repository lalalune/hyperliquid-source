import capstone as cs
from pathlib import Path
import sys

data = Path(sys.argv[1]).read_bytes()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("capstone", cs.__version__)
ins = {}
for a,b in [(0x446a6af,0x446a7c6),(0x38b4bf0,0x38b4ca8),
            (0x2c46bb4,0x2c46c45),(0x2c46d22,0x2c46e33),(0x2c46e5e,0x2c46edf),
            (0x38b3f90,0x38b4366),(0x38b43c0,0x38b441f),(0x38b4550,0x38b46fd),(0x3f10940,0x3f109b2),(0x38cca40,0x38ccc1d),(0x446c1ba,0x446c1c7)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        ins[i.address]=i
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    assert i.address+i.size==b

def imm(a):
    op=ins[a].operands[-1]
    assert op.type==cs.CS_OP_IMM
    return op.imm

def slot(a):
    return a+ins[a].size+ins[a].disp

assert imm(0x446a7b7)==0x38b4bf0
perp,clearing=imm(0x38b4c16),imm(0x38b4c29)
assert perp+clearing==imm(0x38b4c34)==imm(0x38b4642)==0x710
assert perp==imm(0x38b4585)==imm(0x38b4630)==1<<imm(0x38b4623)
assert clearing==imm(0x38b459f)==imm(0x38b45e4)==imm(0x38b45f7)
assert ins[0x38b45aa].disp-ins[0x38b4597].disp==0x50
assert ins[0x38b45b6].disp==ins[0x38b4606].disp==ins[0x38b463e].disp==16
assert slot(0x2c46dc7)==0x64e7c38 and slot(0x2c46e1a)==0x64e7c48
assert all(slot(a)==0x64df508 for a in (0x38b4c0f,0x38b457e,0x38b45fc,0x38b4635))
assert [imm(a) for a in (0x38b405f,0x38b4206,0x38b4230)]==[0x447d760,0x446bf60,0x3f10940]
assert imm(0x38b4c5e)==0 and imm(0x2c46c24)==imm(0x38b4568)==1
assert ins[0x38b456b].mnemonic=='jne' and imm(0x38b4570)==0x38b4652
for branch,target in [(0x38b406e,0x38b4112),(0x38b4215,0x38b42c7),
                      (0x2c46dd7,0x2c46e5e),(0x38b45ba,0x38b465e)]:
    assert ins[branch].mnemonic=='jne' and imm(branch)==target
ok=imm(0x38b4656)
assert ok==imm(0x38b42bc)==imm(0x2c46dd2)==imm(0x2c46e28)
check_ok,apply_ok=imm(0x38b4069),imm(0x38b4210)
stale=imm(0x38b465e)

# Trace bits identify the two fallible calls. 20 and 21 are the fixture's
# pre/post clearinghouse values, the last column is the record marker.
def project(existing,pdi,first,second,mutation=0):
    count=1+existing
    unchanged=(0,count,20*existing,0)
    mismatch=not existing and pdi!=count
    if mutation==1 and mismatch:
        return stale,0,*unchanged
    if first!=check_ok:
        return first,1,*unchanged
    if second!=apply_ok and mutation!=2:
        return second,3,*unchanged
    if mismatch and mutation!=3:
        return stale,3,*unchanged
    return ok,3,pdi,count+(not existing),21,1

n=0
changes=[0]*3
with open(sys.argv[2]) as f:
    for existing,pdi in [(False,0),(False,1),(False,2),(False,2**64-1),(True,1)]:
        for tag in range(65536):
            for first,second in [(tag,ok),(ok,tag)]:
                args=existing,pdi,first,second
                expected=project(*args)
                actual=tuple(map(int,next(f).split()))
                assert expected==actual,(args,expected,actual)
                n+=1
                for m in range(3):
                    changes[m]+=project(*args,m+1)!=actual
    assert not f.read()
assert all(changes)
print("matched",n,"early PDI, ignore second rejection, skip PDI deltas",changes)
assert imm(0x3f10952)==0x38cca40 and imm(0x3f1097a)==0x120
assert slot(0x3f1097f)==0x64df508 and slot(0x3f10963)==0x64e6010
assert ins[0x3f10957].disp==ins[0x3f10988].disp==0x10
assert ins[0x38b421b].disp==0x28 and ins[0x38b4220].disp==0x30
assert ins[0x38cca4b].op_str=='r14, rdx' and ins[0x38cca4e].op_str=='r15, rsi'
assert ins[0x38ccbc1].op_str.endswith(', r14') and ins[0x38ccb9d].op_str.endswith(', r15')
assert [ins[a].disp for a in [0x38ccbc1,0x38ccb9d,0x38ccbc8]]==[0x108,0x110,0x118]
assert imm(0x38ccbc8)==0
print("0x120 tail for distinct input 41,42:",42,41,0)

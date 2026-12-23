"""Static #115 diagnostic data flow. Run at repository root without -O."""
import hashlib
import json
import struct
import subprocess
import capstone

elf = "artifacts/node/115/hl-node"
data = open(elf, "rb").read()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, capstone.__version__)
bounds = {0x3689150:0x3689382, 0x44d83f0:0x44d8583, 0x1680c30:0x1680c82,
          0x1687260:0x1687270, 0x46ef6d0:0x46ef70a, 0x46dd810:0x46dd819,
          0x46ef710:0x46f312f, 0x1680bd0:0x1680c04}
seen = set()
with subprocess.Popen(["readelf","-wf",elf], stdout=subprocess.PIPE, text=True) as p:
    for line in p.stdout:
        if " FDE " in line and " pc=" in line:
            start, end = (int(x,16) for x in line.split(" pc=")[1].split()[0].split(".."))
            if start in bounds:
                print(line.strip())
                assert end == bounds[start]
                seen.add(start)
assert seen == bounds.keys() and not p.returncode
slots = {0x648c418,0x648c430,0x648c5f8,0x648c610,0x64df6a0,0x64df770,
         0x64e28a0,0x64df6b8,0x64df6f0}
rel = {}
for line in subprocess.check_output(["readelf","-rW",elf],text=True).splitlines():
    if "R_X86_64_RELATIVE " in line:
        a, _, _, b = line.split()
        if int(a,16) in slots:
            print(line)
            rel[int(a,16)] = int(b,16)
assert rel.keys() == slots
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True
ins = {}
def block(a,b):
    # .text has VA minus file offset 0x1000 in this pinned ELF.
    for i in md.disasm(data[a-4096:b-4096],a):
        print(f"{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())
        ins[i.address] = i
    assert i.address+i.size == b
for a,b in [(0x368916e,0x3689185),(0x3689339,0x3689350),(0x44d8443,0x44d852a),
            (0x46ef710,0x46ef727)]:
    block(a,b)
for a in [0x1680c30,0x1687260,0x46ef6d0,0x46dd810,0x1680bd0]:
    block(a,bounds[a])
def rip(a):
    i = ins[a]
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return i.address+i.size+i.disp
def imm(a):
    return ins[a].operands[-1].imm
assert imm(0x44d8443)==0x3689150 and imm(0x368917f)==0x368933d
tag = imm(0x3689173)
assert tag != imm(0x44d8448) == imm(0x3689339)
assert imm(0x44d8452)==0x44d8486 and imm(0x44d845e)==0x44d8511
assert rel[rip(0x44d8509)] == 0x1680c30 and rip(0x1680c63)==0x1687260
assert rel[rip(0x44d8524)] == 0x1680bd0
vtable = rip(0x44d84f1)
assert rel[vtable+ins[0x1687267].disp]==0x46ef6d0
assert rip(0x46ef6e0)==0x46dd810 and rel[rip(0x46dd813)]==0x46ef710
base = rip(0x46ef717)
entry = base+tag*ins[0x46ef71e].operands[1].mem.scale
def raw(addr,n):
    off = addr-(8192 if addr>=0x63f3c20 else 0)
    value = data[off:off+n]
    print(hex(addr),value.hex(),repr(value))
    return value
raw(vtable,32)
arm = base+int.from_bytes(raw(entry,4),"little",signed=True)
assert arm == 0x46f2e94
block(arm,arm+29)
def location(a):
    slot = rip(a)
    size,line,col = struct.unpack("<QII",raw(slot+8,16))
    return raw(rel[slot],size).decode(),line,col
def literal(a,b):
    return raw(rip(a),imm(b)).decode()
dup = literal(0x44d84ea,0x44d8504),literal(arm+11,arm+18),location(0x44d84f8)
borrow = literal(0x44d8511,0x44d851f),None,location(0x44d8518)
def check(t,x,y):
    assert t == 158
    assert x == ("called `Result::unwrap()` on an `Err` value","Signature tracker value already exists",("l1/src/bridge2.rs",145,95))
    assert y == ("bridge2 withdrawal balance bug",None,("l1/src/bridge2.rs",147,68))
check(tag,dup,borrow)
for args in [(tag^1,dup,borrow),(tag,(dup[0],dup[1][:-1],dup[2]),borrow),
             (tag,dup,(borrow[0],None,dup[2]))]:
    try:
        check(*args)
    except AssertionError:
        continue
    raise AssertionError("corruption accepted")
print(json.dumps(dict(duplicate=dup,borrow=borrow,controls_rejected=3,controls=3)))

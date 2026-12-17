"""Static branch and result-store projection. Only the Rust driver runs."""
from collections import Counter
import hashlib
import itertools
from pathlib import Path
import struct
import subprocess
import sys
import capstone as cs

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", digest, cs.__version__, sys.version)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for start, end in [(0x517b791,0x517b79b),(0x517b882,0x517b887),
                   (0x517b8a1,0x517b8a6),(0x517ba18,0x517ba41),
                   (0x517ba5f,0x517ba64),(0x517bab7,0x517babc),
                   (0x517bae0,0x517bb34),(0x5aed4a0,0x5aed6ca),
                   (0x448882e,0x4488991)]:
    for i in md.disasm(data[start-4096:end-4096],start):
        assert i.address == start
        code[start] = i
        print(hex(start), i.bytes.hex(), i.mnemonic, i.op_str)
        start += i.size
    assert start == end

def op(a, name):
    i = code[a]
    assert i.mnemonic == name
    return i.operands[-1]

def imm(a, name):
    x = op(a,name)
    assert x.type == cs.CS_OP_IMM
    return x.imm

def rip(a, name):
    return a + code[a].size + op(a,name).mem.disp

assert imm(0x517bb28,'call') == 0x5aed4a0
gate = rip(0x5aed59a,'call')
compare = rip(0x5aed5db,'mov')
for line in subprocess.check_output(['readelf','-rW',node],text=True).splitlines():
    f = line.split()
    if f and f[0] in [f'{gate:016x}',f'{compare:016x}']:
        print(line)
        if int(f[0],16) == gate:
            assert f[2] == 'R_X86_64_RELATIVE'
            gate_target = int(f[3],16)
        else:
            compare_name = f[4]
assert gate_target == 0x4488820 and compare_name == 'memcmp@GLIBC_2.2.5'
assert imm(0x5aed619,'mov') == 20
assert imm(0x5aed516,'je') == 0x5aed53a
assert imm(0x5aed644,'je') == imm(0x5aed5bd,'jb') == 0x5aed54f
assert imm(0x5aed65f,'jb') == 0x5aed6bc
assert imm(0x5aed54d,'jno') == 0x5aed559
assert imm(0x5aed5a9,'jne') == 0x5aed673
assert imm(0x448895b,'je') == 0x4488974
assert imm(0x4488963,'jne') == 0x4488978
assert imm(0x5aed67d,'ja') == 0x5aed683
assert imm(0x5aed68e,'jbe') == 0x5aed6c3
sign = imm(0x5aed561,'movabs') % (1<<64)
accepted = imm(0x448882e,'movabs') % (1<<64)
assert sign + imm(0x5aed5a0,'add') == accepted
assert code[0x448897c].operands[0].size == 8

def store(buf, a, value):
    dst = code[a].operands[0]
    start = dst.mem.disp
    buf[start:start+dst.size] = value.to_bytes(dst.size,'little')

def project(case):
    asset, field, lots, flag, halted, mode, default, entry, member, tag, limit = case
    called = False
    slot = bytearray(range(112))
    # OF for the subtraction 0 - field, computed in the 64-bit ring.
    overflow = field & (-field % (1<<64)) & sign
    if not ((lots != 0) | flag):
        status_at = imm(0x5aed4ba,'je')
    elif halted:
        status_at = imm(0x5aed516,'je')
    elif overflow:
        status_at = 0x5aed54f
    else:
        called = True
        value = (default,0,1<<31)[entry]
        reason = accepted
        if value == 0:
            if mode == 0:
                reason += imm(0x4488974,'add')
            elif mode == imm(0x4488960,'cmp') and flag == 0:
                reason += op(0x4488965,'lea').mem.disp
        if reason != sign + imm(0x5aed5a0,'add'):
            status_at = 0x5aed6a2
            external = asset
            if asset > imm(0x5aed676,'cmp'):
                external = imm(0x5aed683,'mov')
                if asset <= imm(0x5aed688,'cmp'):
                    external = asset + imm(0x5aed6c3,'add')
            store(slot,0x5aed6a7,external)
            payload = struct.pack('<Q',reason)+bytes(range(201,225))
            base = op(0x5aed587,'lea').mem.disp
            for load,write in [(0x5aed690,0x5aed69e),(0x5aed695,0x5aed69a)]:
                src = op(load,'movups')
                offset = src.mem.disp-base
                store(slot,write,int.from_bytes(payload[offset:offset+src.size],'little'))
        elif 2+member < limit:
            status_at = imm(0x5aed5bd,'jb')
        elif member:
            status_at = imm(0x5aed644,'je')
        else:
            status_at = imm(0x5aed65f,'jb')
    status = imm(status_at,'mov')
    store(slot,status_at,status)
    local = status == 0x1a2 and tag == 1
    result = b'\x84\0'+bytes([171])*110 if local else slot
    return status, bytes([called,status == 0x1a2 and not local])+slot+result

matrix = ([0,9999,10000,99899998,99899999,99900000,99999999,100000000,(1<<64)-1],
          [sign-1,sign,sign+1],range(2),range(2),range(2),[0,1,2,255],
          range(2),range(3),range(2),range(2),[0,2,3,(1<<64)-1])
inputs, expected = bytearray(), bytearray()
counts = Counter()
for case in itertools.product(*matrix):
    inputs.extend(struct.pack('<QQ8BQ',*case))
    status,response = project(case)
    counts[hex(status)] += 1
    expected.extend(response)
actual = subprocess.check_output([sys.argv[1]],input=inputs)
if actual != expected:
    j = next(i for i,(x,y) in enumerate(zip(actual,expected)) if x!=y)
    print(j, j%226,actual[j],expected[j],struct.unpack_from("<QQ8BQ",inputs,(j//226)*32))
assert actual == expected
print(dict(counts),len(inputs)//32,"cases",len(actual),"matched bytes",hashlib.sha256(actual).hexdigest())
for va in (0x5aed530,0x5aed53a,0x5aed6bc,0x4488974,0x4488965,
           0x5aed676,0x5aed688,0x5aed6c3,0x5aed69a,0x5aed6a7):
    old = code[va]
    raw = bytearray(old.bytes)
    raw[old.imm_offset or old.disp_offset] ^= 1
    code[va], = md.disasm(bytes(raw),va)
    for j,case in enumerate(itertools.product(*matrix)):
        if project(case)[1] != actual[j*226:(j+1)*226]:
            print("detected",hex(va),raw.hex(),"case",j)
            break
    else:
        raise AssertionError(hex(va))
    code[va] = old

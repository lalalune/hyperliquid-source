import hashlib, itertools, struct, subprocess, sys
from pathlib import Path
import capstone as cs
from capstone.x86_const import X86_OP_IMM

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, cs.__version__, sys.version)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
import json
from collections import Counter

for start,end in [(0x517b784,0x517b791),(0x517b8e4,0x517ba93),
                  (0x517bd8f,0x517bd9c),(0x517c005,0x517c012),
                  (0x593d920,0x593da30)]:
    for i in md.disasm(data[start-4096:end-4096],start):
        assert start == i.address
        code[start] = i
        print(hex(start),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
        start += i.size
    assert start == end

def imm(va,op):
    i = code[va]
    assert i.mnemonic == op and i.operands[-1].type == X86_OP_IMM
    return i.operands[-1].imm

base = imm(0x517ba7e,'call')
assert base == 0x593d920
wave = Path('research/work-items/RE-001-node115-first-party-wave7-consolidation')
record, = [r for r in json.loads((wave/'census.json').read_text(encoding="utf-8"))['records']
           if r['start'] == base]
off = record['source_offset']
built = (wave/'bodies.bin').read_bytes()[off:off+272]
target = data[base-4096:base-4096+272]
for blob, key in [(built,'source'),(target,'target')]:
    assert hashlib.sha256(blob).hexdigest() == record[key+'_body_sha256']
mask = {j for r in record['relocations'] for j in range(r['offset'],r['offset']+r['width'])}
diff = [j for j in range(272) if built[j] != target[j]]
assert diff and set(diff) <= mask and len(mask) == 16
print('compiled',record,'raw mismatches',diff,'unmasked matches',272-len(mask))

# Compare independently decoded RIP references on both error edges.
def rip(va):
    i = code[va]
    m = i.operands[-1].mem
    assert i.reg_name(m.base) == 'rip'
    return va+i.size+m.disp

rels = {}
for line in subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],text=True).splitlines():
    fields = line.split()
    if len(fields)==4 and fields[2]=='R_X86_64_RELATIVE':
        rels[int(fields[0],16)] = int(fields[3],16)
for outer,inner in [(0x517bd8f,0x593da16),(0x517c005,0x593da23)]:
    loc, slot = rip(outer),rip(outer+7)
    assert (loc,slot) == (rip(inner),rip(inner+7))
    n,line,col = struct.unpack_from('<QII',data,loc-8192+8)
    path = data[rels[loc]:rels[loc]+n]
    assert path.endswith(b'perp_meta.rs')
    print('shared',hex(loc),path,line,col,hex(slot),hex(rels[slot]))

# The low exponent bit selects 1 or 10 by scaled LEA and INC.
# Remaining bits select IMUL factors. Validate independent lowerings.
def factors(lea, tests, mult):
    m = code[lea].operands[1].mem
    assert code[lea].mnemonic == 'lea' and m.base == m.index and m.scale == 8
    assert code[lea+code[lea].size].mnemonic == 'inc'
    assert [imm(v,'test') for v in tests] == [2,4]
    return [2+m.scale]+[imm(v,'imul') for v in mult]

pf = factors(0x517b934,[0x517b93b,0x517b953],[0x517b945,0x517b968,0x517b977])
sf = factors(0x517b9b9,[0x517b9c0,0x517b9ea],[0x517b9d7,0x517b9f6,0x517ba05])
tf = factors(0x593d97a,[0x593d981,0x593d997],[0x593d986,0x593d9af,0x593d9be])
assert pf == tf == sf
assert code[0x517b92c].operands[1].mem.disp == code[0x593d972].operands[1].mem.disp == 2
assert imm(0x517b923,'cmp') == imm(0x593d969,'cmp') == 7
assert imm(0x517b9ad,'mov') == 8 and code[0x517b9b2].mnemonic == 'sub'
assert imm(0x517ba5a,'cmp') == 2 and imm(0x517ba64,'je') == 0x517babc
for wide,narrow in [(0x517b98f,0x517b99e),(0x517ba1a,0x517ba31),(0x593d9d6,0x593d9e9)]:
    assert all(code[v].mnemonic == 'div' for v in (wide,narrow))
    assert [code[v].operands[0].size for v in (wide,narrow)] == [8,4]
assert imm(0x517b9a3,'ja') == imm(0x517b9a8,'jne') == 0x517b9cd
assert imm(0x517ba23,'je') == 0x517ba3c and imm(0x517ba3a,'jne') == 0x517ba25
assert imm(0x593d9f3,'ja') == imm(0x593d9f8,'jne') == 0x593d9a6
price_error = imm(0x517b9cd,'mov')
size_error = imm(0x517ba25,'mov')
assert price_error == imm(0x593d9d9,'mov') == imm(0x593d9eb,'mov')
ok = imm(0x593d9fe,'mov')
def step(bits,table):
    v = 1
    for k,f in enumerate(table):
        if bits & (1<<k):
            v *= f
    return v

def edges(unit):
    high = (1<<64)-1
    mid = (1<<32)//unit*unit
    return [0,1,unit-1,unit,unit+1,mid,mid+unit,high//unit*unit,high]

cases, expected = bytearray(),bytearray()
counts = Counter()
for d in range(7):
    p,s,t = step(d+2,pf),step(8-d,sf),step(d+2,tf)
    print('decimal',d,p,s,t)
    for kind,x,y,z in itertools.product(range(3),edges(p),edges(s),edges(t)):
        row = bytearray(56)
        row[9] = kind
        struct.pack_into('<Q',row,0,z)
        if kind == 2:
            row[0] %= 4  # keep the selector valid while varying inactive bytes
        struct.pack_into('<QQ',row,16,x,y)
        cases += bytes([d])+row
        a,b = divmod(x,p)
        c,e = divmod(y,s)
        f,g = divmod(z,t)
        if x < p or b:
            stage,status = 'price',price_error
        elif e:
            stage,status = 'size',size_error
        elif kind != 2 and (z < t or g):
            stage,status = 'trigger',price_error
        else:
            stage,status = 'scaled',ok
        counts[stage] += 1
        expected += struct.pack('<5Q',status,a,c,s,0 if kind==2 else f) if status==ok else struct.pack('<Q32x',status)
actual = subprocess.check_output([sys.argv[1]],input=cases)
assert actual == expected
for va in [0x517b945,0x517b9d7,0x593d986]:
    i = code[va]
    raw = bytearray(i.bytes)
    raw[i.imm_offset] ^= 1
    altered = next(md.disasm(bytes(raw),va)).operands[-1].imm
    assert step(2,[10,altered]) != step(2,pf)
    print('rejected multiplier',hex(va),altered)
print(dict(counts),len(actual)//40,hashlib.sha256(actual).hexdigest())
for va in [0x517bd8f,0x517bd96,0x517c005,0x517c00c]:
    orig = code[va]
    raw = bytearray(orig.bytes)
    raw[orig.disp_offset] ^= 1
    code[va] = next(md.disasm(bytes(raw),va))
    peer = {0x517bd8f:0x593da16,0x517bd96:0x593da1d,
            0x517c005:0x593da23,0x517c00c:0x593da2a}[va]
    assert rip(va) != rip(peer)
    code[va] = orig
    print('rejected shifted reference',hex(va))

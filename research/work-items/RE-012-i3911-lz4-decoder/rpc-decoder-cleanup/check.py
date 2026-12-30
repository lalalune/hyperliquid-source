"""Decode the complete decoder call map and walk four cleanup tails statically."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from struct import pack, unpack_from
import json
import runpy
import capstone

root = Path(__file__).resolve().parents[1]
with redirect_stdout(StringIO()) as log:
    g = runpy.run_path(str(root/'rpc-from-binding/check.py'))['g']
node = g['node']
doc = json.loads((root/'records.json').read_text(encoding="utf-8"))
rec, = doc['records']
a = 0x477f8c0
src = (root/'rebuilt.bin').read_bytes()
body = node.body(a)
assert node.sha == doc['target_sha256']
assert len(src) == len(body) == 2658
print('node115',node.sha,'capstone',capstone.__version__)
for side,data in [('source',src),('target',body)]:
    assert g['digest'](data) == rec[side+'_body_sha256']
    print(side,g['digest'](data),data[2607:].hex())
x,y = (bytes.fromhex(rec[k+'_fde']['bytes']) for k in ('source','target'))
f = node.fde[a]
assert len(x) == len(y) == 84 and y == node.read(f,84,'.eh_frame')
assert unpack_from('<I',y)[0] == 80 and y[16] == 4
c = f+4-unpack_from('<I',y,4)[0]
l = f+17+unpack_from('<i',y,17)[0]
assert c == 0x103d604 and l == 0x34e8ac
sf = rec['source_va']-8-unpack_from('<i',x,8)[0]
assert sf+17+unpack_from('<i',x,17)[0] == rec['source_fde']['lsda']['value']
placed = x[:4]+pack('<Ii',f+4-c,a-f-8)+x[12:17]+pack('<i',l-f-17)+x[21:]
assert placed == y
print('FDE',hex(f),hex(c),x.hex(),y.hex(),'raw/placed',sum(i==j for i,j in zip(x,y)),len(y))
sec = node.section('.gcc_except_table')
off = l-sec['sh_addr']
lsda = sec.data()[off:off+68]
assert lsda == bytes.fromhex(rec['source_fde']['sites']['bytes'])
assert lsda[:4] == bytes.fromhex('ffff0140')
pos = 4


def field():
    global pos
    v = lsda[pos]
    pos += 1
    if v < 128:
        return v
    assert lsda[pos] < 128
    pos += 1
    return (v & 127) + 128*lsda[pos-1]


rows = []
while pos < len(lsda):
    start,n,pad,action = [field() for _ in range(4)]
    assert n and not action and start+n <= len(body)
    assert not rows or start >= rows[-1][1]
    rows.append((start,start+n,pad))
print('LSDA',hex(l),lsda.hex(),rows)
assert len(rows) == 11
for raw,expected in [(placed,y),(lsda,bytes.fromhex(rec['source_fde']['sites']['bytes']))]:
    for k in range(len(raw)):
        assert raw[:k]+bytes([raw[k]^1])+raw[k+1:] != expected
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
fields = {v['offset']:v for v in rec['bindings']}
routes = {974:2607,1872:2628,1895:2619,1925:2619,2157:2628,2188:2617,
          2222:2617,2483:2628,2540:2628}


def decode(data,base,side):
    ins = {i.address:i for i in md.disasm(data,0)}
    assert len(ins) == 603 and sum(i.size for i in ins.values()) == len(data)
    calls = {}
    for pc,i in ins.items():
        if i.mnemonic != 'call':
            continue
        end = pc+i.size
        p, = [p for lo,hi,p in rows if lo <= pc and end <= hi]
        assert p == routes.get(pc,0)
        dest = base+end+unpack_from('<i',data,end-4)[0]
        binding = fields[end-4]
        assert dest == binding[side+'_operand']
        print(side,hex(base+pc),i.bytes.hex(),hex(dest),binding['role'],hex(base+p) if p else '-')
        calls[pc] = p
    assert len(calls) == 20 and calls[1803] == 0
    return ins,calls


si,sc = decode(src,rec['source_va'],'source')
ti,tc = decode(body,a,'target')
assert sc == tc and node.dest(a+1804) == 0x4775f10
assert node.dest(a+2646) == node.dest(a+2023) == 0x64df4a0
assert node.dest(a+2654) == 0x63f0a50
assert fields[2646]['role'] == '_rjem_sdallocx' and fields[2654]['role'] == '_Unwind_Resume'


def walk(ins,pc,zero):
    reg = {'rax':'exception','r13':'r13','r15':'r15','qword ptr [rsp]':'stack0',
           'qword ptr [rsp + 0x10]':'stack16'}
    release = []
    path = []
    tested = False
    for _ in range(16):
        i = ins[pc]
        path.append(pc)
        pc += i.size
        op = i.op_str
        if i.mnemonic == 'mov':
            dst,s = op.split(', ')
            reg[dst] = reg[s]
        elif i.mnemonic == 'jmp':
            pc = int(op,0)
        elif i.mnemonic == 'test':
            assert op == 'r13d, r13d'
            tested = True
        elif i.mnemonic == 'je':
            assert tested
            if zero:
                pc = int(op,0)
        elif i.mnemonic == 'xor':
            assert op == 'edx, edx'
            reg['rdx'] = 0
        elif i.mnemonic == 'call' and i.address == 2644:
            release.append((reg['rdi'],reg['rsi'],reg['rdx']))
            reg['rax'] = 'clobbered'
        else:
            assert i.mnemonic == 'call' and i.address == 2653 and reg['rdi'] == 'exception'
            return path,release
    raise AssertionError('no resume')


for pad in sorted(set(routes.values())):
    for zero in (False,True):
        path,release = walk(ti,pad,zero)
        assert (path,release) == walk(si,pad,zero)
        args = ('stack16' if pad == 2607 else 'r15','stack0' if pad == 2619 else 'r13',0)
        assert release == ([] if zero else [args])
        print('pad',hex(a+pad),'zero',zero,path,release)

rpc = 0x5ab57d5
assert node.read(rpc,2) == b'\xff\x15'
slot = node.dest(rpc+2)
assert slot == 0x64e7790 and node.rel[slot][0] == a
print('caller',hex(rpc),node.read(rpc,6).hex(),node.rel[slot][2].hex())
assert set(routes.items()) == {(pc,p) for pc,p in tc.items() if p}
# Redirect the nonzero path around the free, then select the
# wrong saved pointer. Each mutation must change the observed arguments.
for offset,value in [(2634,0xeb),(2614,0x00)]:
    damaged = bytearray(body)
    damaged[offset] = value
    altered = {i.address:i for i in md.disasm(bytes(damaged),0)}
    observed = walk(altered,2607,False)[1]
    assert observed != walk(ti,2607,False)[1]
    print('control',offset,hex(value),observed)

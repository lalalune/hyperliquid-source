"""Static RE-001 #11362 comparison. Run from repository root."""
import importlib.util
import re
import struct
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'amount', Path(__file__).resolve().parents[1] / 'direct-amount/replay.py')
a = importlib.util.module_from_spec(spec)
sys.argv.append(str(Path(__file__).parent))  # ELF reader takes an unused Cargo output path.
spec.loader.exec_module(a)

root = Path('research/work-items')
borrowed, owned = 0x21f6dd0, 0x22521f0
order, other = 0x25ddf30, 0x25ddab0
location = 0x642c1e0
slots = {0x64df480:0x6355830,0x64df4a0:0x635de30,0x64df520:0x1681da0,
         0x64df498:0x141e264,location:0x43ec7e}
dyn = a.elf.get_section_by_name('.rela.dyn')
if not ([(r['r_offset'],r['r_info_type'],r['r_addend']) for r in dyn.iter_relocations()
        if r['r_offset'] in slots] == sorted((k,8,v) for k,v in slots.items())):
    raise AssertionError()
at = location-8192
length,line,col = struct.unpack_from('<QII',a.image,at+8)
path = a.image[slots[location]:slots[location]+length]
if not ((length,line,col) == (61,525,17) and path.endswith(b'/rmp-serde/src/encode.rs')):
    raise AssertionError()
source = Path('src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs').read_bytes().splitlines()
if not (source[line-1][col-1:] == b'buf.elem_count += 1;'):
    raise AssertionError()
print('location',hex(location),a.image[at:at+24].hex(),a.sha(path),line,col)
for slot, va in slots.items():
    print('relative',hex(slot),hex(va))

def load(folder, file, va):
    d = root / folder
    info = a.json.loads((d/file).read_text())
    r, = [r for r in info['records'] if r['start']==va]
    blob = (d/'bodies.bin').read_bytes()
    pos = r['source_offset']
    raw = blob[pos:pos+844]
    if not (a.sha(raw)==r['source_body_sha256'] and r['end']==va+844):
        raise AssertionError()
    print(folder,pos,a.sha(blob),a.sha(raw),raw.hex())
    return r,raw


def compare(va, folder, file, header, item, finish):
    r,raw = load(folder,file,va)
    ins = a.body(va,844)
    a.trace(ins)
    target = a.image[va-4096:va-4096+844]
    if not (a.sha(target)==a.windows[va]['target_body_sha256']):
        raise AssertionError()
    bindings = [header,item,item,finish,0x64df480,item,order,0x64df4a0,location,
                0x64df520,0x64df498,0x64df4a0,0x63f0a50]
    placed = bytearray(raw)
    kinds = [4,4,4,4,9,4,4,9,2,9,9,9,4]
    offsets = [127,196,250,330,378,510,556,713,778,784,802,832,840]
    for rel,dest,off,kind in zip(r['relocations'],bindings,offsets,kinds,strict=True):
        if not (rel == dict(offset=off,width=4,kind=kind,addend=-4)):
            raise AssertionError()
        inst, = [i for i in ins if i.address+i.size == va+off+4]
        if not (inst.mnemonic == ('lea' if kind==2 else 'call')):
            raise AssertionError()
        if not ((inst.imm_offset if kind==4 else inst.disp_offset)==va+off-inst.address):
            raise AssertionError()
        if not (raw[off:off+4] == bytes(4)):
            raise AssertionError()
        print('place',off,kind,hex(dest))
        struct.pack_into('<i',placed,off,dest-va-off-4)
    if not (placed==target):
        raise AssertionError()
    for j in range(844):
        bad = placed.copy()
        bad[j] ^= 1
        if not (bad!=target):
            raise AssertionError()
    uniform = placed.copy()
    struct.pack_into('<i',uniform,556,other-va-560)
    if not (uniform!=target):
        raise AssertionError()
    print('raw',sum(x==y for x,y in zip(raw,target)),'placed',len(placed),'flips rejected',844)
    print('borrowed buffered element rejected',uniform[556:560].hex(),target[556:560].hex())
    return raw,ins


left,x = compare(borrowed,'RE-005-node115-wave20-rmp-serde-a-census','windows.json',
                 0x25e7940,other,0x227e2e0)
right,y = compare(owned,'RE-002-i3929-rmp-owned-writer','records.json',
                  0x25e7c10,order,0x227e1b0)
changes = [i for i,(u,v) in enumerate(zip(left,right,strict=True)) if u!=v]
if not (changes == [52,405,410,420]):
    raise AssertionError()
for off in changes:
    if not (right[off]-left[off]==16):
        raise AssertionError()
    print('config',off,left[off],right[off])
for s,ins in [(borrowed,x),(owned,y)]:
    ix = {i.address-s:i for i in ins}
    for off,operand in [(0x21,'rbp, rdx, 0xa8'),(0x2b,'rax, 0x20'),
                        (0x1e6,'r13, [rsp + 0x10]'),(0x228,'rdx, r13'),
                        (0x23b,'eax, -1'),(0x253,'r14, 0xa8')]:
        if not (ix[off].op_str==operand):
            raise AssertionError((hex(off),ix[off].op_str))
    for off,dest in [(0x66,0x16d),(0x1ee,0x220),(0x23e,0x307),(0x269,0x220)]:
        if not (ix[off].operands[0].imm==s+dest):
            raise AssertionError()
    if not (ix[0x2b].mnemonic=='shr' and ix[0x66].mnemonic=='jne'):
        raise AssertionError()
    if not (ix[0x23e].mnemonic=='je' and ix[0x244].mnemonic=='inc'):
        raise AssertionError()
    if not (ix[0x1b2].op_str=='qword ptr [rsp + 0x10], 0x80'):
        raise AssertionError()
    if not (ix[0x1ce].op_str=='dword ptr [rsp + 0x30], 0'):
        raise AssertionError()
    print('length split',hex(s),[(n,n>>32==0) for n in [0,1,2**32-1,2**32]])

for va in [order,other,0x25e7940,0x25e7c10,0x227e2e0,0x227e1b0]:
    a.body(va)
row, element, priority = 0x22b8c90,0x22959b0,0x23f7170
sites = {borrowed:[0x21f6ffb],owned:[0x22522b3,0x22522e9,0x22523ed,0x225241b],
         row:[0x22b8caa],element:[0x2295a76],priority:[0x23f7208]}
hits = [m.start()+4096 for m in re.compile(b'[\xe8\xe9]').finditer(a.image,0x1418300,0x63efa00)
        if m.start()+4101+struct.unpack_from('<i',a.image,m.start()+1)[0]==order]
if not (hits == sorted(sum(sites.values(),[]))):
    raise AssertionError()
print('direct sites',list(map(hex,hits)))
index = {}
for va, refs in sites.items():
    code = a.body(va)
    if va in (row,element,priority):
        a.trace(code)
    for site in refs:
        a.call(code,site,order)
    if va==row:
        a.call(code,0x22b8d3d,element)
    index.update({i.address:i for i in code})
for site,op in [(0x22b8c9e,'dword ptr [rsi], 1'),(0x22b8ca3,'rsi, 8'),
                (0x22b8d2c,'rdx, r14'),(0x22b8d2f,'rdx, 0x20'),
                (0x22959cf,'r15, qword ptr [r14 + 0x18]'),(0x2295a70,'rsi, rdx'),
                (0x23f717f,'r15, rsi'),(0x23f7202,'rsi, r15'),
                (0x23f7269,'dword ptr [r15 + 0xa8], 1'),(0x23f7273,'edx, dword ptr [r15 + 0xac]')]:
    if not (index[site].op_str==op):
        raise AssertionError()
def imm(site):
    i = index[site]
    return i.bytes[i.imm_offset:]
if not (imm(0x23f71e4)[:3]+imm(0x23f71dc)==b'dbOrder'):
    raise AssertionError()
if not (imm(0x23f724b)+imm(0x23f7259)==b'priorityRate'):
    raise AssertionError()
print('8 calls, 5 enclosing FDEs, 2 rebuilt collector bodies, 26 placements')

# Cross-check both record bodies independently of the stride and callers.
def projection(va):
    ins = a.body(va)
    offsets = [i.disp if '[r14 +' in i.op_str else i.operands[1].imm for i in ins
               if '[r14 +' in i.op_str or (i.mnemonic=='add' and i.op_str.startswith('r14,'))]
    labels = []
    for n,i in enumerate(ins):
        if i.mnemonic!='lea' or 'rip' not in i.op_str or i.op_str.split(',')[0] not in ('rsi','rdx'):
            continue
        addr = a.ref(i)
        size = next((j.operands[1].imm for j in ins[n+1:n+5]
                     if j.mnemonic=='mov' and j.op_str.startswith(('edx, ','ecx, '))
                     and j.operands[1].type==a.cs.x86.X86_OP_IMM),0)
        if size > 1:
            labels.append(a.image[addr:addr+size].decode())
            print(hex(i.address),i.bytes.hex(),hex(addr),size,labels[-1])
    print('projection',hex(va),offsets,labels)
    return offsets,labels


first,keys = projection(other)
second,shared = projection(order)
if not (first == second == [8,16,144,96,104,112,120,32,40,145,128,48,146,147,80,88,136,165,148]):
    raise AssertionError()
if not (keys == ['coin','side','limitPx','sz']+shared):
    raise AssertionError()
if not (shared == 'oid triggerCondition isTrigger triggerPx isPositionTpsl reduceOnly orderType origSz tif cloid'.split()):
    raise AssertionError()

plt = next(a.md.disasm(a.image[0x63efa50:0x63efa60],0x63f0a50))
if not (plt.mnemonic=='jmp' and plt.address+plt.size+plt.disp==0x64ee178):
    raise AssertionError()
rel = a.elf.get_section_by_name('.rela.plt')
r, = [r for r in rel.iter_relocations() if r['r_offset']==0x64ee178]
if not (r['r_info_type']==7):
    raise AssertionError()
if not (a.elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name=='_Unwind_Resume'):
    raise AssertionError()
a.trace([plt])
print('JUMP_SLOT 0x64ee178 _Unwind_Resume')

# Check both ways past the length test and the initial buffer discriminator.
for s, code, config in [(borrowed,x,12),(owned,y,28)]:
    ix = {i.address-s:i for i in code}
    for off, mnemonic, arg in [
        (0x1d,'mov','rdx, qword ptr [rdx + 0x10]'),
        (0x28,'mov','rax, rdx'),(0x2f,'sete','cl'),
        (0x32,'cmp',f'byte ptr [rsi + {config:#x}], 0'),
        (0x36,'setne','r13b'),(0x3a,'and','r13b, cl'),
        (0x3d,'je',hex(s+0x60)),(0x5e,'jmp',hex(s+0x6c)),
        (0x63,'test','rax, rax'),(0x16d,'mov','r12d, 0x80'),
        (0x187,'movabs','rbx, 0x8000000000000000'),
        (0x1eb,'cmp','r12, rbx'),(0x266,'cmp','r12, rbx'),
        (0x307,'lea','rdi, [rip + '+hex(location-(s+0x30e))+']')]:
        if not ((ix[off].mnemonic,ix[off].op_str)==(mnemonic,arg)):
            raise AssertionError((off,ix[off].op_str))
    print('verified split and initial capacity',hex(s),config)

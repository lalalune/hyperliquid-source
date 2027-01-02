from hashlib import sha256
from pathlib import Path
from subprocess import check_output as run
import sys
import capstone as cs

node = Path('artifacts/node/115/hl-node')
elf = node.read_bytes()
digest = sha256(elf).hexdigest()
if not (__debug__ and digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-012 #3921 Linux x86-64 #115', digest, sys.version.split()[0], cs.__version__)
print(run(['rustc','+1.95.0','-Vv'],text=True))
print(run(['readelf','--version'],text=True).splitlines()[0])
frames = run(['readelf','-wf',node],text=True).splitlines()
base,end = 0x5a8bec0,0x5a8c0e8
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
code = {}
for a,b in [(base,end),(0x5a5b1e0,0x5a5b241),(0x4ef9360,0x4ef93fc),(0x4ecece0,0x4ecee4a)]:
    row, = [l for l in frames if f'pc={a:016x}..{b:016x}' in l]
    print(row)
    if a==base:
        fde=0xca6ed8+int(row.split()[0],16)
    raw=elf[a-4096:b-4096]
    print(hex(a),len(raw),sha256(raw).hexdigest())
    for i in md.disasm(raw,a):
        code[i.address]=i
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
    if not (i.address+i.size==b):
        raise AssertionError()

def pointer(a):
    return a+int.from_bytes(elf[a:a+4],'little',signed=True)

if not (pointer(fde+8)==base and elf[fde+16]==4):
    raise AssertionError()
lsda=pointer(fde+17)
print('FDE',hex(fde),elf[fde:fde+64].hex(),'LSDA',hex(lsda),elf[lsda:lsda+80].hex())
if not (elf[lsda:lsda+5]==bytes.fromhex('ff9b4d0146')):
    raise AssertionError()
data=iter(elf[lsda+5:lsda+75])
def leb():
    x=next(data)
    return x if x<128 else (x&127)+(leb()<<7)

rows=[]
for _ in range(12):
    start,n,pad,action=leb(),leb(),leb(),leb()
    row=(base+start,base+start+n,base+pad if pad else 0,action)
    print('region',*(hex(x) for x in row))
    rows.append(row)
    if not (row[0] in code and row[1] in [end,*code] and (not pad or row[2] in code)):
        raise AssertionError()
if not (not list(data)):
    raise AssertionError()
rels=run(['readelf','-rW',node],text=True).splitlines()
slots={}
for address,value in [(0x64e7130,base),(0x64df4a0,0x635de30),(0x64e1088,0x15516f0),
                      (0x64df520,0x1681da0),(0x64df4c0,0x1680cab)]:
    row,=[s for s in rels if s.startswith(f'{address:016x} ') and s.endswith(f' {value:x}')]
    print(row)
    slots[address]=value

def target(i):
    op=i.operands[0]
    if op.type==2:
        return op.imm
    if not (i.reg_name(op.mem.base)=='rip'):
        raise AssertionError()
    return slots[i.address+i.size+op.mem.disp]

empty=elf[0x649d610-0x2000:0x649d630-0x2000]
print("empty table",empty.hex())
if not (empty==bytes(32)):
    raise AssertionError()
empty_rels=[s for s in rels if s.startswith(('000000000649d61','000000000649d62'))]
print(*empty_rels)
if not (len(empty_rels)==1 and empty_rels[0].endswith(' 450150')):
    raise AssertionError()
if not (target(code[0x4ecee37])==target(code[0x4ecee44])==0x1681da0):
    raise AssertionError()
for va,lo,hi in [(0x2aef329,0x2aeaef0,0x2af0654),(0x2cba2b7,0x2cb6500,0x2cbbbdf)]:
    row, = [l for l in frames if f'pc={lo:016x}..{hi:016x}' in l]
    print(row)
    seq=list(md.disasm(elf[va-4096:va-4096+24],va))
    if not ([i.mnemonic for i in seq]==['lock dec','jne','lea','call']):
        raise AssertionError()
    if not (seq[2].op_str=='rdi, [rsp + 0x2f30]' and target(seq[3])==base):
        raise AssertionError()
    for i in seq:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
for lo,hi,pad,action in rows:
    if action:
        if not (action==1 and target(code[pad])==0x1680cab):
            raise AssertionError()
    elif pad:
        calls=[i for a,i in code.items() if lo<=a<hi and i.mnemonic=='call']
        if not (len(calls)==1):
            raise AssertionError()
        print('cleanup edge',hex(calls[0].address),hex(target(calls[0])),hex(pad))

# Branch conditions for synthetic owners with optional mask 3 and label length 28.
# Each taken edge and call destination comes from the decoded instruction.
MAX=(1<<64)-1
def project(mask,mode,fault):
    active=mode&2
    label=mode&1
    weak=1+(mode>>2)
    span=((mask<<4)+31)&(MAX-15)
    size=(span+mask+17)&MAX
    edges={0x5a8bee1:mask==0,0x5a8bee7:mask==MAX,0x5a8bef1:mask>MAX-17,
           0x5a8bf0d:size==0,0x5a8bf2e:not label,0x5a8bf6b:not active,
           0x5a8bf77:False,0x5a8bf8b:False,0x5a8bfd2:False,
           0x5a8bfd9:weak!=1,0x5a8c063:not label,0x5a8c0bb:False,
           0x5a8c0c2:weak!=1}
    offsets={0x4ecece0:0x6c0,0x15516f0:0x140,0x5a4d200:0x40,
             0x5a41320:0x708,0x5a416b0:0xdd8}
    events=[]
    pc=base
    failed=False
    arg=None
    for _ in range(180):
        i=code[pc]
        a=pc
        pc+=i.size
        op=i.mnemonic
        if op=='lea' and i.op_str.startswith(('rdi,','r15,')):
            arg=i.operands[1].mem.disp
        if op=='lock dec':
            if not (i.op_str=='qword ptr [rbx + 8]'):
                raise AssertionError()
            events.append(f'weak{weak-1}')
        if op in ('je','jne','ja'):
            if edges[a]:
                pc=target(i)
        elif op=='ret':
            if not (not failed):
                raise AssertionError()
            break
        elif op in ('call','jmp'):
            dest=target(i)
            if base<=dest<end:
                pc=dest
                continue
            if dest==0x63f0a50:
                if not (failed):
                    raise AssertionError()
                break
            if dest==0x635de30:
                if a==0x5a8bf21:
                    events.append(f'table{size:x}')
                elif a in (0x5a8bf36,0x5a8c06b):
                    events.append('label')
                elif a==0x5a8bfa7:
                    events.append('aux')
                else:
                    if not (a in (0x5a8bfea,0x5a8c0ce)):
                        raise AssertionError()
                    events.append('free')
                    if op=='jmp':
                        break
                continue
            if dest==0x4ef9360:
                if not (failed and arg==0x6c0):
                    raise AssertionError()
                if mask>MAX-17:
                    if not (mask!=MAX and target(code[0x4ecedac])==0x4ecee3d):
                        raise AssertionError()
                    events.append('recover')
                    continue
                if not (target(code[0x4ef93c0])==0x635de30):
                    raise AssertionError()
                if not (target(code[0x4ef93cf])==target(code[0x4ef93e9])==0x1681da0):
                    raise AssertionError()
                stride=code[0x5a8c03f].operands[1].imm
                align=code[0x5a8c044].operands[1].imm
                if not (stride==align==16):
                    raise AssertionError()
                rounded=(((mask+1)*stride + align-1) & -align) & MAX
                recovered=(mask+rounded+17)&MAX
                if not (rounded==span and recovered==size):
                    raise AssertionError()
                events.append('recover')
                if mask and recovered:
                    events.append(f'table{recovered:x}')
                continue
            if dest==0x5a5b1e0:
                if not (arg==0x38 and failed and target(code[0x5a5b23c])==0x5a4d200):
                    raise AssertionError()
                if active:
                    events.extend(['aux','call40'])
                continue
            if dest==0x1681da0:
                events.append('count' if mask==MAX else 'size')
            else:
                if dest==0x5a39fb0:
                    if not (arg in (0x168,0x410)):
                        raise AssertionError()
                else:
                    if not (offsets[dest]==arg):
                        raise AssertionError()
                events.append(f'call{arg:x}')
                if arg==0x6c0 and mask>MAX-17:
                    events.append('row-size')
                elif fault!=arg:
                    continue
            if not (not failed):
                raise AssertionError()
            failed=True
            (pc,action),=[(p,t) for l,h,p,t in rows if l<=a<h]
            if not (pc and not action):
                raise AssertionError()
        else:
            if not (op!='ud2'):
                raise AssertionError()
    else:
        raise AssertionError('no exit')
    return f'{mask:x} {mode} {fault:x} '+','.join(events)+(' resume' if failed else ' return')

expected=[]
for m in [0,3,63,MAX-17,MAX-16]:
    for mode in range(8):
        for f in [0,0x6c0,0x140,0x168,0x410,0x40,0x708,0xdd8]:
            if (m>MAX-17 and f != 0) or (f==0x40 and not mode&2):
                continue
            expected.append(project(m,mode,f))
print('expected',len(expected),'resume',sum(x.endswith('resume') for x in expected))
for name in ['debug','release','reverse','weak','recovery']:
    output=run(['work/mi-shared-drop/'+name])
    actual=output.decode().splitlines()
    if not (len(actual)==len(expected)):
        raise AssertionError()
    diff=[(x,y) for x,y in zip(expected,actual) if x!=y]
    print(name,len(actual),sha256(output).hexdigest(),'differences',len(diff),diff[:1])
    if name=='debug':
        print(*actual,sep='\n')
    if not (len(diff)==dict(debug=0,release=0,reverse=248,weak=248,recovery=40)[name]):
        raise AssertionError()

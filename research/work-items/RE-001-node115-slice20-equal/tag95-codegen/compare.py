"""ELF object comparison at the caller VA. Only resolve the two ELF fields."""
from pathlib import Path
import sys,struct,hashlib,subprocess as sp,json
import capstone as cs

here=Path(__file__).resolve().parent
tmp=Path(sys.argv[1])
sha=lambda b:hashlib.sha256(b).hexdigest()
node='artifacts/node/115/hl-node'
data=Path(node).read_bytes()
if not (sha(data)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
base,end=0x53dc0b0,0x53dc16b
target=data[base-4096:end-4096]
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
print(sys.version,cs.__version__)
def lines(*args):
    return sp.check_output(args,text=True).splitlines()
frames=lines("readelf","-wf",node)
for va,stop in [(base,end),(0x51dcbd0,0x51dcf7a),(0x635de30,0x635ded5)]:
    row,=[s for s in frames if f'pc={va:016x}..{stop:016x}' in s]
    print(row)
slot,=[s for s in lines('readelf','-Wr',node) if s.startswith('00000000064df4a0 ')]
if not ('R_X86_64_RELATIVE' in slot and int(slot.split()[-1],16)==0x635de30):
    raise AssertionError()
print(slot)
def decode(blob):
    code={i.address-base:i for i in md.disasm(blob,base)}
    if not (sum(i.size for i in code.values())==187):
        raise AssertionError()
    for off,i in code.items():
        print(f'{off:02x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    return code
def dest(i):
    return i.address+i.size+i.disp if i.operands[0].type==3 else i.operands[0].imm
t=decode(target)
if not (dest(t[0x73])==0x64df4a0 and dest(t[0xa6])==0x51dcbd0):
    raise AssertionError()

def path(code,w,root):
    # Both entry sequences partition the first word only at 0, HIGH and HIGH+1.
    # Track flags and branch PCs. Compare literal operands after classification.
    r={'rsi':w,'rcx':root}
    pc=0
    trace=[]
    for _ in range(80):
        i=code[pc]
        pc+=i.size
        op=i.mnemonic
        if op=='nop':
            continue
        if op=='ret':
            return trace+['return']
        if op=='movabs':
            r['rax']=i.operands[1].imm%(1<<64)
        elif i.op_str=='rcx, [rax + 1]':
            r['rcx']=(r['rax']+1)%(1<<64)
        elif i.op_str=='rsi, qword ptr [rdi]':
            if not (op=='mov'):
                raise AssertionError()
        elif op=='cmp' and i.op_str.startswith('rsi, '):
            v=r[i.op_str.split(', ')[1]]
            z,c=w==v,w<v
        elif op=='test':
            if not (i.op_str in ('rsi, rsi','rcx, rcx')):
                raise AssertionError()
            z=r[i.op_str[:3]]==0
            if i.op_str=='rcx, rcx':
                trace.append('test root')
        elif op=='mov' and i.op_str in ('rax, rsi','rcx, rsi'):
            r[i.op_str[:3]]=w
        elif op=='neg':
            v=r[i.op_str]
            overflow,c=v==1<<63,v!=0
            r[i.op_str]=(-v)%(1<<64)
        elif op=='jmp' and i.operands[0].type==3:
            return trace+[('release',dest(i))]
        elif op.startswith('j'):
            if {'jae':lambda:not c,'jne':lambda:not z,'je':lambda:z,
                'jo':lambda:overflow,'jno':lambda:not overflow,'jmp':lambda:True}[op]():
                pc=dest(i)-base
        elif op=='call':
            if not (i.address-base==0xa6):
                raise AssertionError()
            return trace+[('call',dest(i))]
        else:
            if i.op_str=='rcx, qword ptr [rdi + 8]':
                r['rcx']=root
            trace.append((op,i.op_str))
    raise AssertionError('unexpected loop')

high=1<<63
cases=[(w,b) for w in (0,1,2,1<<59,high-1,high,high+1,high+3,2*high-1) for b in (0,512)]
def differences(x):
    return [j for j,(a,b) in enumerate(zip(target,x,strict=True)) if a!=b]

for variant in ['queue','tree']:
    obj=tmp/(variant+'1.o')
    entry,=[s for s in lines('objdump','-t',obj) if ' F ' in s and 'Payload' in s]
    print(entry)
    start,_,_,section,size,sym=entry.split()
    if not (int(start,16)==0 and int(size,16)==187):
        raise AssertionError()
    out=tmp/(variant+'.raw')
    sp.check_call(['objcopy','-O','binary','-j',section,obj,out])
    raw=out.read_bytes()
    if not (len(raw)==187):
        raise AssertionError()
    print('compiler hex',raw.hex())
    linked=bytearray(raw)
    fields=[]
    for line in lines('objdump','-r','-j',section,obj):
        if 'R_X86' not in line:
            continue
        print(line)
        pos,kind,name=line.split()
        off=int(pos,16)
        if not (name.endswith('-0x0000000000000004') and raw[off:off+4]==bytes(4)):
            raise AssertionError()
        if kind=='R_X86_64_GOTPCREL':
            if not (name.startswith('_rjem_sdallocx-')):
                raise AssertionError()
            address=0x64df4a0
        else:
            if not (kind=='R_X86_64_PLT32' and 'dying_next' in name):
                raise AssertionError()
            address=0x51dcbd0
        struct.pack_into('<i',linked,off,address-(base+off+4))
        fields.append((off,hex(address)))
    if not (len(fields)==2):
        raise AssertionError()
    code=decode(linked)
    for pair in cases:
        if not (path(code,*pair)==path(t,*pair)):
            raise AssertionError((pair,path(code,*pair),path(t,*pair)))
    if not (linked[0xa0:]==target[0xa0:]):
        raise AssertionError()
    for off in [fields[0][0],0xa7,code[3].address-base+2,0xb2]:
        bad=linked.copy()
        bad[off]^=1
        alt={i.address-base:i for i in md.disasm(bad,base)}
        if not (bad[0xa0:]!=target[0xa0:] or any(path(alt,*x)!=path(t,*x) for x in cases)):
            raise AssertionError()
        print('detected',hex(off))
    print(json.dumps(dict(label=sym,variant=variant,component='l1-shared',va=hex(base),file_offset=hex(base-4096),
        source_sha256=sha((here/'src/lib.rs').read_bytes()),target_sha256=sha(data),target_body_sha256=sha(target),
        compiler_sha256=sha(raw),placed_sha256=sha(linked),size=len(raw),target_size=len(target),section_offset=0,
        fields=fields,raw_equal_bytes=187-len(differences(raw)),raw_difference_offsets=differences(raw),
        placed_equal_bytes=187-len(differences(linked)),placed_difference_offsets=differences(linked),
        raw_equal=raw==target,placed_equal=linked==target,masks=[],handoff_traces=len(cases))))

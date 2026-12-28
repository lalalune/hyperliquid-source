#!/usr/bin/env python3
"""Static target comparisons and native tests of authored Rust only. MIT."""
import hashlib, io, json, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone, elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from x86_115 import Image
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x5c45ca0,0x5c45d1b
sha=lambda x:hashlib.sha256(x).hexdigest()
cs=Cs(CS_ARCH_X86,CS_MODE_64)
def need(ok,msg):
    if not ok: raise AssertionError(msg)
def rejected(fn):
    try:fn()
    except AssertionError:return
    raise AssertionError('mutation accepted')
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
need(sha(blob)==SHA,'target digest')
im=Image(blob)
need(im.exact_fde(START)==(START,END),'complete FDE')
def body(a,b):return blob[im.offset(a):im.offset(a)+b-a]
target=body(START,END)
ins=list(cs.disasm(target,START))
need(sum(i.size for i in ins)==len(target),'complete decode')
bounds={i.address for i in ins}
for i in ins:
    if i.mnemonic.startswith('j'):need(int(i.op_str,16) in bounds,'CFG boundary')
# Instruction-level witnesses of every control-flow and ownership operation.
contracts={
0x7:('add','rsi, rdx'),0xa:('jb','0x5c45d03'),
0xf:('mov','rax, qword ptr [rdi]'),0x12:('lea','rcx, [rax + rax]'),
0x16:('cmp','rsi, rcx'),0x19:('cmova','rcx, rsi'),
0x1d:('cmp','rcx, 9'),0x21:('mov','r14d, 8'),0x27:('cmovae','r14, rcx'),
0x2b:('mov','rdx, qword ptr [rdi + 8]'),0x32:('mov','r8d, 1'),0x38:('mov','r9d, 1'),
0x3e:('mov','rsi, rax'),0x41:('mov','rcx, r14'),0x44:('call','0x5c45bd0'),
0x49:('cmp','dword ptr [rsp], 1'),0x4d:('je','0x5c45d0b'),
0x4f:('mov','rax, qword ptr [rsp + 8]'),0x54:('mov','qword ptr [rbx + 8], rax'),
0x58:('mov','qword ptr [rbx], r14'),0x63:('xor','edi, edi'),
0x6b:('mov','rdi, qword ptr [rsp + 8]'),0x70:('mov','rsi, qword ptr [rsp + 0x10]')}
def check_contract(data):
    d={i.address-START:(i.mnemonic,i.op_str) for i in cs.disasm(data,START)}
    for offset,op in contracts.items():need(d.get(offset)==op,f'contract {offset:x}')
check_contract(target)
controls=0
for offset in contracts:
    damaged=bytearray(target);damaged[offset]^=1
    rejected(lambda:check_contract(damaged));controls+=1
# Both error paths use the same relocated failure slot. It is not called here.
rel=im.relative();error_sites=[]
for offset in [0x65,0x75]:
    i=next(i for i in ins if i.address==START+offset)
    slot=i.address+i.size+struct.unpack('<i',i.bytes[-4:])[0]
    need(slot==0x64df498,'error slot')
    error_sites.append({'site':hex(i.address),'slot':hex(slot),'addend':hex(rel[slot])})
# Confirm the owning decimal join's reserve argument setup and direct edge.
join=body(0x5c4612b,0x5c46144)
join_ops=[(i.mnemonic,i.op_str) for i in cs.disasm(join,0x5c4612b)]
need(join_ops[:4]==[('lea','rdi, [rsp + 0x20]'),('xor','esi, esi'),('mov','rdx, rbx'),('call',hex(START))],'join reserve handoff')
helper_end=im.exact_fde(0x5c45bd0)[1]
need(helper_end==0x5c45c9e,'grow helper FDE')
# Native target remains data. Build only independently authored Rust; no Cargo/network.
version=subprocess.check_output(['rustc','--version'],text=True).strip()
need(version.startswith('rustc 1.95.0 '),'pinned rustc')
(ROOT/'work').mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='reserve25-',dir=ROOT/'work') as td:
    td=Path(td);objects=[]
    for n in range(2):
        out=td/f'r{n}.o'
        subprocess.run(['rustc','--edition=2021','--crate-type=lib','-C','opt-level=3','--emit=obj',str(HERE/'reserve.rs'),'-o',str(out)],check=True)
        objects.append(out.read_bytes())
    need(objects[0]==objects[1],'two builds')
    elf=ELFFile(io.BytesIO(objects[0]));source=elf.get_section_by_name('.text.reserve_bytes').data()
    rs=elf.get_section_by_name('.rela.text.reserve_bytes');syms=elf.get_section(rs['sh_link'])
    relocations=[{'offset':r['r_offset'],'type':r['r_info_type'],'symbol':syms.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']} for r in rs.iter_relocations()]
    # Deliberately retain the complete unequal-extent comparison, without padding,
    # address transplantation, truncation or declaring normalized identity.
    source_ops=[f'{i.address:04x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in cs.disasm(source,0)]
    maximum=(1<<64)-1
    cases=[]
    for cap in [0,1,3,4,7,8,9,16,(1<<62),(1<<63)-1]:
        for length,add in [(0,0),(0,1),(0,7),(0,8),(0,9),(8,1),(9,9),(maximum,0),(maximum,1),(maximum-1,1),(maximum-1,2)]:
            total=length+add
            cases.append((cap,length,add,max((cap*2)&maximum,total&maximum,8),int(total>maximum)))
    fixtures=''.join(','.join(map(str,r))+'\n' for r in cases)
    (td/'fixtures.csv').write_text(fixtures, encoding="utf-8")
    exe=td/'check'
    subprocess.run(['rustc','--edition=2021','-C','opt-level=3',str(HERE/'check.rs'),'-o',str(exe)],check=True)
    tested=subprocess.check_output([str(exe),str(td/'fixtures.csv')],text=True).strip()
    # Wrong minimum and removal of checked addition must fail the same boundaries.
    original=(HERE/'reserve.rs').read_text(encoding="utf-8")
    mutant_results=[]
    for name,old,new in [('minimum','max(8)','max(7)'),('overflow','len.checked_add(additional)','Some(len.wrapping_add(additional))'),('store','buffer.capacity = capacity','buffer.capacity = required')]:
        (td/'reserve.rs').write_text(original.replace(old,new), encoding="utf-8")
        (td/'check.rs').write_text((HERE/'check.rs').read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(['rustc','--edition=2021','-C','opt-level=3',str(td/'check.rs'),'-o',str(exe)],check=True)
        result=subprocess.run([str(exe),str(td/'fixtures.csv')],capture_output=True)
        need(result.returncode!=0,'Rust mutant survived '+name);mutant_results.append(name)
report={'target_sha256':SHA,'range':[hex(START),hex(END)],'target_body_sha256':sha(target),
'helper_range':['0x5c45bd0',hex(helper_end)],'helper_sha256':sha(body(0x5c45bd0,helper_end)),
'compiler':version,'capstone':capstone.__version__,'pyelftools':elftools.__version__,
'source_body_sha256':sha(source),'object_sha256':sha(objects[0]),'two_builds_identical':True,
'comparison':{'status':'extent-mismatch','target_length':len(target),'source_length':len(source),'aligned_equal_bytes':sum(a==b for a,b in zip(target,source)),'identity_credit':0,'masks':[]},
'relocations':relocations,'target_instructions':[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins],
'source_instructions':source_ops,'error_sites':error_sites,'join_handoff_hex':join.hex(),
'fixtures_sha256':sha(fixtures.encode()),'boundary_cases':len(cases),'mock_outcomes':len(cases)*2,
'instruction_mutations_rejected':controls,'rust_mutants_rejected':mutant_results,'rust_result':tested}
expected=HERE/'observations.json'
if expected.exists():need(json.loads(expected.read_text(encoding="utf-8"))==report,'observation drift')
else:print(json.dumps(report,indent=2,sort_keys=True))
print(f'PASS: {len(target)}-byte target / {len(source)}-byte Rust; {len(cases)*2} boundary outcomes; {controls} instruction and 3 Rust controls',file=sys.stderr)

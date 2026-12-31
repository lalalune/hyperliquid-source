#!/usr/bin/env python3
"""Offline independent Rust tests and static #115 checks. No captured execution."""
import hashlib,io,json,struct,subprocess,sys,tempfile,shutil
from pathlib import Path
import capstone,elftools
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.dont_write_bytecode=True
J=json.loads((P/'observations.json').read_text())
A=0x4f0d500
N=424
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b):return hashlib.sha256(b).hexdigest()
def require(v,m):
    if not v:raise ValueError(m)
def reject(fn):
    try:fn()
    except (ValueError,KeyError):return
    raise AssertionError('corruption accepted')
def run(args,cwd=ROOT):
    r=subprocess.run(args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    require(r.returncode==0,'command failed: '+repr(args)+'\n'+r.stdout)
    return '\n'.join(line.rstrip() for line in r.stdout.splitlines())+'\n'
for path,h in J['precise_inputs'].items():require(sha((ROOT/path).read_bytes())==h,'decoder dependency '+path)
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
require(sha(raw)==SHA==J['target_sha256'],'target digest')
e=ELFFile(io.BytesIO(raw))
def at(a,n):
    off=next(e.address_offsets(a,n));return raw[off:off+n]
fdes={r['start']:r for r in eh_frame_records(raw)[1]}
rr={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
for r in J['records']:
    a=int(r['address'],16);require(fdes[a]==r['fde'],'FDE identity');require(sha(at(a,fdes[a]['end']-a))==r['sha256'],'callee body identity')
body=at(A,N)
def validate(b):require(len(b)==N and sha(b)==J['records'][0]['sha256'],'full body')
validate(body);require(body.hex()==J['body_hex'],'retained bytes')
for i in range(N):
    for bit in range(8):
        bad=bytearray(body);bad[i]^=1<<bit;reject(lambda:validate(bad))
reject(lambda:validate(body[:-1]));reject(lambda:validate(body+b'\x90'))
ins=list(md.disasm(body,A));require(sum(i.size for i in ins)==N,'complete decoding')
starts={i.address for i in ins}
for i in ins:
    if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86.X86_OP_IMM:
        require(i.operands[0].imm in starts,'internal branch instruction boundary')
def calls(b,relocs):
    out=[]
    for i in md.disasm(b,A):
        if i.mnemonic!='call':continue
        o=i.operands[0];r={'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str}
        if o.type==capstone.x86.X86_OP_IMM:r['target']=o.imm
        elif o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP:
            slot=i.address+i.size+o.mem.disp;r['slot']=slot;r['target']=relocs.get(slot)
        out.append(r)
    return out
def validate_calls(b,relocs):require(calls(b,relocs)==J['calls'],'callee destination identity')
validate_calls(body,rr)
mutated_calls=0
for i in ins:
    if i.mnemonic=='call' and (i.imm_size or i.disp_size):
        bad=bytearray(body);bad[i.address-A+(i.imm_offset if i.imm_size else i.disp_offset)]^=1
        reject(lambda:validate_calls(bad,rr));mutated_calls+=1
for r in J['calls']:
    if 'slot' in r:
        bad=dict(rr);bad[r['slot']]^=1;reject(lambda:validate_calls(body,bad))
for a,r in J['locations'].items():
    a=int(a,16);require(at(a,24).hex()==r['raw'] and rr[a]==r['path_pointer'],'location record')
    _,n,line,col=struct.unpack('<QQII',at(a,24));require(at(rr[a],n).decode()==r['path'] and (line,col)==(r['line'],r['column']),'panic source')
require(at(J['panic_data']['address'],40).hex()==J['panic_data']['hex'],'panic message')
lsda=at(J['lsda']['address'],len(bytes.fromhex(J['lsda']['hex'])))
require(lsda.hex()==J['lsda']['hex'],'LSDA bytes');require(lsda[:2]==b'\xff\x9b' and lsda[3]==1,'LSDA encoding')
pos=5;end=pos+lsda[4];rows=[]
def uleb():
    global pos
    n=s=0
    while True:
        require(pos<end,'LSDA bounds');v=lsda[pos];pos+=1;n|=(v&127)<<s;s+=7
        if not v&128:return n
while pos<end:rows.append([uleb() for _ in range(4)])
require(rows==J['lsda']['rows'],'LSDA call-site ranges')
# Prove the external unwind edge by PLT instruction + dynamic relocation.
plt=list(md.disasm(at(0x63f0a50,6),0x63f0a50))[0]
slot=plt.address+plt.size+plt.operands[0].mem.disp
rp=e.get_section_by_name('.rela.plt');dyn=e.get_section(rp['sh_link'])
require(any(r['r_offset']==slot and dyn.get_symbol(r['r_info_sym']).name=='_Unwind_Resume' for r in rp.iter_relocations()),'unwind PLT identity')
# Frozen focused source excerpts, not a mutable registry or entire shared crate.
for r in J['local_licensed_references']:
    require(sha(r['excerpt'].encode())==r['excerpt_sha256'],'licensed excerpt identity')
    source=ROOT/r['path']
    if source.exists():
        excerpt=''.join(source.read_text().splitlines(keepends=True)[r['first_line']-1:r['last_line']])
        require(excerpt==r['excerpt'],'local licensed source excerpt drift')
for r in J['focused_catalogue_records']:
    if r.get('target_body_sha256'):
        require(sha(at(r['start'],r['end']-r['start']))==r['target_body_sha256'],'focused catalogue target identity')
print('target',SHA,'complete FDE',hex(A),N,'helper FDE identities',len(J['records'])-1, flush=True)
print('LSDA offset/length/landing/action:',json.dumps(rows), flush=True)
print('controls: 3392 single-bit corruptions, two extent changes,',mutated_calls,'call operand changes and seven GOT changes rejected', flush=True)
print('Python',sys.version.split()[0],'Capstone',capstone.__version__,'pyelftools',elftools.__version__, flush=True)
print(run(['rustc','+1.95.0','-vV']).strip(), flush=True);print(run(['objdump','--version']).splitlines()[0], flush=True)
print('TARGET DISASSEMBLY', flush=True)
for i in ins:print(f'{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip(), flush=True)
print('CALL IDENTITIES',json.dumps(J['calls'],sort_keys=True), flush=True)
flags=['--edition=2021','--crate-name','candidate','-C','opt-level=3','-C','panic=unwind']
def compile_obj(d):
    (d/'model.rs').write_bytes((P/'model.rs').read_bytes())
    run(['rustc','+1.95.0',*flags,'--crate-type=lib','--emit=obj','model.rs','-o','candidate.o'],d)
    return (d/'candidate.o').read_bytes()
with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as t:
    t=Path(t);d1=t/'a';d2=t/'different-absolute-path';d1.mkdir();d2.mkdir()
    o1=compile_obj(d1);o2=compile_obj(d2);require(o1==o2,'path-independent complete object')
    obj=ELFFile(io.BytesIO(o1));sym=next(s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name=='recovered');sec=obj.get_section(sym['st_shndx']);candidate=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    comparison={'mode':'full-extent-raw','target_length':N,'candidate_length':len(candidate),'target_sha256':sha(body),'candidate_sha256':sha(candidate),'equal':body==candidate,'normalization_masks':[],'candidate_hex':candidate.hex(),'object_sha256':sha(o1)}
    if 'expected_comparison' in J:require(comparison==J['expected_comparison'],'candidate build drift')
    print('COMPARISON',json.dumps(comparison,sort_keys=True), flush=True)
    print('CANDIDATE DISASSEMBLY AND RELOCATIONS\n'+run(['objdump','-dr',str(d1/'candidate.o')]), flush=True)
    run(['rustc','+1.95.0',*flags,'--test','model.rs','-o','tests'],d1)
    print(run([str(d1/'tests'),'--test-threads=1'],d1), flush=True)
    mutations=[('wake-threshold','difference < 2','difference < 1'),('wrong-publication-bit','1 << 32','1 << 31'),('lost-payload','    job.result\n','    [0;5]\n'),('missing-cleanup','unsafe { boundary::cleanup(self.0) }','{}')]
    original=(P/'model.rs').read_text()
    for name,before,after in mutations:
        require(before in original,'mutation applies');(d2/'model.rs').write_text(original.replace(before,after))
        run(['rustc','+1.95.0',*flags,'--test','model.rs','-o','mutant'],d2)
        r=subprocess.run([str(d2/'mutant'),'--test-threads=1'],cwd=d2,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        require(r.returncode!=0,'Rust mutant passed: '+name)
        print(f'MUTANT {name} exit {r.returncode}\n'+r.stdout, flush=True)
print('PASS: static evidence, offline tests, negative controls; no equivalence or coverage credit', flush=True)

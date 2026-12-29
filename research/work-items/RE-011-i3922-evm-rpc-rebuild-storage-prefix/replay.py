#!/usr/bin/env python3
"""Static prefix/layout proof and authored Rust checks; never executes target code."""
import hashlib, io, json, subprocess, sys
from pathlib import Path
import capstone
import elftools
from elftools.elf.elffile import ELFFile
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
if not __debug__:
    raise RuntimeError('Assertions must be enabled')
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CS = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); CS.detail=True
# Complete FDEs supply instruction boundaries, not full semantic claims.
OWNERS = [0x38c2580,0x38c2690,0x3c28210,0x3d4d000,0x43c89a0,0x3d48700,0x3d47d20]
# Closed straight-line windows at handoff points. Whole owners are decoded first.
SPANS = [
 (0x38c289e,0x38c28cd), # kind 28 and wrapper arguments
 (0x38c28cd,0x38c294d), # three 0x908 moves and whole group return
 (0x3c28230,0x3c2827c), # tag-one route copy
 (0x3d4d011,0x3d4d030), (0x3d4d065,0x3d4d074),
 (0x3d4d0d2,0x3d4d104), (0x3d4d193,0x3d4d1b4),
 (0x3d4d29f,0x3d4d2e9), (0x3d4d2fb,0x3d4d313),
 (0x43c89ae,0x43c89be), (0x43c8a26,0x43c8a63),
 (0x3d48709,0x3d4871b), (0x3d47d2e,0x3d47d7a),
 (0x38c25d5,0x38c2624), # logging reads hashes, not prefix descriptors
]
# These operand checks are independent of recorded hashes/raw-output snapshots.
SPECS = {
 0x38c289e:('lea','rdi, [rsp + 0x930]'),
 0x38c28a6:('mov','esi, 0x1c'), 0x38c28ab:('mov','rdx, r13'),
 0x38c28ae:('call','0x3d4d000'), 0x38c28b3:('lea','rdi, [rsp + 0x28]'),
 0x38c28b8:('lea','rsi, [rsp + 0x930]'), 0x38c28c8:('call','0x3c28210'),
 0x38c28cd:('lea','r13, [rsp + 0x930]'),
 0x38c28e4:('mov','edx, 0x908'),0x38c28e9:('mov','rdi, r13'),
 0x38c2907:('lea','rdi, [rsp + 0x1b40]'),0x38c290f:('lea','rsi, [rsp + 0x28]'),
 0x38c2914:('mov','edx, 0x908'),0x38c2919:('call','r14'),
 0x38c2924:('mov','rdi, r13'),0x38c292d:('call','0x38c2580'),
 0x38c2932:('lea','rsi, [rsp + 0x930]'),0x38c293a:('mov','edx, 0x1b20'),
 0x3c28230:('mov','r14, rsi'),0x3c28233:('mov','rbx, rdi'),
 0x3c2823c:('cmp','dword ptr [rdx], 1'),0x3c2823f:('jne','0x3c2827c'),
 0x3c28257:('mov','edx, 0xf8'),0x3c2825c:('mov','rdi, rbx'),
 0x3c2825f:('mov','rsi, r14'),0x3c28262:('call','r12'),
 0x3c28265:('lea','rdi, [rbx + 0xf8]'),0x3c2826c:('mov','edx, 0x810'),
 0x3d4d011:('mov','ebp, esi'),0x3d4d018:('movzx','r15d, bpl'),
 0x3d4d022:('mov','rbx, rdi'),0x3d4d025:('mov','eax, 0x31ffeff'),
 0x3d4d02a:('bt','eax, r15d'),0x3d4d02e:('jae','0x3d4d065'),
 0x3d4d065:('mov','eax, 0xe00100'),0x3d4d06a:('bt','eax, r15d'),
 0x3d4d06e:('jae','0x3d4d2fb'),0x3d4d30b:('mov','r13b, 2'),
 0x3d4d30e:('jmp','0x3d4d0d2'),
 0x3d4d0e0:('mov','r12, qword ptr [rax + r15*8]'),
 0x3d4d0e4:('mov','edi, 2'),0x3d4d0f8:('mov','r15, rax'),
 0x3d4d0fb:('movzx','eax, word ptr [r12]'),0x3d4d100:('mov','word ptr [r15], ax'),
 0x3d4d193:('mov','qword ptr [rsp + 0x10], 2'),
 0x3d4d19c:('mov','qword ptr [rsp + 0x18], r15'),
 0x3d4d1a1:('mov','qword ptr [rsp + 0x20], 2'),
 0x3d4d2b0:('movups','xmm0, xmmword ptr [rsp + 0x10]'),
 0x3d4d2b5:('movups','xmm1, xmmword ptr [rsp + 0x20]'),
 0x3d4d2ba:('movups','xmmword ptr [rbx + 0x20], xmm0'),
 0x3d4d2be:('movups','xmmword ptr [rbx + 0x30], xmm1'),
 0x43c89b4:('mov','r14, rsi'),0x43c8a26:('add','r14, 0x1230'),
 0x43c8a5b:('mov','rsi, r14'),0x43c8a5e:('call','0x3d48700'),
 0x3d4870c:('mov','r15, qword ptr [rsi + 0x18]'),0x3d48716:('call','0x3d47d20'),
 0x3d47d2e:('mov','rbx, qword ptr [rsi + 0x10]'),
 0x3d47d51:('mov','r12, qword ptr [rsi + 8]'),
 0x38c25d5:('lea','rsi, [rbx + 0xf8]'),
 0x38c25f3:('lea','rsi, [rbx + 0xa00]'),
 0x38c260a:('add','rbx, 0x1308'),
}
def digest(b): return hashlib.sha256(b).hexdigest()
def check_spec(raw, va, spec):
    ins=list(CS.disasm(raw,va))
    assert len(ins)==1 and ins[0].size==len(raw)
    assert (ins[0].mnemonic,ins[0].op_str)==spec,(hex(va),ins[0].mnemonic,ins[0].op_str,spec)
def equation(kind,table,entry,literal,route_offset,wrapper_size,group_offset,reader_offset):
    assert kind==28 and table+kind*8==entry
    assert literal==b'Es'
    assert group_offset==2*wrapper_size
    assert group_offset+route_offset==reader_offset==0x1230
    assert wrapper_size==0xf8+0x810
    return dict(kind=kind,prefix=literal.hex(),table_entry=hex(entry),
                wrapper_size=wrapper_size,wrapper_group_offset=group_offset,
                prefix_in_wrapper=route_offset,reader_offset=reader_offset,key_bytes=54)
def main():
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes(); assert digest(raw)==SHA
    elf=ELFFile(io.BytesIO(raw))
    def read(va,n):
        for s in elf.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
                off=s['sh_offset']+va-s['sh_addr']; return raw[off:off+n],off
        raise AssertionError(('unmapped',hex(va),n))
    _,fdes,_=fde_extents(raw)
    owners=[]; ins={}
    for start in OWNERS:
        f=[v for v in fdes if v['start']==start]; assert len(f)==1 and f[0]['section']=='.text'
        f=f[0]; body,off=read(start,f['end']-start)
        decoded=list(CS.disasm(body,start)); assert sum(v.size for v in decoded)==len(body)
        ins.update({i.address:i for i in decoded})
        owners.append(dict(start=hex(start),end=hex(f['end']),fde=hex(f['fde']),cie=hex(f['cie']),
                           lsda=None if f['lsda'] is None else hex(f['lsda']),file_offset=hex(off),sha256=digest(body)))
    observations=[]
    for a,z in SPANS:
        cursor=a; lines=[]
        while cursor<z:
            i=ins[cursor]; lines.append(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'); cursor+=i.size
        assert cursor==z,(hex(a),hex(z),hex(cursor))
        b,off=read(a,z-a)
        observations.append(dict(start=hex(a),end=hex(z),file_offset=hex(off),bytes=b.hex(),instructions=lines))
    controls=[]
    for va,spec in SPECS.items():
        i=ins[va]; check_spec(i.bytes,va,spec)
        corrupted=bytes([i.bytes[0]^1])+i.bytes[1:]
        try: check_spec(corrupted,va,spec)
        except AssertionError: controls.append(hex(va))
        else: raise AssertionError(('instruction corruption accepted',hex(va)))
    def rip(va):
        i=ins[va]; mem=[v.mem for v in i.operands if v.type==X86_OP_MEM and v.mem.base==X86_REG_RIP]
        assert len(mem)==1
        return i.address+i.size+mem[0].disp
    rel={}
    for sec in elf.iter_sections():
        if sec['sh_type']=='SHT_RELA':
            stab=elf.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                rel[r['r_offset']]=dict(type=r['r_info_type'],addend=r['r_addend'],symbol=stab.get_symbol(r['r_info_sym']).name)
    kind=ins[0x38c28a6].operands[1].imm
    table=rip(0x3d4d0d9); assert table==0x6479df0
    entry=table+kind*8; r=rel[entry]; assert r==dict(type=8,addend=0x7bd525,symbol='')
    literal,_=read(r['addend'],2)
    derived=equation(kind,table,entry,literal,ins[0x3d4d2ba].operands[0].mem.disp,
        ins[0x38c2914].operands[1].imm,
        ins[0x38c2907].operands[1].mem.disp-ins[0x38c28cd].operands[1].mem.disp,
        ins[0x43c8a26].operands[1].imm)
    assert not (ins[0x3d4d025].operands[1].imm>>kind)&1
    assert not (ins[0x3d4d065].operands[1].imm>>kind)&1
    # Four actual GOT references establish memcpy for the wrapper/group copies.
    for va in [0x3c2824d,0x38c28dd,0x38c2947,0x3d47d74]:
        assert rip(va)==0x64df508 and rel[0x64df508]['symbol']=='memcpy'
    neighbors={}
    for k in (26,27,28):
        rr=rel[table+k*8]; assert rr['type']==8
        neighbors[k]=read(rr['addend'],2)[0].decode('ascii')
    assert neighbors=={26:'Ea',27:'Ec',28:'Es'}
    args=[kind,table,entry,literal,0x20,0x908,0x1210,0x1230]
    for pos,bad in [(0,27),(1,table+8),(2,entry-8),(3,b'Ec'),(4,0x18),(5,0x900),(6,0x908),(7,0x1238)]:
        changed=args.copy(); changed[pos]=bad
        try: equation(*changed)
        except AssertionError: controls.append('dataflow-'+str(pos))
        else: raise AssertionError('dataflow corruption accepted')
    result=dict(target_sha256=SHA,owners=owners,observations=observations,
        derived=derived,neighbors=neighbors,prefix_relocation=dict(address=hex(entry),**r),
        memcpy_relocation=rel[0x64df508],instruction_facts=len(SPECS),corruption_controls=controls)
    path=HERE/'observations.json'
    # JSON converts integer mapping keys to strings.
    result=json.loads(json.dumps(result))
    if '--write' in sys.argv: path.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: assert result==json.loads(path.read_text(encoding="utf-8")),'static observations changed'
    out=ROOT/'work/worker44/storage-prefix'; out.mkdir(parents=True,exist_ok=True)
    logs=[]
    def run(argv):
        s=subprocess.check_output([str(x) for x in argv],cwd=ROOT,stderr=subprocess.STDOUT).decode(); logs.append(s); return s
    version=run(['rustc','+1.95.0','-Vv']); assert 'release: 1.95.0' in version
    for tag in ['a','b']:
        run(['rustc','+1.95.0','--edition=2024','--test','-C','opt-level=2',
             '--crate-name=storage_prefix_contract',HERE/'contract.rs','-o',out/('test-'+tag)])
    assert (out/'test-a').read_bytes()==(out/'test-b').read_bytes(),'two builds differ'
    testlog=run([out/'test-a','--test-threads=1']); assert '5 passed; 0 failed' in testlog
    print(json.dumps(dict(derived=derived,instruction_facts=len(SPECS),corruption_controls=len(controls),
        selected_bytes=sum(z-a for a,z in SPANS),deterministic_rust_test_sha256=digest((out/'test-a').read_bytes()),
        capstone=capstone.__version__,pyelftools=elftools.__version__),indent=2))
    print(testlog)
if __name__=='__main__': main()

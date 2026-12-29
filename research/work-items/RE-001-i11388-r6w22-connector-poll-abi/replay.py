#!/usr/bin/env python3
"""MIT. Static-only, repository-root replay. --write refreshes packet evidence."""
import difflib
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
TARGET = Path('artifacts/node/115/hl-node')
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(TARGET.read_bytes()) == DIGEST
stream = TARGET.open('rb')
elf = ELFFile(stream)
def read(va, n):
    stream.seek(next(elf.address_offsets(va, n)))
    b = stream.read(n)
    assert len(b) == n
    return b
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rela = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
def rip(i):
    m, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + m.disp

def facts(s, body, variant):
    ins = {i.address: i for i in md.disasm(body, s)}
    assert sum(i.size for i in ins.values()) == len(body)
    def at(o, mnemonic, operands=None):
        i = ins[s+o]
        assert i.mnemonic == mnemonic
        if operands is not None: assert i.op_str == operands
        return i
    remote, length = ('r14','r13') if variant == 0 else ('r13','r14')
    if variant == 0:
        at(0x16,'mov','rbx, rsi')
        at(0x1e,'movzx','eax, byte ptr [rsi + 0x319]')
    else:
        at(0x1b,'mov','rbx, qword ptr [rsi]')
        at(0x1e,'movzx','eax, byte ptr [rbx + 0x319]')
    at(0x58,'cmp',f'word ptr [{remote} + 0x28], 2')
    assert at(0x5e,'jne').operands[0].imm == s+0x15e
    at(0x15e,'lea',f'rax, [{remote} + 0x28]')
    assert rip(at(0x1af,'lea')) == 0x44e4d0
    assert rip(at(0x1be,'call')) == 0x64e0ae8
    at(0x1c4,'mov','edi, 0x20')
    assert rip(at(0x1c9,'call')) == 0x64df480
    at(0x1e4,'movups','xmmword ptr [rax + 0x10], xmm1')
    at(0x1e8,'movups','xmmword ptr [rax], xmm0')
    at(0x1eb,'mov',f'{length}d, 1')
    at(0x1f1,'mov','ecx, 1')
    at(0x214,'shl',f'{length}, 5')
    at(0x235,'mov','edi, 4')
    at(0x23a,'mov','esi, 0x20')
    assert rip(at(0x23f,'call')) == 0x64df490
    loc = rip(at(0x24a,'lea'))
    n,row,col = struct.unpack('<QII',read(loc+8,16))
    path = read(rela[loc],n).decode()
    assert (path,row,col) == ('z_forks/hyper-fork/src/client/connect/http.rs',558,85)
    return ins, {'entry_abi': 'rsi points directly to future' if variant == 0 else 'rsi points to a pointer to future',
                 'state_offset': '0x319', 'override_offset': '0x28', 'none_tag': 2,
                 'allocation_bytes':32, 'allocation_error_alignment':4, 'selected_length':1,
                 'location':{'va':hex(loc),'path':path,'line':row,'column':col}}

specs=[(0x15aeae0,3820,0x1057060),(0x16f6f90,3878,0x107747c)]
rows=[]; decoded=[]; raw=[]; controls=[]
for v,(s,n,fde) in enumerate(specs):
    # Verify actual zPLR CIE and pcrel sdata4 FDE, not adjacent start subtraction.
    hdr=read(fde,21)
    _,delta,pc,length,aug,lsda=struct.unpack('<IIiIBi',hdr)
    assert fde+4-delta == 0x103d604
    assert read(0x103d604+8,17).hex() == '017a504c5200017810079b11244b051b1b'
    assert (fde+8+pc,length,aug)==(s,n,4)
    b=read(s,n); ins, observed=facts(s,b,v); decoded.append(list(ins.values()))
    refs=[]
    for i in ins.values():
        if any(o.type==cs.CS_OP_MEM and o.mem.base==cs.x86.X86_REG_RIP for o in i.operands):
            dst=rip(i)
            refs.append({'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str,'rip_target':hex(dst),'relative_relocation_addend':hex(rela[dst]) if dst in rela else None})
        elif i.mnemonic=='call' and i.operands[0].type==cs.CS_OP_IMM:
            refs.append({'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str,'direct_target':hex(i.operands[0].imm)})
    rows.append({'start':hex(s),'end':hex(s+n),'bytes':n,'sha256':sha(b),'instructions':len(ins),'fde':hex(fde),'fde_header':hdr.hex(),'lsda':hex(fde+17+lsda),'observations':observed,'references':refs})
    # Instruction immediate changes, never executed. Validators must reject each.
    for off,label in [(0x5d,'none-tag'),(0x1c5,'allocation-size'),(0x1ed,'selected-length'),(0x23b,'error-size')]:
        bad=bytearray(b); bad[off]^=1
        try: facts(s,bytes(bad),v)
        except (AssertionError,KeyError,ValueError): controls.append({'function':hex(s),'offset':hex(off),'mutation':'xor 1','case':label,'rejected':True})
        else: raise AssertionError('mutation accepted: '+label)
    for i in ins.values():
        if i.address < s+655 or (v==0 and 0x15af1ff<=i.address<0x15af256) or (v==1 and (0x16f76af<=i.address<0x16f771e or 0x16f798c<=i.address<0x16f79ae)):
            raw.append(f'{i.address:#x} {i.bytes.hex():<32} {i.mnemonic} {i.op_str}'.rstrip())

# Full-body mnemonic alignment is descriptive only: it neither masks operands nor proves equivalence.
a,b=decoded
alignment=[]
for tag,i,j,k,l in difflib.SequenceMatcher(None,[x.mnemonic for x in a],[x.mnemonic for x in b],autojunk=False).get_opcodes():
    if tag!='equal': alignment.append({'kind':tag,'a_indices':[i,j],'b_indices':[k,l], 'a':[f'{x.address:#x} {x.mnemonic} {x.op_str}' for x in a[i:j]],'b':[f'{x.address:#x} {x.mnemonic} {x.op_str}' for x in b[k:l]]})
assert a[336].address==0x15af203 and b[336].address==0x16f76b3
# Cleanup is out-of-line in A, partially inline in B. Keep helper bodies unclaimed.
assert next(x for x in a if x.address==0x15af223).op_str == 'rdi, [rbx + 0x258]'
assert next(x for x in a if x.address==0x15af22a).op_str == '0x15ae1e0'
assert next(x for x in b if x.address==0x16f76cc).op_str == 'eax, byte ptr [rbx + 0x284]'
assert next(x for x in b if x.address==0x16f76e4).op_str == 'edi, dword ptr [rbx + 0x280]'
assert rip(next(x for x in b if x.address==0x16f76ea)) == 0x64dfe78
assert next(x for x in b if x.address==0x16f7993).op_str == '0x16f3e80'
for s,n,fde in [(0x15ae1e0,120,0x1056e64),(0x16f3e80,200,0x1076ba4)]:
    _,delta,pc,length,aug,lsda=struct.unpack('<IIiIBi',read(fde,21))
    assert (fde+4-delta,fde+8+pc,length,aug)==(0x103d604,s,n,4)
    raw.append(f'helper {s:#x}, {n} bytes, no source equivalence claim')
    for i in md.disasm(read(s,n),s): raw.append(f'{i.address:#x} {i.bytes.hex():<32} {i.mnemonic} {i.op_str}'.rstrip())

result={'target_sha256':DIGEST,'coordinate_system':'ELF virtual addresses','functions':rows,
        'source_compiled_comparison':{'status':'blocked','reason':'hyper 0.14.16 source absent in assigned repository; no downloads or external cache access authorized','qualified_bytes':0},
        'normalization_masks':[], 'body_size_delta':58,'initial_mnemonic_agreement_count':336,
        'mnemonic_alignment_not_equivalence':alignment,'mutation_controls':controls,
        'tools':{'python':sys.version.split()[0],'capstone':cs.__version__,'pyelftools':elftools.__version__}}
outputs={'measurements.json':json.dumps(result,indent=2)+'\n','raw.txt':'\n'.join(raw)+'\n'}
for name,content in outputs.items():
    if '--write' in sys.argv: (P/name).write_text(content, encoding="utf-8")
    else: assert (P/name).read_text(encoding="utf-8")==content, name+' drift'
print('PASS: target digest, 2 actual FDEs, 2 entry ABIs, shared override facts, cleanup divergence, 8 mutation rejections; 0 source-qualified bytes')

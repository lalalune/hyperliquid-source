#!/usr/bin/env python3
"""MIT; bounded static LSDA/CFG ownership proof. Never executes target code."""
import hashlib, io, json, platform, struct, sys
from pathlib import Path
import capstone
from capstone import x86
import elftools
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STARTS = (0x2c36330, 0x557cfa0, 0x557d3e0)
EXPECTED = [(0x38,0x7d,0x40a,0), (0xb5,0x8e,0,0),
            (0x143,0xcc,0x40a,0), (0x20f,0x1eb,0,0),
            (0x3fa,0xe,0x40a,0), (0x421,3,0x42c,1), (0x424,0xe,0,0)]

def leb(b, p, signed=False):
    value = shift = 0
    for _ in range(10):
        assert p < len(b), 'truncated LEB'
        byte = b[p]; p += 1
        value |= (byte & 127) << shift; shift += 7
        if not byte & 128:
            if signed and byte & 64: value -= 1 << shift
            return value, p
    raise AssertionError('overlong LEB')

def decode(b):
    # This packet supports precisely the observed encodings, not arbitrary LSDAs.
    assert b[:2] == b'\xff\x9b'
    type_offset, p = leb(b, 2); type_base = p + type_offset
    assert type_base == 48 and len(b) == 52
    assert b[type_base:] == bytes(4)  # empty exception-spec list + alignment padding
    assert b[p] == 1; p += 1  # DW_EH_PE_uleb128 call-site fields
    length, p = leb(b,p); end = p + length
    assert end <= type_base
    rows=[]
    while p < end:
        r=[]
        for _ in range(4):
            v,p=leb(b,p);r.append(v)
        assert p <= end
        rows.append(tuple(r))
    assert p == end and rows == EXPECTED
    filt,q=leb(b,end,True); nxt,q=leb(b,q,True)
    assert (filt,nxt)==(-1,0) and q==type_base
    return rows, {'table_end':end, 'filter':filt, 'next':nxt, 'type_base':type_base}

def owner(rows, offset):
    found=[r for r in rows if r[0] <= offset < r[0]+r[1]]
    assert len(found)<=1
    return found[0] if found else None

class Image:
    def __init__(self):
        self.data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
        assert hashlib.sha256(self.data).hexdigest()==SHA
        self.elf=ELFFile(io.BytesIO(self.data))
        self.sections=list(self.elf.iter_sections())
        _,rows,_=fde_extents(self.data)
        self.fdes={r['start']:r for r in rows if r['section']=='.text'}
        self.rel={r['r_offset']:r['r_addend'] for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
        self.cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);self.cs.detail=True
    def off(self,a):
        for s in self.sections:
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a<s['sh_addr']+s['sh_size']:
                return s['sh_offset']+a-s['sh_addr']
        raise AssertionError('unmapped VA')
    def read(self,a,n):return self.data[self.off(a):self.off(a)+n]
    def code(self,a):
        f=self.fdes[a];n=f['end']-a
        c={i.address:i for i in self.cs.disasm(self.read(a,n),a)}
        assert sum(i.size for i in c.values())==n
        return c

def row(i):return {'va':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str}
def walk(c,start):
    todo=[start];seen=set()
    while todo:
        a=todo.pop()
        if a in seen:continue
        assert a in c
        seen.add(a);i=c[a]
        if i.mnemonic in ('ret','ud2'):continue
        if i.mnemonic=='call' and i.operands[0].type==x86.X86_OP_IMM and i.operands[0].imm==0x63f0a50:continue
        if i.group(capstone.CS_GRP_JUMP):
            if i.operands[0].type==x86.X86_OP_IMM:todo.append(i.operands[0].imm)
            if i.mnemonic=='jmp':continue
        if a+i.size in c:todo.append(a+i.size)
    return seen

def prove(im,a,raw=None,c=None,end=None):
    f=im.fdes[a];end=f['end'] if end is None else end
    assert end==a+0x432
    raw=im.read(f['lsda'],52) if raw is None else raw
    rows,action=decode(raw);c=im.code(a) if c is None else c
    for s,n,p,act in rows:
        assert a+s in c and (a+s+n in c or a+s+n==end)
        assert not p or a+p in c
        assert act in (0,1)
    for i in c.values():
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==x86.X86_OP_IMM:assert i.operands[0].imm in c
    normal=walk(c,a)
    assert a+0x421 not in normal and a+0x123 in normal
    checks={0x11:'mov rbx, rcx',0x40a:'mov r14, rax',0x40d:'mov rax, qword ptr [rbx]',
            0x410:'test rax, rax',0x413:f'je {hex(a+0x424)}',0x415:'lea rdi, [rbx + 0x18]',
            0x419:'mov rsi, qword ptr [rbx + 8]',0x41d:'mov rdx, qword ptr [rbx + 0x10]',
            0x421:'call qword ptr [rax + 0x20]',0x424:'mov rdi, r14',0x427:'call 0x63f0a50'}
    for off,asm in checks.items():assert c[a+off].mnemonic+' '+c[a+off].op_str==asm
    cleanup=walk(c,a+0x40a)
    assert a+0x421 in cleanup and a+0x427 in cleanup
    assert a+0x42c not in cleanup and a+0x42c not in normal
    panic=c[a+0x42c]
    assert panic.mnemonic=='call' and panic.operands[0].type==x86.X86_OP_MEM
    assert panic.operands[0].mem.base==x86.X86_REG_RIP
    slot=panic.address+panic.size+panic.operands[0].mem.disp
    assert slot==0x64df4c0 and im.rel[slot]==0x1680cab
    calls=[]
    for i in c.values():
        if i.mnemonic!='call':continue
        r=owner(rows,i.address-a)
        # LSDA describes call instruction PCs, not their exclusive return address.
        assert r is not None
        assert i.address+i.size<=a+r[0]+r[1]
        op=i.operands[0];target=None;slot=None
        if op.type==x86.X86_OP_IMM:target=op.imm
        elif op.type==x86.X86_OP_MEM and op.mem.base==x86.X86_REG_RIP:
            slot=i.address+i.size+op.mem.disp;target=im.rel.get(slot)
        calls.append({**row(i),'landing':hex(a+r[2]) if r[2] else None,'action':r[3],
                      'relative_slot':hex(slot) if slot else None,'resolved_target':hex(target) if target else None})
    protected=[int(v['va'],16)-a for v in calls if v['landing']==hex(a+0x40a)]
    assert protected==[0x3d,0x52,0x9e,0xb3,0x153,0x180,0x1c8,0x209,0x402]
    assert owner(rows,0x421)==EXPECTED[5] and owner(rows,0x424)==EXPECTED[6]
    assert owner(rows,0x123)[2]==0
    assert [v['va'] for v in calls if v['landing']==hex(a+0x42c)]==[hex(a+0x421)]
    return {'start':hex(a),'end':hex(end),'file_offset':hex(im.off(a)),
            'body_sha256':hashlib.sha256(im.read(a,end-a)).hexdigest(),'fde':hex(f['fde']),
            'cie':hex(f['cie']),'lsda':hex(f['lsda']),'lsda_file_offset':hex(im.off(f['lsda'])),
            'lsda_raw':raw.hex(),'action_record':action,'callsite_rows':rows,'calls':calls,
            'selected_instructions':[row(c[a+x]) for x in checks]+[row(panic)],
            'normal_tail_callback':row(c[a+0x123]),'normal_reachable_instructions':len(normal)}

def main():
    im=Image();out={'sha256':SHA,'functions':[prove(im,a) for a in STARTS]}
    count=0
    def reject(fn):
        nonlocal count
        try:fn()
        except (AssertionError,IndexError,KeyError):count+=1;return
        raise AssertionError('negative control accepted')
    for a in STARTS:
        raw=im.read(im.fdes[a]['lsda'],52)
        for n in range(52):reject(lambda n=n:decode(raw[:n]))
        # Reject all field and padding mutations; padding equality is identity only.
        for n in range(52):
            for bit in range(8):
                bad=bytearray(raw);bad[n]^=1<<bit
                reject(lambda bad=bad:decode(bytes(bad)))
        reject(lambda:prove(im,a,end=im.fdes[a]['end']-1))
        for off in (0x413,0x421,0x424,0x427,0x42c):
            c=im.code(a);i=c[a+off];bad=bytearray(i.bytes);bad[-1]^=1
            replacement=list(im.cs.disasm(bytes(bad),i.address));assert replacement
            c[i.address]=replacement[0]
            reject(lambda c=c:prove(im,a,c=c))
        # Half-open lookup checked independently against integer PC sets.
        for pc in range(0x433):
            expected=[r for r in EXPECTED if pc in range(r[0],r[0]+r[1])]
            assert owner(EXPECTED,pc)==(expected[0] if expected else None)
    old=im.rel[0x64df4c0];im.rel[0x64df4c0]=old+1
    reject(lambda:prove(im,STARTS[0]));im.rel[0x64df4c0]=old
    assert out=={'sha256':SHA,'functions':[prove(im,a) for a in STARTS]}
    # Resolve resume using actual PLT instruction and dynamic relocation symbol.
    stub=list(im.cs.disasm(im.read(0x63f0a50,6),0x63f0a50))[0]
    assert stub.mnemonic=='jmp' and stub.operands[0].mem.base==x86.X86_REG_RIP
    slot=stub.address+stub.size+stub.operands[0].mem.disp
    rels=im.elf.get_section_by_name('.rela.plt');syms=im.elf.get_section(rels['sh_link'])
    matches=[syms.get_symbol(r['r_info_sym']).name for r in rels.iter_relocations() if r['r_offset']==slot]
    assert matches==['_Unwind_Resume']
    out['resume']={'stub':row(stub),'slot':hex(slot),'symbol':matches[0]}
    out['tools']={'python':platform.python_version(),'capstone':capstone.__version__,'pyelftools':elftools.__version__}
    path=HERE/'observations.json'
    if '--record' in sys.argv:path.write_text(json.dumps(out,indent=2)+'\n', encoding="utf-8")
    else:assert json.loads(path.read_text(encoding="utf-8"))==json.loads(json.dumps(out))
    print(json.dumps({'functions':3,'protected_calls_to_cleanup':27,'cleanup_calls_to_second_pad':3,
                      'negative_controls':count,'pc_boundary_checks':3*0x433,'target_executed':False}))
if __name__=='__main__':main()

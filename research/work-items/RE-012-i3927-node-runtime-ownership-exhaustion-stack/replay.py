#!/usr/bin/env python3
"""MIT. Static ownership proof; never executes the target. No required arguments."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import capstone as cs
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records, uleb
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64); MD.detail = True

def need(b, msg):
    if not b: raise ValueError(msg)

def sha(b): return hashlib.sha256(b).hexdigest()

class Image:
    def __init__(self):
        self.data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        need(sha(self.data)==PIN,'digest')
        self.sections = sections(self.data)
        self.fdes = {f['start']:f for f in eh_frame_records(self.data,self.sections)[1]}
        elf=ELFFile(io.BytesIO(self.data))
        self.rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    def offset(self,a,n=1):
        ss=[s for s in self.sections if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
        need(len(ss)==1,'file mapping');s=ss[0];return s['offset']+a-s['address']
    def read(self,a,n):
        o=self.offset(a,n);return self.data[o:o+n]
    def body(self,a,end):
        need(self.fdes[a]['end']==end,'FDE extent')
        ins=list(MD.disasm(self.read(a,end-a),a))
        need(sum(i.size for i in ins)==end-a,'full decode')
        return ins
    def rows(self,a):
        p=self.offset(self.fdes[a]['lsda']);d=self.data
        need(d[p]==255,'omitted LPStart');p+=1
        enc=d[p];p+=1
        if enc!=255:
            need(enc==155,'type encoding');_,p=uleb(d,p,len(d))
        need(d[p]==1,'call ULEB');n,p=uleb(d,p+1,len(d));end=p+n;rows=[]
        while p<end:
            vals=[]
            for _ in range(4):
                x,p=uleb(d,p,end);vals.append(x)
            x,n,l,act=vals;rows.append([a+x,a+x+n,a+l if l else 0,act])
        need(p==end,'LSDA boundary');return rows

BOUNDS={0x2a64130:0x2a64bd7,0x2b905a0:0x2b91042,0x2a02000:0x2a0206e,0x2a020b0:0x2a02157,0x2a01a40:0x2a01af7}
# Exact semantic anchors independently checked before equality with saved records.
ANCHORS={
0x2a02041:'call 0x2a020b0',0x2a020bc:'mov qword ptr [rsp], rax',
0x2a020eb:'mov edi, 0x50',0x2a020f6:'test rax, rax',0x2a020f9:'je 0x2a0212c',
0x2a0212c:'mov edi, 8',0x2a02131:'mov esi, 0x50',
0x2a020da:'movups xmm0, xmmword ptr [rdi]',0x2a020dd:'movups xmmword ptr [rsp + 0x38], xmm0',
0x2a020e2:'mov rax, qword ptr [rdi + 0x10]',0x2a020e6:'mov qword ptr [rsp + 0x48], rax',
0x2a01a44:'mov rbx, rdi',0x2a01a47:'cmp dword ptr [rdi + 8], 2',
0x2a01a4b:'jne 0x2a01a80',0x2a01a4d:'mov eax, dword ptr [rbx + 0x30]',
0x2a01a50:'test eax, eax',0x2a01a52:'je 0x2a01a5e',0x2a01a54:'cmp eax, 2',
0x2a01a57:'je 0x2a01a80',0x2a01a59:'cmp eax, 3',0x2a01a5c:'jne 0x2a01aac',
0x2a01a5e:'lea rdi, [rbx + 0x10]',0x2a01a62:'call 0x2325e00',
0x2a01a67:'mov rax, qword ptr [rbx + 0x10]',0x2a01a6b:'test rax, rax',
0x2a01a6e:'je 0x2a01a80',0x2a01a70:'mov rdi, qword ptr [rbx + 0x18]',
0x2a01a74:'imul rsi, rax, 0x38',0x2a01a80:'mov rsi, qword ptr [rbx + 0x38]',
0x2a01a84:'test rsi, rsi',0x2a01a87:'je 0x2a01a95',0x2a01a89:'mov rdi, qword ptr [rbx + 0x40]',
0x2a01a95:'mov esi, 0x50',0x2a01a9a:'mov rdi, rbx',
0x2a01aca:'mov rsi, qword ptr [rbx + 0x38]',0x2a01ace:'test rsi, rsi',
0x2a01ad1:'je 0x2a01adf',0x2a01ad3:'mov rdi, qword ptr [rbx + 0x40]',
0x2a01adf:'mov esi, 0x50',0x2a01ae4:'mov rdi, rbx',0x2a01af2:'call 0x63f0a50'}

def check(im):
    bodies={a:im.body(a,e) for a,e in BOUNDS.items()}
    ins={i.address:i for b in bodies.values() for i in b}
    rows={a:im.rows(a) for a in BOUNDS}
    used=set()
    def expect(pc,text):
        need(pc in ins and (ins[pc].mnemonic+' '+ins[pc].op_str).strip()==text, f'instruction {pc:x}');used.add(pc)
    def seq(pc,texts):
        for text in texts:
            expect(pc,text);pc+=ins[pc].size
        return pc
    def rip(pc,slot):
        i=ins[pc];need(i.mnemonic in ('lea','call','jmp') and len(i.operands)>0,'RIP instruction');op=i.operands[-1]
        need(op.type==cs.x86.X86_OP_MEM and op.mem.base==cs.x86.X86_REG_RIP and pc+i.size+op.mem.disp==slot,f'RIP {pc:x}');used.add(pc)
    def edge(owner,pc,landing,action):
        rr=[r for r in rows[owner] if r[0]<=pc<r[1]]
        need(len(rr)==1 and rr[0][2:]==[landing,action],f'LSDA {pc:x}')
    for pc,text in ANCHORS.items():expect(pc,text)
    for a,b in bodies.items():
        starts={i.address for i in b};end=BOUNDS[a]
        for i in b:
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type==cs.x86.X86_OP_IMM:
                need(i.operands[0].imm in starts,'branch boundary')
        for x,y,l,act in rows[a]:
            need(x in starts and (y in starts or y==end) and (not l or l in starts),'LSDA boundaries')
    seq(0x2a02009,['mov r14, rdi','mov rbx, qword ptr [rdi]','mov r15, qword ptr [rdi + 8]','lea rdi, [rsp + 0x30]'])
    rip(0x2a02018,0x64e00b8)
    seq(0x2a0201e,['movups xmm0, xmmword ptr [rsp + 0x30]','movups xmm1, xmmword ptr [rsp + 0x40]','movups xmm2, xmmword ptr [rsp + 0x50]','movaps xmmword ptr [rsp + 0x20], xmm2','movaps xmmword ptr [rsp + 0x10], xmm1','movaps xmmword ptr [rsp], xmm0','mov rsi, rsp','mov rdi, r14','call 0x2a020b0'])
    seq(0x2a020c0,['movups xmm0, xmmword ptr [rsi]','movups xmm1, xmmword ptr [rsi + 0x10]','movups xmm2, xmmword ptr [rsi + 0x20]','movups xmmword ptr [rsp + 8], xmm0','movups xmmword ptr [rsp + 0x18], xmm1','movups xmmword ptr [rsp + 0x28], xmm2'])
    rip(0x2a020f0,0x64df480)
    rip(0x2a020b5,0x6444bb8)
    need(im.rel[0x6444bb8]==0x2a01a40,'80-byte dispatch')
    need(im.rel[0x6444c48]==0x2a01b00,'distinct 64-byte dispatch control')
    for pc in (0x2a01a7a,0x2a01a8f,0x2a01aa6,0x2a01ad9,0x2a01ae9):rip(pc,0x64df4a0)
    need(im.rel[0x64df4a0]==0x635de30,'release binding')
    # Verify the entire stack aggregate is copied to the returned allocation.
    seq(0x2a020fb,['movups xmm0, xmmword ptr [rsp + 0x40]','movups xmmword ptr [rax + 0x40], xmm0','movups xmm0, xmmword ptr [rsp]','movups xmm1, xmmword ptr [rsp + 0x10]','movups xmm2, xmmword ptr [rsp + 0x20]','movups xmm3, xmmword ptr [rsp + 0x30]','movups xmmword ptr [rax + 0x30], xmm3','movups xmmword ptr [rax + 0x20], xmm2','movups xmmword ptr [rax + 0x10], xmm1','movups xmmword ptr [rax], xmm0'])
    paths=[]
    for owner,producer,join,drop,diagnostic,landing,virtual,sink,resume in [
      (0x2a64130,0x2a643cb,0x2a64a84,0x2ab0370,0x2a64ae1,0x2a64bb9,0x2a64bc4,0x2a64bcb,0x2a6465c),
      (0x2b905a0,0x2b9083b,0x2b90ee6,0x2c96930,0x2b90f43,0x2b91024,0x2b9102f,0x2b91036,0x2b90ad3)]:
        seq(producer,['call 0x2a02000','mov r14, rax','mov byte ptr [rbx + 0xc9], 0','mov ebp, 2',f'jmp {join:#x}'])
        seq(join,['mov rax, qword ptr [rsp + 0x60]','mov byte ptr [rax], 1','mov rdi, qword ptr [rsp + 0x58]',f'call {drop:#x}','cmp ebp, 2',f'je {diagnostic:#x}'])
        expect(diagnostic,'mov qword ptr [rsp + 0x20], r14')
        expect(diagnostic+26,'lea rdx, [rsp + 0x20]')
        expect(diagnostic+31,'mov esi, 0x2b')
        rip(diagnostic+36,0x64df6a0)
        edge(owner,diagnostic+36,landing,0)
        seq(landing,['mov r14, rax','mov rdi, qword ptr [rsp + 0x20]','mov rax, qword ptr [rdi]','call qword ptr [rax]',f'jmp {resume:#x}'])
        edge(owner,virtual,sink,1);rip(sink,0x64df4c0)
        tail=seq(resume,['mov rax, qword ptr [rsp + 0x18]','mov byte ptr [rax], 2'])
        if owner==0x2b905a0:
            expect(tail,'jmp 0x2b90ab8');tail=0x2b90ab8
        seq(tail,['mov byte ptr [rbx + 0x195], 2','mov rdi, r14','call 0x63f0a50'])
        paths.append(dict(owner=hex(owner),producer=hex(producer),join=hex(join),diagnostic=hex(diagnostic),landing=hex(landing),virtual=hex(virtual),resume=hex(resume)))
    edge(0x2a01a40,0x2a01abf,0x2a01ac7,0)
    # A previous helper assumed ff9b LSDA. This function actually uses ffff.
    need(im.read(im.fdes[0x2a01a40]['lsda'],2)==b'\xff\xff','destructor LSDA encoding')
    return dict(target=PIN,paths=paths,dispatch={'slot':hex(0x6444bb8),'destination':hex(im.rel[0x6444bb8]),'allocation_bytes':80}, bodies=[dict(start=hex(a),end=hex(BOUNDS[a]),fde=hex(im.fdes[a]['fde']),sha256=sha(im.read(a,BOUNDS[a]-a)),lsda=rows[a]) for a in BOUNDS],witnesses=[dict(pc=hex(pc),bytes=ins[pc].bytes.hex(),text=(ins[pc].mnemonic+' '+ins[pc].op_str).strip()) for pc in sorted(used)]),ins

def main():
    im=Image();record,ins=check(im);controls=0
    def rejected(mut):
        nonlocal controls
        try:check(mut)
        except (ValueError,KeyError):controls+=1;return
        raise AssertionError('corruption accepted')
    for w in record['witnesses']:
        pc=int(w['pc'],16);m=copy.copy(im);o=im.offset(pc);n=ins[pc].size
        m.data=im.data[:o]+b'\x90'*n+im.data[o+n:];rejected(m)
    for slot,target in [(0x6444bb8,0x2a01b00),(0x6444bb8,0x29f18a0),(0x64df4a0,0x2a01a40)]:
        m=copy.copy(im);m.rel=dict(im.rel);m.rel[slot]=target;rejected(m)
    for a in BOUNDS:
        m=copy.copy(im);m.fdes=copy.deepcopy(im.fdes);m.fdes[a]['end']-=1;rejected(m)
    # Same-sized LSDA corruption must fail the actual cleanup binding, not digest.
    for a,pc in [(0x2a64130,0x2a64b05),(0x2b905a0,0x2b90f67),(0x2a01a40,0x2a01abf)]:
        m=copy.copy(im);original=m.rows
        def changed(owner,a=a,pc=pc):
            rr=original(owner)
            if owner==a:
                for r in rr:
                    if r[0]<=pc<r[1]:r[2]=0
            return rr
        m.rows=changed;rejected(m)
    record['controls_rejected']=controls
    record['reader_sha256']={p:sha((ROOT/p).read_bytes()) for p in ('tools/elf_index.py','tools/fde_extents.py')}
    output=json.dumps(record,indent=2)+'\n'
    if '--write' in sys.argv:
        (HERE/'records.json').write_text(output, encoding="utf-8")
        (HERE/'raw.txt').write_text('\n'.join(f"{w['pc']} {w['bytes']} {w['text']}" for w in record['witnesses'])+'\n', encoding="utf-8")
    else:need((HERE/'records.json').read_text(encoding="utf-8")==output,'saved evidence equality')
    print(f'PASS: two stack receivers bound to 80-byte owner; {len(record["witnesses"])} instruction witnesses; {controls} corruption/boundary controls rejected; five FDEs authenticated')
if __name__=='__main__':main()

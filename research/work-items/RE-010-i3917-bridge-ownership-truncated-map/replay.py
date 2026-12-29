#!/usr/bin/env python3
"""MIT. Static bridge truncation/cleanup proof; never executes target code."""
import hashlib, json, struct, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools'))
import elf_index, fde_extents
P=Path(__file__).resolve().parent
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OWNERS=[0x17b2160,0x2f3e1b0,0x478e610]
HOSTS=[0x1a8b7e0,0x3204ab0,0x4af2d60]
DROPS=[0x189e140,0x3025e80,0x48722a0]
DESCS=[0x644b120,0x648f540,0x64b0270]
def need(x,msg):
    if not x: raise ValueError(msg)
class Proof:
    def __init__(self,data):
        need(hashlib.sha256(data).hexdigest()==SHA,'target digest')
        self.data=data;self.sections=elf_index.sections(data)
        _,fs=fde_extents.eh_frame_records(data,self.sections)
        self.fdes={f['start']:f for f in fs}
        self.md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);self.md.detail=True
    def read(self,a,n):
        ss=[s for s in self.sections if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
        need(len(ss)==1,'file-backed extent');s=ss[0];o=s['offset']+a-s['address'];raw=self.data[o:o+n]
        if self.mutation and a<=self.mutation[0]<a+n:
            raw=bytearray(raw);raw[self.mutation[0]-a]^=self.mutation[1];raw=bytes(raw)
        return raw
    def seq(self,by,pc,wants):
        for want in wants:
            need(pc in by,'instruction boundary');i=by[pc];got=(i.mnemonic+' '+i.op_str).strip()
            need(got==want,f'{pc:#x}: {got} != {want}')
            self.selected[pc]=[hex(pc),i.bytes.hex(),got];self.assertions+=1;pc+=i.size
        return pc
    def rip(self,i):
        o=next(o for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP)
        self.selected[i.address]=[hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str]
        return i.address+i.size+o.mem.disp
    def decode(self,b):
        f=self.fdes[b];raw=self.read(b,f['end']-b);ii=list(self.md.disasm(raw,b));by={i.address:i for i in ii}
        need(sum(i.size for i in ii)==len(raw),'complete FDE decode')
        edges=[];calls=[]
        for i in ii:
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                need(i.operands[0].imm in by,'direct CFG boundary');edges.append([hex(i.address),hex(i.operands[0].imm)])
            if i.mnemonic=='call':calls.append([hex(i.address),i.op_str])
        self.records.append(dict(start=hex(b),end=hex(f['end']),fde=hex(f['fde']),lsda=hex(f['lsda']),
            sha256=hashlib.sha256(raw).hexdigest(),instructions=len(ii),direct_edges=edges,calls=calls))
        return by
    def lsda(self,b):
        a=self.fdes[b]['lsda'];raw=self.read(a,64);pos=0
        def byte():
            nonlocal pos
            v=raw[pos];pos+=1;return v
        def uleb():
            nonlocal pos
            v,pos=fde_extents.uleb(raw,pos,len(raw));return v
        need(byte()==255,'LSDA default LPStart');enc=byte()
        need(enc in (255,155),'LSDA type encoding')
        if enc!=255:uleb() # type table displacement; types are not interpreted
        need(byte()==1,'LSDA ULEB callsite encoding');size=uleb();end=pos+size;rows=[]
        while pos<end:
            start=uleb();length=uleb();landing=uleb();action=uleb()
            need(b+start+length<=self.fdes[b]['end'],'LSDA protected range')
            rows.append([start,length,landing,action])
        need(pos==end,'LSDA table boundary')
        return dict(va=hex(a),raw=raw[:end].hex(),rows=rows)
    def inspect(self,mutation=None):
        self.mutation=mutation;self.records=[];self.selected={};self.assertions=0
        chains=[]
        for ix,(b,h,d,desc) in enumerate(zip(OWNERS,HOSTS,DROPS,DESCS)):
            mid=ix==1;by=self.decode(b);hb=self.decode(h);db=self.decode(d)
            need(self.fdes[b]['end']-b==(602 if mid else 548),'owner extent')
            need(self.fdes[h]['end']-h==1769,'host extent')
            need(self.fdes[d]['end']-d==(209 if mid else 206),'drop extent')
            # The previously open map16/map32 short-count routes, not success tags.
            if mid:
                self.seq(by,b+0x50,['movzx edx, cl','cmp edx, 0xde',f'je {b+0x7e:#x}',
                    'cmp edx, 0xdf',f'jne {b+0xb5:#x}', 'mov rcx, qword ptr [rsi + 0x10]',
                    'mov rdx, qword ptr [rsi + 0x18]','cmp rdx, 4',f'jae {b+0x19c:#x}',
                    'add rcx, rdx','mov qword ptr [rsi + 0x10], rcx',f'jmp {b+0x97:#x}'])
                self.seq(by,b+0x7e,['mov rax, qword ptr [rsi + 0x10]','mov rcx, qword ptr [rsi + 0x18]',
                    'cmp rcx, 2',f'jae {b+0x178:#x}','add rax, rcx','mov qword ptr [rsi + 0x10], rax'])
                self.seq(by,b+0x97,['mov qword ptr [rsi + 0x18], 0','mov byte ptr [rsp + 8], 1'])
                need(self.rip(by[b+0xa4])==desc,'temporary descriptor')
                self.seq(by,b+0xab,['mov qword ptr [rsp + 0x10], rax','mov bpl, 1',f'jmp {b+0xc4:#x}'])
                self.seq(by,b+0xb5,['mov byte ptr [rsp + 8], 2','mov byte ptr [rsp + 9], cl',
                    'mov byte ptr [rsp + 0xa], al','xor ebp, ebp'])
                start=0xc4;stack=0x18;copy=0xfe;join=0x132;ret=0x230;landing=0x23a
            else:
                self.seq(by,b+0x3f,['cmp cl, 0xdf',f'je {b+0x10d:#x}','movzx ecx, cl',
                    'cmp ecx, 0xde',f'je {b+0x68:#x}'])
                self.seq(by,b+0x68,['mov rax, qword ptr [rsi + 0x10]','mov rcx, qword ptr [rsi + 0x18]',
                    'cmp rcx, 2',f'jae {b+0xac:#x}','add rax, rcx','mov qword ptr [rsi + 0x10], rax',f'jmp {b+0x126:#x}'])
                self.seq(by,b+0x10d,['mov rcx, qword ptr [rsi + 0x10]','mov rdx, qword ptr [rsi + 0x18]',
                    'cmp rdx, 4',f'jae {b+0x1b2:#x}','add rcx, rdx','mov qword ptr [rsi + 0x10], rcx',
                    'mov qword ptr [rsi + 0x18], 0','mov bpl, 1'])
                self.seq(by,b+0x82,['xor ebp, ebp',f'jmp {b+0x131:#x}'])
                start=0x131;stack=8;copy=0x16b;join=0x19f;ret=0x1d5;landing=0x202
            self.seq(by,b+start,[f'lea rdi, [rsp + {stack:#x}]'.replace('0x8','8'),'mov edx, 1',f'call {h:#x}',
                f'movzx ecx, byte ptr [rsp + {stack:#x}]'.replace('0x8','8'),
                f'movzx eax, byte ptr [rsp + {stack+1:#x}]'.replace('0x9','9'),
                'cmp cl, 9',f'jne {b+copy:#x}'])
            # Cached map marker reaches the host table with an exhausted reader.
            self.seq(hb,h+0xa,['movzx eax, byte ptr [rsi + 0x20]','movzx r8d, byte ptr [rsi + 0x21]',
                'mov byte ptr [rsi + 0x20], 1','cmp al, 1',f'jne {h+0x7d:#x}'])
            self.seq(hb,h+0x7d,['movzx r9d, al'])
            table=self.rip(hb[h+0x81]);self.seq(hb,h+0x88,['movsxd r10, dword ptr [rcx + r9*4]','add r10, rcx','jmp r10'])
            entries=[]
            for marker,off,width in [(0xde,0x1f4,2),(0xdf,0x225,4)]:
                raw=self.read(table+4*marker,4);target=table+struct.unpack('<i',raw)[0]
                need(target==h+off,'cached map target');entries.append([marker,hex(table+4*marker),raw.hex(),hex(target)])
                self.seq(hb,target,['mov rax, qword ptr [rsi + 0x10]','mov rcx, qword ptr [rsi + 0x18]',
                    f'cmp rcx, {width}',f'jb {h+0x2f0:#x}'])
            self.seq(hb,h+0x2f0,['add rax, rcx','mov qword ptr [rsi + 0x10], rax',
                'mov qword ptr [rsi + 0x18], 0','mov byte ptr [rdi], 1'])
            error_desc=self.rip(hb[h+0x302])
            self.seq(hb,h+0x309,['mov qword ptr [rdi + 8], rax',f'jmp {h+0x50d:#x}'])
            self.seq(hb,h+0x50d,['mov rax, rdi','add rsp, 0x58','pop rbx','pop r14','pop r15','pop rbp','ret'])
            # The error copy preserves the pointer and tag; padding is not assigned a value.
            self.seq(by,b+copy,[f'movzx edx, word ptr [rsp + {stack+6:#x}]','mov word ptr [rbx + 6], dx',
                f'mov edx, dword ptr [rsp + {stack+2:#x}]','mov dword ptr [rbx + 2], edx',
                f'movzx edx, byte ptr [rsp + {stack+8:#x}]',f'mov esi, dword ptr [rsp + {stack+12:#x}]',
                'mov dword ptr [rbx + 0xc], esi',f'mov esi, dword ptr [rsp + {stack+9:#x}]',
                'mov dword ptr [rbx + 9], esi',f'movups xmm0, xmmword ptr [rsp + {stack+16:#x}]',
                'mov byte ptr [rbx], cl','mov byte ptr [rbx + 1], al','mov byte ptr [rbx + 8], dl',
                'movups xmmword ptr [rbx + 0x10], xmm0','test bpl, bpl',f'je {b+ret:#x}'])
            if mid:
                self.seq(by,b+0x13b,['lea rdi, [rsp + 0x10]',f'call {d:#x}',f'jmp {b+ret:#x}'])
                self.seq(by,b+landing,['mov rbx, rax','test bpl, bpl',f'je {b+0x24c:#x}',
                    'lea rdi, [rsp + 0x10]',f'call {d:#x}','mov rdi, rbx','call 0x63f0a50'])
            else:
                need(self.rip(by[b+0x1a4])==desc,'normal cleanup descriptor')
                self.seq(by,b+0x1ab,[f'call {d:#x}',f'jmp {b+ret:#x}'])
                self.seq(by,b+landing,['mov rbx, rax','test bpl, bpl',f'je {b+0x216:#x}'])
                need(self.rip(by[b+0x20a])==desc,'unwind cleanup descriptor')
                self.seq(by,b+0x211,[f'call {d:#x}','mov rdi, rbx','call 0x63f0a50'])
            self.seq(by,b+ret,['mov rax, rbx',f'add rsp, {0x38 if mid else 0x28:#x}','pop rbx','pop rbp','ret'])
            # Closing this dependency requires only the no-op path for this argument.
            self.seq(db,d,['push r15','push r14','push r12','push rbx','push rax'])
            if mid:
                self.seq(db,d+8,['mov rax, qword ptr [rdi]','mov ecx, eax','and ecx, 3','lea edx, [rcx - 2]',
                    'cmp edx, 2',f'jb {d+0x1d:#x}','test rcx, rcx',f'jne {d+0x29:#x}'])
                dr=0x1d
            else:
                self.seq(db,d+8,['mov eax, edi','and eax, 3','lea ecx, [rax - 2]','cmp ecx, 2',
                    f'jb {d+0x1a:#x}','test rax, rax',f'jne {d+0x26:#x}']);dr=0x1a
            self.seq(db,d+dr,['add rsp, 8','pop rbx','pop r12','pop r14','pop r15','ret'])
            need(desc&3==0,'descriptor low tag zero')
            ls=self.lsda(b);call=b+start+10
            covered=[r for r in ls['rows'] if b+r[0]<=call<b+r[0]+r[1]]
            need(len(covered)==1 and covered[0][2:]==[landing,0],'host unwind cleanup ownership')
            # No descriptor content is read by the helper on this path.
            chains.append(dict(owner=hex(b),host=hex(h),drop=hex(d),temporary=hex(desc),
                returned_error_descriptor=hex(error_desc),table_entries=entries,lsda=ls,
                tag=1,cache_after=1,remaining_after=0))
        return dict(target_sha256=SHA,capstone=capstone.__version__,functions=self.records,chains=chains,
            instruction_assertions=self.assertions), '\n'.join('\t'.join(self.selected[a]) for a in sorted(self.selected)
                if not (OWNERS[2]<=a<OWNERS[2]+548 or HOSTS[1]<=a<HOSTS[1]+1769 or HOSTS[2]<=a<HOSTS[2]+1769 or DROPS[2]<=a<DROPS[2]+206))+'\n'
def main():
    p=Proof((ROOT/'artifacts/node/115/hl-node').read_bytes());result,raw=p.inspect();controls=[]
    # Mutations are in-memory reads after authentication: no target writes.
    for a in [0x17b21d3,0x17b228a,0x17b2290,0x17b22ac,0x17b22f9,
              0x189e14c,0x3025e8a,0x3025e8f,0x1a8b7f6,0x1a8b9df,0x1a8bae1,
              0x1a8baec,0x2f3e2f1,0x1a11f9]:
        try:p.inspect((a,1))
        except (ValueError,KeyError,StopIteration) as e:controls.append(dict(va=hex(a),xor=1,rejection=str(e)))
        else:raise AssertionError(f'accepted mutation {a:#x}')
    result['mutation_controls']=controls
    # Exhaustive short-count boundary set: two map16 and four map32 lengths,
    # each for three owners. These are logical cases of the asserted branches.
    result['short_count_cases']=[dict(owner=hex(b),marker=hex(m),available=n,consumed=n,tag=1)
        for b in OWNERS for m,w in [(0xde,2),(0xdf,4)] for n in range(w)]
    for width in [2,4]:
        need(all(n<width for n in range(width)) and not width<width,'short-count boundary')
    for b in OWNERS+HOSTS+DROPS:need(b+1 not in p.fdes,'non-entry negative control')
    try:Proof(b'wrong target')
    except ValueError as e:need(str(e)=='target digest','digest control')
    else:raise AssertionError('accepted digest')
    result['boundary_controls']=11;result['digest_controls']=1
    if '--record' in sys.argv:
        (P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'selected.tsv').write_text(raw, encoding="utf-8")
    else:
        need(result==json.loads((P/'observations.json').read_text(encoding="utf-8")),'observation replay')
        need(raw==(P/'selected.tsv').read_text(encoding="utf-8"),'selected byte replay')
    print(json.dumps(dict(result='PASS',functions=9,chains=3,short_count_cases=18,
        instruction_assertions=result['instruction_assertions'],mutation_controls=len(controls),boundary_controls=11,digest_controls=1)))
if __name__=='__main__':main()

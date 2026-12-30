#!/usr/bin/env python3
"""MIT. Static instruction and CFG proof; never executes captured instructions."""
import bisect, hashlib, json, struct, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools'))
import elf_index, fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASES=[0x2860910,0x443f030,0x5ae1a80]
HOSTS=[0x1a8b7e0,0x3204ab0,0x4af2d60]
OWNERS=[0x17b2160,0x2f3e1b0,0x478e610]
P=Path(__file__).resolve().parent
def need(x,msg):
    if not x: raise ValueError(msg)
def inspect(data, mutation=None):
    need(hashlib.sha256(data).hexdigest()==SHA,'digest')
    ss=elf_index.sections(data); _,fs=fde_extents.eh_frame_records(data,ss)
    fdes={f['start']:f for f in fs}; starts=sorted(fdes)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    selected={}; records=[]; norms=[]; assertions=0
    def read(a,n):
        matches=[s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
        need(len(matches)==1,'file-backed range');s=matches[0]
        off=s['offset']+a-s['address'];raw=data[off:off+n]
        if mutation and a<=mutation[0]<a+n:
            raw=bytearray(raw);raw[mutation[0]-a]^=mutation[1];raw=bytes(raw)
        return raw
    def decode(base):
        f=fdes[base];raw=read(base,f['end']-base);rows=list(md.disasm(raw,base))
        need(sum(i.size for i in rows)==len(raw),'complete decode')
        by={i.address:i for i in rows};edges=[];refs=[]
        for i in rows:
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                need(i.operands[0].imm in by,'CFG instruction boundary')
                edges.append([hex(i.address),hex(i.operands[0].imm)])
            if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM:
                refs.append([hex(i.address),'call',hex(i.operands[0].imm)])
            for o in i.operands:
                if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
                    refs.append([hex(i.address),'rip',hex(i.address+i.size+o.mem.disp)])
        records.append(dict(start=hex(base),end=hex(f['end']),fde=hex(f['fde']),lsda=f['lsda'],
            sha256=hashlib.sha256(raw).hexdigest(),instructions=len(rows),edges=edges,references=refs))
        return raw,by
    def seq(by,pc,items):
        nonlocal assertions
        for want in items:
            need(pc in by,'sequence boundary');i=by[pc]
            got=(i.mnemonic+' '+i.op_str).strip()
            need(got==want,f'{pc:#x}: {got} != {want}')
            selected[pc]=f'{pc:#x}\t{i.bytes.hex()}\t{got}';pc+=i.size;assertions+=1
        return pc
    def rip(i):return i.address+i.size+i.operands[1].mem.disp
    arms=[];descriptors=[]
    for b,host in zip(BASES,HOSTS):
        raw,by=decode(b);need(len(raw)==789 and fdes[b]['lsda'] is None,'unit FDE')
        norm=bytearray(raw);masks=[]
        for off,k,n in [(0x17,1,4),(0x34,3,4),(0x2c3,3,4)]:
            norm[off+k:off+k+n]=bytes(n);masks.append([off+k,n])
        norms.append(bytes(norm));records[-1]['masks']=masks
        seq(by,b,['push r14','push rbx','sub rsp, 0x28','mov r14, rsi','mov rbx, rdi'])
        seq(by,b+0xd,['lea rdi, [rsp + 8]','mov edx, 1',f'call {host:#x}',
            'movzx ecx, byte ptr [rsp + 8]','movzx eax, byte ptr [rsp + 9]',
            'cmp cl, 9',f'jne {b+0xb4:#x}'])
        seq(by,b+0x2f,['movzx eax, al','mov eax, eax'])
        need(by[b+0x34].mnemonic=='lea' and by[b+0x34].op_str.startswith('rcx, [rip'), 'table address load')
        seq(by,b+0x3b,['movsxd rax, dword ptr [rcx + rax*4]','add rax, rcx','jmp rax'])
        need(by[b+0x2c3].mnemonic=='lea' and by[b+0x2c3].op_str.startswith('rax, [rip'), 'descriptor address load')
        table=rip(by[b+0x34]);targets=[table+v for v in struct.unpack('<6i',read(table,24))]
        need(all(t in by for t in targets),'variant table boundaries')
        records[-1]['table']={'va':hex(table),'raw':read(table,24).hex(),'targets':[hex(t) for t in targets]}
        seq(by,b+0xb4,['movzx edx, word ptr [rsp + 0xe]','mov word ptr [rbx + 6], dx',
            'mov edx, dword ptr [rsp + 0xa]','mov dword ptr [rbx + 2], edx',
            'movzx edx, byte ptr [rsp + 0x10]','mov esi, dword ptr [rsp + 0x14]',
            'mov dword ptr [rbx + 0xc], esi','mov esi, dword ptr [rsp + 0x11]',
            'mov dword ptr [rbx + 9], esi','movups xmm0, xmmword ptr [rsp + 0x18]',
            'mov byte ptr [rbx], cl','mov byte ptr [rbx + 1], al','mov byte ptr [rbx + 8], dl',
            'movups xmmword ptr [rbx + 0x10], xmm0',f'jmp {b+0x2ce:#x}'])
        for variant,entry in enumerate(targets):
            pc=seq(by,entry,['mov rax, qword ptr [r14 + 0x18]','test rax, rax',f'je {b+0x2b9:#x}',
                'mov rcx, qword ptr [r14 + 0x10]','dec rax','movzx esi, byte ptr [rcx]','inc rcx',
                'mov qword ptr [r14 + 0x10], rcx','mov qword ptr [r14 + 0x18], rax','mov al, 2','test sil, sil'])
            if variant==5:
                seq(by,pc,[f'js {b+0x2d9:#x}'])
                pc=seq(by,b+0x2d9,['mov cl, 0xe0','cmp sil, 0xdf',f'ja {b+0x2b5:#x}',
                    'cmp sil, 0x90',f'jae {b+0x2ef:#x}'])
                need(pc==b+0x2e7,'map fallthrough')
                seq(by,b+0x2ef,['cmp sil, 0xa0',f'jae {b+0x2fd:#x}'])
                pc=b+0x2fd
            else:
                pc=seq(by,pc,[f'jns {b+0x2b3:#x}','mov cl, 0xe0','cmp sil, 0xdf',f'ja {b+0x2b5:#x}',
                    'cmp sil, 0x90',f'jb {b+0x2e7:#x}','cmp sil, 0xa0',f'jb {b+0x2f5:#x}'])
            pc=seq(by,pc,['mov edx, esi','and dl, 0x1f','mov cl, 0xa0','cmp sil, 0xc0',
                f'jb {b+0x2bb:#x}','mov ecx, esi',f'jne {b+0x2bb:#x}',
                f'mov word ptr [rbx], {9+(variant<<8):#x}' if variant else 'mov word ptr [rbx], 9',
                f'jmp {b+0x2ce:#x}'])
            arms.append({'wrapper':hex(b),'variant':variant,'entry':hex(entry)})
        seq(by,b+0x2b3,['xor ecx, ecx','mov edx, esi',f'jmp {b+0x2bb:#x}','xor eax, eax',
            'mov byte ptr [rbx], al','mov byte ptr [rbx + 1], cl','mov byte ptr [rbx + 2], dl'])
        seq(by,b+0x2e7,['and sil, 0xf','mov cl, 0x80',f'jmp {b+0x2b5:#x}'])
        seq(by,b+0x2f5,['and sil, 0xf','mov cl, 0x90',f'jmp {b+0x2b5:#x}'])
        desc=rip(by[b+0x2c3]);descriptors.append({'wrapper':hex(b),'va':hex(desc),'raw':read(desc,24).hex()})
        seq(by,b+0x2ca,['mov qword ptr [rbx + 8], rax','mov rax, rbx','add rsp, 0x28','pop rbx','pop r14','ret'])
    need(len(set(norms))==1,'structural sibling agreement')
    need(len({x['raw'] for x in descriptors})==1,'descriptor prefix agreement')
    for b,target in zip(OWNERS,BASES):
        raw,by=decode(b);middle=b==OWNERS[1]
        if middle:
            seq(by,b+0x50,['movzx edx, cl','cmp edx, 0xde',f'je {b+0x7e:#x}',
                'cmp edx, 0xdf',f'jne {b+0xb5:#x}'])
            seq(by,b+0x6b,['cmp rdx, 4',f'jae {b+0x19c:#x}',
                'add rcx, rdx','mov qword ptr [rsi + 0x10], rcx',f'jmp {b+0x97:#x}'])
            seq(by,b+0x86,['cmp rcx, 2',f'jae {b+0x178:#x}',
                'add rax, rcx','mov qword ptr [rsi + 0x10], rax'])
            seq(by,b+0x97,['mov qword ptr [rsi + 0x18], 0'])
        else:
            seq(by,b+0x3f,['cmp cl, 0xdf',f'je {b+0x10d:#x}','movzx ecx, cl',
                'cmp ecx, 0xde',f'je {b+0x68:#x}'])
            seq(by,b+0x70,['cmp rcx, 2',f'jae {b+0xac:#x}',
                'add rax, rcx','mov qword ptr [rsi + 0x10], rax',f'jmp {b+0x126:#x}'])
            seq(by,b+0x115,['cmp rdx, 4',f'jae {b+0x1b2:#x}',
                'add rcx, rdx','mov qword ptr [rsi + 0x10], rcx'])
            seq(by,b+0x126,['mov qword ptr [rsi + 0x18], 0'])
        count16=0x178 if middle else 0xac;count32=0x19c if middle else 0x1b2
        callentry=b+(0x224 if middle else 0xcf);error=b+(0x1b5 if middle else 0x1cf)
        pc=seq(by,b+count16,['add rcx, -2','movzx edx, word ptr [rax]','rol dx, 8','add rax, 2',
            'mov qword ptr [rsi + 0x10], rax','mov qword ptr [rsi + 0x18], rcx','movzx eax, dx',
            'cmp eax, 1',f'jne {error:#x}'])
        if middle:seq(by,pc,[f'jmp {callentry:#x}'])
        else:need(pc==callentry,'map16 fallthrough')
        seq(by,b+count32,['add rdx, -4','mov eax, dword ptr [rcx]','add rcx, 4','bswap eax',
            'mov qword ptr [rsi + 0x10], rcx','mov qword ptr [rsi + 0x18], rdx',
            'cmp eax, 1',f'je {callentry:#x}'])
        seq(by,error,['mov byte ptr [rbx], 4','mov dword ptr [rbx + 4], eax'])
        seq(by,callentry,['mov byte ptr [rsi + 0x20], 1','mov rdi, rbx',f'call {target:#x}'])
        if middle:
            seq(by,b+0x21c,['movzx eax, al','cmp eax, 1',f'jne {error:#x}'])
            seq(by,b+0x47,['cmp cl, 0x80',f'je {b+0x21c:#x}'])
            seq(by,b+0x213,['cmp cl, 0x80',f'jne {b+0x50:#x}'])
        else:
            seq(by,b+0x53,['cmp ecx, 0x80',f'jne {b+0x82:#x}','movzx eax, al',
                'cmp eax, 1',f'je {callentry:#x}',f'jmp {error:#x}'])
    incoming=[];rejected=[]
    for s in ss:
        if s['type']==8 or not s['flags']&4:continue
        raw=read(s['address'],s['size']);pos=-1
        while True:
            pos=raw.find(b'\xe8',pos+1)
            if pos<0 or pos+5>len(raw):break
            va=s['address']+pos;t=va+5+struct.unpack_from('<i',raw,pos+1)[0]
            if t not in BASES:continue
            ix=bisect.bisect_right(starts,va)-1;f=fdes[starts[ix]] if ix>=0 else None
            if not f or va>=f['end']:rejected.append(hex(va));continue
            rows=list(md.disasm(read(f['start'],f['end']-f['start']),f['start']))
            if not any(i.address==va and i.mnemonic=='call' for i in rows):rejected.append(hex(va));continue
            incoming.append([hex(f['start']),hex(va),hex(t)])
    need(incoming==[[hex(OWNERS[0]),'0x17b2236',hex(BASES[0])],
        [hex(OWNERS[1]),'0x2f3e3db',hex(BASES[1])],[hex(OWNERS[2]),'0x478e6e6',hex(BASES[2])]],'incoming closure')
    for b in BASES:need(b+1 not in fdes and b+789 not in fdes,'non-entry boundary controls')
    return {'target_sha256':SHA,'capstone':capstone.__version__,'functions':records,'arms':arms,
        'descriptors':descriptors,'incoming':incoming,'rejected_rel32':rejected,
        'normalized_unit_sha256':hashlib.sha256(norms[0]).hexdigest(),
        'instruction_assertions':assertions,'boundary_controls':6},'va\tbytes\tinstruction\n'+'\n'.join(selected[k] for k in sorted(selected) if not (BASES[1]<=k<BASES[1]+789 or BASES[2]<=k<BASES[2]+789 or OWNERS[2]<=k<fdes[OWNERS[2]]['end']))+'\n'
def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();result,raw=inspect(data)
    controls=[]
    # Corrupt only the analysis read view, after authenticating the immutable input.
    # Each selected opcode/immediate tests the actual proof, not the SHA guard.
    for va in [0x2860938,0x2860966,0x2860975,0x2860990,0x28609ab,
               0x28609d3,0x2860bca,0x2860bd2,0x2860bfa,
               0x17b21d3,0x17b2216,0x17b2228,0x17b2232,0x17b2331,
               0x2f3e35d,0x2f3e3d1,0x5f7b74,0x644b128]:
        try:inspect(data,(va,1))
        except ValueError as e:controls.append({'va':hex(va),'xor':1,'rejection':str(e)})
        else:raise AssertionError(f'mutation accepted {va:#x}')
    result['mutation_controls']=controls
    try:inspect(b'bad target')
    except ValueError as e:need(str(e)=='digest','negative digest')
    else:raise AssertionError('digest accepted')
    if '--record' in sys.argv:
        (P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'selected.tsv').write_text(raw, encoding="utf-8")
    else:
        need(result==json.loads((P/'observations.json').read_text(encoding="utf-8")),'observation replay')
        need(raw==(P/'selected.tsv').read_text(encoding="utf-8"),'raw replay')
    print(json.dumps({'result':'PASS','functions':6,'suffix_arms':18,'caller_edges':len(result['incoming']),
        'instruction_assertions':result['instruction_assertions'],'boundary_controls':6,'digest_controls':1,'mutation_controls':len(controls)}))
if __name__=='__main__':main()

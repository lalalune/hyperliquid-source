"""MIT. Static ownership handoff proof; never execute/emulate the captured ELF."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import capstone as cs
from elftools.elf.elffile import ELFFile
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
spec = importlib.util.spec_from_file_location('lsda', ROOT/'research/work-items/RE-002-node115-elf-relro-lsda/census.py')
lsda = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lsda)
BOUNDS = {0x5ab4390: 0x5ab5b4d, 0x5a423a0: 0x5a42400, 0x5cf1ce0: 0x5cf1d0b}
RANGES = [(0x5ab522a,0x5ab527c),(0x5ab52dd,0x5ab5317),
          (0x5ab5362,0x5ab53a4),(0x5ab53f0,0x5ab5403),
          (0x5ab598b,0x5ab59a6),(0x5ab5aa0,0x5ab5b00),
          (0x5a423a0,0x5a42400),(0x5cf1ce0,0x5cf1d0b)]
def need(v, msg):
    if not v: raise ValueError(msg)

def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    def read(va,n):
        for s in elf.iter_sections():
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
                off=s['sh_offset']+va-s['sh_addr']; return data[off:off+n]
        raise ValueError('unmapped range')
    fdes=lsda.eh_frame_records(data)[1]
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); md.detail=True
    code={}; fs=[]
    for a,b in BOUNDS.items():
        f=next(f for f in fdes if f['start']==a)
        need(f['end']==b,'FDE extent')
        ins=list(md.disasm(read(a,b-a),a))
        need(sum(i.size for i in ins)==b-a,'complete FDE decode')
        code.update({i.address:i for i in ins}); fs.append(f)
    def anchor(a,m,o):
        i=code[a]; need((i.mnemonic,i.op_str)==(m,o),f'anchor {a:x}')
    # Register/stack handoff and the complete small cleanup helpers.
    anchors=[
      (0x5ab522a,'mov','qword ptr [rsp + 0x38], rax'),
      (0x5ab522f,'mov','qword ptr [rsp + 0x40], rdx'),
      (0x5ab5234,'lea','rcx, [rdx + 0x240]'),
      (0x5ab523b,'lea','rsi, [rdx + 0x160]'),
      (0x5ab5242,'test','al, 1'),(0x5ab5244,'cmovne','rcx, rsi'),
      (0x5ab5248,'cmp','dword ptr [rcx + 0x90], 0x3b9aca00'),
      (0x5ab5252,'je','0x5ab598b'),
      (0x5ab5267,'mov','qword ptr [rsp + 0x50], rax'),
      (0x5ab526c,'mov','qword ptr [rsp + 0x58], rdx'),
      (0x5ab5271,'mov','qword ptr [rsp + 0x60], 2'),
      (0x5ab527a,'jmp','0x5ab5289'),
      (0x5ab527c,'lea','rdi, [rsp + 0x50]'),(0x5ab5281,'xor','esi, esi'),
      (0x5ab52dd,'mov','rax, qword ptr [rsp + 0x50]'),
      (0x5ab52e2,'mov','rcx, qword ptr [rsp + 0x58]'),
      (0x5ab52e7,'mov','rdx, qword ptr [rsp + 0x60]'),
      (0x5ab52ff,'mov','qword ptr [rsp + 0xc0], rax'),
      (0x5ab5307,'mov','qword ptr [rsp + 0xc8], rcx'),
      (0x5ab530f,'mov','qword ptr [rsp + 0xd0], rdx'),
      (0x5ab5362,'lea','r14, [rsp + 0x200]'),
      (0x5ab536a,'lea','rsi, [rsp + 0xc0]'),
      (0x5ab5379,'mov','edx, 0xb8'),(0x5ab537e,'mov','rdi, r14'),
      (0x5ab5381,'call','r15'),(0x5ab5384,'lea','rdi, [rbx + 0x170]'),
      (0x5ab538b,'mov','edx, 0xb8'),(0x5ab5390,'mov','rsi, r14'),
      (0x5ab5393,'call','r15'),(0x5ab5396,'lea','r15, [rbx + 0x170]'),
      (0x5ab539d,'lea','r14, [rbx + 0x1e0]'),
      (0x5ab53f0,'mov','rdi, r14'),(0x5ab53f8,'call','0x5ab3a50'),
      (0x5ab5aa0,'jmp','0x5ab5ac4'),(0x5ab5aa2,'mov','r12, rax'),
      (0x5ab5aa5,'mov','rdi, r15'),(0x5ab5aa8,'call','0x5a423a0'),
      (0x5ab5abc,'jmp','0x5ab5af4'),
      (0x5ab5ac4,'mov','r12, rax'),(0x5ab5ad6,'jmp','0x5ab5af4'),
      (0x5ab5ad8,'mov','r12, rax'),(0x5ab5adb,'lea','rdi, [rsp + 0x38]'),
      (0x5ab5ae0,'call','0x5cf1ce0'),
      (0x5ab5af4,'mov','word ptr [rbx + 0x229], 0x200'),
      (0x5a423a4,'mov','rbx, rdi'),(0x5a423a7,'add','rdi, 8'),
      (0x5a423ab,'cmp','byte ptr [rbx], 0'),(0x5a423ae,'je','0x5a423c1'),
      (0x5a423b0,'mov','rax, qword ptr [rdi]'),(0x5a423b3,'lock dec','qword ptr [rax]'),
      (0x5a423b7,'jne','0x5a423d0'),(0x5a423bf,'jmp','0x5a423d0'),
      (0x5a423c1,'mov','rax, qword ptr [rdi]'),(0x5a423c4,'lock dec','qword ptr [rax]'),
      (0x5a423c8,'jne','0x5a423d0'),(0x5a423d0,'add','rbx, 0x10'),
      (0x5a423d4,'mov','rdi, rbx'),(0x5a423de,'jmp','0x5a52490'),
      (0x5a423e3,'mov','r14, rax'),(0x5a423e6,'add','rbx, 0x10'),
      (0x5a423ea,'mov','rdi, rbx'),(0x5a423ed,'call','0x5a52490'),
      (0x5a423f2,'mov','rdi, r14'),(0x5a423f5,'call','0x63f0a50'),
      (0x5cf1ce0,'mov','rax, rdi'),(0x5cf1ce3,'add','rdi, 8'),
      (0x5cf1ce7,'cmp','byte ptr [rax], 0'),(0x5cf1cea,'je','0x5cf1cfb'),
      (0x5cf1cec,'mov','rax, qword ptr [rdi]'),(0x5cf1cef,'lock dec','qword ptr [rax]'),
      (0x5cf1cf3,'jne','0x5cf1d0a'),(0x5cf1cfb,'mov','rax, qword ptr [rdi]'),
      (0x5cf1cfe,'lock dec','qword ptr [rax]'),(0x5cf1d02,'jne','0x5cf1d0a'),
      (0x5cf1d0a,'ret','')]
    for a,m,o in anchors: anchor(a,m,o)
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    slots={0x64e0848:0x5cf2b50,0x64e1438:0x5cf1ee0,0x64e0510:0x5ca0d20,
           0x64dfdc8:0x5ce8da0,0x64dfdb8:0x5ce86d0,0x64df4c0:0x1680cab}
    for a,t in slots.items(): need(rel[a]['r_info_type']==8 and rel[a]['r_addend']==t,'relative binding')
    def slot(a,s,m='call'):
        i=code[a]; op=i.operands[-1]
        need(i.mnemonic==m and op.type==cs.x86.X86_OP_MEM and op.mem.base==cs.x86.X86_REG_RIP and a+i.size+op.mem.disp==s,'RIP slot')
    for a,s in [(0x5ab5224,0x64e0848),(0x5ab5283,0x64e1438),(0x5ab53d0,0x64e0510),
                (0x5a423b9,0x64dfdc8),(0x5a423ca,0x64dfdb8),
                (0x5a423fa,0x64df4c0),(0x5ab5abe,0x64df4c0),(0x5ab5b1f,0x64df4c0)]: slot(a,s)
    slot(0x5cf1cf5,0x64dfdc8,'jmp'); slot(0x5cf1d04,0x64dfdb8,'jmp')
    slot(0x5ab5372,0x64df508,'mov')
    r=rel[0x64df508]; syms=elf.get_section(elf.get_section_by_name('.rela.dyn')['sh_link'])
    need(r['r_info_type']==6 and syms.get_symbol(r['r_info_sym']).name=='memcpy','copy import')
    sec=next(s for s in lsda.sections(data) if s['name']=='.gcc_except_table')
    need(sec['offset']==sec['address'],'LSDA mapping')
    tables={f['start']:lsda.decode(data,f['lsda'],sec['address']+sec['size'])[1] for f in fs if f['lsda']}
    def edge(base,a,pad,action):
        rows=[r for r in tables[base] if base+r[0]<=a<base+r[0]+r[1]]
        need(len(rows)==1,'unique call interval'); r=rows[0]
        need(a+code[a].size<=base+r[0]+r[1],'whole call in interval')
        need((base+r[2] if r[2] else 0,r[3])==(pad,action),'LSDA ownership edge')
        need(not pad or pad in code,'landing pad boundary')
        return [hex(a),hex(base+r[0]),hex(base+r[0]+r[1]),hex(pad),action]
    edges=[]
    for a,pad,act in [(0x5ab51cd,0x5ab5aa0,0),(0x5ab51e5,0x5ab5ac4,0),
       (0x5ab5224,0x5ab5ac4,0),(0x5ab5283,0x5ab5ac4,0),
       (0x5ab5381,0,0),(0x5ab5393,0,0),
       (0x5ab53d0,0x5ab5aa2,0),(0x5ab53f8,0x5ab5aa2,0),
       (0x5ab5421,0x5ab5aa2,0),(0x5ab599e,0x5ab5ad8,0),
       (0x5ab5aa8,0x5ab5abe,1),(0x5ab5ae0,0x5ab5b1f,1)]: edges.append(edge(0x5ab4390,a,pad,act))
    for a,pad,act in [(0x5a423b9,0x5a423e3,0),(0x5a423ca,0x5a423e3,0),
                       (0x5a423ed,0x5a423fa,1)]: edges.append(edge(0x5a423a0,a,pad,act))
    # Enumerate cleanup paths to the common state store; no captured execution.
    def path(a):
        visited=[]; calls=[]
        while a!=0x5ab5af4:
            need(a not in visited,'acyclic cleanup'); visited.append(a); i=code[a]
            if i.mnemonic=='call': calls.append([hex(a),i.op_str])
            if i.mnemonic=='jmp': a=i.operands[0].imm
            else:
                need(not i.mnemonic.startswith('j') and i.mnemonic not in ('ret','ud2'),'straight cleanup')
                a+=i.size
        return {'entry':hex(visited[0]),'calls':calls,'join':hex(a)}
    paths=[path(a) for a in [0x5ab5aa0,0x5ab5ac4,0x5ab5aa2,0x5ab5ad8]]
    need([p['calls'] for p in paths]==[[],[],[['0x5ab5aa8','0x5a423a0']],[['0x5ab5ae0','0x5cf1ce0']]],'staged release order')
    # Compose final field coordinates from decoded copy destination and helper operands.
    base=code[0x5ab5384].operands[1].mem.disp
    ptr=base+code[0x5a423a7].operands[1].imm
    timer=base+code[0x5a423d0].operands[1].imm
    size=code[0x5ab538b].operands[1].imm
    need((base,ptr,timer,size)==(0x170,0x178,0x180,0xb8),'frame ownership coordinates')
    # No call other than the two imported copies can interrupt the transfer interval.
    transfer=[i.address for i in code.values() if 0x5ab5289<=i.address<0x5ab5396 and i.mnemonic=='call']
    need(transfer==[0x5ab5381,0x5ab5393],'copy-only transfer')
    windows=[]
    for a,b in RANGES:
        need(a in code and (b in code or b in BOUNDS.values()),'window boundary')
        windows.append({'start':hex(a),'end':hex(b),'hex':read(a,b-a).hex(),
            'instructions':[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in code.values() if a<=i.address<b]})
    return dict(target_sha256=SHA,fdes=fs,lsda_edges=edges,cleanup_paths=paths,
       frame_layout=dict(base=hex(base),shared_pointer=hex(ptr),timer=hex(timer),copy_size=hex(size)),
       slots={hex(a):hex(b) for a,b in slots.items()},copy_import='memcpy:R_X86_64_GLOB_DAT',windows=windows)

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(hashlib.sha256(data).hexdigest()==SHA,'target digest')
    result=inspect(data)
    if '--record' in sys.argv: (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: need(result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'replay equality')
    controls=[('stack-handle-pointer',0x5ab522f+4,0x48),
      ('context-variant-selector',0x5ab5242+1,2),
      ('uninitialized-timer-tag',0x5ab5271+8,3),
      ('copy-extent',0x5ab538b+1,0xb0),('frame-destination',0x5ab5384+3,0x78),
      ('cleanup-argument',0x5ab5aa5+2,0xf7),('stack-cleanup-base',0x5ab5adb+4,0x40),
      ('sleep-timer-offset',0x5a423d0+3,0x18),('handle-refcount-branch',0x5cf1cf3,0x74),
      ('sleep-unwind-timer-call',0x5a423ed+1,0x9f)]
    rejected=[]
    for name,va,value in controls:
        altered=bytearray(data); off=va-0x1000
        need(altered[off]!=value,'nontrivial mutation')
        altered[off]=value
        try: inspect(altered)
        except (ValueError,KeyError): rejected.append(name)
        else: raise ValueError('accepted structural mutation '+name)
    # Independently challenge half-open EH bounds and landing-pad alignment.
    pos=0x3eea60+2
    _,pos=lsda.uleb(data,pos,len(data))  # typed LSDA type-table distance
    need(data[pos]==1,'ULEB call-site encoding')
    length,pos=lsda.uleb(data,pos+1,len(data)); end=pos+length
    fields={}
    while pos<end:
        start,pos=lsda.uleb(data,pos,end)
        npos=pos; _,pos=lsda.uleb(data,pos,end)
        ppos=pos; _,pos=lsda.uleb(data,pos,end)
        _,pos=lsda.uleb(data,pos,end)
        fields[0x5ab4390+start]=(npos,ppos)
    for name,off,delta in [('EH-call-end',fields[0x5ab53c9][0],-1),
                           ('EH-pad-mid-instruction',fields[0x5ab598b][1],1)]:
        altered=bytearray(data); altered[off]+=delta
        try: inspect(altered)
        except (ValueError,KeyError): rejected.append(name)
        else: raise ValueError('accepted EH mutation '+name)
    print(json.dumps(dict(target_sha256=SHA,fdes=3,lsda_edges=len(result['lsda_edges']),
       cleanup_paths=len(result['cleanup_paths']),structural_controls_rejected=rejected,
       captured_execution=False,capstone=cs.__version__),sort_keys=True))
if __name__=='__main__': main()

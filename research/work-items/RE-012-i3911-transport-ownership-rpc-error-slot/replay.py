"""MIT. Static proof of the RPC body cleanup's slot-zero owner; no target execution."""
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
PARSER = ROOT/'research/work-items/RE-002-node115-elf-relro-lsda/census.py'
spec = importlib.util.spec_from_file_location('lsda', PARSER)
lsda = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lsda)
BOUNDS = {0x5ab4390:0x5ab5b4d, 0x5ab3a50:0x5ab3b81,
          0x4ece740:0x4ece7a4, 0x4ece680:0x4ece712, 0x4ecdcc0:0x4ecdd25}
RANGES = [(0x4ece685,0x4ece6e7),(0x4ece77b,0x4ece789),
          (0x5ab3b01,0x5ab3b34),(0x5ab53f8,0x5ab5409),
          (0x5ab5427,0x5ab5485),(0x5ab54c7,0x5ab551c),
          (0x5ab5a6f,0x5ab5a80)]

def need(ok, message):
    if not ok: raise ValueError(message)

def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    def off(a,n=1):
        for s in elf.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
                return s['sh_offset']+a-s['sh_addr']
        raise ValueError('unmapped range')
    def read(a,n):
        p=off(a,n);return data[p:p+n]
    fs={f['start']:f for f in lsda.eh_frame_records(data)[1]}
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    code={}
    for a,b in BOUNDS.items():
        need(fs[a]['end']==b,'FDE extent')
        ins=list(md.disasm(read(a,b-a),a))
        need(sum(i.size for i in ins)==b-a,'complete FDE decode')
        code.update({i.address:i for i in ins})
    def ins(a,m,o):
        need((code[a].mnemonic,code[a].op_str)==(m,o),f'anchor {a:x}')
    anchors=[
        (0x4ece685,'lea','rax, [rip + 0x15cfe4c]'),
        (0x4ece68c,'mov','qword ptr [rsp], rax'),
        (0x4ece6aa,'mov','qword ptr [rsp + 0x38], rdi'),
        (0x4ece6af,'mov','edi, 0x40'),
        (0x4ece6ba,'test','rax, rax'),(0x4ece6bd,'je','0x4ece6e7'),
        (0x4ece6bf,'movups','xmm0, xmmword ptr [rsp]'),
        (0x4ece6de,'movups','xmmword ptr [rax], xmm0'),
        (0x4ece6e1,'add','rsp, 0x40'),(0x4ece6e5,'pop','rbx'),(0x4ece6e6,'ret',''),
        (0x4ece77b,'mov','rdi, rbx'),(0x4ece77e,'call','0x4ece680'),
        (0x4ece783,'add','rsp, 0x70'),(0x4ece787,'pop','rbx'),(0x4ece788,'ret',''),
        (0x5ab3b01,'mov','rdi, rdx'),(0x5ab3b04,'call','0x4ece740'),
        (0x5ab3b09,'mov','rdx, rax'),(0x5ab3b0c,'mov','eax, 1'),
        (0x5ab3b11,'mov','byte ptr [rbx + 0x40], 1'),(0x5ab3b15,'jmp','0x5ab3b28'),
        (0x5ab3b17,'xor','eax, eax'),(0x5ab3b23,'mov','eax, 2'),
        (0x5ab53f8,'call','0x5ab3a50'),(0x5ab53fd,'mov','r14, rax'),
        (0x5ab5400,'mov','rbp, rdx'),(0x5ab5403,'cmp','rax, 2'),
        (0x5ab5407,'jne','0x5ab542f'),
        (0x5ab5427,'movzx','r14d, al'),(0x5ab542b,'or','r14, 2'),
        (0x5ab542f,'cmp','r14, 3'),(0x5ab5433,'je','0x5ab5846'),
        (0x5ab547f,'cmp','r14, 2'),(0x5ab5483,'jne','0x5ab54d1'),
        (0x5ab54c7,'call','0x5aa9050'),(0x5ab54cc,'mov','rbp, rax'),
        (0x5ab54cf,'jmp','0x5ab551c'),
        (0x5ab54e4,'call','0x5c842e0'),(0x5ab5517,'call','0x5c84210'),
        (0x5ab5a6f,'mov','r12, rax'),(0x5ab5a72,'test','r14, r14'),
        (0x5ab5a75,'je','0x5ab5ac7'),(0x5ab5a77,'mov','rax, qword ptr [rbp]'),
        (0x5ab5a7b,'mov','rdi, rbp'),(0x5ab5a7e,'call','qword ptr [rax]')]
    for a,m,o in anchors: ins(a,m,o)
    # Nothing between the table load and object-header store may redefine the
    # table-bearing XMM0 after its reload, nor the allocation's RAX.
    for a,b,regs in [(0x4ece6c3,0x4ece6de,{'rax','xmm0'}),
                     (0x4ece783,0x4ece789,{'rax'}),
                     (0x5ab3b28,0x5ab3b34,{'rax','rdx'})]:
        for i in code.values():
            if a<=i.address<b:
                need(not ({i.reg_name(r) for r in i.regs_access()[1]} & regs),'return/header clobber')
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    table=0x649e4d8
    need(code[0x4ece685].address+code[0x4ece685].size+code[0x4ece685].disp==table,'table LEA')
    need(rel[table]['r_info_type']==8 and rel[table]['r_addend']==0x4ecdcc0,'slot-zero RELATIVE')
    need(int.from_bytes(read(table,8),'little')==0,'unrelocated slot-zero word')
    # Enumerate all normal CFG arms between tag dispatch and the timed interval.
    # Calls are opaque SysV ABI edges, never executed or emulated.
    routes=[]
    for tag in range(4):
        def walk(a,path):
            need(a not in path,'acyclic bounded CFG')
            if a in (0x5ab5846,0x5ab5485,0x5ab54df):
                routes.append({'tag':tag,'destination':hex(a),'path':[hex(x) for x in path]});return
            i=code[a];path=path+[a];n=a+i.size
            need(not ({i.reg_name(r) for r in i.regs_access()[1]} & {'r14','r14d','rbp','ebp'}),'saved owner clobber')
            if a==0x5ab5433: walk(i.operands[0].imm if tag==3 else n,path)
            elif a==0x5ab5483: walk(i.operands[0].imm if tag!=2 else n,path)
            elif i.mnemonic=='jmp': walk(i.operands[0].imm,path)
            elif i.mnemonic in ('je','jne'):
                walk(i.operands[0].imm,path);walk(n,path)
            else: walk(n,path)
        walk(0x5ab542f,[])
    for r in routes:
        need(r['destination']==hex({0:0x5ab54df,1:0x5ab54df,2:0x5ab5485,3:0x5ab5846}[r['tag']]),'tag destination')
    # Prove the full call-site interval and unique incoming LSDA edge to pad.
    sec=next(s for s in lsda.sections(data) if s['name']=='.gcc_except_table')
    f=fs[0x5ab4390];sites=lsda.decode(data,f['lsda'],sec['address']+sec['size'])[1]
    incoming=[s for s in sites if s[2] and f['start']+s[2]==0x5ab5a6f]
    need(len(incoming)==1,'unique landing interval')
    row=incoming[0];lo=f['start']+row[0];hi=lo+row[1]
    need((lo,hi,row[3])==(0x5ab54df,0x5ab551c,0),'LSDA bounds/action')
    for a in (0x5ab54e4,0x5ab5517):
        need(lo<=a and a+code[a].size<=hi,'whole throwing call')
    need(lo in code and hi in code and 0x5ab5a6f in code,'LSDA instruction boundaries')
    for i in code.values():
        if lo<=i.address<hi:
            need(not ({i.reg_name(r) for r in i.regs_access()[1]} & {'r14','r14d','rbp','ebp'}),'interval owner clobber')
    snippets=[]
    for a,b in RANGES:
        rows=[i for i in code.values() if a<=i.address<b]
        need(sum(i.size for i in rows)==b-a,'snippet boundary')
        snippets.append({'start':hex(a),'end':hex(b),'file_offset':hex(off(a)),
                         'instructions':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in rows]})
    return {'fdes':[fs[a] for a in BOUNDS], 'ranges':snippets,
            'slot':{'va':hex(table),'type':8,'addend':hex(rel[table]['r_addend'])},
            'lsda_interval':[hex(lo),hex(hi),hex(0x5ab5a6f)],'routes':routes,
            'cleanup_by_tag':{'0':'skip slot-zero','1':'call 0x4ecdcc0',
                              '2':'bypasses timed interval','3':'pending bypasses timed interval'}}

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(hashlib.sha256(data).hexdigest()==SHA,'target digest')
    result=inspect(data)
    # Deliberately bypass digest gate for structural negative controls.
    mutations=[('error tag',0x5ab3b0d,2),('owner register',0x5ab5402,0xd6),
               ('timeout branch',0x5ab5483,0x74),('cleanup guard',0x5ab5a75,0x75),
               ('slot index',0x5ab5a7f,0x50),('header store',0x4ece6e0,0x08),
               ('table relocation',None,None),('LSDA interval end',None,None)]
    rejected=[]
    elf=ELFFile(io.BytesIO(data));text=elf.get_section_by_name('.text')
    for name,a,v in mutations:
        changed=bytearray(data)
        if a is not None: changed[text['sh_offset']+a-text['sh_addr']]=v
        elif name=='table relocation':
            rs=elf.get_section_by_name('.rela.dyn')
            idx=next(i for i,r in enumerate(rs.iter_relocations()) if r['r_offset']==0x649e4d8)
            p=rs['sh_offset']+idx*rs['sh_entsize']+16;changed[p]^=1
        else:
            def uleb(n):
                out=bytearray()
                while n>=128: out.append((n&127)|128);n>>=7
                out.append(n);return bytes(out)
            start=0x5ab54df-0x5ab4390;length=0x5ab551c-0x5ab54df
            pad=0x5ab5a6f-0x5ab4390
            f=result['fdes'][0]
            sec=next(s for s in lsda.sections(data) if s['name']=='.gcc_except_table')
            end=lsda.decode(data,f['lsda'],sec['address']+sec['size'])[0]
            pattern=uleb(start)+uleb(length)+uleb(pad)+b'\x00'
            segment=data[f['lsda']:end]
            need(segment.count(pattern)==1,'unique encoded LSDA row')
            p=f['lsda']+segment.index(pattern)+len(uleb(start));changed[p]^=1
        try: inspect(bytes(changed))
        except (ValueError,KeyError): rejected.append(name)
        else: raise ValueError('accepted corruption: '+name)
    result['controls_rejected']=rejected
    if '--record' in sys.argv: (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: need(result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'archived observations')
    print(json.dumps({'target_sha256':SHA,'fdes':len(BOUNDS),'cfg_routes':len(result['routes']),
                      'resolved_body_cleanup_call':'0x5ab5a7e -> 0x4ecdcc0',
                      'controls_rejected':rejected,'target_executed':False},indent=2))

if __name__=='__main__': main()

"""MIT. Static instruction/LSDA proof; no captured execution or emulation."""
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
lsda = importlib.util.module_from_spec(spec); spec.loader.exec_module(lsda)
BOUNDS = {0x5ab4390:0x5ab5b4d,0x5a462f0:0x5a4637d,0x5a466a0:0x5a46724}
# Compact ABI, guard and cleanup evidence; full FDEs are decoded, not saved.
RANGES = [(0x5ab447f,0x5ab4494),(0x5ab477e,0x5ab4798),
 (0x5ab509a,0x5ab509f),(0x5ab5117,0x5ab5130),(0x5ab51ae,0x5ab51b8),
 (0x5ab5439,0x5ab547f),(0x5ab551c,0x5ab5536),(0x5ab5846,0x5ab5853),
 (0x5ab5a4c,0x5ab5a5d),(0x5ab5a63,0x5ab5a6f),
 (0x5ab5ac7,0x5ab5ad8),(0x5ab5af4,0x5ab5b11),
 (0x5a462f4,0x5a46319),(0x5a46339,0x5a46354),
 (0x5a466a4,0x5a466c0),(0x5a466e0,0x5a466fb)]
def need(ok,why):
    if not ok: raise ValueError(why)
def inspect(data):
    elf=ELFFile(io.BytesIO(data))
    def read(va,n):
        for s in elf.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
                o=s['sh_offset']+va-s['sh_addr']; return data[o:o+n]
        raise ValueError('unmapped range')
    fdes=lsda.eh_frame_records(data)[1]
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); md.detail=True
    code={}; fs=[]
    for start,end in BOUNDS.items():
        f=next(x for x in fdes if x['start']==start)
        need(f['end']==end,'FDE bounds')
        ins=list(md.disasm(read(start,end-start),start))
        need(sum(i.size for i in ins)==end-start,'complete FDE decode')
        code.update({i.address:i for i in ins}); fs.append({k:hex(v) for k,v in f.items()})
    def anchor(a,m,o):
        i=code[a]; need((i.mnemonic,i.op_str)==(m,o),f'ABI/CFG anchor {a:x}')
    anchors=[
      (0x5ab447f,'lea','rdx, [rbx + 0x230]'),(0x5ab448d,'lea','r14, [rbx + 0x88]'),
      (0x5ab477e,'mov','qword ptr [rsp + 0x10], rdx'),
      (0x5ab4783,'lea','r12, [rbx + 0x22a]'),(0x5ab4791,'lea','r13, [rbx + 0xe8]'),
      (0x5ab509a,'mov','qword ptr [rsp + 0x10], rdx'),
      (0x5ab5117,'lea','r12, [rbx + 0x22a]'),(0x5ab5127,'lea','r13, [rbx + 0xe8]'),
      (0x5ab51ae,'mov','qword ptr [rsp + 8], r13'),(0x5ab51b3,'mov','qword ptr [rsp + 0x18], r14'),
      (0x5ab5439,'lea','rdi, [rbx + 0x178]'),(0x5ab5440,'cmp','byte ptr [rbx + 0x170], 0'),
      (0x5ab5447,'je','0x5ab545f'),(0x5ab5449,'mov','rax, qword ptr [rdi]'),
      (0x5ab544c,'lock dec','qword ptr [rax]'),(0x5ab5455,'jne','0x5ab5473'),
      (0x5ab5450,'mov','r13, qword ptr [rsp + 8]'),
      (0x5ab5466,'mov','r13, qword ptr [rsp + 8]'),
      (0x5ab545f,'mov','rax, qword ptr [rdi]'),(0x5ab5462,'lock dec','qword ptr [rax]'),
      (0x5ab546b,'jne','0x5ab5473'),(0x5ab5473,'lea','rdi, [rbx + 0x180]'),
      (0x5ab551c,'mov','word ptr [rbx + 0x229], 0x100'),
      (0x5ab5525,'mov','byte ptr [rbx + 0x230], 1'),
      (0x5ab552c,'mov','rdi, qword ptr [rsp + 0x18]'),
      (0x5ab5846,'mov','byte ptr [r12], 3'),(0x5ab584b,'mov','rax, qword ptr [rsp + 0x10]'),
      (0x5ab5850,'mov','byte ptr [rax], 3'),
      (0x5ab5a4f,'lea','rdi, [rbx + 0x180]'),(0x5ab5a5b,'jmp','0x5ab5ac7'),
      (0x5ab5a63,'jmp','0x5ab5a65'),(0x5ab5a68,'mov','r14, qword ptr [rsp + 0x18]'),
      (0x5ab5a6d,'jmp','0x5ab5a99'),(0x5ab5a99,'mov','r15, qword ptr [rsp + 0x10]'),
      (0x5ab5a9e,'jmp','0x5ab5af4'),
      (0x5ab5ac7,'mov','r14, qword ptr [rsp + 0x18]'),
      (0x5ab5acc,'mov','r15, qword ptr [rsp + 0x10]'),
      (0x5ab5ad1,'mov','r13, qword ptr [rsp + 8]'),(0x5ab5ad6,'jmp','0x5ab5af4'),
      (0x5ab5af4,'mov','word ptr [rbx + 0x229], 0x200'),
      (0x5ab5afd,'mov','rdi, r13'),(0x5ab5b05,'mov','byte ptr [r15], 2'),
      (0x5ab5b09,'mov','rdi, r14'),(0x5ab5b11,'jmp','0x5ab5b28'),
      (0x5a462f4,'cmp','byte ptr [rdi + 0x1a8], 3'),(0x5a462fb,'jne','0x5a4634c'),
      (0x5a46300,'cmp','byte ptr [rdi + 0x1a2], 3'),(0x5a46307,'jne','0x5a4634c'),
      (0x5a46309,'lea','rdi, [rbx + 0xf0]'),(0x5a46310,'cmp','byte ptr [rbx + 0xe8], 0'),
      (0x5a46339,'lea','rdi, [rbx + 0xf8]'),
      (0x5a466a4,'cmp','byte ptr [rdi + 0x142], 3'),(0x5a466ab,'jne','0x5a466f3'),
      (0x5a466b0,'add','rdi, 0x90'),(0x5a466b7,'cmp','byte ptr [rbx + 0x88], 0'),
      (0x5a466e0,'lea','rdi, [rbx + 0x98]')]
    for row in anchors: anchor(*row)
    calls={0x5ab547a:0x5a52490,0x5ab5531:0x5a462f0,0x5ab5a56:0x5a52490,
           0x5ab5b00:0x5a466a0,0x5ab5b0c:0x5a462f0,
           0x5a46340:0x5a52490,0x5a466e7:0x5a52490}
    for a,t in calls.items(): anchor(a,'call',hex(t))
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    slots={0x64dfdc8:0x5ce8da0,0x64dfdb8:0x5ce86d0}
    for a,t in slots.items(): need(rel[a]['r_info_type']==8 and rel[a]['r_addend']==t,'Arc binding')
    for a,slot in [(0x5ab5457,0x64dfdc8),(0x5ab546d,0x64dfdb8)]:
        i=code[a]; need(i.mnemonic=='call' and i.operands[0].mem.base==cs.x86.X86_REG_RIP and a+i.size+i.disp==slot,'inline Arc slot')
    # Both guard-miss branches return without any call or memory mutation.
    skips=[]
    for entry in (0x5a4634c,0x5a466f3):
        a=entry; path=[]
        while True:
            i=code[a]; path.append(hex(a))
            need(i.mnemonic in ('add','pop','ret'),'guard skip is epilogue')
            if i.mnemonic=='add': need(i.op_str=='rsp, 8','stack-only add')
            if i.mnemonic=='ret': break
            a+=i.size
        skips.append(path)
    f=next(x for x in fdes if x['start']==0x5ab4390)
    sec=next(s for s in lsda.sections(data) if s['name']=='.gcc_except_table')
    need(sec['offset']==sec['address'],'LSDA mapping')
    rows=lsda.decode(data,f['lsda'],sec['address']+sec['size'])[1]
    edges=[]
    for a,pad in [(0x5ab5457,0x5ab5a4c),(0x5ab546d,0x5ab5a4c),
                  (0x5ab547a,0x5ab5a65),(0x5ab5531,0x5ab5a91)]:
        found=[s for s in rows if f['start']+s[0]<=a<f['start']+s[0]+s[1]]
        need(len(found)==1,'unique interval'); s=found[0]
        need(a+code[a].size<=f['start']+s[0]+s[1] and f['start']+s[2]==pad and s[3]==0,'LSDA edge')
        edges.append([hex(a),hex(f['start']+s[0]),hex(f['start']+s[0]+s[1]),hex(pad)])
    # Offset composition is derived from decoded memory operands, not naming.
    outer=code[0x5ab448d].operands[1].mem.disp
    inner=code[0x5ab5127].operands[1].mem.disp
    layout={
      'outer_guard':outer+code[0x5a462f4].operands[0].mem.disp,
      'outer_inner_guard':outer+code[0x5a46300].operands[0].mem.disp,
      'inner_guard':inner+code[0x5a466a4].operands[0].mem.disp,
      'outer_arc':outer+code[0x5a46309].operands[1].mem.disp,
      'inner_arc':inner+code[0x5a466b0].operands[1].imm,
      'outer_timer':outer+code[0x5a46339].operands[1].mem.disp,
      'inner_timer':inner+code[0x5a466e0].operands[1].mem.disp}
    need(layout==dict(outer_guard=0x230,outer_inner_guard=0x22a,inner_guard=0x22a,
          outer_arc=0x178,inner_arc=0x178,outer_timer=0x180,inner_timer=0x180),'composed alias map')
    windows=[]
    for a,b in RANGES:
        need(a in code and b in code,'selected instruction boundaries')
        windows.append({'start':hex(a),'end':hex(b),'hex':read(a,b-a).hex(),
          'instructions':[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in code.values() if a<=i.address<b]})
    return dict(target_sha256=SHA,fdes=fs,layout={k:hex(v) for k,v in layout.items()},
        calls={hex(a):hex(b) for a,b in calls.items()},lsda_edges=edges,guard_skip_paths=skips,windows=windows)
if __name__=='__main__':
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(hashlib.sha256(data).hexdigest()==SHA,'target digest')
    result=inspect(data)
    if '--record' in sys.argv: (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: need(result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'replay equality')
    # Bypass digest and saved-output comparison to challenge semantic checks.
    controls=[(0x5ab5af4+8,3),(0x5ab5b05+3,3),(0x5a462f4+2,0xa2),
              (0x5a466a4+6,2),(0x5a46339+3,0xf0),(0x5ab5525+6,3),
              (0x5ab5a5b+1,0x60),(0x5ab547a+1,0x12)]
    for va,value in controls:
        d=bytearray(data); off=va-0x1000
        need(d[off]!=value,'nontrivial control'); d[off]=value
        try: inspect(d)
        except (ValueError,KeyError): pass
        else: raise ValueError(f'accepted mutation {va:x}')
    print(json.dumps(dict(target_sha256=SHA,capstone=cs.__version__,fde_count=3,
      lsda_edges=4,composed_alias_fields=7,guard_skip_paths=2,
      structural_controls_rejected=len(controls),captured_execution=False),sort_keys=True))

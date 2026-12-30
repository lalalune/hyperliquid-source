"""Static #115 codec cleanup proof; never executes or emulates target code."""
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
spec = importlib.util.spec_from_file_location('lsda', ROOT/'research/work-items/RE-002-node115-elf-relro-lsda/census.py')
lsda = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lsda)
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5ab4390, 0x5ab5b4d
RANGES = [(0x5ab57c1,0x5ab5846),(0x5ab586c,0x5ab58a4),
          (0x5ab593d,0x5ab597c),(0x5ab59ee,0x5ab5a1e),(0x5ab5b25,END)]

def require(v, why):
    if not v: raise ValueError(why)

def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    def read(va,n):
        for s in elf.iter_sections():
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
                return data[s['sh_offset']+va-s['sh_addr']:s['sh_offset']+va-s['sh_addr']+n]
        raise ValueError('unmapped range')
    f = next(x for x in lsda.eh_frame_records(data)[1] if x['start']==START)
    require(f['end']==END, 'FDE end')
    section = next(s for s in lsda.sections(data) if s['name']=='.gcc_except_table')
    require(section['offset']==section['address'], 'LSDA coordinates')
    sites = lsda.decode(data, f['lsda'],section['address']+section['size'])[1]
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); md.detail=True
    code = {i.address:i for i in md.disasm(read(START,END-START),START)}
    require(sum(i.size for i in code.values())==END-START,'complete linear decode')
    rel = {r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    slots = {0x64df4a0:0x635de30,0x64e7790:0x477f8c0,0x64e7798:0x47855c0}
    for a,b in slots.items():
        require(rel[a]['r_info_type']==8 and rel[a]['r_addend']==b,'RELATIVE binding')
    def ins(a,m,o):
        i=code[a]; require((i.mnemonic,i.op_str)==(m,o),f'instruction {a:x}')
    # Ownership-bearing argument moves and gates, independent of archived bytes.
    anchors=[
      (0x5ab57db,'mov','r12, qword ptr [rsp + 0xc0]'),
      (0x5ab57e3,'mov','rbp, qword ptr [rsp + 0xc8]'),
      (0x5ab57f5,'cmp','r12, rax'),
      (0x5ab588a,'mov','r14, qword ptr [rsp + 0xd0]'),
      (0x5ab580b,'xor','edx, edx'),
      (0x5ab596f,'xor','edx, edx'),
      (0x5ab5a0e,'xor','edx, edx'),
      (0x5ab5b35,'xor','edx, edx'),
      (0x5ab57c5,'mov','rsi, qword ptr [rbx + 0x68]'),
      (0x5ab57c9,'mov','rdx, qword ptr [rbx + 0x70]'),
      (0x5ab57f8,'jne','0x5ab588a'),
      (0x5ab57fe,'mov','rsi, qword ptr [rbx + 0x60]'),
      (0x5ab5805,'je','0x5ab5813'),
      (0x5ab5807,'mov','rdi, qword ptr [rbx + 0x68]'),
      (0x5ab5813,'mov','byte ptr [rbx + 0x49], 0'),
      (0x5ab5870,'mov','r12, qword ptr [rbx + 0x60]'),
      (0x5ab5874,'mov','rbp, qword ptr [rbx + 0x68]'),
      (0x5ab5878,'mov','r14, qword ptr [rbx + 0x70]'),
      (0x5ab5880,'mov','qword ptr [rsp + 0x190], r12'),
      (0x5ab5954,'cmp','byte ptr [rbx + 0x49], 0'),
      (0x5ab5958,'je','0x5ab587c'),
      (0x5ab5962,'test','rsi, rsi'),
      (0x5ab5965,'je','0x5ab587c'),
      (0x5ab59fb,'test','r12, r12'),
      (0x5ab59fe,'jne','0x5ab5a08'),
      (0x5ab5a08,'mov','rdi, rbp'),
      (0x5ab5a0b,'mov','rsi, r12'),
      (0x5ab5b28,'mov','rsi, qword ptr [rbx + 0x60]'),
      (0x5ab5b2c,'test','rsi, rsi'),
      (0x5ab5b2f,'je','0x5ab5b3d'),
      (0x5ab5b31,'mov','rdi, qword ptr [rbx + 0x68]'),
      (0x5ab5b3d,'mov','byte ptr [rbx + 0x49], 0'),
      (0x5ab5b41,'mov','byte ptr [rbx + 0x48], 2')]
    for a,m,o in anchors: ins(a,m,o)
    calls={0x5ab57d5:0x64e7790,0x5ab594e:0x64e7798,
           0x5ab580d:0x64df4a0,0x5ab5971:0x64df4a0,
           0x5ab5a10:0x64df4a0,0x5ab5b37:0x64df4a0}
    for a,slot in calls.items():
        i=code[a]; require(i.mnemonic=='call' and i.operands[0].mem.base==cs.x86.X86_REG_RIP
            and a+i.size+i.disp==slot,'call slot')
    edges=[]
    for a,pad in [(0x5ab57b6,0x5ab59f3),(0x5ab57d5,0x5ab59ee),
                  (0x5ab58a9,0x5ab59f8),(0x5ab58dc,0x5ab59f8),(0x5ab594e,0x5ab59f8)]:
        found=[s for s in sites if START+s[0]<=a<START+s[0]+s[1]]
        require(len(found)==1,'unique call-site interval')
        s=found[0]
        require(a+code[a].size<=START+s[0]+s[1] and START+s[2]==pad and s[3]==0,'cleanup pad')
        edges.append([hex(a),hex(START+s[0]),hex(START+s[0]+s[1]),hex(pad)])
    # Enumerate static CFG paths, not machine states. Calls are recorded, never followed.
    def paths(entry):
        out=[]
        def visit(a,trace,branches,seen):
            require(a not in seen and a in code,'acyclic cleanup CFG')
            seen=seen|{a}; i=code[a]; nxt=a+i.size
            if i.mnemonic=='call':
                if a==0x5ab5b48:
                    require(i.op_str=='0x63f0a50','resume target')
                    out.append({'calls':[hex(x) for x in trace], 'branches':branches}); return
                require(a in (0x5ab5a10,0x5ab5b37),'unexpected cleanup call')
                trace=trace+[a]
            if i.mnemonic=='jmp': visit(i.operands[0].imm,trace,branches,seen)
            elif i.mnemonic in ('je','jne'):
                visit(i.operands[0].imm,trace,branches+[[hex(a),'taken']],seen)
                visit(nxt,trace,branches+[[hex(a),'fallthrough']],seen)
            else: visit(nxt,trace,branches,seen)
        visit(entry,[],[],set()); return out
    before=paths(0x5ab59ee); after=paths(0x5ab59f8)
    require(sorted(len(x['calls']) for x in before)==[0,1],'pre-result ownership')
    require(sorted(tuple(x['calls']) for x in after)==sorted([
        (),('0x5ab5b37',),('0x5ab5a10',),('0x5ab5a10','0x5ab5b37')]),'post-result ownership')
    windows=[]
    for a,b in RANGES:
        require(a in code and (b in code or b==END),'window instruction boundary')
        windows.append({'start':hex(a),'end':hex(b),'hex':read(a,b-a).hex(),
            'instructions':[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in code.values() if a<=i.address<b]})
    return {'target_sha256':SHA,'fde_sha256':hashlib.sha256(read(START,END-START)).hexdigest(),'fde':{k:hex(v) for k,v in f.items()},
      'slots':{hex(a):hex(b) for a,b in slots.items()},'unwind_edges':edges,
      'before_result_paths':before,'after_result_paths':after,'windows':windows}

if __name__=='__main__':
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest()==SHA,'target SHA-256')
    result=inspect(data)
    if '--record' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:
        require(result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'record replay')
    # Focused structural controls bypass digest gate deliberately. Each alters one
    # ownership-bearing branch/argument or independently decoded LSDA.
    controls=[(0x5ab59fe-0x1000,0x74),(0x5ab5a0b-0x1000+2,0xee),
              (0x5ab5b2f-0x1000,0x75),(0x5ab5b31-0x1000+3,0x70)]
    # Locate the post-result landing-pad ULEB without using saved records.
    f=next(x for x in lsda.eh_frame_records(data)[1] if x['start']==START)
    pos=f['lsda']; require(data[pos:pos+2]==b'\xff\x9b','typed LSDA')
    _,pos=lsda.uleb(data,pos+2,len(data))
    require(data[pos]==1,'ULEB call-site encoding')
    size,pos=lsda.uleb(data,pos+1,len(data)); end=pos+size
    while pos<end:
        start,pos=lsda.uleb(data,pos,end)
        length,pos=lsda.uleb(data,pos,end)
        field=pos; pad,pos=lsda.uleb(data,pos,end)
        _,pos=lsda.uleb(data,pos,end)
        if START+start==0x5ab58a4:
            controls.append((field,data[field]^1)); break
    else: raise ValueError('post-result LSDA field')
    for offset,value in controls:
        changed=bytearray(data); changed[offset]=value
        try: inspect(changed)
        except (ValueError,KeyError): pass
        else: raise ValueError(f'accepted control {offset:x}')
    print(json.dumps({'target_sha256':SHA,'capstone':cs.__version__,
      'unwind_edges':len(result['unwind_edges']),'pre_result_paths':2,
      'post_result_paths':4,'structural_controls_rejected':len(controls),
      'captured_execution':False},sort_keys=True))

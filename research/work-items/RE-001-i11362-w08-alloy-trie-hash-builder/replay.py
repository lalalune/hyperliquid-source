#!/usr/bin/env python3
"""MIT. Offline, digest-bound ownership evidence; never executes the input ELF."""
import bisect, collections, hashlib, io, json, pathlib, platform, struct, sys
sys.dont_write_bytecode = True
import capstone, elftools
from elftools.elf.elffile import ELFFile
ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
PACKET = pathlib.Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x430d990, 0x4313ee6

def analyze(data):
    assert hashlib.sha256(data).hexdigest() == DIGEST, 'artifact digest mismatch'
    elf = ELFFile(io.BytesIO(data))
    segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    def offset(a, n=1):
        for s in segments:
            if s['p_vaddr'] <= a and a+n <= s['p_vaddr']+s['p_filesz']:
                return s['p_offset']+a-s['p_vaddr']
        raise ValueError(hex(a))
    def read(a,n):
        p=offset(a,n); return data[p:p+n]
    relocs = {r['r_offset']: dict(r.entry) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    def ptr(a):
        r=relocs.get(a)
        if r:
            return r['r_addend'] if r['r_info_type']==8 else None
        try: return struct.unpack('<Q',read(a,8))[0]
        except ValueError: return None
    _, fdes = eh_frame_records(data)
    fdes.sort(key=lambda f:f['start']); starts=[f['start'] for f in fdes]
    def owner(a):
        i=bisect.bisect_right(starts,a)-1
        return fdes[i] if i>=0 and a<fdes[i]['end'] else None
    fde=owner(START); assert fde['start']==START and fde['end']==END
    cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); cs.detail=True
    ins=list(cs.disasm(read(START,END-START),START))
    assert sum(i.size for i in ins)==END-START, 'incomplete decode'
    def row(i): return {'va':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str}
    calls=[]; refs=[]; paths=[]
    for i in ins:
        rr=[]
        for o in i.operands:
            if o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP:
                a=i.address+i.size+o.mem.disp; rr.append(a)
                r={'site':hex(i.address),'address':hex(a),'instruction':row(i)}
                try:
                    b=read(a,24); r['raw24']=b.hex()
                    p=ptr(a)
                    if p and p>=0x1000:
                        r['pointer']=hex(p)
                        if a in relocs:r['relocation']=relocs[a]
                        try:
                            n=struct.unpack('<Q',b[8:16])[0]
                            if 0<n<512:
                                s=read(p,n).decode('utf-8')
                                if all(c.isprintable() or c in '\n\t' for c in s):
                                    r['string']=s
                                    if '.rs' in s:
                                        r['line'],r['column']=struct.unpack('<II',b[16:24]);paths.append(r)
                        except (ValueError,UnicodeDecodeError):pass
                    # Direct printable byte context, without claiming its length.
                    context=read(a,96).split(b'\0')[0]
                    if context and all(32<=x<127 for x in context):r['ascii_prefix']=context.decode()
                except ValueError:pass
                refs.append(r)
        if i.mnemonic=='call' or (i.mnemonic=='jmp' and i.operands[0].type!=capstone.x86.X86_OP_IMM):
            r=row(i);o=i.operands[0]
            if o.type==capstone.x86.X86_OP_IMM:r['target']=hex(o.imm);r['kind']='direct'
            elif rr:
                r['slot']=hex(rr[0]);p=ptr(rr[0]);r['target']=hex(p) if p else None;r['kind']='rip-relative'
            else:r['target']=None;r['kind']='dynamic'
            calls.append(r)
    boundaries={i.address for i in ins}
    branch_targets=[]
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86.X86_OP_IMM:
            target=i.operands[0].imm
            if START<=target<END: assert target in boundaries, 'branch into instruction'
            branch_targets.append({'site':hex(i.address),'target':hex(target),'inside_fde':START<=target<END})
    # Scan byte candidates then validate instruction boundaries by decoding each enclosing FDE.
    text=elf.get_section_by_name('.text');tb=text.data();ta=text['sh_addr']
    scan_targets={START,0x430d830,0x4313ef0}
    slots={a for a,r in relocs.items() if r['r_info_type']==8 and r['r_addend'] in scan_targets}
    candidates={}
    for opcode in [b'\xe8',b'\xe9',b'\xff\x15',b'\xff\x25']:
        pos=0
        while True:
            pos=tb.find(opcode,pos)
            if pos<0:break
            n=len(opcode)+4
            if pos+n<=len(tb):
                dest=ta+pos+n+struct.unpack_from('<i',tb,pos+len(opcode))[0]
                if (len(opcode)==1 and dest in scan_targets) or (len(opcode)==2 and dest in slots):candidates[ta+pos]=dest
            pos+=1
    callers=[];rejected=[];cache={}
    for a,dest in sorted(candidates.items()):
        f=owner(a)
        if not f:rejected.append(hex(a));continue
        if f['start'] not in cache:cache[f['start']]={j.address:j for j in cs.disasm(read(f['start'],f['end']-f['start']),f['start'])}
        i=cache[f['start']].get(a)
        if not i or i.mnemonic not in ('call','jmp'):rejected.append(hex(a));continue
        r=row(i);r['fde']={k:hex(v) if isinstance(v,int) else v for k,v in f.items()};r['destination_or_slot']=hex(dest);r['target']=hex(ptr(dest) if dest in slots else dest);callers.append(r)
    def hx(f):return {k:hex(v) if isinstance(v,int) else v for k,v in f.items()}
    caller_bodies=[]
    for start in [0x430d830,0x4313ef0]:
        f=owner(start)
        decoded=list(cs.disasm(read(start,f['end']-start),start))
        assert sum(i.size for i in decoded)==f['end']-start
        caller_bodies.append({'start':hex(start),'end':hex(f['end']),'body_sha256':hashlib.sha256(read(start,f['end']-start)).hexdigest(),'instructions':[row(i) for i in decoded]})
    user_paths=[]
    for start in [0x43140f0,0x43144e0]:
        f=owner(start)
        for i in cs.disasm(read(start,f['end']-start),start):
            for o in i.operands:
                if o.type!=capstone.x86.X86_OP_MEM or o.mem.base!=capstone.x86.X86_REG_RIP:continue
                a=i.address+i.size+o.mem.disp
                if a not in relocs or relocs[a]['r_info_type']!=8:continue
                p=ptr(a); b=read(a,24);n=struct.unpack('<Q',b[8:16])[0]
                if not 0<n<512:continue
                try: v=read(p,n).decode('utf-8')
                except (ValueError,UnicodeDecodeError):continue
                if '.rs' in v and all(c.isprintable() for c in v):
                    line,col=struct.unpack('<II',b[16:24])
                    user_paths.append({'fde_start':hex(start),'instruction':row(i),'location':hex(a),'raw24':b.hex(),'relocation':relocs[a],'path':v,'line':line,'column':col})
    # Symbolic external destinations are preserved, not guessed numeric targets.
    for c in calls:
        if 'slot' in c:
            r=relocs.get(int(c['slot'],16))
            if r and r['r_info_type']!=8:
                c['relocation']=r
                c['symbol']=elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
        if c.get('target'):
            f=owner(int(c['target'],16))
            c['target_fde_start']=hex(f['start']) if f else None
    pointer_refs=[{'slot':hex(a),'relocation':r} for a,r in sorted(relocs.items()) if r['r_info_type']==8 and r['r_addend']==START]
    return {'artifact_sha256':DIGEST,'coordinate_system':'ELF virtual addresses; unrelocated ET_DYN image',
      'fde':hx(fde),'fde_record_raw':read(fde['fde'],4+struct.unpack('<I',read(fde['fde'],4))[0]).hex(),
      'file_offset':hex(offset(START)),'length':END-START,'body_sha256':hashlib.sha256(read(START,END-START)).hexdigest(),
      'instructions':len(ins),'branch_targets':branch_targets,'ret_sites':[hex(i.address) for i in ins if i.mnemonic=='ret'],'user_paths':user_paths,'first':row(ins[0]),'last':row(ins[-1]),'all_fde_count':len(fdes),
      'path_references':paths,'calls':calls,'data_references':refs,'callers':[c for c in callers if c['target']==hex(START)],'user_edges':[c for c in callers if c['target']!=hex(START)],'caller_bodies':caller_bodies,'pointer_references':pointer_refs,
      'rejected_caller_byte_candidates':rejected,'caller_scan_text_bytes':len(tb),
      'call_counts':dict(collections.Counter(c['kind'] for c in calls)),
      'tools':{'python':platform.python_version(),'capstone':capstone.__version__,'pyelftools':elftools.__version__},
      'options':{'capstone':'X86 MODE_64 detail=True skipdata=False','caller_scan':'E8/E9 rel32 and FF15/FF25 RIP slots, validated against containing FDE linear decode','relocations':'R_X86_64_RELATIVE addends only; unresolved symbols stay unresolved'}}

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    result=analyze(data)
    encoded=json.dumps(result,indent=2,sort_keys=True)+'\n'
    path=PACKET/'measurements.json'
    if '--write' in sys.argv:path.write_text(encoded, encoding="utf-8")
    else:
        assert path.read_text(encoding="utf-8")==encoded, 'measurements differ'
        corrupted=bytearray(data);corrupted[0]^=1
        try:analyze(corrupted)
        except AssertionError as e:assert str(e)=='artifact digest mismatch'
        else:raise AssertionError('corruption accepted')
    print(json.dumps({'result':'PASS','mode':'write' if '--write' in sys.argv else 'compare + corruption rejection','fde':result['fde'],'paths':len(result['path_references']),'calls':result['call_counts'],'callers':result['callers'],'pointers':result['pointer_references']},indent=2))
if __name__=='__main__':main()

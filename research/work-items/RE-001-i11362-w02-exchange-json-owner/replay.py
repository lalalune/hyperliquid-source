#!/usr/bin/env python3
"""MIT; static ELF ownership evidence. No captured code is executed or emulated."""
import collections
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import Image, EvidenceError
from fde_extents import eh_frame_records

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXTENTS = {0x1d7f620: 0x1d9243f, 0x1f2bd40: 0x1f2f2ae, 0x2baba10: 0x2bac577}
WINDOWS = [(0x1d7f7fe,0x1d7f805),(0x1d7f913,0x1d7f9bc),
           (0x1d81d4f,0x1d81d64),(0x1d88bf0,0x1d88c18),(0x1d8ed0f,0x1d8ed27),
           (0x1f2bdf1,0x1f2be40),(0x1f2c36d,0x1f2c385),
           (0x2baba10,0x2baba52),(0x2bac423,0x2bac42d),(0x2bac469,0x2bac473)]

def require(value, message):
    if not value:
        raise AssertionError(message)

def main():
    blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(blob).hexdigest() == DIGEST, 'artifact digest')
    im = Image(blob)
    rel = im.relative()
    reloc = {a:(kind,add,sym) for a,kind,add,sym in im.relocations()}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    def read(va,n):
        p = im.offset(va)
        return blob[p:p+n]
    cache = {}
    def insns(st):
        if st not in cache:
            en=im.fde_ends[st]
            seq=list(md.disasm(read(st,en-st),st))
            require(seq and sum(i.size for i in seq)==en-st,'complete FDE decode '+hex(st))
            cache[st]=seq
        return cache[st]
    def line(i):
        return f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
    facts={'target_sha256':DIGEST,'coordinate_system':'ELF virtual addresses; half-open extents',
           'fde_count':len(im.starts),'functions':{},'caller_scan':{},'data':{},'controls':[],
           'parser_sha256':{p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in
                            ['tools/x86_115.py','tools/elf_index.py','tools/fde_extents.py']}}
    _, fdes=eh_frame_records(blob,im.sections)
    for st,en in EXTENTS.items():
        require(im.exact_fde(st)==(st,en),'FDE extent')
        calls=[]; paths=[]; rip=[]
        for i in insns(st):
            if i.mnemonic=='call':
                o=i.operands[0]
                row={'site':hex(i.address),'bytes':i.bytes.hex()}
                if o.type==X86_OP_IMM:
                    row['direct_target']=hex(o.imm)
                elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
                    a=i.address+i.size+o.mem.disp
                    row['slot']=hex(a)
                    row['relocation']=reloc.get(a)
                    if a in reloc and reloc[a][2]:
                        dynsym=im.named['.dynsym']; dynstr=im.named['.dynstr']
                        no=struct.unpack_from('<I',blob,dynsym['offset']+24*reloc[a][2])[0]
                        row['symbol']=blob[dynstr['offset']+no:].split(b'\0',1)[0].decode('ascii')
                    if a in rel:row['resolved_target']=hex(rel[a])
                else:row['unresolved_operand']=i.op_str
                calls.append(row)
            for o in i.operands:
                if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
                    a=i.address+i.size+o.mem.disp
                    rip.append({'site':hex(i.address),'data_va':hex(a),'instruction':i.mnemonic+' '+i.op_str})
                    if a not in rel:continue
                    try:
                        n,li,co=struct.unpack('<QII',read(a+8,16))
                        if not 3<n<250:continue
                        s=read(rel[a],n).decode('ascii')
                        if '.rs' in s:
                            paths.append({'site':hex(i.address),'record':hex(a),'record_hex':read(a,24).hex(),
                                          'path_va':hex(rel[a]),'path':s,'line':li,'column':co})
                    except (UnicodeError, EvidenceError, struct.error):pass
        facts['functions'][hex(st)]={'end':hex(en),'size':en-st,'file_offset':hex(im.offset(st)),
            'sha256':hashlib.sha256(read(st,en-st)).hexdigest(),
            'fde_records':[dict(r, header_hex=read(r['fde'],24).hex()) for r in fdes if r['start']==st],
            'instruction_count':len(insns(st)),'call_count':len(calls),'calls':calls,
            'rust_location_candidates':paths,'rip_references':rip,
            'relative_pointer_slots':[hex(a) for a,v in rel.items() if v==st]}
    # Search every byte for direct rel32 call/jump encodings; accept only decoded
    # instruction boundaries reached by a complete linear sweep of the containing FDE.
    base,text=im.text_bytes()
    candidates=[];accepted=[];rejected=[]
    for opcode,mnem in [(0xe8,'call'),(0xe9,'jmp')]:
        p=0
        while True:
            p=text.find(bytes([opcode]),p)
            if p<0:break
            if p+5<=len(text):
                dest=base+p+5+struct.unpack_from('<i',text,p+1)[0]
                if dest in EXTENTS:
                    row={'site':hex(base+p),'target':hex(dest),'kind':mnem}
                    candidates.append(row.copy())
                    try:
                        st,en=im.fde(base+p)
                        match=next((i for i in insns(st) if i.address==base+p),None)
                        if match and match.mnemonic==mnem and match.operands[0].type==X86_OP_IMM and match.operands[0].imm==dest:
                            row.update(caller=hex(st),caller_end=hex(en),instruction=line(match))
                            accepted.append(row)
                        else:rejected.append(row)
                    except EvidenceError:rejected.append(row)
            p+=1
    facts['caller_scan']={'text_start':hex(base),'text_size':len(text),'method':'E8/E9 rel32 candidates; FDE linear-decode boundary validation',
                          'candidates':candidates,'accepted':accepted,'rejected':rejected,
                          'limits':'No register-indirect, computed-pointer, short-jump or non-.text census.'}
    # Exact relocated diagnostic; use its declared length, not NUL termination.
    loc=0x64222d8
    n=struct.unpack('<Q',read(loc+8,8))[0]
    diagnostic=read(rel[loc],n).decode('ascii')
    facts['data']['exchange_diagnostic']={'descriptor':hex(loc),'pointer':hex(rel[loc]),'length':n,'text':diagnostic}
    require(diagnostic=='struct Exchange with 59 elements','diagnostic bytes')
    # Format descriptor length is 32 in the artifact.
    dispatch=0x1d7f805-0x17b0539
    targets=[dispatch+x for x in struct.unpack('<60i',read(dispatch,240))]
    require(all(x in {i.address for i in insns(0x1d7f620)} for x in targets),'60 map dispatch targets at visitor instruction boundaries')
    facts['data']['visitor_dispatch']={'base':hex(dispatch),'entries':[hex(x) for x in targets],'raw_hex':read(dispatch,240).hex()}
    length_table=0x2baba29-0x25a2911
    lt=[length_table+x for x in struct.unpack('<50i',read(length_table,200))]
    require(all(x in {i.address for i in insns(0x2baba10)} for x in lt),'length dispatch at field recognizer instruction boundaries')
    facts['data']['field_length_dispatch']={'base':hex(length_table),'length_bias':2,'entries':[hex(x) for x in lt],'raw_hex':read(length_table,200).hex()}
    require(lt[0]==0x2baba32,'two-byte field path')
    require(read(0x5d4be7,4)==b'ohpt','two named field bytes')
    facts['data']['two_byte_field_names']={'va':'0x5d4be7','bytes_hex':read(0x5d4be7,4).hex(),'oh_index':52,'pt_index':53,'unknown_index':59}
    # Independent selected instruction claims; controls alter only an in-memory copy.
    expected={0x1f2be3b:('call','0x1d7f620'),0x1d7f998:('call','0x2baba10'),
              0x2baba32:('cmp','word ptr [rsi], 0x686f'),0x2baba3d:('cmp','word ptr [rsi], 0x7470'),
              0x2baba48:('mov','cl, 0x35'),0x2bac469:('mov','cl, 0x34'),0x2bac423:('mov','cl, 0x3b')}
    for va,(mn,op) in expected.items():
        i=next(md.disasm(read(va,15),va))
        require((i.mnemonic,i.op_str)==(mn,op),'selected instruction '+hex(va))
        mutated=bytearray(i.bytes);mutated[-1]^=1
        changed=list(md.disasm(bytes(mutated),va))
        require(not changed or (changed[0].mnemonic,changed[0].op_str)!=(mn,op),'negative control')
        facts['controls'].append({'site':hex(va),'original':i.bytes.hex(),'mutant':mutated.hex(),'rejected':True})
    require([r['site'] for r in accepted if r['target']=='0x1d7f620']==['0x1f2be3b'],'map caller census')
    excerpts=[]
    for st in EXTENTS:
        for i in insns(st):
            if any(lo<=i.address<hi for lo,hi in WINDOWS):excerpts.append(line(i))
    rendered=json.dumps(facts,indent=2,sort_keys=True)+'\n'
    raw='\n'.join(excerpts)+'\n'
    if '--write' in sys.argv:
        (HERE/'measurements.json').write_text(rendered, encoding="utf-8")
        (HERE/'instructions.txt').write_text(raw, encoding="utf-8")
    else:
        require((HERE/'measurements.json').read_text(encoding="utf-8")==rendered,'measurements replay equality')
        require((HERE/'instructions.txt').read_text(encoding="utf-8")==raw,'instruction replay equality')
        subprocess.run([sys.executable,'-B',str(HERE/'audit.py')],check=True,cwd=ROOT)
        for entry in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,name=entry.split('  ',1)
            require(hashlib.sha256((HERE/name).read_bytes()).hexdigest()==digest,'packet manifest '+name)
    print(json.dumps({'status':'PASS','target_sha256':DIGEST,'functions':{k:{q:v[q] for q in ['size','instruction_count','call_count']} for k,v in facts['functions'].items()},'callers':accepted,'controls':len(facts['controls']),'python':sys.version.split()[0],'capstone':capstone.__version__},indent=2))

if __name__=='__main__':main()

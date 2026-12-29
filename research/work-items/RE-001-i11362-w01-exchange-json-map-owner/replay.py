#!/usr/bin/env python3
"""MIT. Offline ownership evidence; default compares, --write creates packet records."""
import bisect
import collections
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = ROOT / 'artifacts/node/115/hl-node'
b = BINARY.read_bytes()
assert hashlib.sha256(b).hexdigest() == SHA, 'wrong target digest'
ss = sections(b)
def read(a, n):
    for s in ss:
        if s['type'] != 8 and s['flags'] & 2 and s['address'] <= a and a+n <= s['address']+s['size']:
            off = s['offset']+a-s['address']
            return b[off:off+n]
    raise ValueError(f'unmapped {a:#x}+{n:#x}')
def offset(a):
    for s in ss:
        if s['type'] != 8 and s['flags'] & 2 and s['address'] <= a < s['address']+s['size']:
            return s['offset']+a-s['address']
    raise ValueError('unmapped')
def h(a): return hex(a)
elf = ELFFile(io.BytesIO(b))
rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
_, fdes = eh_frame_records(b, ss)
fdes.sort(key=lambda f:f['start']); starts = [f['start'] for f in fdes]
def owner(a):
    k = bisect.bisect_right(starts,a)-1
    return fdes[k] if k>=0 and a<fdes[k]['end'] else None
md = Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
PINS = {0x3efb050:0x3f0dfaf,0x40908e0:0x4093e93,0x3bda740:0x3bdb2a7}
functions=[]; calls=[]; refs=[]; decoded={}; locations=[]
for start,end in PINS.items():
    f=owner(start); assert f['start']==start and f['end']==end
    ins=list(md.disasm(read(start,end-start),start)); decoded[start]=ins
    assert sum(i.size for i in ins)==end-start, 'incomplete linear decode'
    functions.append({**{k:h(v) if v is not None else None for k,v in f.items()},'fde_raw':read(f['fde'],4+struct.unpack('<I',read(f['fde'],4))[0]).hex(),'length':end-start,'file_offset':h(offset(start)),'sha256':hashlib.sha256(read(start,end-start)).hexdigest(),'instructions':len(ins)})
    for j,i in enumerate(ins):
        if i.mnemonic=='call':
            dest=''; slot=''
            if i.operands[0].type==X86_OP_IMM: dest=h(i.operands[0].imm)
            elif i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP:
                a=i.address+i.size+i.operands[0].mem.disp; slot=h(a)
                if a in rel: dest=h(rel[a])
            calls.append([h(start),h(i.address),i.bytes.hex(),i.op_str,slot,dest])
        for o in i.operands:
            if o.type!=X86_OP_MEM or o.mem.base!=X86_REG_RIP:continue
            a=i.address+i.size+o.mem.disp
            if i.mnemonic!='lea':continue
            try:d=read(a,24)
            except ValueError:continue
            p,n,line,col=struct.unpack('<QQII',d); p=rel.get(a,p)
            if 0<n<250:
                try:v=read(p,n)
                except ValueError:v=b''
                if b'.rs' in v:
                    locations.append({'function':h(start),'instruction':h(i.address),'location_va':h(a),'raw':d.hex(),'pointer_relocation':h(p),'path':v.decode(),'line':line,'column':col})
            refs.append([h(start),h(i.address),i.bytes.hex(),h(a),d.hex(),h(rel[a]) if a in rel else ''])
# Search all executable sections for rel32 CALL/JMP candidates, validate by decoding
# from the containing FDE start. This does not discover arbitrary indirect callers.
incoming=[]; rejected=0; boundary_cache={}
for s in ss:
    if not s['flags']&4 or s['type']==8:continue
    raw=b[s['offset']:s['offset']+s['size']]
    for opcode in (b'\xe8',b'\xe9'):
        pos=raw.find(opcode)
        while pos>=0:
            if pos+5<=len(raw):
                site=s['address']+pos; target=site+5+struct.unpack_from('<i',raw,pos+1)[0]
                if target in PINS:
                    f=owner(site)
                    if f:
                        st=f['start']
                        if st not in boundary_cache:
                            boundary_cache[st]={a:(size,mn,op) for a,size,mn,op in md.disasm_lite(read(st,f['end']-st),st)}
                        item=boundary_cache[st].get(site)
                        if item and item[0]==5 and item[1] in ('call','jmp'):
                            incoming.append({'site':h(site),'target':h(target),'caller_start':h(st),'caller_end':h(f['end']),'kind':item[1],'bytes':read(site,5).hex()})
                        else:rejected+=1
                    else:rejected+=1
            pos=raw.find(opcode,pos+1)
# Resolve the caller's type-expectation object, including its relocated pointer.
type_record=0x647d590; type_ptr=rel[type_record]; type_len=struct.unpack('<Q',read(type_record+8,8))[0]
type_string=read(type_ptr,type_len).decode()
assert type_string=='struct Exchange with 59 elements'
# 59 selector entries + unknown-field entry; all target addresses must be decoded.
table=0x7becd4
entries=[table+struct.unpack('<i',read(table+4*k,4))[0] for k in range(60)]
assert all(a in {i.address for i in decoded[0x3efb050]} for a in entries)
# Bind each known index to its duplicate-field guard and exact string slice.
body=decoded[0x3efb050]; index={i.address:j for j,i in enumerate(body)}
fields=[]
for number,entry in enumerate(entries[:59]):
    j=index[entry]; head=body[j:j+4]
    branch=next(i for i in head if i.mnemonic=='jne')
    duplicate=branch.operands[0].imm; k=index[duplicate]
    lea,store,length=body[k:k+3]
    assert lea.mnemonic=='lea' and lea.operands[1].mem.base==X86_REG_RIP
    assert store.mnemonic=='mov' and length.mnemonic=='mov'
    assert length.operands[1].type==X86_OP_IMM
    address=lea.address+lea.size+lea.operands[1].mem.disp
    size=length.operands[1].imm; name=read(address,size).decode('ascii')
    assert all(ch.islower() or ch.isdigit() or ch=='_' for ch in name)
    fields.append([str(number),h(entry),h(branch.address),branch.bytes.hex(),h(duplicate),b''.join(i.bytes for i in body[k:k+3]).hex(),h(address),str(size),name])
assert len({r[-1] for r in fields})==59
assert fields[0][-1]=='locus' and fields[57][-1]=='advt' and fields[58][-1]=='msc'
assert entries[0]==0x3efb3dc
assert any(r['site']=='0x40909db' and r['target']=='0x3efb050' for r in incoming)
# Controls: byte mutation invalidates digest; shifted entry fails exact FDE pin.
mut=bytearray(read(0x3efb050,0x3f0dfaf-0x3efb050));mut[0]^=1
assert hashlib.sha256(mut).hexdigest()!=functions[0]['sha256']
assert owner(0x3efb051)['start']!=0x3efb051
metrics={'target_sha256':SHA,'coordinate_system':'ELF virtual addresses; no rebase','functions':functions,'incoming_rel32':incoming,'rejected_rel32_candidates':rejected,'entry_pointer_relocations':[{'slot':h(a),'target':h(v)} for a,v in rel.items() if v in PINS],'locations':locations,'field_count':len(fields),'type_record':{'va':h(type_record),'raw':read(type_record,16).hex(),'relocation_type':'R_X86_64_RELATIVE','pointer':h(type_ptr),'length':type_len,'value':type_string},'dispatch':{'base':h(table),'raw':read(table,240).hex(),'targets':[h(a) for a in entries]},'call_counts':dict(collections.Counter(r[0] for r in calls)),'negative_controls':['body-byte mutation changes body digest','start+1 is not the FDE start'],'limitations':['linear decode is not a complete CFG','rel32 incoming scan excludes unresolved indirect calls','source macro/version and original Rust symbol not recovered','location search covers RIP-relative LEA records, not transitive pointer flows']}
def tsv(header,rows):return '\t'.join(header)+'\n'+''.join('\t'.join(value if value else '-' for value in row)+'\n' for row in rows)
outputs={'fields.tsv':tsv(['index','dispatch_target','guard_branch','branch_bytes','duplicate_handler','slice_setup_bytes','string_va','length','field'],fields),'measurements.json':json.dumps(metrics,indent=2,sort_keys=True)+'\n','calls.tsv':tsv(['function','site','bytes','operand','slot','resolved_target'],calls),'data-refs.tsv':tsv(['function','site','bytes','target','raw24','relative_relocation'],refs)}
windows=[(0x40908e0,0x4090a20),(0x4090c3a,0x4090c66),(0x3efb333,0x3efb3ea),(0x3bdaaa3,0x3bdaac4),(0x3efe856,0x3efe8b5),(0x3f0566f,0x3f056bf),(0x3f0a83a,0x3f0a8d0),(0x3f0df80,0x3f0dfaf)]
lines=[]
for a,z in windows:
    lines.append(f'WINDOW {a:#x}..{z:#x} (instructions selected from full FDE decode)')
    for body in decoded.values():
        for i in body:
            if a<=i.address<z:lines.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
outputs['windows.txt']='\n'.join(lines)+'\n'
if '--write' in sys.argv:
    for name,data in outputs.items():(PACKET/name).write_text(data, encoding="utf-8")
else:
    for name,data in outputs.items():assert (PACKET/name).read_text(encoding="utf-8")==data, f'drift: {name}'
if '--write' not in sys.argv and (PACKET/'MANIFEST.sha256').exists():
    for line in (PACKET/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest,name=line.split('  ',1)
        assert hashlib.sha256((PACKET/name).read_bytes()).hexdigest()==digest, f'manifest mismatch: {name}'
print(json.dumps({'status':'PASS','functions':len(functions),'calls':len(calls),'incoming':len(incoming),'source_locations':len(locations),'fields':len(fields),'capstone':capstone.__version__}))

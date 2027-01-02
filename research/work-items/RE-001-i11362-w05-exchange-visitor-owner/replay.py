#!/usr/bin/env python3
"""MIT; static, digest-bound ownership evidence. Run from repository root."""
import bisect, collections, hashlib, json, struct, sys
from pathlib import Path
import capstone
from capstone import x86 as x
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from foundation_lsda_call_site import parse_sections, walk_eh_frame
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
b = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
if not (hashlib.sha256(b).hexdigest() == SHA):
    raise AssertionError()
secs = parse_sections(b)
def at(va, n):
    for s in secs:
        if s['va'] <= va and va+n <= s['va']+s['size'] and s['flags'] & 2 and s['type'] != 8:
            return b[s['offset']+va-s['va']:s['offset']+va-s['va']+n]
    raise ValueError(hex(va))
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
import io
elf=ELFFile(io.BytesIO(b))
relocs={}
for sec in elf.iter_sections():
    if isinstance(sec,RelocationSection):
        for r in sec.iter_relocations():
            if r['r_info_type']==8: relocs[r['r_offset']]=r['r_addend']
def ptr(va): return relocs.get(va,struct.unpack('<Q',at(va,8))[0])
eh = next(s for s in secs if s['name'] == '.eh_frame')
_, fdes = walk_eh_frame(at(eh['va'],eh['size']),eh['va'])
fdes.sort(key=lambda f:f['entry'])
starts = [f['entry'] for f in fdes]
by = {f['entry']:f for f in fdes}
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True

def insns(va):
    f=by[va]; code=at(va,f['range']); rows=list(md.disasm(code,va))
    if not (sum(i.size for i in rows)==len(code)):
        raise AssertionError()
    return rows

def line(i): return [hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str]
def text(va,n=110):
    try:
        raw=at(va,n)
        return ''.join(chr(c) if 32<=c<127 else '.' for c in raw)
    except ValueError: return None

def collect(va):
    rows=insns(va); calls=[]; refs=[]
    for i in rows:
        if i.mnemonic=='call': calls.append(line(i))
        for o in i.operands:
            if o.type==x.X86_OP_MEM and o.mem.base==x.X86_REG_RIP:
                dest=i.address+i.size+o.mem.disp
                r={'instruction':line(i),'target':hex(dest),'ascii':text(dest)}
                try:
                    pointer,n=ptr(dest),struct.unpack('<Q',at(dest+8,8))[0]
                    if 0<n<256:
                        val=at(pointer,n)
                        if all(32<=c<127 for c in val): r['slice']={'ptr':hex(pointer),'length':n,'text':val.decode()}
                except ValueError: pass
                refs.append(r)
    return {'fde':by[va],'sha256':hashlib.sha256(at(va,by[va]['range'])).hexdigest(),'instructions':len(rows),'calls':calls,'references':refs}

res={'target':SHA,'functions':{hex(v):collect(v) for v in (0x1850600,0x4827e70,0x199ce60)}}
# Byte candidates are accepted only if a complete containing FDE decode has that exact instruction.
s=next(s for s in secs if s['name']=='.text'); raw=at(s['va'],s['size'])
callers=[]; candidates=0; decoded={}
for opcode in (b'\xe8',b'\xe9'):
    pos=-1
    while True:
        pos=raw.find(opcode,pos+1)
        if pos<0 or pos+5>len(raw): break
        dest=s['va']+pos+5+struct.unpack_from('<i',raw,pos+1)[0]
        if dest not in (0x1850600,0x4827e70): continue
        candidates+=1; va=s['va']+pos; idx=bisect.bisect_right(starts,va)-1
        f=fdes[idx]
        if not f['entry']<=va<f['end']: continue
        if f['entry'] not in decoded: decoded[f['entry']]={i.address:i for i in insns(f['entry'])}
        i=decoded[f['entry']].get(va)
        if i is not None and i.size==5 and i.mnemonic in ('call','jmp') and i.operands[0].type==x.X86_OP_IMM and i.operands[0].imm==dest:
            callers.append({'fde':hex(f['entry']),'instruction':line(i),'target':hex(dest)})
res['incoming']={'scan':'.text E8/E9 rel32 candidates validated by full containing FDE linear decode','candidates':candidates,'accepted':callers}
# Owner witnesses: preserve instruction boundaries from complete FDE decodes.
selected = {
 0x1850600: [(0x18507e4,0x18507fa),(0x185095b,0x1850976),
             (0x1850c1e,0x1850c71),(0x1852cc2,0x1852cfe),(0x185c13a,0x185c147)],
 0x199ce60: [(0x199cedd,0x199cefe),(0x199cf8c,0x199cfd1),(0x199d760,0x199d790)],
 0x347f020: [(0x347f078,0x347f096)],
 0x1b44f30: [(0x1b45500,0x1b45530)],
}
res['witness_instructions']={hex(v):[line(i) for i in insns(v) if any(a<=i.address<z for a,z in spans)] for v,spans in selected.items()}
res['additional_fdes']={hex(v):by[v] for v in selected if hex(v) not in res['functions']}
res['field_dispatch']={'table_va':'0x4ac778','bytes':at(0x4ac778,240).hex(),
 'targets':[hex(0x4ac778+struct.unpack('<i',at(0x4ac778+4*i,4))[0]) for i in range(60)]}
main_addresses={i.address for i in insns(0x1850600)}
if not (all(int(v,16) in main_addresses for v in res['field_dispatch']['targets'])):
    raise AssertionError()
if not (res['field_dispatch']['targets'][0]=='0x1850c51'):
    raise AssertionError()
if not (ptr(0x64e27b0)==0x347f020):
    raise AssertionError()
if not (at(ptr(0x641f220),32)==b'struct Exchange with 59 elements'):
    raise AssertionError()
if not (at(ptr(0x641f9b0),61)==b'/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs'):
    raise AssertionError()
res['owner_data']={
 'field_decoder_slot':{'va':'0x64e27b0','relative_addend':hex(ptr(0x64e27b0))},
 'expecting':{'record_va':'0x641f220','raw':at(0x641f220,16).hex(),'pointer':hex(ptr(0x641f220)), 'length':32,'text':at(ptr(0x641f220),32).decode()},
 'panic_location':{'record_va':'0x641f9b0','raw':at(0x641f9b0,24).hex(),'pointer':hex(ptr(0x641f9b0)),'path':at(ptr(0x641f9b0),61).decode(),'line':struct.unpack('<I',at(0x641f9c0,4))[0],'column':struct.unpack('<I',at(0x641f9c4,4))[0]},
}
# Strict twin comparison: preserve internal branches; mask only call immediates
# and RIP displacements. The differing destinations remain separately recorded.
a0,a1=0x1850600,0x4827e70
norm=[]; pair_calls=[]; pair_rip=[]
for va in (a0,a1):
 code=bytearray(at(va,by[va]['range']))
 for i in insns(va):
  off=i.address-va
  if i.mnemonic=='call' and i.operands[0].type==x.X86_OP_IMM:
   code[off+i.imm_offset:off+i.imm_offset+i.imm_size]=bytes(i.imm_size)
  if any(o.type==x.X86_OP_MEM and o.mem.base==x.X86_REG_RIP for o in i.operands):
   code[off+i.disp_offset:off+i.disp_offset+i.disp_size]=bytes(i.disp_size)
 norm.append(bytes(code))
if not (norm[0]==norm[1]):
    raise AssertionError()
for i,j in zip(insns(a0),insns(a1)):
 if not (i.address-a0==j.address-a1 and i.size==j.size):
     raise AssertionError()
 if i.mnemonic=='call' and i.operands[0].type==x.X86_OP_IMM:
  pair_calls.append([hex(i.address-a0),hex(i.operands[0].imm),hex(j.operands[0].imm)])
 for oi,oj in zip(i.operands,j.operands):
  if oi.type==x.X86_OP_MEM and oi.mem.base==x.X86_REG_RIP:
   x0,x1=i.address+i.size+oi.mem.disp,j.address+j.size+oj.mem.disp
   pair_rip.append([hex(i.address-a0),hex(x0),hex(x1)])
res['twin_comparison']={'normalized_sha256':hashlib.sha256(norm[0]).hexdigest(),
 'mask':'direct CALL immediate bytes and RIP-relative displacement bytes ONLY; branches unchanged',
 'raw_differing_bytes':sum(x!=y for x,y in zip(at(a0,by[a0]['range']),at(a1,by[a1]['range']))),
 'direct_call_pairs':pair_calls,'rip_reference_pairs':pair_rip}
# Store repeated data once; all reference instruction sites remain available.
reference_data={}
for f in res['functions'].values():
 for r in f['references']:
  dest=r['target']
  if dest not in reference_data:
   reference_data[dest]={'ascii_preview_not_string_extent':r['ascii']}
   if 'slice' in r: reference_data[dest]['validated_printable_slice']=r['slice']
   address=int(dest,16)
   if address in relocs: reference_data[dest]['R_X86_64_RELATIVE_addend']=hex(relocs[address])
  r.pop('ascii'); r.pop('slice',None)
res['reference_data']=reference_data
res['incoming_relative_pointer_slots']={hex(v):[hex(slot) for slot,dest in relocs.items() if dest==v] for v in (a0,a1)}
for va,f in res['functions'].items():
 rows=insns(int(va,16))
 f['call_counts']={'direct':sum(i.mnemonic=='call' and i.operands[0].type==x.X86_OP_IMM for i in rows),
 'rip_indirect':sum(i.mnemonic=='call' and i.operands[0].type==x.X86_OP_MEM and i.operands[0].mem.base==x.X86_REG_RIP for i in rows),
 'other_indirect':sum(i.mnemonic=='call' and not(i.operands[0].type==x.X86_OP_IMM or (i.operands[0].type==x.X86_OP_MEM and i.operands[0].mem.base==x.X86_REG_RIP)) for i in rows)}
 f['file_offset']=next(s['offset']+int(va,16)-s['va'] for s in secs if s['name']=='.text')
 f['edge_bytes']={'first16':at(int(va,16),16).hex(),'last16':at(f['fde']['end']-16,16).hex(),'following11':at(f['fde']['end'],11).hex()}

# Negative controls: mapping excludes unallocated sections and rejects an altered
# target digest; do not apply corruption to the artifact or invent executable code.
try: at(0,1)
except ValueError: pass
else: raise AssertionError('unallocated address accepted')
if not (hashlib.sha256(b[:64]+bytes([b[64]^1])+b[65:]).hexdigest()!=SHA):
    raise AssertionError()
if not (0x1850601 not in by):
    raise AssertionError()
res['controls']=['unallocated VA zero rejected','one-byte digest corruption rejected','entry+1 is not an FDE entry','all 60 dispatch destinations are decoded instruction boundaries']
out=json.dumps(res,indent=1)+'\n'
if '--write' in sys.argv:
 (P/'measurements.json').write_text(out)
else:
 if not ((P/'measurements.json').read_text()==out):
     raise AssertionError('measurement drift')
 print('PASS digest, FDE extents, complete focused decodes, calls, RIP data references and incoming E8/E9 edges')
 print('PASS Exchange diagnostic, 60 field-dispatch targets, RELATIVE slots, strict twin comparison and 4 controls')

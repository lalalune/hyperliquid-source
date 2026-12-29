#!/usr/bin/env python3
"""MIT. Offline, digest-bound ownership measurements; never executes the ELF.
Default compares regenerated evidence; --write writes only this packet's derived files.
"""
import bisect
import collections
import hashlib
import json
import pathlib
import struct
import sys
import capstone
from capstone import x86 as cx

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, CALLER = 0x55ea030, 0x55f3d4c, 0x5a6bfb0
blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(blob).hexdigest() == TARGET, 'target digest'
secs = sections(blob)
named = {s['name']: s for s in secs}
def off(va, n=1):
    for s in secs:
        if s['type'] != 8 and s['address'] <= va and va+n <= s['address']+s['size']:
            return s['offset']+va-s['address']
    raise ValueError(hex(va))
def read(va,n):
    p=off(va,n); return blob[p:p+n]
_, fdes = eh_frame_records(blob, secs)
fmap = {r['start']: r for r in fdes}
starts = sorted(fmap)
def owner(va):
    k=bisect.bisect_right(starts,va)-1
    return starts[k] if k>=0 and va<fmap[starts[k]]['end'] else None
assert fmap[START]['end'] == END
assert fmap[CALLER]['end'] == 0x5a6c8ec
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
cache={}
def decode(start):
    if start not in cache:
        end=fmap[start]['end']
        ins=list(md.disasm(read(start,end-start),start))
        assert sum(i.size for i in ins)==end-start, ('incomplete decode',hex(start))
        cache[start]=ins
    return cache[start]
rel={}
r=named['.rela.dyn']
for at in range(r['offset'],r['offset']+r['size'],24):
    slot,info,addend=struct.unpack_from('<QQq',blob,at)
    rel[slot]={'type':info&0xffffffff,'symbol_index':info>>32,'addend':addend}
def relative(slot):
    r=rel.get(slot)
    return r['addend'] if r and r['type']==8 else None
# Resolve imported names from the linked dynamic symbol/string tables.
dyn=named['.dynsym']; strings=named['.dynstr']
def symbol(index):
    p=struct.unpack_from('<I',blob,dyn['offset']+24*index)[0]+strings['offset']
    return blob[p:blob.index(0,p)].decode()
def slot_label(slot):
    r=rel.get(slot)
    if not r:return 'unresolved'
    return hex(r['addend']) if r['type']==8 else symbol(r['symbol_index'])
def rip(i):
    return [i.address+i.size+o.mem.disp for o in i.operands if o.type==cx.X86_OP_MEM and o.mem.base==cx.X86_REG_RIP]
def row(i): return f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str or chr(45)}'
ins=decode(START); caller=decode(CALLER)
calls=[]
for i in ins:
    if i.mnemonic!='call':continue
    o=i.operands[0]
    if o.type==cx.X86_OP_IMM:
        kind='direct'; dest=hex(o.imm); container=owner(o.imm)
    elif rip(i):
        kind='rip-slot'; dest=slot_label(rip(i)[0]); container=owner(relative(rip(i)[0]) or 0)
    else:kind='register-unresolved';dest=i.op_str;container=None
    calls.append([hex(i.address),i.bytes.hex(),kind,dest,hex(container) if container else '-'])
# Candidate search over all .text bytes, validated by instruction decoding from FDE start.
# Calls through a register or arbitrary data pointers remain outside this census.
t=named['.text']; text=read(t['address'],t['size'])
incoming=[]; rejected=[]; no_fde=[]
for opcode in (b'\xe8',b'\xe9'):
    p=-1
    while True:
        p=text.find(opcode,p+1)
        if p<0 or p+5>len(text):break
        va=t['address']+p
        dest=va+5+struct.unpack_from('<i',text,p+1)[0]
        if dest!=START:continue
        own=owner(va)
        if own is None:no_fde.append(hex(va));continue
        match=next((i for i in decode(own) if i.address==va and i.mnemonic in ('call','jmp') and i.operands[0].type==cx.X86_OP_IMM and i.operands[0].imm==START),None)
        (incoming if match else rejected).append({'site':hex(va),'fde':hex(own),'opcode':opcode.hex()})
refs=collections.defaultdict(list)
for i in ins:
    for a in rip(i):refs[a].append(i)
locations=[]
for a,uses in sorted(refs.items()):
    p=relative(a)
    if not p:continue
    n,line,col=struct.unpack('<QII',read(a+8,16))
    if not 0<n<512:continue
    try:s=read(p,n).decode('ascii')
    except (UnicodeError,ValueError):continue
    if '/' not in s or not s.isprintable():continue
    locations.append({'record':hex(a),'path_address':hex(p),'path':s,'line':line,'column':col,'record_bytes':read(a,24).hex(),'path_bytes':read(p,n).hex(),'references':[hex(i.address) for i in uses]})
assert len(locations)==1 and locations[0]['line']==306 and locations[0]['column']==46
assert locations[0]['path'].endswith('/library/alloc/src/collections/btree/map.rs')
assert len(locations[0]['references'])==92
byva={i.address:i for i in ins}
# Each of the 92 LEAs is immediately followed by a call through the same relative slot.
panic=[]
for s in locations[0]['references']:
    i=byva[int(s,16)]; nxt=byva[i.address+i.size]
    assert nxt.mnemonic=='call' and rip(nxt)==[0x64df830]
    assert relative(0x64df830)==0x1680c10
    predecessors=[j for j in ins if j.group(capstone.CS_GRP_JUMP) and j.operands[0].type==cx.X86_OP_IMM and j.operands[0].imm==i.address]
    assert len(predecessors)==1 and predecessors[0].mnemonic.startswith('j') and predecessors[0].mnemonic!='jmp'
    panic.append({'location_load':s,'call':hex(nxt.address),'branches':[hex(j.address) for j in predecessors]})
assert incoming==[{'site':'0x5a6c058','fde':'0x5a6bfb0','opcode':'e8'}]
assert not no_fde
# Control claims are evaluated on decoded bytes, independently of whole-file digest.
def semantic_checks(code):
    d={i.address:(i.mnemonic,i.op_str) for i in md.disasm(code,START)}
    return (d.get(0x55ea09b)==('mov','r14, rdx') and
            d.get(0x55ea09e)==('mov','r15, rsi') and
            d.get(0x55f285a)==('mov','qword ptr [r14 + 0x4278], 0'))
body=read(START,END-START)
assert semantic_checks(body)
controls=[]
for va in (0x55ea09d,0x55ea0a0,0x55f285d):
    b=bytearray(body); b[va-START]^=8
    rejected_control=not semantic_checks(bytes(b)); assert rejected_control
    controls.append({'byte_address':hex(va),'xor':8,'semantic_rejected':True})
# Focused raw evidence, always decoded from exact FDE entry (no mid-instruction starts).
ranges=[(START,0x55ea0b8),(0x55ea17b,0x55ea265),(0x55ed019,0x55ed099),
        (0x55ed7c9,0x55ed7ef),(0x55f202f,0x55f2045),(0x55f285a,0x55f28a6),
        (0x5a6c01b,0x5a6c0af),(0x5a6c1ea,0x5a6c209),(0x5a6c353,0x5a6c375)]
raw=['# VA\tbytes\tmnemonic\toperands']
for lo,hi in ranges:
    raw.append(f'# selected [{lo:#x},{hi:#x})')
    raw += [row(i) for i in decode(owner(lo)) if lo<=i.address<hi]
# Caller locations are recorded separately: they do not become the callee's source file.
caller_locations=[]
for i in caller:
    for a in rip(i):
        if a not in (0x64b89d0,0x64b89e8):continue
        p=relative(a);n,line,col=struct.unpack('<QII',read(a+8,16))
        caller_locations.append({'site':hex(i.address),'record':hex(a),'path':read(p,n).decode(),'line':line,'column':col,'record_bytes':read(a,24).hex(),'path_address':hex(p)})
summary={
 'target_sha256':TARGET,'coordinate_system':'ELF virtual address; no rebase',
 'fde':fmap[START], 'fde_record_bytes':read(fmap[START]['fde'],4+struct.unpack('<I',read(fmap[START]['fde'],4))[0]).hex(), 'body_file_offset':hex(off(START)),'caller_fde':fmap[CALLER], 'body_sha256':hashlib.sha256(body).hexdigest(),
 'instruction_count':len(ins),'decoded_bytes':sum(i.size for i in ins),
 'call_count':len(calls),'call_kinds':dict(collections.Counter(r[2] for r in calls)),
 'unique_direct_callees':len({r[3] for r in calls if r[2]=='direct'}),
 'indirect_jumps':[row(i) for i in ins if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type!=cx.X86_OP_IMM],
 'direct_branch_target_misalignment':[row(i) for i in ins if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==cx.X86_OP_IMM and START<=i.operands[0].imm<END and i.operands[0].imm not in byva],
 'return_sites':[hex(i.address) for i in ins if i.mnemonic=='ret'],
 'incoming_direct_calls_or_tail_jumps':incoming,'rejected_unaligned_candidates':rejected,
 'unresolved_no_fde_candidates':no_fde,'text_scan_bytes':len(text),
 'relative_relocations_to_entry':[hex(a) for a,r in rel.items() if r['type']==8 and r['addend']==START],
 'source_locations':locations,'caller_locations':caller_locations,'panic_branches':panic,
 'controls':controls,
 'owner_assessment':{'component':'abci','status':'inferred from aggregate state layout and caller path',
 'instantiated_role':'layout-A state copy/reconstruction for node layout-B step',
 'source_owner':'first-party aggregate operation; exact Rust module/type/method unresolved',
 'inlined_source_owner':'alloc::collections::btree::map at rustc 59807616e1fa2540724bfbac14d7976d7e4a3860',
 'not_proven':['exact source method name','all helper semantics','generic type spelling','full field equivalence']}}
outputs={'measurements.json':json.dumps(summary,indent=2,sort_keys=True)+'\n',
 'calls.tsv':'site\tbytes\tkind\ttarget_or_slot_symbol\ttarget_fde\n'+'\n'.join('\t'.join(r) for r in calls)+'\n',
 'rip-data.tsv':'address\trelocation_target_or_symbol\tsites\n'+'\n'.join(f'{a:#x}\t{slot_label(a)}\t'+','.join(hex(i.address) for i in uses) for a,uses in sorted(refs.items()))+'\n',
 'selected-disassembly.tsv':'\n'.join(raw)+'\n'}
for name,value in outputs.items():
    p=HERE/name
    if '--write' in sys.argv:p.write_text(value, encoding="utf-8")
    else:assert p.read_text(encoding="utf-8")==value, 'replay mismatch: '+name
print(json.dumps({'status':'PASS','fde_bytes':END-START,'instructions':len(ins),'calls':len(calls),'panic_locations':len(locations),'panic_references':92,'incoming_direct':len(incoming),'semantic_controls':len(controls)},sort_keys=True))

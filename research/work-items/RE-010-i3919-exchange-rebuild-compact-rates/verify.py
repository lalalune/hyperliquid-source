#!/usr/bin/env python3
"""Static ELF/CFG/RELA checks and unmodified rustc-object comparison. MIT."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x4551d60, 0x4551e81
CALLER, CALLER_END = 0x4205370, 0x4205dde
CALLS = [0x42055bd, 0x4205cf2]
FACTS = {
    0x4551d60: ('mov', 'rax, qword ptr [rdi + 0x18]'),
    0x4551d6d: ('mov', 'rdx, qword ptr [rdi]'),
    0x4551d70: ('mov', 'rcx, qword ptr [rdi + 0x10]'),
    0x4551d8c: ('mov', 'r8, qword ptr [rdi + 8]'),
    0x4551d90: ('mov', 'r10, qword ptr [r8]'),
    0x4551d99: ('seta', 'al'),
    0x4551dcf: ('shl', 'r10, 4'),
    0x4551dd7: ('cmova', 'rcx, rax'),
    0x4551e00: ('add', 'rdx, rcx'),
    0x4551e13: ('shl', 'rcx, 4'),
    0x4551e47: ('cmova', 'rdi, r8'),
    0x4551e63: ('jmp', '0x4551e69'),
}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True

def sha(b): return hashlib.sha256(b).hexdigest()
def require(value, label):
    if not value: raise ValueError(label)
def decode(b, va):
    rows = list(CS.disasm(b, va))
    require(sum(r.size for r in rows) == len(b), 'complete decode')
    return rows

def semantic_check(body, caller):
    rows = {r.address:r for r in decode(body, START)}
    for addr, fact in FACTS.items():
        require(addr in rows and (rows[addr].mnemonic,rows[addr].op_str)==fact, f'fact {addr:x}')
    rows = {r.address:r for r in decode(caller, CALLER)}
    for addr in CALLS:
        r = rows[addr]
        require(r.mnemonic == 'call' and r.operands[0].type == X86_OP_IMM and r.operands[0].imm == START, 'caller target')
    # Successful index converts logical head+index modulo capacity; +8 is rate.
    for addr, fact in {
        0x42055c2: ('cmp', 'rdx, qword ptr [rsp + 0x30]'),
        0x42055ca: ('or', 'cl, al'),
        0x42055e9: ('shl', 'rdx, 4'),
        0x42055f1: ('add', 'rax, 8'),
        0x4205603: ('movsd', 'xmm1, qword ptr [rax]'),
        0x4205d21: ('movsd', 'xmm0, qword ptr [r15 + rdx + 8]'),
    }.items():
        require((rows[addr].mnemonic,rows[addr].op_str)==fact, f'caller layout {addr:x}')

def graph(rows):
    boundaries={r.address for r in rows}
    edges=[]
    for r in rows:
        if r.group(capstone.CS_GRP_JUMP):
            require(r.operands[0].type==X86_OP_IMM, 'no indirect jump')
            dest=r.operands[0].imm
            require(dest in boundaries, 'branch on instruction boundary')
            edges.append([hex(r.address),r.mnemonic,hex(dest)])
        require(not r.group(capstone.CS_GRP_CALL), 'leaf has no calls')
        require(not any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in r.operands), 'leaf has no RIP data')
    return edges

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--first',type=Path,required=True)
    ap.add_argument('--second',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True)
    args=ap.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(blob)==PIN,'target SHA256')
    elf=ELFFile(io.BytesIO(blob))
    text=elf.get_section_by_name('.text')
    def get(a,b):
        require(text['sh_addr']<=a<b<=text['sh_addr']+text['sh_size'],'in executable .text')
        require(text['sh_flags']&4,'executable section')
        return text.data()[a-text['sh_addr']:b-text['sh_addr']]
    target=get(START,END); caller=get(CALLER,CALLER_END)
    _,fdes=eh_frame_records(blob,sections(blob))
    selected=[]
    for a,b in [(START,END),(CALLER,CALLER_END)]:
        matches=[f for f in fdes if f['start']==a and f['end']==b]
        require(len(matches)==1,'exact full FDE')
        selected.append(matches[0])
    semantic_check(target,caller)
    controls=[]
    for label,address,replacement in [
        ('signed instead of unsigned comparison',0x4551d99,b'\x0f\x9f\xc0'),
        ('wrong 8-byte row stride',0x4551dcf,b'\x49\xc1\xe2\x03'),
        ('omit second-slice index adjustment',0x4551e00,b'\x48\x89\xca'),
        ('wrong caller callee',0x42055bd,b'\xe8\x9f\xc7\x34\x00'),
        ('wrong rate payload offset',0x42055f1,b'\x48\x83\xc0\x00'),
    ]:
        b=bytearray(target if address>=START else caller);base=START if address>=START else CALLER
        b[address-base:address-base+len(replacement)]=replacement
        try: semantic_check(bytes(b) if base==START else target,bytes(b) if base==CALLER else caller)
        except ValueError: controls.append(label)
        else: raise AssertionError('accepted mutation: '+label)
    target_relocs=[]
    for s in elf.iter_sections():
        if isinstance(s,RelocationSection):
            for r in s.iter_relocations():
                if START<=r['r_offset']<END: target_relocs.append(dict(r.entry))
    require(not target_relocs,'target body relocations')
    def compiled(path):
        raw=path.read_bytes();e=ELFFile(io.BytesIO(raw));s=e.get_section_by_name('.text.funding_rate_search')
        require(s is not None,'compiler function section')
        symbols=e.get_section_by_name('.symtab').get_symbol_by_name('funding_rate_search')
        require(len(symbols)==1 and symbols[0]['st_size']==s['sh_size'] and symbols[0]['st_value']==0,'complete STT_FUNC')
        rels=[]
        for rs in e.iter_sections():
            if isinstance(rs,RelocationSection) and e.get_section(rs['sh_info']).name==s.name:
                rels.extend(dict(r.entry) for r in rs.iter_relocations())
        require(not rels,'compiler body relocations')
        return s.data(),sha(raw),rels
    source,object_hash,rels=compiled(args.first)
    other,second_hash,_=compiled(args.second)
    require(source==other,'two independent compiler bodies')
    trows=decode(target,START);srows=decode(source,0)
    tgraph=graph(trows);sgraph=graph(srows)
    # Preserve the known nonidentity, rather than accidentally blessing a new candidate.
    require(len(source)==291 and len(target)==289 and source!=target,'retained unequal extents')
    first_difference=next(i for i,(a,b) in enumerate(zip(target,source)) if a!=b)
    result={
        'task':'RE-010 #3919','component':'exchange','dependency_for_search':'rust-alloc/core (MIT OR Apache-2.0)',
        'input_hashes':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [HERE/'recovery.rs',HERE/'Cargo.toml',HERE/'Cargo.lock',HERE/'probe.rs',HERE/'check.rs']},
        'target_sha256':PIN,'source_commit_base':'1adeb7f9141e8f00ffc700769619bc631a1c700f',
        'target':{'start':hex(START),'end':hex(END),'file_offset':hex(text['sh_offset']+START-text['sh_addr']), 'length':len(target),'sha256':sha(target),'instructions':len(trows)},
        'source':{'symbol':'funding_rate_search','length':len(source),'sha256':sha(source),'instructions':len(srows),'object_sha256':object_hash,'second_object_sha256':second_hash},
        'fdes':selected,'call_sites_within_settlement_fde':[hex(a) for a in CALLS],
        'body_relocations':{'target':target_relocs,'source':rels},'calls_from_leaf':[], 'rip_data_references':[],
        'comparison':'extent-mismatch','raw_equal':False,'normalization_masks':[], 'placed_or_transplanted_bytes':False,
        'first_differing_offset':hex(first_difference),'two_build_body_equal':True,
        'static_semantic_controls_rejected':controls,
        'target_cfg_edges':tgraph,'source_cfg_edges':sgraph,
        'tools':{'rustc':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip(),'capstone':capstone.__version__},
        'limitations':['Rust owned compact stores; native hybrid tag dispatch excluded','Valid unique-key sorted rates required','Caller cold diagnostics/allocators/unwinding not compared','Unequal complete bodies: no identity or aligned-window credit','No captured execution or emulation; no full-ELF xref claim'],
    }
    (args.out/'comparison.json').write_text(json.dumps(result,indent=2, sort_keys=True)+'\n')
    (args.out/'rebuilt.hex').write_text(source.hex()+'\n')
    rows=[]
    for label,group in [('target_helper',trows),('compiled_helper',srows),('caller_binding',[r for r in decode(caller,CALLER) if 0x42055b0<=r.address<0x420561d or 0x4205ce7<=r.address<0x4205d34])]:
        rows.append(label)
        rows.extend(f'{r.address:x}\t{r.bytes.hex()}\t{r.mnemonic} {r.op_str}'.rstrip() for r in group)
    (args.out/'observations.tsv').write_text('\n'.join(rows)+'\n')
    print(json.dumps({k:result[k] for k in ['task','target','source','comparison','first_differing_offset','two_build_body_equal','static_semantic_controls_rejected']},indent=2, sort_keys=True))
if __name__=='__main__':main()

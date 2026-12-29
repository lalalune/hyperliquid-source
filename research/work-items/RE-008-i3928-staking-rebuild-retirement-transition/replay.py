#!/usr/bin/env python3
"""Offline static evidence and independently authored Rust tests; no target execution."""
import hashlib
import importlib.util
import io
import json
import shutil
import struct
import subprocess
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / 'work/worker36-retirement-transition'
MODULE = ROOT / 'src/node115-validator-unregister/retirement_transition.rs'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3c36ba0, 0x3c374dd

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args, cwd=ROOT):
    p = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if p.returncode:
        print(p.stdout)
        raise AssertionError((args, p.returncode))
    return p.stdout

def facts(body):
    # Instruction bytes are checked independently of the outer digest/hash.
    pins = {
        0x3c36cfa: '488b00',                  # selected history key
        0x3c36e72: '48c7042400000000',        # empty history => zero
        0x3c36df1: '4883f820',               # tree count 32
        0x3c36df5: '0f92c2',                 # strictly below
        0x3c36dfd: '0f8530020000',           # bypass demotion
        0x3c37055: 'e886399200',             # lookup after demotion
        0x3c3705a: '4885c0',                 # search discriminant
        0x3c3705d: '0f95c1',                 # missing, not found
        0x3c37067: '4883fe40',               # compact length 64
        0x3c3706b: '400f93c7',               # greater than or equal
        0x3c3706f: '4084f9',                 # missing AND at limit
        0x3c37072: '0f84b1000000',           # skip promotion otherwise
        0x3c36f1f: '751c',                  # set miss vs existing member
        0x3c36f21: 'e993feffff',             # existing member still updates
        0x3c373a6: '498907',                 # replacement history word
        0x3c373b1: '410f114708',             # owner first sixteen bytes
        0x3c373bd: '41894718',               # owner last four bytes
    }
    for a,h in pins.items():
        b=bytes.fromhex(h)
        assert body[a-START:a-START+len(b)]==b, hex(a)
    return pins

def object_body(path):
    elf=ELFFile(io.BytesIO(path.read_bytes()))
    symtab=elf.get_section_by_name('.symtab')
    syms=[s for s in symtab.iter_symbols() if s['st_info']['type']=='STT_FUNC' and 'record_retirement' in s.name]
    assert len(syms)==1, [(s.name,s['st_size']) for s in syms]
    s=syms[0]; sec=elf.get_section(s['st_shndx']); start=s['st_value']; size=s['st_size']
    body=sec.data()[start:start+size]
    rels=[]
    for section in elf.iter_sections():
        if section['sh_type'] not in ('SHT_RELA','SHT_REL') or section['sh_info']!=s['st_shndx']:continue
        symbols=elf.get_section(section['sh_link'])
        for r in section.iter_relocations():
            if start<=r['r_offset']<start+size:
                rels.append({'offset':r['r_offset']-start,'type':r['r_info_type'],
                             'addend':r.entry.get('r_addend',0),'symbol':symbols.get_symbol(r['r_info_sym']).name})
    return body,rels

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert sha(data)==PIN
    hp=ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py'
    spec=importlib.util.spec_from_file_location('elf_support',hp)
    h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
    im=h.Image(data);_,fdes=h.eh_frame_records(data,im.sections)
    bounds={r['start']:r for r in fdes}
    assert bounds[START]['end']==END
    assert bounds[0x3c3d480]['end']==0x3c3f412
    body=im.get(START,END-START);pins=facts(body)
    decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);decoder.detail=True
    instructions=list(decoder.disasm(body,START))
    assert sum(i.size for i in instructions)==len(body)
    boundaries={i.address for i in instructions}
    for i in instructions:
        if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
            assert i.operands[0].imm in boundaries
    callers=[]
    for site in [0x3c3e77b,0x3c3ea49]:
        b=im.get(site,5);assert b[0]==0xe8 and site+5+struct.unpack('<i',b[1:])[0]==START
        callers.append({'site':hex(site),'bytes':b.hex(),'destination':hex(START)})
    # Resolve target direct calls and every RIP-relative operand, including imports.
    elf=ELFFile(io.BytesIO(data));dyn=elf.get_section_by_name('.dynsym')
    relmap={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    calls=[];references=[]
    for i in instructions:
        row={'site':hex(i.address),'bytes':i.bytes.hex(),'instruction':f'{i.mnemonic} {i.op_str}'.rstrip()}
        if i.mnemonic=='call':
            if i.operands[0].type==X86_OP_IMM:
                target=i.operands[0].imm;row['destination']=hex(target)
                if target in bounds: row['destination_end']=hex(bounds[target]['end'])
            calls.append(row.copy())
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                dst=i.address+i.size+op.mem.disp;entry=dict(row,address=hex(dst))
                if dst in relmap:
                    r=relmap[dst];entry['rela']={'type':r['r_info_type'],'addend':r['r_addend'],
                        'symbol':dyn.get_symbol(r['r_info_sym']).name}
                references.append(entry)
    rejected=0
    for a in pins:
        altered=bytearray(body);altered[a-START]^=1
        try:facts(altered)
        except AssertionError:rejected+=1
    assert rejected==len(pins)
    raw=[]
    # Keep only decision/call excerpts, not an indiscriminate parent dump.
    for i in instructions:
        if i.address in pins or i.mnemonic=='call':
            raw.append(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
    (OUT/'original.tsv').write_text('\n'.join(raw)+'\n', encoding="utf-8")
    version=run(['rustc','--version']).strip();assert '1.95.0' in version
    options=['--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=2']
    builds=[]
    for index in [1,2]:
        dest=OUT/f'build{index}';dest.mkdir(exist_ok=True)
        for name in ['checks.rs','probe.rs']:shutil.copyfile(HERE/name,dest/name)
        shutil.copyfile(MODULE,dest/'retirement_transition.rs')
        # emit=obj requires one output per CGU; use an rlib then inspect members.
        run(['rustc','probe.rs','--crate-name','retirement_probe','--crate-type=rlib',*options,'-o','probe.rlib'],dest)
        run(['ar','x','probe.rlib'],dest)
        matches=[]
        for obj in dest.glob('*.o'):
            try:matches.append(object_body(obj))
            except AssertionError:pass
        assert len(matches)==1
        b,rels=matches[0]
        builds.append({'length':len(b),'sha256':sha(b),'hex':b.hex(),'relocations':rels})
        run(['rustc','--test','checks.rs',*options,'-o','checks'],dest)
        print(run([str(dest/'checks'),'--nocapture']).strip())
    assert builds[0]==builds[1]
    mutations={
        'demotion_inclusive':('rows.len() < 32','rows.len() <= 32'),
        'promotion_late':('rows.len() < 64','rows.len() <= 64'),
        'existing_member_suppresses_write':('self.retired.insert(*signer);','if !self.retired.insert(*signer) { return; }'),
        'history_first':('rows.back()','rows.front()'),
        'key_prefix_only':('key.cmp(signer)','key[..16].cmp(&signer[..16])'),
        'wrong_owner':('owner: *owner','owner: *signer'),
    }
    outcomes={};src=MODULE.read_text(encoding="utf-8")
    for name,(old,new) in mutations.items():
        assert src.count(old)==1,(name,src.count(old))
        dest=OUT/name;dest.mkdir(exist_ok=True)
        (dest/'retirement_transition.rs').write_text(src.replace(old,new), encoding="utf-8")
        shutil.copyfile(HERE/'checks.rs',dest/'checks.rs')
        run(['rustc','--test','checks.rs',*options,'-o','checks'],dest)
        p=subprocess.run([str(dest/'checks')],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        (dest/'output.log').write_text(p.stdout, encoding="utf-8");assert p.returncode==101,(name,p.returncode)
        outcomes[name]=p.returncode
    result={'target_sha256':PIN,'reference_revision': 'b3b10d332',
        'tools':{'rustc':version,'capstone':capstone.__version__,'ar':run(['ar','--version']).splitlines()[0]},
        'rust_options':options,'input_sha256':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [MODULE,HERE/'probe.rs',HERE/'checks.rs',hp]},
        'target':{'start':hex(START),'end':hex(END),'length':len(body),'sha256':sha(body),
                  'fde':bounds[START],'instructions':len(instructions),'callers':callers,'calls':calls,'rip_references':references},
        'source':builds[0],'two_builds_equal':True,
        'comparison':{'mode':'extent-mismatch' if len(body)!=builds[0]['length'] else 'full-body',
                      'raw_equal':body==bytes.fromhex(builds[0]['hex']),'masks':[],
                      'call_target_identity':'not established: owned layouts and allocator differ'},
        'static_mutations_rejected':rejected,'compiled_source_mutations':outcomes}
    assert not result['comparison']['raw_equal']
    (OUT/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    print(json.dumps({'target_bytes':len(body),'source_bytes':builds[0]['length'],
                     'comparison':result['comparison'],'static_controls':rejected,'source_controls':outcomes},indent=2))
if __name__=='__main__':main()

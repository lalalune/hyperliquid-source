#!/usr/bin/env python3
"""Static-only #115 comparison; runs authored Rust tests, never target code."""
import hashlib, io, json, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone, elftools
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
if not __debug__: raise RuntimeError('Assertions must remain enabled')
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2692260,0x2692438
CS=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); CS.detail=True
FLAGS=['--edition=2024','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1']
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args,ok=True):
    p=subprocess.run([str(a) for a in args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if ok and p.returncode: raise RuntimeError(p.stdout.decode())
    return p

def va(elf,a,n):
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
            return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    raise ValueError(hex(a))

def insns(body,base):
    out=list(CS.disasm(body,base)); assert sum(i.size for i in out)==len(body)
    starts={i.address for i in out}; edges=[]
    for i in out:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
            dst=i.operands[0].imm; assert dst in starts
            edges.append([hex(i.address),hex(dst)])
    return out,edges

def asm(body,base): return '\n'.join(f'{i.address:08x}  {i.bytes.hex():<28} {i.mnemonic} {i.op_str}'.rstrip() for i in CS.disasm(body,base))+'\n'

def relocations(elf,index):
    out=[]
    for sec in elf.iter_sections():
        if sec['sh_type']=='SHT_RELA' and sec['sh_info']==index:
            syms=elf.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                s=syms.get_symbol(r['r_info_sym']); name=s.name
                if not name and isinstance(s['st_shndx'],int): name=elf.get_section(s['st_shndx']).name
                out.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=name))
    return out

def extract(path):
    e=ELFFile(io.BytesIO(path.read_bytes()));syms=e.get_section_by_name('.symtab')
    s=next(s for s in syms.iter_symbols() if s.name=='fork_lookup')
    sec=e.get_section(s['st_shndx']); assert s['st_value']==0 and s['st_size']==sec['sh_size']
    body=sec.data(); ii,edges=insns(body,0);rels=relocations(e,s['st_shndx'])
    calls=[]
    for i in ii:
        if i.mnemonic=='call':
            matches=[r for r in rels if i.address<=r['offset']<i.address+i.size]
            calls.append(dict(offset=i.address,instruction=i.mnemonic+' '+i.op_str,relocations=matches))
    assert len(rels)==7
    assert sum('memcmp'==r['symbol'] for r in rels)==1
    assert sum('_rjem_sdallocx'==r['symbol'] for r in rels)==1
    assert sum('Box' in r['symbol'] for r in rels)==2
    return dict(length=len(body),sha256=sha(body),hex=body.hex(),instructions=len(ii),branches=edges,relocations=rels,calls=calls)

def target_record():
    image=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(image)==DIGEST
    e=ELFFile(io.BytesIO(image)); text=e.get_section_by_name('.text')
    assert text['sh_flags'] & 4 and text['sh_addr'] <= START < END <= text['sh_addr']+text['sh_size']
    body=va(e,START,END-START);ii,edges=insns(body,START)
    hdr=e.get_section_by_name('.eh_frame_hdr');h=hdr.data();assert h[:4]==bytes.fromhex('011b033b')
    count=struct.unpack_from('<I',h,8)[0]
    fdes=[hdr['sh_addr']+ptr for start,ptr in struct.iter_unpack('<ii',h[12:12+count*8]) if hdr['sh_addr']+start==START]
    assert len(fdes)==1
    eh=e.get_section_by_name('.eh_frame');cfi=CallFrameInfo(io.BytesIO(eh.data()),eh['sh_size'],eh['sh_addr'],e.get_dwarf_info().structs,for_eh_frame=True)
    fde=cfi._parse_entry_at(fdes[0]-eh['sh_addr'])
    assert fde['initial_location']==START and fde['address_range']==END-START
    cie=fde.cie; assert cie.augmentation_dict['FDE_encoding']==0x1b
    dynamic={}
    for sec in e.iter_sections():
        if sec['sh_type']=='SHT_RELA':
            syms=e.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                if r['r_offset'] in [0x64dfb50,0x64df4a0,0x64df4c0]:
                    dynamic[r['r_offset']]=dict(type=r['r_info_type'],addend=r['r_addend'],symbol=syms.get_symbol(r['r_info_sym']).name)
    calls=[]
    for i in ii:
        if i.mnemonic!='call':continue
        o=i.operands[0]; r=dict(address=hex(i.address),bytes=i.bytes.hex(),instruction=i.mnemonic+' '+i.op_str)
        if o.type==X86_OP_IMM:r['target']=hex(o.imm)
        elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
            slot=i.address+i.size+o.mem.disp;r['slot']=hex(slot);r['elf_relocation']=dynamic[slot]
        else:r['dynamic']='runtime vtable: not closed'
        calls.append(r)
    assert va(e,0x2a2136b,5)==bytes.fromhex('e8f00ec7ff')
    selected=[0x2692282,0x269228a,0x269229a,0x26922a3,0x26922b6,0x26922e3,0x26922e6,0x2692308,0x2692318,0x269234a,0x2692357,0x2692385,0x2692390,0x26923a2,0x26923bc]
    facts={hex(i.address):[i.mnemonic,i.op_str] for i in ii if i.address in selected};assert len(facts)==len(selected)
    foff=fdes[0]-eh['sh_addr'];coff=cie.offset
    return dict(artifact_sha256=DIGEST,file_offset=hex(text['sh_offset']+START-text['sh_addr']),start=hex(START),end=hex(END),length=len(body),sha256=sha(body),hex=body.hex(),instructions=len(ii),branches=edges,calls=calls,facts=facts,
        fde=dict(va=hex(fdes[0]),bytes=eh.data()[foff:foff+4+fde['length']].hex(),cie_va=hex(eh['sh_addr']+coff),cie_bytes=eh.data()[coff:coff+4+cie['length']].hex(),lsda=hex(fde.lsda_pointer)),
        caller=dict(address='0x2a2136b',bytes='e8f00ec7ff',target=hex(START)))

def semantic(body,facts):
    ii={hex(i.address):[i.mnemonic,i.op_str] for i in CS.disasm(body,START)}
    assert all(ii.get(a)==v for a,v in facts.items())

def compare_source(expected, actual):
    assert actual['length']==len(bytes.fromhex(actual['hex']))
    assert actual['hex']==expected['hex']
    assert actual['relocations']==expected['relocations']
    assert actual==expected

def controls(target,source):
    body=bytes.fromhex(target['hex']);rejected=0
    for address in target['facts']:
        b=bytearray(body);b[int(address,16)-START]=0xcc
        try:semantic(b,target['facts'])
        except AssertionError:rejected+=1
        else:raise AssertionError('semantic corruption escaped')
    # Full body/relocation comparator must reject corruptions independently.
    for which in ['opcode','truncate','relocation','call-role']:
        changed=json.loads(json.dumps(source))
        if which=='opcode': changed['hex']='cc'+changed['hex'][2:]
        elif which=='truncate': changed['hex']=changed['hex'][:-2]
        elif which=='relocation':changed['relocations'].pop()
        else:changed['relocations'][0]['symbol']='unrelated_helper'
        try: compare_source(source,changed)
        except AssertionError: pass
        else: raise AssertionError('source integrity corruption escaped')
    return dict(target_operand_controls=rejected,source_record_controls=4)

def build(folder):
    folder.mkdir(parents=True,exist_ok=True)
    run(['rustc','+1.95.0',*FLAGS,'--crate-type=rlib','--crate-name=fork_alloc',HERE/'allocator.rs','-o',folder/'libfork_alloc.rlib'])
    run(['rustc','+1.95.0',*FLAGS,'--crate-type=lib','--crate-name=fork_probe','--emit=obj','--extern',f'fork_alloc={folder}/libfork_alloc.rlib',HERE/'candidate.rs','-o',folder/'probe.o'])
    return extract(folder/'probe.o')

def test(folder):
    run(['rustc','+1.95.0',*FLAGS,'--test',HERE/'tests.rs','-o',folder/'tests'])
    p=run([folder/'tests','--nocapture']); output=p.stdout.decode();assert '3 passed; 0 failed' in output
    print(output)
    source=(HERE/'candidate.rs').read_text(encoding="utf-8");original='map.conditions.get(fork.name()).copied()'
    variants={
        'ignore-name':'map.conditions.get("").copied()',
        'always-absent':'{ let _ = fork.name(); None }',
        'leak-owner':'{ let result = map.conditions.get(fork.name()).copied(); std::mem::forget(fork); result }',
        'skip-name-on-empty':'{ if map.conditions.is_empty() { None } else { map.conditions.get(fork.name()).copied() } }',
    }
    for name,replacement in variants.items():
        d=folder/name;d.mkdir();(d/'candidate.rs').write_text(source.replace(original,replacement), encoding="utf-8");shutil.copy2(HERE/'tests.rs',d/'tests.rs')
        run(['rustc','+1.95.0',*FLAGS,'--test',d/'tests.rs','-o',d/'tests'])
        p=run([d/'tests'],ok=False);assert p.returncode!=0,name
    return 4

def main():
    write=sys.argv[1:]==['--write']; assert not sys.argv[1:] or write
    if not write:
        for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,name=line.split('  ',1); assert sha((HERE/name).read_bytes())==digest,name
    work=ROOT/'work';work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='fork-lookup-',dir=work) as tmp:
        folder=Path(tmp);a=build(folder/'a');b=build(folder/'b');compare_source(a,b)
        t=target_record();c=controls(t,a);c['compiled_mutants']=test(folder)
        record=dict(target=t,source=a,controls=c,comparison='extent-mismatch',normalization_masks=[],
            tools=dict(rustc=run(['rustc','+1.95.0','--version','--verbose']).stdout.decode(),python=sys.version.split()[0],capstone=capstone.__version__,pyelftools=elftools.__version__),flags=FLAGS,
            dependencies='Rust 1.95.0 sysroot; independent local allocator call-shape shim; no Cargo registry dependencies')
        if write:
            (HERE/'comparison.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
            (HERE/'target.asm').write_text(asm(bytes.fromhex(t['hex']),START), encoding="utf-8")
            (HERE/'source.asm').write_text(asm(bytes.fromhex(a['hex']),0), encoding="utf-8")
        else:assert record==json.loads((HERE/'comparison.json').read_text(encoding="utf-8"))
        print(json.dumps(dict(target_length=t['length'],source_length=a['length'],target_instructions=t['instructions'],source_instructions=a['instructions'],controls=c,comparison=record['comparison']),sort_keys=True))
if __name__=='__main__':main()

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build actual exchange offline; statically compare disableDex constant storage."""
import copy, hashlib, io, json, re, struct, subprocess, sys
from pathlib import Path
import capstone, elftools
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P = Path(__file__).resolve().parent
R = P.parents[2]
W = R/'work/w12n19'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT = b'all assets must be halted before disabling dex'
VA = 0x60e2d0

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    result=subprocess.run(args,cwd=R,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if result.returncode:
        print(result.stdout,file=sys.stderr)
        result.check_returncode()
    return result.stdout
def hits(data, needle):
    result=[]; start=0
    while True:
        start=data.find(needle,start)
        if start<0:return result
        result.append(start); start+=1

def equal(a,b):
    if not (a==b):
        raise AssertionError('comparison rejected')

def reject(fn):
    try: fn()
    except AssertionError: return 1
    raise AssertionError('corruption accepted')

# Only the compiler IDs can vary. The crate, CGU index and member suffix
# remain exact. Both widths of the second ID occur in the pinned records.
MEMBER = re.compile(r'(exchange-[0-9a-f]{16}\.exchange\.[1-9a-f][0-9a-f]{14,15})-cgu\.([0-9]{2})\.rcgu\.o')


def parse_member(name):
    m=MEMBER.fullmatch(name)
    if not m: raise AssertionError('unexpected exchange archive member')
    return m.groups()


def check_members(members):
    units=[parse_member(name) for name in members]
    equal(len({prefix for prefix,_ in units}),1)
    equal(sorted(index for _,index in units),[f'{i:02}' for i in range(16)])


def archived(filename,digest):
    data=(P/filename).read_bytes()
    equal(sha(data),digest)
    return json.loads(data)


def check_archive(result):
    original=archived('measurements.json','958cbe8cdd9173fc5172a41f35d3df834d1c479593c685825de0e679913fa7d9')
    failed=archived('failed-member.json','e679963568543b431b0a9bb8345bfd111e4b549c88f2ddaf8d42e392a4c975bb')
    expected=comparable(original)
    equal(comparable(failed),expected)
    equal(comparable(result),expected)
    # Mutate the actual 15-digit case. Reject a sibling unit, wrong crate,
    # malformed IDs, wrong ordinal, wrong relocation and wrong message.
    name=failed['objects'][0]['member']
    prefix,index=parse_member(name)
    equal(index,'01')
    equal(len(prefix.split('.')[-1]),15)
    for wrong in (name.replace('cgu.01','cgu.02'),name.replace('exchange.','other.'),
                  name.replace('22d222080f7a0bd2','22d222080f7a0bd'),name+'x',
                  name.replace('242211c032fb442','242211c032fb44z')):
        bad=copy.deepcopy(failed)
        bad['objects'][0]['member']=wrong
        reject(lambda:equal(comparable(bad),expected))
    for key,value in [('section',failed['objects'][0]['section']+'1'),('bytes','00'*46)]:
        bad=copy.deepcopy(failed)
        bad['objects'][0][key]=value
        reject(lambda:equal(comparable(bad),expected))
    bad=copy.deepcopy(failed)
    bad['objects'][0]['relocations'][0]['addend']=-3
    reject(lambda:equal(comparable(bad),expected))


def comparable(record):
    """Only build-generated identities and linked origin depend on source path.

    Preserve every byte, target address, relocation field and linked distance.
    Raw records are retained separately; this is not a byte normalization mask.
    """
    r=copy.deepcopy(record)
    for obj in r['objects']:
        _,index=parse_member(obj['member'])
        obj['member']=f'exchange-HASH.exchange.HASH-cgu.{index}.rcgu.o'
        obj['section']=re.sub(r'(?<=Lanon\.)[0-9a-f]{32}(?=\.)','HASH',obj['section'])
        for rel in obj['relocations']:
            rel['owner']=re.sub(r'17h[0-9a-f]{16}E$','17hHASHE',rel['owner'])
    origin=int(r['linked_extent'][0],16)
    for key in ['linked_extent','linked_method']:
        r[key]=[hex(int(a,16)-origin) for a in r[key]]
    for ref in r['linked_references']:
        for key in ['site','destination']: ref[key]=hex(int(ref[key],16)-origin)
    for suffix in r['suffixes']:
        suffix['linked_occurrences']=[hex(int(a,16)-origin) for a in suffix['linked_occurrences']]
    return r

def main():
    if not __debug__: raise SystemExit("run with Python assertions enabled")
    W.mkdir(parents=True,exist_ok=True)
    raw=(R/'artifacts/node/115/hl-node').read_bytes(); equal(sha(raw),DIGEST)
    elf=ELFFile(io.BytesIO(raw)); ro=elf.get_section_by_name('.rodata'); rb=ro.data()
    offset=VA-ro['sh_addr']; payload=rb[offset:offset+len(TEXT)]; equal(payload,TEXT)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
    ts=elf.get_section_by_name('.text'); start=0x2c49c9a; end=0x2c49cec
    code=ts.data()[start-ts['sh_addr']:end-ts['sh_addr']]
    ins=list(md.disasm(code,start)); equal(sum(i.size for i in ins),len(code))
    loads=[]; stores=[]; length_sites=[]; controls=0
    for i in ins:
        if i.mnemonic.startswith('mov') and i.operands[-1].type==capstone.x86.X86_OP_IMM and i.operands[-1].imm==46:
            length_sites.append(hex(i.address))
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                dest=i.address+i.size+op.mem.disp
                if VA<=dest<VA+len(TEXT):
                    equal(op.size,16)
                    loads.append({'site':hex(i.address),'bytes':i.bytes.hex(),'destination':hex(dest),'width':op.size})
                    for delta in [-1,1,0x929eea-VA]:
                        mutated=bytearray(i.bytes)
                        struct.pack_into('<i',mutated,i.disp_offset,op.mem.disp+delta)
                        changed=next(md.disasm(mutated,i.address))
                        actual=changed.address+changed.size+changed.operands[-1].mem.disp
                        controls+=reject(lambda:equal(actual,dest))
        if i.operands and i.operands[0].type==X86_OP_MEM and i.reg_name(i.operands[0].mem.base)=='rax':
            stores.append(i.operands[0].mem.disp)
    equal([int(x['destination'],16)-VA for x in loads],[30,16,0])
    equal(stores,[30,16,0]); equal(len(length_sites),4)
    # Static memory-copy proof: cover exactly [0,46); overlap [30,32) agrees.
    reconstructed=bytearray(46); written=set()
    for load, dst in zip(loads,stores):
        src=int(load['destination'],16)-VA
        for j in range(16):
            if dst+j in written: equal(reconstructed[dst+j],payload[src+j])
            reconstructed[dst+j]=payload[src+j]; written.add(dst+j)
    equal(written,set(range(46))); equal(bytes(reconstructed),TEXT)
    for i in range(46):
        b=bytearray(payload); b[i]^=1
        controls+=reject(lambda:equal(bytes(b),TEXT))
    for b in [payload[:-1],payload+b'\0',rb[offset-1:offset+45],rb[offset+1:offset+47]]:
        controls+=reject(lambda:equal(b,TEXT))
    rels=list(elf.get_section_by_name('.rela.dyn').iter_relocations())
    within=[dict(r.entry) for r in rels if VA<=r['r_offset']<VA+46]
    incoming=[dict(r.entry) for r in rels if VA<=r['r_addend']<VA+46]
    equal(within,[]); equal(incoming,[])
    equal([ro['sh_addr']+x for x in hits(rb,TEXT)],[VA,0x929eea])
    duplicates=[{'extent':[hex(a),hex(a+46)],'file_offset':hex(ro['sh_offset']+a-ro['sh_addr']), 'dynamic_addends':[dict(r.entry) for r in rels if a<=r['r_addend']<a+46]} for a in [VA,0x929eea]]
    build=['cargo','+1.95.0','build','--offline','--locked','--release','--manifest-path','src/exchange/Cargo.toml','--target-dir',str(W/'target')]
    (W/'build.log').write_text(run(build))
    archive=W/'target/release/libexchange.rlib'; objects=[]
    members=[name for name in run(['ar','t',str(archive)]).splitlines() if name.endswith('.o')]
    check_members(members)
    reject(lambda:check_members(members[1:]+[members[1]]))
    prefix,index=parse_member(members[-1])
    altered=prefix[:-1]+('a' if prefix[-1]!='a' else 'b')
    reject(lambda:check_members(members[:-1]+[f'{altered}-cgu.{index}.rcgu.o']))
    for member in members:
        data=subprocess.check_output(['ar','p',str(archive),member],cwd=R)
        oe=ELFFile(io.BytesIO(data)); secs=list(oe.iter_sections())
        for idx, sec in enumerate(secs):
            if not sec.name.startswith('.rodata'): continue
            for off in hits(sec.data(),TEXT):
                refs=[]
                for rs in secs:
                    if not isinstance(rs,RelocationSection): continue
                    syms=secs[rs['sh_link']]; owner=secs[rs['sh_info']]
                    for rel in rs.iter_relocations():
                        sym=syms.get_symbol(rel['r_info_sym'])
                        if sym['st_shndx']==idx and rel['r_info_type']==2:
                            dest=sym['st_value']+rel['r_addend']+4
                            if off<=dest<off+46:
                                refs.append({'owner':owner.name,'offset':hex(rel['r_offset']),'type':2,'addend':rel['r_addend'],'symbol_value':sym['st_value'],'destination_offset':dest})
                objects.append({'member':member,'section':sec.name,'section_size':sec['sh_size'],'flags':sec['sh_flags'],'entry_size':sec['sh_entsize'],'offset':off,'bytes':sec.data()[off:off+46].hex(),'relocations':refs})
    if not (objects):
        raise AssertionError()
    selected=[x for x in objects if any('disable_dex' in r['owner'] for r in x['relocations'])]
    equal(len(selected),1)
    equal(bytes.fromhex(selected[0]['bytes']),payload)
    linked=W/'retain'
    (W/'link.log').write_text(run(['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','link-arg=-Wl,--emit-relocs',str(P/'retain.rs'),'--extern','exchange='+str(archive),'-L','dependency='+str(W/'target/release/deps'),'-o',str(linked)]))
    le=ELFFile(io.BytesIO(linked.read_bytes())); lr=le.get_section_by_name('.rodata')
    occurrences=[lr['sh_addr']+x for x in hits(lr.data(),TEXT)]
    equal(len(occurrences),1); lv=occurrences[0]
    sym=next(s for s in le.get_section_by_name('.symtab').iter_symbols() if '11disable_dex' in s.name)
    # Match the exact live symbol, disambiguator included, and the actual
    # owning section. The linked field must occupy the same method offset.
    obj_ref,=selected[0]['relocations']
    equal(obj_ref['owner'],'.text.'+sym.name)
    equal(sym['st_info']['type'],'STT_FUNC')
    refs=[]
    for rs in le.iter_sections():
        if not isinstance(rs,RelocationSection) or not rs['sh_info']: continue
        owner=le.get_section(rs['sh_info']); syms=le.get_section(rs['sh_link'])
        for rel in rs.iter_relocations():
            if rel['r_info_type']!=2: continue
            s=syms.get_symbol(rel['r_info_sym']); dest=s['st_value']+rel['r_addend']+4
            if lv<=dest<lv+46 and sym['st_value']<=rel['r_offset']<sym['st_value']+sym['st_size']:
                actual=rel['r_offset']+4+struct.unpack_from('<i',owner.data(),rel['r_offset']-owner['sh_addr'])[0]
                equal(actual,dest)
                equal(rel['r_offset']-sym['st_value'],int(obj_ref['offset'],16))
                equal(actual-lv,obj_ref['destination_offset'])
                for delta in [-1,1]:controls+=reject(lambda:equal(actual+delta,dest))
                refs.append({'site':hex(rel['r_offset']),'destination':hex(dest),'type':2,'addend':rel['r_addend'],'symbol':s.name})
    if not (refs):
        raise AssertionError()
    # Proper suffix occurrence census, no inference from equal text alone.
    suffixes=[]
    for n in [16,13]:
        suffixes.append({'length':n,'target_occurrences':[hex(ro['sh_addr']+x) for x in hits(rb,TEXT[-n:])],'linked_occurrences':[hex(lr['sh_addr']+x) for x in hits(lr.data(),TEXT[-n:])]})
    result={'target_sha256':DIGEST,'target_extent':[hex(VA),hex(VA+46)],'target_file_offset':hex(ro['sh_offset']+offset),'payload_hex':payload.hex(),'target_occurrences':[hex(ro['sh_addr']+x) for x in hits(rb,TEXT)],'code_range':[hex(start),hex(end)],'code_hex':code.hex(),'disassembly':[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins],'loads':loads,'store_offsets':stores,'length_sites':length_sites,'duplicate_storage':duplicates,'dynamic_relocations':within,'dynamic_addends':incoming,'objects':objects,'linked_extent':[hex(lv),hex(lv+46)],'linked_method':[hex(sym['st_value']),hex(sym['st_value']+sym['st_size'])],'linked_references':refs,'suffixes':suffixes,'controls_rejected':controls,'masks':[], 'inputs':{p:sha((R/p).read_bytes()) for p in ['src/exchange/src/halt.rs','src/exchange/Cargo.toml','src/exchange/Cargo.lock','src/exchange/tests/stake_gate.rs']},'tools':{'rustc':run(['rustc','+1.95.0','--version']).strip(),'ld':run(['ld','--version']).splitlines()[0],'ar':run(['ar','--version']).splitlines()[0],'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__}}
    # Metadata normalization must still reject a wrong linked destination and owner.
    bad=copy.deepcopy(result)
    bad['linked_references'][0]['destination']=hex(int(bad['linked_references'][0]['destination'],16)+1)
    reject(lambda:equal(comparable(bad),comparable(result)))
    bad=copy.deepcopy(result)
    bad['objects'][0]['relocations'][0]['owner']=bad['objects'][0]['relocations'][0]['owner'].replace('disable_dex','enable_dex')
    reject(lambda:equal(comparable(bad),comparable(result)))
    result['metadata_controls_rejected']=2
    encoded=json.dumps(result,indent=2)+'\n'
    (W/'measurements.json').write_text(encoded)
    if '--capture' in sys.argv:(P/'measurements.json').write_text(encoded)
    else:
        check_archive(result)
        print('PASS pinned 15- and 16-digit CGU records, 8 record and 2 archive controls')
    print('PASS target extent and overlapping SIMD copy; actual exchange object and linked relocations;',controls,'corruption controls; 2 metadata-normalization controls')
    print('Static inspection only; no whole-function or pool-layout equivalence.')
if __name__=='__main__':main()

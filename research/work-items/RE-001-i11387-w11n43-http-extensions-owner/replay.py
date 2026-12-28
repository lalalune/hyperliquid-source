#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline static discrimination; never loads or executes captured code."""
import hashlib, io, json, pathlib, subprocess, sys
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
BUILD = P / '.build'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, LENGTH = 0x2e55800, 1346
SOURCE = ROOT / 'research/work-items/RE-015-node115-info-api-identity-batch-10/harness/vendor/http-0.2.12'
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    p = subprocess.run(args, cwd=ROOT, text=True, capture_output=True)
    if p.returncode: raise RuntimeError(f'{args}: {p.stdout}\n{p.stderr}')
    return p.stdout

def decoded(code, start=0):
    ins = list(md.disasm(code, start))
    assert sum(i.size for i in ins) == len(code), 'incomplete decode'
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            dest = i.operands[0].imm
            if start <= dest < start + len(code): assert dest in starts, 'branch into instruction'
    return ins

def features(code):
    ins = decoded(code)
    by = {i.address:i for i in ins}
    # Incoming Option<Box> in RSI: null bypasses every map operation.
    source_test = next((i for i in ins[:18] if i.mnemonic == 'test' and i.op_str == 'rsi, rsi'), None)
    optional = bool(source_test and by.get(source_test.address+source_test.size) and by[source_test.address+source_test.size].mnemonic == 'je')
    transfer = False
    # A direct zero branch lands on a single pointer store then an epilogue.
    for i in ins[:22]:
        if i.mnemonic != 'je': continue
        dest = i.operands[0].imm
        t = by.get(dest)
        if t and t.mnemonic == 'mov' and t.op_str.startswith('qword ptr [rdi], '):
            tail = [j for j in ins if j.address >= dest][1:12]
            transfer |= any(j.mnemonic == 'ret' for j in tail) and not any(j.mnemonic == 'call' for j in tail)
    hash_sites = []
    for n,i in enumerate(ins):
        if i.mnemonic == 'shr' and i.operands[-1].type == X86_OP_IMM and i.operands[-1].imm == 57:
            window = ins[n-1:n+6]
            hash_sites.append({'offset':i.address, 'window_start':window[0].address, 'raw_hex':b''.join(j.bytes for j in window).hex(), 'instructions':[f'{j.mnemonic} {j.op_str}' for j in window]})
    rotations = [i.address for i in ins if i.mnemonic in ('rol','ror')]
    key_loads = {-o.mem.disp for i in ins for o in i.operands if o.type == X86_OP_MEM and o.mem.disp in (-24,-32)}
    stride32 = any(i.mnemonic in ('shl','sal') and i.operands[-1].type == X86_OP_IMM and i.operands[-1].imm == 5 for i in ins)
    return {'nullable_source':optional, 'empty_destination_pointer_transfer':bool(transfer),
            'hash_shift57':bool(hash_sites), 'hash_rotations':len(rotations),
            'two_key_words':key_loads == {24,32}, 'entry_stride32':stride32,
            'hash_sites':hash_sites}

def qualifies(f):
    return (f['nullable_source'] and f['empty_destination_pointer_transfer'] and
            f['hash_shift57'] and f['hash_rotations'] == 0 and f['two_key_words'] and f['entry_stride32'])

def object_body(path, needle):
    e = ELFFile(io.BytesIO(path.read_bytes()))
    syms = e.get_section_by_name('.symtab')
    candidates = [s for s in syms.iter_symbols() if needle in s.name and s['st_size'] and s['st_info']['type'] == 'STT_FUNC']
    assert len(candidates) == 1, [s.name for s in candidates]
    s = candidates[0]; sec = e.get_section(s['st_shndx'])
    code = sec.data()[s['st_value']:s['st_value']+s['st_size']]
    rels = []
    for rsec in e.iter_sections():
        if isinstance(rsec, RelocationSection) and rsec['sh_info'] == s['st_shndx']:
            tab=e.get_section(rsec['sh_link'])
            for r in rsec.iter_relocations():
                off=r['r_offset']-s['st_value']
                if 0 <= off < len(code):
                    rels.append({'offset':off,'type':r['r_info_type'],'symbol':tab.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']})
    return code, rels

def main():
    BUILD.mkdir(exist_ok=True)
    target = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert sha(target) == DIGEST, 'target digest mismatch'
    e = ELFFile(io.BytesIO(target))
    def readva(va,n):
        for sec in e.iter_sections():
            if sec['sh_addr'] <= va and va+n <= sec['sh_addr']+sec['sh_size'] and sec['sh_type'] != 'SHT_NOBITS':
                return sec.data()[va-sec['sh_addr']:va-sec['sh_addr']+n]
        raise AssertionError(hex(va))
    fdes = [x for x in e.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE) and x['initial_location']==START]
    assert len(fdes)==1 and fdes[0]['address_range']==LENGTH
    code=readva(START,LENGTH); ins=decoded(code,START); target_features=features(code)
    assert qualifies(target_features)
    relocs = {r['r_offset']:r['r_addend'] for s in e.iter_sections() if isinstance(s,RelocationSection) and s.is_RELA() for r in s.iter_relocations() if r['r_info_type']==8}
    # Independent replay of the already-known caller; this packet claims the callee only.
    # Locate the actual call to this helper in the authenticated append FDE bytes.
    caller_calls=[]
    for i in md.disasm(readva(0x2f1cec0,995),0x2f1cec0):
        if i.mnemonic=='call' and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP:
            slot=i.address+i.size+i.operands[0].mem.disp
            if relocs.get(slot)==START: caller_calls.append({'site':hex(i.address),'slot':hex(slot),'destination':hex(START)})
    assert len(caller_calls)==1
    # Ensure this selected FDE is uncovered in the coordinator registry.
    overlaps=[]
    for file in sorted((ROOT/'research/byte-windows').glob('*.json')):
        data=json.loads(file.read_text(encoding="utf-8")); rows=data.get('windows',[]) if isinstance(data,dict) else data
        for r in rows:
            if r.get('target')=='node115' and r.get('start',0)<START+LENGTH and r.get('end',0)>START:
                overlaps.append({'id':r.get('id'),'start':r.get('start'),'end':r.get('end')})
    assert not overlaps, overlaps
    results={}; builds=[]
    for repeat in range(2):
        current={}
        for variant,needle in [('public','Extensions6extend'),('recovered','recovered_extend'),('random','random_state_extend'),('unboxed','unboxed_extend'),('replacement','replace_map')]:
            out=BUILD/f'{variant}-{repeat}.o'
            args=['rustc','+1.95.0','--edition','2021','--crate-type','lib','--emit=obj','--cfg','allocator_probe','--cfg',f'{variant}_candidate','-A','dead_code','-C','opt-level=3','-C','overflow-checks=yes',str(P/'probe.rs'),'-o',str(out)]
            run(args); body,rels=object_body(out,needle); f=features(body)
            current[variant]=(body,rels)
            assert qualifies(f) == (variant in ('public','recovered')), (variant,f)
            if variant in ('public','recovered'):
                assert f['hash_sites'][0]['raw_hex']==target_features['hash_sites'][0]['raw_hex'], 'compiled hash discriminator differs'
            if repeat==0:
                results[variant]={'length':len(body),'sha256':sha(body),'relocations':rels,'features':f,'selected':qualifies(f),'whole_target_raw_equal':body==code,'extent_equal':len(body)==LENGTH,'raw_hex':body.hex()}
            else:
                assert sha(body)==results[variant]['sha256']
                assert rels==results[variant]['relocations']
        # Compare independent reconstruction to the official licensed source build,
        # with only actual 4-byte PC-relative relocation fields masked.
        a,ar=current['public'];b,br=current['recovered'];assert len(a)==len(b)
        assert [(r['offset'],r['type']) for r in ar]==[(r['offset'],r['type']) for r in br]
        mask={i for r in ar for i in range(r['offset'],r['offset']+4)}
        assert all(r['type'] in (2,4,9,41,42) for r in ar)
        assert all(x==y for i,(x,y) in enumerate(zip(a,b)) if i not in mask)
        builds.append({'public_vs_independent_raw_equal':a==b,'unmasked_differences':0,'masked_bytes':len(mask),'length':len(a)})
    controls=[]
    # Corrupt actual target bytes in memory; do not modify the captured ELF.
    broken=bytearray(code);assert broken[0x14]==0x74;broken[0x14]=0x75
    assert not qualifies(features(bytes(broken))); controls.append('incoming JE changed to JNE rejected')
    shift=next(i for i in decoded(code) if i.mnemonic=='shr' and i.operands[-1].type==X86_OP_IMM and i.operands[-1].imm==57)
    broken=bytearray(code);broken[shift.address+shift.size-1]=56
    assert not qualifies(features(bytes(broken))); controls.append('identity hash high-bit shift 57 changed to 56 rejected')
    broken=bytearray(code);assert broken[0x5b:0x5e]==bytes.fromhex('48891f');broken[0x5c]=0x8b
    assert not qualifies(features(bytes(broken)));controls.append('empty destination store changed to load rejected')
    try: decoded(code[:-1])
    except AssertionError: controls.append('truncated final instruction rejected')
    else: raise AssertionError('truncation accepted')
    test_logs=[]
    for repeat in range(2):
        out=BUILD/f'tests-{repeat}'
        run(['rustc','+1.95.0','--edition','2021','--test','-C','opt-level=3','-C','overflow-checks=yes',str(P/'probe.rs'),'-o',str(out)])
        test_logs.append(run([str(out),'--test-threads=1']))
    report={'target_sha256':DIGEST,'base_commit':'d448906aa8ddf1433cf75a57e8d4757c278f0a54','address':hex(START),'length':LENGTH,
            'fde_record_offset':hex(fdes[0].offset),'fde_header':dict(fdes[0].header), 'target_body_sha256':sha(code),'target_raw_hex':code.hex(),
            'target_features':target_features,'caller':caller_calls,'registry_overlaps':overlaps,
            'sources':{str(SOURCE.relative_to(ROOT)/name):sha((SOURCE/name).read_bytes()) for name in ['src/extensions.rs','Cargo.toml','LICENSE-MIT','LICENSE-APACHE']},
            'tools':{'rustc':run(['rustc','+1.95.0','--version']).strip(),'objdump':run(['objdump','--version']).splitlines()[0],'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__,'platform':run(['uname','-sm']).strip(),'rustc_verbose':run(['rustc','+1.95.0','-vV']).strip()},
            'candidates':results,'two_build_comparisons':builds,'corruption_controls':controls,'tests':test_logs,
            'limits':['Structural discriminators, not target whole-function equivalence.','Different source and target extents; no aligned target byte score or relocation normalization.','http 0.2.12 is a compatible source-level candidate, not an exact target version pin.','Allocator probe is object-only; helper, data, relocation and whole-ELF closure remain open.']}
    text=json.dumps(report,indent=2,sort_keys=True)+'\n'
    (BUILD/'result.json').write_text(text, encoding="utf-8")
    (BUILD/'target.disasm.txt').write_text('\n'.join(f'{i.address:08x}  {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n', encoding="utf-8")
    if (P/'result.json').exists(): assert json.loads((P/'result.json').read_text(encoding="utf-8"))==report, 'recorded result drift'
    print(json.dumps({'target':hex(START),'target_length':LENGTH,'candidate_lengths':{k:v['length'] for k,v in results.items()},'two_fresh_builds':True,'controls':controls,'tests_per_build':5,'comparison':'extent mismatch; structural ownership discrimination only'},indent=2))
if __name__=='__main__': main()

"""MIT. Complete compiler relocation comparison of the peer-map collector."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
V = runpy.run_path(str(HERE.parent/'RE-001-node115-l1map-scalar-removal/verify.py'))
D = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-map-removal/verify.py'))
from byte_progress import compare
from bole_rate115 import EvidenceError
sha = lambda b: hashlib.sha256(b).hexdigest()
STARTS = {'collector':0x5ba66c0,'iterator':0x51db960,'reserve':0x5963a10,'finish':0x5963650}
MARKERS = {'collector':'9from_iter','iterator':'10dying_next','reserve':'do_reserve_and_handle','finish':'11finish_grow'}
SIZES = {'collector':641,'iterator':938,'reserve':142,'finish':233}
# Relocation slots are existing ELF bindings, not addresses read from the measured operand.
SLOTS = {'_rjem_malloc':0x64df480,'_rjem_sdallocx':0x64df4a0,
         '_rjem_rallocx':0x64df580,'_rjem_realloc':0x64df588,'_rjem_mallocx':0x64df590,
         '12handle_error':0x64df498,'16panic_in_cleanup':0x64df4c0,'13unwrap_failed':0x64df830}
ENDPOINTS = {'_rjem_malloc':0x6355830,'_rjem_sdallocx':0x635de30,
            '_rjem_mallocx':104167408,'_rjem_realloc':104179616,'_rjem_rallocx':104179600,
            '12handle_error':0x141e264,'16panic_in_cleanup':0x1680cab,'13unwrap_failed':0x1680c10}

EXPECTED_README_MD_EXACT = ['# RE-001 #3906: peer-map collection, complete compiler comparison', '', 'Foundation; Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Source baseline and input digests: [provenance.json](provenance.json).', 'Static comparison only; no acceptance gate or whole-component identity claim.', '', '## New result', '', 'The highest-address direct collection callee of the prior scalar/peer removal', 'study is `0x5ba66c0`. Its 641-byte complete FDE was still relocation-qualified', 'in the refreshed catalogue (`node115-alt-l1map-library-5ba66c0`). This packet', 'resolves all fourteen compiler fields and compares **641/641 bytes exactly**.', 'It does not claim 641 newly discovered bytes or original nominal value types.', 'The independent retention probe instantiates the existing MIT `node115-base`', 'implementation with `u64` keys and `i64` values; the emitted collection helpers', 'are licensed Rust alloc code (MIT OR Apache-2.0).', '', 'The prior unplaced collector agrees at 593/641 byte positions. The remaining', '48 differences are inside fourteen four-byte ET_REL fields, not instruction', 'changes. Five PLT32 fields call the actual same-build iterator symbol; one', 'calls reserve; two name `_Unwind_Resume`. Six GOTPCREL fields name allocation,', 'deallocation, reserve failure and cleanup panic endpoints. Applying those', 'relocations yields an unmasked full-body match. No instruction transplantation,', 'clipping, padding, assembly replacement or non-relocation normalization is used.', '', '| Complete ELF VA interval | Role | Before / extent | After |', '| --- | --- | ---: | ---: |', '| 0x5ba66c0–0x5ba6941 | New collector comparison | 593 / 641 | 641 |', '| 0x51db960–0x51dbd0a | Actual called iterator | 906 / 938 | 938 |', '| 0x5963a10–0x5963a9e | Actual called reserve | 132 / 142 | 142 |', "| 0x5963650–0x5963739 | Reserve's allocation-result helper | 221 / 233 | 233 |", '', 'The latter three bodies are dependency validation, **not new coverage**.', 'The unresolved allocator and panic implementations remain beyond this bounded', 'comparison. Their GOT slots and existing endpoint addresses are checked;', 'no allocator execution, live node execution or external effects are tested.', '', '## Evidence and limits', '', 'The caller at `0x4ddda90–0x4dddcf5` is recompiled from the existing removal', 'implementation. Its actual compiler relocation at +327 names the collector;', 'the target call at `0x4dddbd6` reaches `0x5ba66c0`. The caller remains a', 'relocation-qualified check, not a newly linked parent result. This selects', 'the peer collector instead of the instruction-compatible scalar copy at', '`0x5b86cf0`. Prior pending scalar iterator/tree packets are neither modified', 'nor prerequisites of this replay.', '', 'All four bodies use exact target FDE extents and complete compiler function', 'sections. Capstone decodes every byte, and each direct local branch reaches', "an instruction boundary in the same FDE. The iterator's two Location objects", 'are checked through compiler data relocations, including string addends,', 'path bytes, length, line and column. The reserve and finish helpers come from', 'the same build, not archived substitute bodies. [observations.json](observations.json)', 'retains original collector instruction bytes, file coordinates, original', 'source bytes and hashes, all operand bindings, and all four comparison results.', '', 'Placement is conditional on the recorded #115 callee/slot bindings. It is', 'not a prediction of the original linker layout or proof of unique placement.', 'The supplied endpoints are checked against actual target relocations and', 'calls. Full CIE/LSDA equivalence, indirect caller completeness, original', 'compiler partition, original types, allocator internals and whole-ELF identity', 'remain open. Ten codegen units reproduce this context, not the original build', 'configuration. The earlier eight-unit iterator mismatch remains valid.', '', 'Controls mutate every one of 1,838 non-field bytes and 116 operand bytes,', 'reject 29 changed destinations, check eight extent changes and reject four', 'interior entrypoints. Operand corruption passes the old mask and fails the', 'new full-byte comparison. Two fresh probe builds must reproduce the complete', 'observations; no target executable or probe executable runs.', '', '## Reproduce', '', 'From repository root, Linux x86-64, cached locked dependencies, Rust 1.95.0', '(LLVM 22.1.2), Python 3 and Capstone:', '', '```sh', 'bash research/work-items/RE-001-i3906-foundation-rebuild-peer-collect/replay.sh', '```', '', 'No arguments; writes only ignored `work/`. Cargo uses offline locked builds,', 'at most two jobs, ThinLTO and overflow checks; the probe additionally uses', 'PIE relocation, optimization level 3, ten codegen units and saved objects.', 'The replay compiles the existing source dependency and allocator package,', 'then two independent probe outputs. `check.py` rejects differences from the', 'retained observations, including every unmasked linked byte.', '', 'Resumed `make doctor verify`, `make reproduce`, and both fresh probe builds', 'passed; compact output is retained in [validation.log](validation.log).', 'Python 3.12.3 and Capstone 5.0.7 decoded the complete measured bodies. Full-suite/catalogue', 'checks and registration remain coordinator-owned. Optional Ghidra and the', 'original compiler environment are not required by this replay. No shared', 'registry, old evidence, imported source or acceptance gate is edited.', '', "Next question: independently place the peer removal parent's other callees", 'and exception metadata; this packet closes only its collection edge.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')

def reject(fn):
    try: fn()
    except (AssertionError,ValueError,EvidenceError): return
    raise AssertionError('negative control accepted')

def check(directory):
    provenance=json.loads((HERE/'provenance.json').read_text())
    for path,digest in provenance['inputs'].items(): assert sha((ROOT/path).read_bytes())==digest,path
    im=V['load_image'](); objects={}
    for path in sorted(directory.glob('rmprobe.rmprobe.*.o')):
        b=V['B'](path.read_bytes())
        for s in b.functions: objects[s]=b
    selected={}
    for role,marker in MARKERS.items():
        hits=[s for s,b in objects.items() if marker in s and len(b.functions[s][0])==SIZES[role]]
        assert len(hits)==1,(role,hits)
        selected[role]=hits[0]
    # Follow the actual source parent's collector reference and the target's direct edge.
    parent,=[s for s,b in objects.items() if s.startswith('_ZN12node115_base6l1_map18L1Map') and '6remove17h' in s]
    b=objects[parent]; pc,pf=b.functions[parent]; a=0x4ddda90
    assert im.exact_fde(a)==(a,a+613)
    pt=im.blob[im.offset(a):im.offset(a)+613]
    assert compare(pc,pt,pf)['relocation_qualified']
    pr=list(b.operands('.text.'+parent))
    assert next(r[3][0] for r in pr if r[0]==327).removeprefix('.text.')==selected['collector']
    assert a+331+struct.unpack_from('<i',pt,327)[0]==STARTS['collector']
    roles={s:r for r,s in selected.items()}; relative=im.relative(); rows={}
    controls={'opcode_bytes':0,'operand_bytes':0,'wrong_callee':0,'extents':0,'interior_entries':0}
    for role,start in STARTS.items():
        s=selected[role];b=objects[s];code,fields=b.functions[s]
        sec,= [sec for name,sec,value in b.symbols if name==s and value==0]
        assert b.data[sec]==code
        assert im.exact_fde(start)==(start,start+len(code))
        target=im.blob[im.offset(start):im.offset(start)+len(code)]
        assert compare(code,target,fields)['relocation_qualified']
        linked=bytearray(code);bindings=[];mask=set()
        for p,k,add,(name,ds,dv) in b.operands(sec):
            assert k in (2,4,9) and add==-4
            if k==4:
                name=name.removeprefix('.text.')
                if name=='_Unwind_Resume':
                    dest=0x63f0a50
                    assert D['shared']['bucket']['plt_import'](im,dest)==name
                else:
                    assert name in roles,(role,name)
                    dest=STARTS[roles[name]]
            elif k==9:
                key,=[key for key in SLOTS if name.endswith(key)]
                dest=SLOTS[key]
                assert dest in relative
                if key in ENDPOINTS:assert relative[dest]==ENDPOINTS[key]
            else:
                assert role=='iterator' and p in (911,926)
                dest={911:0x64a36e8,926:0x64a37a8}[p]
                D['data_binding'](im,b,ds,dv,dest)
            struct.pack_into('<i',linked,p,dest+add-(start+p))
            bindings.append({'offset':p,'kind':k,'addend':add,'destination':hex(dest),'referent':roles.get(name, 'Location' if k==2 else next((key for key in SLOTS if name.endswith(key)),name))})
            mask.update(range(p,p+4))
            wrong=bytearray(linked);struct.pack_into('<i',wrong,p,dest+16+add-(start+p))
            assert wrong[p:p+4]!=target[p:p+4];controls['wrong_callee']+=1
        assert bytes(linked)==target,role
        for i in range(len(target)):
            mutated=bytearray(target);mutated[i]^=1
            assert mutated!=linked
            res=compare(code,mutated,fields)
            if i in mask:
                assert res['relocation_qualified'];controls['operand_bytes']+=1
            else:
                assert not res['relocation_qualified'];controls['opcode_bytes']+=1
        assert len(linked)!=len(target[:-1]) and len(linked)!=len(target+b'\0')
        controls['extents']+=2
        reject(lambda: im.exact_fde(start+1));controls['interior_entries']+=1
        cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
        ins=list(cs.disasm(target,start));assert sum(i.size for i in ins)==len(target)
        bounds={i.address for i in ins}
        for i in ins:
            if i.group(CS_GRP_JUMP): assert i.operands[0].type==2 and i.operands[0].imm in bounds
        rows[role]={'start':hex(start),'end':hex(start+len(code)),'file_offset':im.offset(start),
                    'source_sha256':sha(code),'target_sha256':sha(target),'raw_equal_before':sum(x==y for x,y in zip(code,target)),
                    'bytes':len(code),'raw_equal_after':len(code),'bindings':bindings}
        if role=='collector':
            rows[role]['source_hex']=code.hex()
            rows[role]['instructions']=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
    return {'target_sha256':V['SHA256'],'caller':{'start':'0x4ddda90','call':'0x4dddbd6','callee':'0x5ba66c0'},'rows':rows,'controls':controls}

if __name__=='__main__':
    result=check(Path(sys.argv[1])); out=json.dumps(result,indent=2,sort_keys=True)+'\n'
    if len(sys.argv)>2:
        dst=Path(sys.argv[2]);assert dst.resolve().is_relative_to(ROOT/'work');dst.write_text(out)
    else: assert result==json.loads((HERE/'observations.json').read_text())
    print('PASS',json.dumps(result['controls'],sort_keys=True))
    print('collector: 641/641 bytes after 14 compiler relocations; four same-build bodies: 1954/1954')

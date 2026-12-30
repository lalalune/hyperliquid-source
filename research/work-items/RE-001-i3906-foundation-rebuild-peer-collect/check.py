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

def reject(fn):
    try: fn()
    except (AssertionError,ValueError,EvidenceError): return
    raise AssertionError('negative control accepted')

def check(directory):
    provenance=json.loads((HERE/'provenance.json').read_text(encoding="utf-8"))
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
        dst=Path(sys.argv[2]);assert dst.resolve().is_relative_to(ROOT/'work');dst.write_text(out, encoding="utf-8")
    else: assert result==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
    print('PASS',json.dumps(result['controls'],sort_keys=True))
    print('collector: 641/641 bytes after 14 compiler relocations; four same-build bodies: 1954/1954')

"""MIT. Place real compiler operands; compare complete functions and unwind data."""
import hashlib, json, runpy, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
C=runpy.run_path(str(HERE.parent/'RE-001-i3906-foundation-rebuild-removal-iterator/compare.py'))
V=runpy.run_path(str(HERE.parent/'RE-001-node115-l1map-scalar-removal/verify.py'))
D=runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-map-removal/verify.py'))
sha=lambda b:hashlib.sha256(b).hexdigest()
STARTS={'parent':0x4ddda90,'tree':0x51d6f00,'search':0x57f47c0,'collect':0x5ba66c0,'iterator':0x51db960,'wrap':0x580cf10}
TREE_DEST={176:0x4d35630,246:0x64df4a0,273:0x64a36d0,279:0x64df830,286:0x913418,293:0x649a528,304:0x64df730}

EXPECTED_README_MD_EXACT = ['# RE-001 #3906: place the peer-map removal parent and its unwind records', '', 'Foundation, Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base: `b659f4b9e` (full revision and source hashes in provenance.json).', 'Static compiler comparison; no gate changes or new coverage claim.', '', '## New result and overlap', '', "The catalogue's `node115-foundation-l1map-scalar-removal-4ddda90` still", 'retains six PLT32 relocation fields. This packet places those actual compiler', 'fields and closes the **613-byte peer removal parent**, from 594 raw equal', 'bytes to 613/613 equal, without masks after placement. The Rust source is the', 'existing independently authored MIT node115-base implementation, instantiated', 'with u64 keys and i64 values by probe.rs. These are layout witnesses; original', 'nominal types remain unknown.', '', '| Complete ELF VA interval | Before / extent | After | Credit |', '|---|---:|---:|---|', '| 0x4ddda90..0x4dddcf5 | 594 / 613 | 613 | New parent operand closure |', '| 0x51d6f00..0x51d7034 | 280 / 308 | 308 | Existing tree body revalidated |', '| 0x57f47c0..0x57f48e1 | 289 / 289 | 289 | Existing search revalidated |', '| 0x580cf10..0x580d183 | 600 / 627 | 627 | Existing wrap copy revalidated |', '', 'The last three are supporting checks, not newly reconstructed bytes. All', '1,837 bytes are compared after 22 genuine four-byte compiler relocations.', 'No instruction patching, assembly, clipping, padding or byte transplantation.', 'Placement uses recorded target addresses, not a prediction of original layout.', '', 'The parent fields at +36, +177, +327, +455, +557 and +609 bind to tree,', 'search, collection (0x5ba66c0), iterator (0x51db960), wrap and the dynamic', '_Unwind_Resume PLT entry. Each internal referent is the exact symbol named by', "this build's relocation. All five same-build child bodies match outside their", 'own compiler fields. Collection and iterator are **only relocation-qualified', 'support checks here**, not added to the placed-byte total. The deeper', 'remove_kv_tracking at 0x4d35630 is also checked as a complete same-build', 'relocation-qualified body; its recursive callees remain outside this result.', '', 'Tree data references check the 33-byte panic literal, two complete sysroot', 'Locations (path, length, line and column through their compiler relocations),', "and allocator/panic GOT endpoints. Wrap's nine fields bind to the ELF", 'GLOB_DAT memmove import. Its register tail jump receives the imported pointer', 'through R13 then RAX; its indirect jumps are not treated as local CFG edges.', 'All four extents use exact FDE starts/ends, decode completely, and have local', 'direct branch destinations on instruction boundaries.', '', 'The fresh parent compiler **84-byte FDE, 32-byte CIE and 24-byte LSDA** agree', 'with target records after the existing encoding checker resolves CIE, function,', 'LSDA and personality references. The protected iterator interval is', '[+448,+459), with landing pad +582. Existing peer caller checks are replayed', 'at 0x55a7095, 0x5394e78 and 0x539fc98; no exhaustive caller claim is made.', 'observations.json preserves original target/source bytes, hashes, operand', 'bindings, CFG edges, compiler exception bytes and exact comparison counts.', '', '## Prior packet and drift', '', 'The coordinator snapshot lacks the prior peer-collect directory from commit', '569dfe9c27865628ec46e579c46551fb4d333f73. All thirteen inputs recorded by that', "commit's provenance were checked and are unchanged. Its original evidence", 'remains in that commit; no old packet is edited or copied into the active tree.', 'The new replay depends only on files present in this snapshot. The current', 'catalogue already places tree and wrap bodies in separate RE-002 packets.', 'The parent remains the unresolved comparison chosen here. Source ownership', 'is the foundation node115-base path in research/components.json; the seed catalogue contains zero items and explicitly directs analysis to', 'work-item records and the authenticated FDE index. The prior caller chain and', 'exact FDEs supply boundaries.', '', '## Reproduce', '', 'From repository root, Linux x86-64 with Rust 1.95.0 / LLVM 22.1.2, Python 3,', 'Capstone and cached locked dependencies:', '', '```sh', 'bash research/work-items/RE-001-i3906-foundation-rebuild-peer-remove/replay.sh', '```', '', 'No arguments. The script checks MANIFEST.sha256, builds dependencies offline', 'with at most two jobs, compiles two fresh ten-CGU ThinLTO probes, compares', 'both against the recorded observations, then runs six existing offline Rust', 'boundary tests. Probe executables and captured artifacts are never executed.', 'Only reconstructed tests execute. Ten CGUs reproduce this context; they are', 'not asserted to be the original compiler partition. Exact flags are in replay.sh.', '', 'Controls reject changes at all 1,749 non-field bytes and all 88 operand bytes,', '22 wrong destinations, eight shortened/extended bodies, four interior starts,', 'and corruption of each compiler FDE/CIE/LSDA record. Operand changes pass the', 'old mask and fail the placed comparison. Existing tests cover ring wrapping,', 'unsigned ordering, zero/absent values, 31/32/33 boundaries, promotion/demotion', 'and signed peer values. They do not execute or differentially test the target.', '', '## Validation and limits', '', 'make doctor completed; make verify failed on the pre-existing packet digest', 'mismatch for `src/clearinghouse/src/margin_tiers.rs`. No bypass or unrelated fix.', 'make reproduce passed. Full suite/catalogue validation remains coordinator-owned.', 'Focused results are in validation.log. Initial development checks exposed', 'cross-object literal ownership and indirect tail jumps; the checker now resolves', 'those explicitly. One replay raced the observations update and failed its saved', 'JSON equality check; the finalized no-argument replay passed both fresh builds and all six tests.', '', 'No full linked executable, allocator/panic internals, recursive tree closure,', 'original types, all helper unwind data, foundation identity or gate completion', 'is claimed. Rust alloc compiler excerpts retain MIT OR Apache-2.0; new code', 'and prose are MIT. Next: place the actual same-build remove_kv_tracking and', "its recursive edges, preserving this parent's complete exception comparison."]

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['610d688e2514443daa2fa8b82533f8a63f25ff4cd2a8c76090346dad6aee0b24  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '2dfc8446717a90e53834bc4771c870ffc4e8a438335737b3c21fee058e0c4b71  observations.json', '3f1387ac5248b43a52a3dddfcc892baa048639728493e6a019f23b6e9b175065  probe.rs', '974c7dbe10b914b12726cac3813941bb9f84e0698b5d14ac1616e6916309c34d  provenance.json', '855076da5b8381e9af96a239ee1e0166d2fc588f1434d4d7aae8b50c5a0cfe74  replay.sh', '65fef7aa08504e3461e9d306f8065b5aa333355054221d628414f83d88fa72cb  validation.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

def check(directory):
    for path,digest in json.loads((HERE/'provenance.json').read_text())['inputs'].items():
        assert sha((ROOT/path).read_bytes())==digest,path
    im=C['load_image'](); rows=C['extract'](directory); objects={}
    for path in sorted(directory.glob('rmprobe.rmprobe.*rcgu.o')):
        obj=C['B'](path.read_bytes())
        for s in obj.functions: objects[s]=obj
    all_objects=list({id(b):b for b in objects.values()}.values())
    relative=im.relative(); symbols={v['symbol']:k for k,v in rows.items()}
    controls={'nonfield_bytes':0,'operand_bytes':0,'wrong_destinations':0,'extents':0,'interior_entries':0}
    output={}
    for role in ('parent','tree','search','wrap'):
        row=rows[role];a=STARTS[role];b=objects[row['symbol']]
        sec,=[sec for name,sec,off in b.symbols if name==row['symbol'] and off==0]
        source=bytes.fromhex(row['code']);assert b.data[sec]==source
        assert im.exact_fde(a)==(a,a+len(source))
        target=im.blob[im.offset(a):im.offset(a)+len(source)]
        before=C['compare'](source,row['relocations'],target);assert before['result']=='match'
        linked=bytearray(source);bindings=[];fields=set()
        for p,k,add,(name,ds,dv) in b.operands(sec):
            assert k in (2,4,9) and add==-4
            name=name.removeprefix('.text.');data=None
            if role=='parent':
                assert k==4
                if name=='_Unwind_Resume':
                    dest=0x63f0a50
                    assert D['shared']['bucket']['plt_import'](im,dest)==name
                else:
                    child=symbols[name];dest=STARTS[child]
                    cr=rows[child];cc=bytes.fromhex(cr['code']);ca,cz=im.exact_fde(dest)
                    assert cz-ca==len(cc)
                    assert C['compare'](cc,cr['relocations'],im.blob[im.offset(ca):im.offset(ca)+len(cc)])['result']=='match'
            elif role=='wrap':
                assert k==9 and name=='memmove';dest=0x64df568
                assert D['imports'](im)[dest]=='memmove'
            else:
                assert role=='tree';dest=TREE_DEST[p]
                if k==4:
                    assert '18remove_kv_tracking' in name
                    cb=objects[name];cc,cf=cb.functions[name];ca,cz=im.exact_fde(dest)
                    assert cz-ca==len(cc)
                    assert C['compare'](cc,cf,im.blob[im.offset(ca):im.offset(ca)+len(cc)])['result']=='match'
                    data={'child_bytes':len(cc),'child_source_sha256':sha(cc),'status':'relocation-qualified only'}
                elif k==9:
                    key,endpoint={246:('_rjem_sdallocx',0x635de30),279:('13unwrap_failed',0x1680c10),304:('5panic',23596640)}[p]
                    assert name.endswith(key) and relative[dest]==endpoint
                    data={'endpoint':hex(endpoint)}
                else:
                    db=b
                    if not ds:
                        db,ds,dv=next((ob,ss,v) for ob in all_objects for nn,ss,v in ob.symbols if nn==name and ss)
                    if p==286:
                        literal=db.data[ds][dv:dv+33]
                        assert len(literal)==33 and literal==im.blob[im.offset(dest):im.offset(dest)+33]
                        data={'literal_hex':literal.hex()}
                    else:
                        raw=db.data[ds][dv:dv+24];n,line,col=struct.unpack_from('<QII',raw,8)
                        rel,=[r for r in db.operands(ds) if r[0]==dv]
                        _,kind,ad,(_,ps,pv)=rel;assert kind==1
                        path=db.data[ps][pv+ad:pv+ad+n].decode()
                        assert '/library/' in path
                        location=('library/'+path.split('/library/')[1],line,col)
                        assert im.location(dest,relative)==location
                        data={'location':list(location)}
            struct.pack_into('<i',linked,p,dest+add-(a+p))
            bindings.append({'offset':p,'kind':k,'addend':add,'role':symbols.get(name,name.split('17h')[0]),'destination':hex(dest),'data':data})
            fields.update(range(p,p+4))
            wrong=bytearray(linked);struct.pack_into('<i',wrong,p,dest+16+add-(a+p))
            assert wrong[p:p+4]!=target[p:p+4];controls['wrong_destinations']+=1
        assert bytes(linked)==target
        for i in range(len(target)):
            bad=bytearray(target);bad[i]^=1;assert bad!=linked
            masked=C['compare'](source,row['relocations'],bad)['result']=='match'
            assert masked==(i in fields)
            controls['operand_bytes' if masked else 'nonfield_bytes']+=1
        for bad in (target[:-1],target+b'\0'):
            assert C['compare'](source,row['relocations'],bad)['result']=='extent-mismatch'
            controls['extents']+=1
        try:im.exact_fde(a+1)
        except Exception:controls['interior_entries']+=1
        else:raise AssertionError('interior accepted')
        cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
        ins=list(cs.disasm(target,a));assert sum(i.size for i in ins)==len(target)
        bounds={i.address for i in ins};branches=[]
        for i in ins:
            if i.group(CS_GRP_JUMP):
                if i.operands[0].type!=2:
                    assert role=='wrap' and i.mnemonic=='jmp'
                    if i.operands[0].type==3:
                        assert i.address+i.size+i.operands[0].mem.disp==0x64df568
                    else:
                        assert i.address==0x580d181 and i.op_str=='rax'
                        assert target[0x260:0x263]==bytes.fromhex('4c89e8')
                    continue
                assert i.operands[0].imm in bounds
                branches.append([i.address-a,i.mnemonic,i.operands[0].imm-a])
        output[role]={'start':hex(a),'end':hex(a+len(target)),'file_offset':im.offset(a),'source_hex':source.hex(),
                      'target_hex':target.hex(),'source_sha256':sha(source),'target_sha256':sha(target),'raw_equal_before':before['raw_equal_bytes'],
                      'raw_differences':before['raw_difference_offsets'],'placed_equal':len(target),'bindings':bindings,'branches':branches}
    # Compare this build's entire parent FDE/CIE/LSDA using the existing encoding checker.
    row=rows['parent'];b=objects[row['symbol']];sec='.text.'+row['symbol'];lsda='.gcc_except_table.'+row['symbol']
    assert not list(b.operands(lsda))
    row.update(V['U']['compiler_frame'](b,sec,lsda,613));row['lsda']=b.data[lsda].hex()
    eh,base=V['U']['section'](im,'.eh_frame');cies,frames=V['U']['walk_eh_frame'](eh,base)
    frame,=[f for f in frames if f['entry']==STARTS['parent']]
    unwind=V['unwind'](im,row,frame,cies[frame['cie_record_offset']],base,V['U']['personality_slot'](im))
    controls['unwind_corruptions']=0
    for field in ('fde','cie','lsda'):
        bad=dict(row);raw=bytearray.fromhex(row[field]);raw[-1]^=1;bad[field]=raw.hex()
        try:V['unwind'](im,bad,frame,cies[frame['cie_record_offset']],base,V['U']['personality_slot'](im))
        except (AssertionError,ValueError):controls['unwind_corruptions']+=1
        else:raise AssertionError('corrupt '+field+' accepted')
    unwind['compiler_hex']={f:row[f] for f in ('fde','cie','lsda')}
    return {'target_sha256':C['SHA256'],'rows':output,'controls':controls,'unwind':unwind,'callers':V['callers'](im)}

if __name__=='__main__':
    result=check(Path(sys.argv[1]));data=json.dumps(result,indent=2,sort_keys=True)+'\n'
    if len(sys.argv)>2:
        dest=Path(sys.argv[2]);assert dest.resolve().is_relative_to(ROOT/'work');dest.write_text(data)
    else:assert result==json.loads((HERE/'observations.json').read_text())
    print('PASS: parent/tree/search/wrap placed bytes',sum(r['placed_equal'] for r in result['rows'].values()))
    print(json.dumps(result['controls'],sort_keys=True))
    print('PASS: same-build direct children, parent FDE/CIE/LSDA and prior callers')

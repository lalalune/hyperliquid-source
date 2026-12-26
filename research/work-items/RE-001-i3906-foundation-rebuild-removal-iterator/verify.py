"""Replay full-body and operand checks; never execute a captured artifact. MIT."""
import json
from pathlib import Path
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
import compare as C

HERE=Path(__file__).resolve().parent
PARENT=(0x51d6730,0x57f47c0,0x5b86cf0,0x51db960,0x580cf10,0x63f0a50)
FIELDS=(36,177,327,455,557,609)
ITER_FIELDS=(229,298,499,904,911,917,926,932)
ITER_DEST=(0x64df4a0,)*4+(0x64a36e8,0x64df830,0x64a37a8,0x64df830)

def destinations(code,start,fields):
    return tuple(start+p+4+struct.unpack_from('<i',code,p)[0] for p in fields)

EXPECTED_PROVENANCE_EXACT = {'source_commit': '8c8afa0b93dc9747fbf5c51559119e6772b4530f', 'base_tree': 'f975edb318fff2aeb5b11668de52ab4252435764', 'rustc': 'rustc 1.95.0 (59807616e 2026-04-14)\nbinary: rustc\ncommit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860\ncommit-date: 2026-04-14\nhost: x86_64-unknown-linux-gnu\nrelease: 1.95.0\nLLVM version: 22.1.2\n', 'python': 'Python 3.12.3', 'capstone': '5.0.7', 'pyelftools': '0.33', 'inputs': {'src/node115-base/src/l1_map.rs': 'f6a1e0247a6cf68398d65987470d1199cce8be77116e4df62c8a7b35f5039a1e', 'src/node115-base/Cargo.toml': '9229e88748a62235e1d262b8af9b68eb4b59ad429fe2c65708ecc231fe88e71b', 'src/node115-base/Cargo.lock': 'dd37e88441bdffab21e73bab356e2fe8238a9082cc32a0407f1f505234432a93', 'research/work-items/RE-001-node115-l1map-scalar-removal/build.sh': '04eb1082ba3d28bfedfee39ac5bf41ebbdc1be1a4ea942f7d38e801257eb2c8a', 'research/work-items/RE-001-node115-l1map-scalar-removal/verify.py': '4cbf1cdc8ef58346f46d1045b1a7e1fcba91aa0e33e4215ea551fb9f7605d1e0', 'research/work-items/RE-001-node115-foundation-l1map-exchange/Cargo.toml': '3463b9d5a7adde51c43494674b6d998dba98ff77e467fc050d3110840b6edb20', 'research/work-items/RE-001-node115-foundation-l1map-exchange/Cargo.lock': '4da201b8ea4d5ad08bbd2fc36a6edfa5fc873f6a55917af89375628c2263350f', 'research/work-items/RE-001-node115-foundation-map-call-bindings/verify.py': 'a4e9db929458971757a716ebda14463716d6cb51b69629aad13d44a44b26765b', 'tools/bole_rate115.py': 'da5f6a98dc97f57b6d8c89e8acdb23abb1138005f1cbcc46c06e1da3f0c51e36', 'tools/fde_extents.py': 'd0e245719151e784a0eba1c7dfe3e424362610797ce3b3c71516fc517da47bb2', 'tools/elf_index.py': '3d780f5cc46ff30bd643ca117c6185855b3367f718b4329a8e30adf8d13fea03'}}

def provenance_exact_mismatch(value):
    return None if value == EXPECTED_PROVENANCE_EXACT else 'provenance.json'

def verify():
    assert not provenance_exact_mismatch(json.loads((HERE / 'provenance.json').read_text())), 'provenance.json exact mismatch'

    provenance=json.loads((HERE/'provenance.json').read_text())
    for file,digest in provenance['inputs'].items():
        assert C.sha((C.ROOT/file).read_bytes())==digest, 'changed input: '+file
    saved=json.loads((HERE/'records.json').read_text())
    assert saved['target_sha256']==C.SHA256
    if len(sys.argv)>1:
        assert C.report(Path(sys.argv[1]))==saved, 'fresh compiler report differs'
    im=C.load_image()
    controls={'unmasked_byte_mutations_rejected':0,'masked_operand_mutations_rejected':0,
              'extent_mutations_rejected':0,'shifted_entries_rejected':0}
    observations={}
    for role in ('parent','iterator'):
        row=saved['builds']['drop-10'][role]
        start,end=im.exact_fde(row['target_start'])
        assert end==row['target_end']
        target=im.blob[im.offset(start):im.offset(start)+end-start]
        source=bytes.fromhex(row['code'])
        assert C.compare(source,row['relocations'],target)==row['comparison']
        assert row['comparison']['result']=='match'
        fields=FIELDS if role=='parent' else ITER_FIELDS
        expected=PARENT if role=='parent' else ITER_DEST
        assert tuple(r['offset'] for r in row['relocations'])==fields
        assert destinations(target,start,fields)==expected
        mask={i for p in fields for i in range(p,p+4)}
        for i in range(len(target)):
            changed=bytearray(target); changed[i]^=1
            result=C.compare(source,row['relocations'],changed)['result']
            if i in mask:
                assert result=='match'  # masks alone must not be called identity
                assert destinations(changed,start,fields)!=expected
                controls['masked_operand_mutations_rejected']+=1
            else:
                assert result!='match'
                controls['unmasked_byte_mutations_rejected']+=1
        for changed in (target[:-1],target+b'\0'):
            assert C.compare(source,row['relocations'],changed)['result']=='extent-mismatch'
            controls['extent_mutations_rejected']+=1
        try: im.exact_fde(start+1)
        except Exception: controls['shifted_entries_rejected']+=1
        else: raise AssertionError('interior treated as entry')
        decoder=Cs(CS_ARCH_X86,CS_MODE_64); decoder.detail=True
        ins=list(decoder.disasm(target,start))
        assert sum(i.size for i in ins)==len(target)
        starts={i.address for i in ins}
        branches=[]
        for i in ins:
            if i.group(CS_GRP_JUMP):
                assert i.operands[0].type==2
                dest=i.operands[0].imm
                assert dest in starts
                branches.append([i.address-start,i.mnemonic,dest-start])
        observations[role]={'start':start,'end':end,'file_offset':im.offset(start),
            'instruction_count':len(ins),'branches':branches,'target_sha256':C.sha(target),
            'source_sha256':C.sha(source),'fields':list(fields),'destinations':list(expected)}
    iterator=saved['builds']['drop-10']['iterator']
    assert iterator['source_locations']==[
        {'offset':911,'path':'alloc/src/collections/btree/navigate.rs','line':600,'column':48},
        {'offset':926,'path':'alloc/src/collections/btree/navigate.rs','line':198,'column':39}]
    for edge in iterator['target_edges']:
        if edge['kind']==2:
            own=next(x for x in iterator['source_locations'] if x['offset']==edge['offset'])
            assert im.location(edge['destination'],im.relative())==('library/'+own['path'],own['line'],own['column'])
        else:
            expected=0x635de30 if edge['symbol']=='_rjem_sdallocx' else 0x1680c10
            assert im.relative()[edge['destination']]==expected==edge['relocated_destination']
    good=saved['builds']['drop-10']
    assert good['parent']['relocations'][3]['symbol'].removeprefix('.text.')==good['iterator']['symbol']
    bad=saved['builds']['drop-8']
    for row in bad.values():
        if 'code' not in row: continue
        start,end=im.exact_fde(row['target_start'])
        target=im.blob[im.offset(start):im.offset(start)+end-start]
        assert C.compare(bytes.fromhex(row['code']),row['relocations'],target)==row['comparison']
    assert bad['parent']['comparison']['result']=='match'
    assert len(bad['iterator']['comparison']['non_relocation_difference_offsets'])==766
    assert bad['iterator']['comparison']['result']=='instruction-mismatch'
    return {'target_sha256':C.SHA256,'observations':observations,'controls':controls,
            'same_build_parent_to_iterator':True,'baseline_non_relocation_mismatches':766}

if __name__=='__main__':
    result=verify()
    text=json.dumps(result,sort_keys=True,indent=2)+'\n'
    expected=HERE/'checks.json'
    if expected.exists(): assert json.loads(expected.read_text())==result
    else: expected.write_text(text)
    print(json.dumps(result['controls'],sort_keys=True))
    print('PASS: complete parent + actual iterator; baseline still rejected')

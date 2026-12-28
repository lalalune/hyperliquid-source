"""Static #115 HIP-3 annotation paths and iterator comparisons, RE-001 #3929."""
from collections import deque
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
PACKET = 'research/work-items/RE-001-node115-l1-annotation-iter'
PREFIX = 'node115-l1-annotation-iter-'
sys.path.insert(0,str(BASE/'RE-010-node115-exchange-three-bodies'))
import verify as v
from fde_extents import eh_frame_records

ROOT,PROCESS,COLLECT,FOLD = 0x3be2390,0x3d5c180,0x3d5ccf0,0x3d3ae00
SLOT = 0x64e7c70
DISPATCH = {
    0x2c47660:(0x29467e0,0x60a848,0x2c4b22e),
    0x55aca20:(0x52562e0,0x926ca8,0x55b060c),
    0x55b2720:(0x52563e0,0x92733c,0x55b630c),
}
WRAPPERS = {0x2c543a0,0x55c61c0,0x55c6310}
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · HIP-3 annotation dispatch and keyword collection', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'ELF VAs with exclusive ends. Source base 34a84aa3ca with the', '[valuation](../RE-001-node115-l1-bole-value/) series. Catalogue', '16a103c42a17a63135d410c59c1542822e8992d4. Static, offline only.', '', 'Which dispatchers reach the same annotation validator? How much of', 'the iterator chain should count toward exchange?', '', '## Observations', '', '[check.py](check.py) decodes each complete FDE, including the callers.', '[windows.json](windows.json) records their digests, all 18 signed table', 'entries per dispatcher, both table loads, the path bytes and each call', 'site. See the [wire and field analysis](../RE-010-node115-exchange-annotation/)', 'for the identification of tag 15 as setPerpAnnotation.', '', '| Direct caller | Dispatcher | Bytes | Table | Entry 15 | Validator call |', '| --- | --- | ---: | --- | --- | --- |', '| 0x29467e0 | 0x2c47660 | 23689 | 0x60a848 | 0x2c48e18 | 0x2c4b22e |', '| 0x52562e0 | 0x55aca20 | 23803 | 0x926ca8 | 0x55ae1d8 | 0x55b060c |', '| 0x52563e0 | 0x55b2720 | 23803 | 0x92733c | 0x55b3ed8 | 0x55b630c |', '', 'Both loads per table index by the byte at R10 and use signed', 'four-byte offsets from table base. In each dispatcher only entry', '15 reaches the indicated call along direct control flow. Each', 'shortest path has 58 instructions, including calls via slots', '0x64e7c60, 0x64e69b8 and 0x64e7c70 to 0x446aef0, 0x421a8b0', 'and 0x3be2390. Calls fall through, conditional branches take both', 'edges and the walk stops at indirect jumps. This is structural', 'reachability. Feasibility of all branches and other tables stays open.', '', 'Scanning .text for direct E8/E9 to the four starts and FF15/FF25', 'to the sole RELATIVE slot pointing to these starts yields nine', 'instruction-boundary calls. Three more slot calls come from the', 'registered exchange wrappers at 0x2c543a0, 0x55c61c0 and 0x55c6310.', 'All six check the result against 1 and branch on inequality. The', 'validator calls 0x3d5c180 at 0x3be2643, which calls 0x3d5ccf0 at', '0x3d5c1cb, which calls 0x3d3ae00 at 0x3d5cd41. Register-indirect', 'callers through copied pointers remain possible.', '', '## Comparison', '', '[names.rs](names.rs) independently models the length checks, optional', 'display, fallible keyword collection and clock copy. Its allocator', 'declarations and error layout follow the repository MIT margin and', 'orderbook probes. The error payloads and extra drop users are', 'code-generation stand-ins. The error enum is incomplete. Two builds', 'of each probe produced identical object files. [offline.log](offline.log)', 'and [windows.json](windows.json) retain the failed candidates too.', '', '| Start | Inferred role | Rust / target bytes | Raw equal | Equal outside fields |', '| --- | --- | ---: | ---: | ---: |', '| 0x3be2390 | exchange validator | 1301 / 1295 | extent differs | — |', '| 0x3d5c180 | core try_process | 339 / 339 | 317 | 315 / 315 |', '| 0x3d5ccf0 | alloc from_iter_in_place | 418 / 414 | extent differs | — |', '| 0x3d3ae00 | alloc IntoIter try_fold with keyword predicate | 607 / 331 | extent differs | — |', '| 0x3d57ac0 | alloc IntoIter drop | 143 / 143 | 135 | 135 / 135 |', '| 0x3d5bad0 | core InPlaceDrop cleanup with second user | 98 / 98 | 94 | 94 / 94 |', '', 'The single-user cleanup has the right length but only 35 equal', 'bytes. Its parameters arrive in registers. A second fallible', 'collection keeps the by-reference cleanup. Both cleanup windows', 'are already registered and earn no new credit. Only 0x3d5c180', 'is proposed for registration under rust-core.', '', 'The comparison uses only object PLT32 and GOTPCREL fields of', 'width four, addend -4. At 0x3d5c180 offsets 76, 321 and 329', 'refer to the collector, error drop at 0x3d57b80 and unwind resume.', 'Offsets 204, 279 and 335 use allocator and panic slots. Placement', 'at observed destinations reconstructs all 339 bytes. Its 32-byte', 'CIE and 76-byte FDE agree after placing personality slot 0x64efa28,', 'CIE distance, PC and LSDA address. The 32-byte LSDA agrees raw.', 'This does not reconstruct the personality, error drop, the complete', 'linked graph or other unwind records.', '', 'Every one-byte bit-zero mutation of each qualifying body, short', 'and long lengths, changed symbols and changed GOT values are', 'rejected. Independently reducing the limits 15, 400, 9, 2 and', '10 by one changes only the recorded immediate bytes in the', 'respective Rust function. Six target comparisons check the same', 'boundaries including both keyword checks. The validator stores', 'additional words on error. The fold inlines error cleanup in', 'the probe while the target calls out. No credit for either', 'or the differently sized collector.', '', '## Proposed inventory', '', '[owners.py](owners.py) overlays the prior lane evidence on 127,354', 'registered FDEs and refreshes the [eight walks](../RE-001-node115-l1-size-readers/).', 'The prior catalogue is used only to identify the earlier packet', 'additions. The new snapshot supplies registered ownership and status.', 'The three dispatchers add 71,295 open bytes. Their provisional', 'exchange allocation follows the operation and validated paths', 'through the wrappers and shared validator. The asset panic locations', 'stay in the evidence. Exact lexical ownership across exchange,', 'dex-registry and assets is unresolved. See the earlier', '[recording](../RE-001-i11362-w12-deploy-dispatch-owner/) and', '[timed](../RE-001-i11362-w11-deploy-owner/) qualifications.', 'The three upstream callers stay in action-dispatch. The keyword', 'predicate is inlined into a generic iterator, conservatively', 'allocated to alloc. There is no separate FDE for that predicate.', '', '| Scope | Members | Compared | Failed within compared | Open |', '| --- | ---: | ---: | ---: | ---: |', '| action-wire | 4182 | 4171 | 1 | 11 |', '| action-dispatch | 717 | 666 | 0 | 51 |', '| exchange | 926 | 899 | 8 | 27 |', '| orderbook | 1317 | 1311 | 28 | 6 |', '| risk | 906 | 901 | 25 | 5 |', '| assets | 834 | 826 | 4 | 8 |', '| fees | 425 | 425 | 6 | 0 |', '| vaults | 260 | 260 | 0 | 0 |', '| Union | 9567 | 9459 | 72 | 108 |', '', '[members.tsv](members.tsv) has each start once. The aggregate has', '2,465 raw, 6,922 relocation-only, 13 aligned differences and 59', 'extent failures. Compared includes independent attempts outside', 'the registry. [changes.tsv](changes.tsv) uses the inherited', 'tracker baseline. [callers.tsv](callers.tsv) checks the inherited', 'reader exclusions. The walk includes direct calls, code addresses,', 'data pointers, vtable candidates, panic paths and named decoder', 'strings. [pending.tsv](pending.tsv) and the vendor paths in', '[crossings.tsv](crossings.tsv) leave 2,771 distinct unresolved', 'starts. See [inventory.log](inventory.log) for shared paths and', 'off-FDE edges. These provisional counts do not close identity.', "No gate change. Next isolate the validator's error layout and", "the collector's exceptional cleanup.", '', '## Replay', '', 'From the repository root with the pinned Git snapshots, Python', '3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0.', '[build.sh](build.sh) uses four codegen units, opt-level 3 and', 'overflow checks. Use fresh output directories. Registration uses', 'the existing register.py via check.py --register after review.', '', '```sh', 'set -eu', 'p=research/work-items/RE-001-node115-l1-annotation-iter', 'bash "$p/build.sh" work/annotation-a', 'bash "$p/build.sh" work/annotation-b', 'python3 -B "$p/check.py" work/annotation-a work/annotation-b >work/annotation.log', 'cmp "$p/offline.log" work/annotation.log', 'python3 -B "$p/owners.py" >work/annotation-owners.log', 'cmp "$p/inventory.log" work/annotation-owners.log', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check reproduce', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['7085a2f21bff8253f8a834014717d494489ec98c2cf18b6e6bb337ecda7f67b5  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'b852ebcafe45b02b0200011a97a837fc5cd652c0100cd121fa1d598ec653ce2a  owners.py', 'bed8b923c8e19795a142bd073847a7f08800d3572451e80b82d866e39c66aa94  build.sh', '4475526ce58131d095251f339e168ec2a596fcefaec9053e9986da6a56e84c71  names.rs', 'f6e4a30a66659510b72980ed3b434b18d050ae32af976e45e7f1940587127955  callers.tsv', '48748f42c70cb26a7cfa0595eb23efb7f0fcb9a743733802f0088f4b0a488c14  changes.tsv', '20f6f776b984be2c490c4c001e7161047999b594a372d9d7391246d71b2a1312  crossings.tsv', '3d97a7aaedf6e87dedd699e286d31f20a75e2c5ae282ced10e8755b3109dfde2  members.tsv', '3a968553060075c0a87a74dc68135c3af0f43715a68e1fc369480c38788155f8  pending.tsv', 'f3805efed98c6abbf7e3442f949158cfd17fe11634bb9af06804f4c5ab16b0df  bodies.bin', 'ef6b94be979a5e9211e23b063c06a6eaebc4bb3e9b68e4563df61269cc69565d  windows.json', '9f4b104f62d46de116d3a55f43ed3001c52186883e15964af68806257f20594b  inventory.log', '3986bc1d767977c88966bcfc1c462e65dee1ccbafe5123d2063801d9db10922c  offline.log']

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

def read(im,a,n):
    off = im.offset(a)
    return im.blob[off:off+n]


def decode(body,a):
    ins = list(md.disasm(body,a))
    assert sum(x.size for x in ins)==len(body)
    return {x.address:x for x in ins}


def slot(x):
    assert 'rip' in x.op_str and x.disp_size==4
    return x.address+x.size+x.disp


def path(ins,start,goal):
    """Intraprocedural reachability, calls return, indirect jumps terminate."""
    seen = {start:None}
    todo = deque([start])
    while todo:
        a = todo.popleft()
        if a==goal:
            chain = []
            while a is not None:
                chain.append(a)
                a = seen[a]
            return chain[::-1]
        x = ins[a]
        nxt = [] if x.mnemonic in ('jmp','ret','ud2','int3') else [a+x.size]
        if x.mnemonic.startswith('j') and x.operands[0].type==capstone.CS_OP_IMM:
            nxt.append(x.operands[0].imm)
        for b in nxt:
            if b in ins and b not in seen:
                todo.append(b)
                seen[b] = a
    return []


def routes(im,rel):
    expected = {**{a:SLOT for a in WRAPPERS|set(DISPATCH)},ROOT:PROCESS,PROCESS:COLLECT,COLLECT:FOLD}
    assert {k:x for k,x in rel.items() if x in expected.values() or x==ROOT}=={SLOT:ROOT}
    text_va,text = im.text_bytes()
    calls = {}
    for m in re.finditer(rb'(?=[\xe8\xe9]|\xff[\x15\x25])',text[:-4]):
        i = m.start()
        direct = text[i]!=255
        j = i+(1 if direct else 2)
        if j+4>len(text):
            continue
        dest = text_va+j+4+struct.unpack_from('<i',text,j)[0]
        if dest not in ({ROOT,PROCESS,COLLECT,FOLD} if direct else {SLOT}):
            continue
        site = text_va+i
        a,b = im.fde(site)
        body = read(im,a,b-a)
        ins = decode(body,a)
        x = ins[site]
        assert a not in calls and expected[a]==dest and x.mnemonic=='call'
        assert (x.operands[0].imm if direct else slot(x))==dest
        y = ins[site+x.size]
        if not direct:
            offset = '' if a in WRAPPERS else ' + 0xf0'
            assert y.mnemonic=='cmp' and y.op_str==f'dword ptr [rsp{offset}], 1'
            assert ins[y.address+y.size].mnemonic=='jne'
        rec = dict(start=a,end=b,sha256=v.digest(body),site=site,operand=dest,
                   sequence=read(im,site,16).hex())
        calls[a] = rec
        if a not in DISPATCH:
            continue
        parent,table,goal = DISPATCH[a]
        assert goal==site
        pend = im.exact_fde(parent)[1]
        pbody = read(im,parent,pend-parent)
        upstream = [x.address for x in decode(pbody,parent).values()
                    if x.mnemonic=='call' and x.op_str==hex(a)]
        assert len(upstream)==1
        leas = [x for x in ins.values() if x.mnemonic=='lea' and 'rip' in x.op_str and slot(x)==table]
        seq = list(ins.values())
        assert len(leas)==2
        for lea in leas:
            k = seq.index(lea)
            assert seq[k-1].op_str=='eax, byte ptr [r10]'
            assert [x.mnemonic for x in seq[k-1:k+4]]==['movzx','lea','movsxd','add','jmp']
            assert [x.op_str for x in seq[k+1:k+4]]==['rax, dword ptr [rcx + rax*4]','rax, rcx','rax']
        raw = read(im,table,72)
        targets = [table+x for x in struct.unpack('<18i',raw)]
        assert set(targets)<=ins.keys()
        paths = [path(ins,t,site) for t in targets]
        assert [i for i,p in enumerate(paths) if p]==[15] and len(paths[15])==58
        slots = [slot(ins[j]) for j in paths[15] if ins[j].mnemonic=='call']
        assert slots==[0x64e7c60,0x64e69b8,SLOT]
        assert [rel[x] for x in slots]==[0x446aef0,0x421a8b0,ROOT]
        rec.update(parent=parent,parent_end=pend,parent_sha256=v.digest(pbody),upstream=upstream,
                   table=table,entries=raw.hex(),table_leas=[x.address for x in leas],arms=targets,
                   reach=list(map(len,paths)),path=paths[15],slots=slots,
                   instructions=[bytes(ins[j].bytes).hex() for j in paths[15]])
        print('arm 15',hex(parent),hex(a),b-a,hex(table),hex(targets[15]),len(paths[15]),hex(site))
    assert calls.keys()==expected.keys()
    print('incoming',len(calls),'slot',hex(SLOT),hex(rel[SLOT]))
    return list(calls.values())


def unwind(im,objects,rel):
    row, = [r for r in eh_frame_records(im.blob)[1] if r['start']==PROCESS]
    elf,sym = [(e,s) for e in (ELFFile(io.BytesIO(o)) for o in objects)
               for s in e.get_section_by_name('.symtab').iter_symbols()
               if s['st_info']['type']=='STT_FUNC' and 'try_process' in s.name][0]
    assert sym['st_size']==339 and sym['st_value']==0
    tab = elf.get_section_by_name('.symtab')
    data = elf.get_section_by_name('.eh_frame').data()
    fields = {}
    for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations():
        s = tab.get_symbol(r['r_info_sym'])
        assert (r['r_info_type'],r['r_addend'])==(2,0)
        fields[r['r_offset']] = s.name or elf.get_section(s['st_shndx']).name
    start, = [i-8 for i,n in fields.items() if n=='.text.'+sym.name]
    size,back,pc,length = struct.unpack_from('<4I',data,start)
    assert (size,pc,length)==(72,0,339)
    base = start+4-back
    assert fields[base+19]=='DW.ref.rust_eh_personality'
    assert fields[start+17]=='.gcc_except_table.'+sym.name
    lsda = elf.get_section_by_name(fields[start+17]).data()
    assert len(lsda)==32 and lsda==read(im,row['lsda'],32)
    cie,fde = row['cie'],row['fde']
    c,f = bytearray(data[base:base+32]),bytearray(data[start:start+76])
    result = dict(row,lsda_bytes=lsda.hex(),object_cie=c.hex(),object_fde=f.hex())
    assert rel[0x64efa28]==0x5cad7b0
    struct.pack_into('<i',c,19,0x64efa28-cie-19)
    struct.pack_into('<Ii',f,4,fde+4-cie,PROCESS-fde-8)
    struct.pack_into('<i',f,17,row['lsda']-fde-17)
    assert c==read(im,cie,32) and f==read(im,fde,76)
    print('placed CIE FDE and raw LSDA',hex(cie),hex(fde),hex(row['lsda']))
    return dict(result,placed_cie=c.hex(),placed_fde=f.hex())


def main(left,right):
    assert left.resolve()!=right.resolve()
    im = v.load_image(expected=v.TARGET)
    rel = im.relative()
    print(v.TARGET)
    incoming = routes(im,rel)
    drop = (9,-4,0x64df4a0,0x635de30,'_rjem_sdallocx')
    fields = {
        PROCESS:{76:(4,-4,COLLECT,None,'from_iter_in_place'),204:drop,279:drop,
                 321:(4,-4,0x3d57b80,None,'drop_in_place$LT$names..Error'),
                 329:(4,-4,0x63f0a50,None,'_Unwind_Resume'),
                 335:(9,-4,0x64df4c0,0x1680cab,'panic_in_cleanup')},
        0x3d5bad0:{50:drop},0x3d57ac0:{57:drop,127:drop},
    }
    markers = {ROOT:'8validate17h',PROCESS:'try_process',COLLECT:'from_iter_in_place',
               FOLD:'_ZN103_$LT$alloc..vec..into_iter..IntoIter',
               0x3d5bad0:'88drop_in_place',0x3d57ac0:'_ZN86_$LT$alloc..vec..into_iter'}
    owners = ['exchange','rust-core','rust-alloc','rust-alloc','rust-core','rust-alloc']

    def objects(sub=''):
        def files(root):
            return [p.read_bytes() for p in sorted((root/sub).glob('names.*.o'))]
        data = files(left)
        assert len(data)==4 and data==files(right)
        return data

    objs = objects()
    records = []
    for (a,marker),owner in zip(markers.items(),owners,strict=True):
        raw,ops = v.function(objs,marker)
        base_raw = raw
        if a==0x3d5bad0:
            assert len(ops)==1 and ops[0][0]==46
            raw,ops = v.function(objects('reuse'),marker)
        b = im.exact_fde(a)[1]
        linked = read(im,a,b-a)
        ins = decode(linked,a)
        record = dict(start=a,end=b,owner=owner,marker=marker,body=raw.hex(),
                      source_body_sha256=v.digest(raw),target_body_sha256=v.digest(linked),
                      target=linked.hex(),object_fields=[x[:4] for x in ops])
        if a==0x3d5bad0:
            record.update(single_user=base_raw.hex(),build='reuse')
            count = sum(x==y for x,y in zip(base_raw,linked,strict=True))
            assert count==35
            print('single-use cleanup raw',count,len(base_raw))
        records.append(record)
        refs = {}
        for x in ins.values():
            if 'rip' in x.op_str:
                refs[x.address-a+x.disp_offset] = slot(x)
            elif x.mnemonic=='call' and x.operands[0].type==capstone.CS_OP_IMM:
                refs[x.address-a+x.imm_offset] = x.operands[0].imm
        record['references'] = refs
        if a not in fields:
            assert (len(raw),len(linked))=={ROOT:(1301,1295),COLLECT:(418,414),FOLD:(607,331)}[a]
            marker = {ROOT:'try_process',COLLECT:'try_fold',FOLD:'InPlaceDrop'}[a]
            assert sum(marker in o[3] for o in ops)==1
            assert {ROOT:PROCESS,COLLECT:FOLD,FOLD:0x3d5bad0}[a] in refs.values()
            record['comparison'] = 'extent'
            print('extent mismatch',hex(a),len(raw),len(linked))
            continue
        assert refs=={i:f[2] for i,f in fields[a].items()}
        v.BODIES[a] = a,b,marker,fields[a]
        bindings,masks,metrics = v.bind(a,raw,ops,linked,im,rel)
        controls = v.controls(a,raw,ops,linked,im,rel)
        for bad in (raw[:-1],raw+b'\0'):
            assert v.rejected(a,bad,ops,linked,im,rel)=='extent'
        placed = bytearray(raw)
        for i,dest in refs.items():
            assert raw[i:i+4]==bytes(4)
            struct.pack_into('<i',placed,i,dest-a-i-4)
        assert placed==linked
        print('qualified',hex(a),len(raw),metrics['raw_equal_bytes'],
              metrics['equal_non_relocation_bytes'],controls)
        record.update(comparison=metrics,bindings=bindings,relocations=masks,
                      controls=controls,placed=placed.hex())
        if a==PROCESS:
            record['frame'] = unwind(im,objs,rel)
            record['source_offset'] = 0

    edges = []
    for limit,site,imm,branch in [(15,0x3be23e3,16,'jae'),(400,0x3be23f7,401,'jb'),
                                  (9,0x3be2524,10,'jb'),(2,0x3be25d0,3,'jb'),
                                  (10,0x3d3ae37,10,'jbe'),(10,0x3d3aecf,11,'jb')]:
        a = FOLD if limit==10 else ROOT
        r = next(row for row in records if row['start']==a)
        ins = decode(bytes.fromhex(r['target']),a)
        x = ins[site]
        assert x.mnemonic=='cmp' and x.operands[1].imm==imm and ins[site+x.size].mnemonic==branch
        alt,ops = v.function(objects(f'edge{limit}'),markers[a])
        raw = bytes.fromhex(r['body'])
        diff = [i for i,(u,w) in enumerate(zip(raw,alt,strict=True)) if u!=w]
        assert diff=={15:[74,464],400:[105,414],9:[519],2:[529],10:[56]}[limit]
        assert all(raw[i]==alt[i]+1 for i in diff)
        print('limit',limit,hex(site),branch,'probe changes',diff)
        edges.append(dict(limit=limit,site=site,imm=imm,branch=branch,
                          alternative=v.digest(alt),changes=[[i,raw[i],alt[i]] for i in diff]))
    rec = records[1]
    evidence = PACKET+'/windows.json'
    window = dict(id=PREFIX+'3d5c180',component='foundation',dependency='rust-core',target='node115',
        label='core::iter::adapters::try_process over HIP-3 annotation keywords (0x3d5c180)',
        start=PROCESS,end=rec['end'],target_body_sha256=rec['target_body_sha256'],
        boundary_basis='Complete FDE, direct call from annotation validation, placed CIE/FDE and raw LSDA',
        source_kind='Rust 1.95.0 iterator collection with layout stand-ins, callees partial',
        source=dict(path=PACKET+'/bodies.bin',offset=0,length=339,encoding='binary',
                    body_sha256=rec['source_body_sha256']),
        evidence=evidence,relocations=dict(path=evidence,pointer=['records',1,'relocations']))
    doc = dict(target=dict(path='artifacts/node/115/hl-node',sha256=v.TARGET),windows=[window],
               calls=incoming,records=records,controls=edges,objects=list(map(v.digest,objs)))
    for name,data in [('windows.json',(json.dumps(doc,indent=1)+'\n').encode()),
                      ('bodies.bin',bytes.fromhex(rec['body']))]:
        f = HERE/name
        if '--write' in sys.argv:
            f.write_bytes(data)
        assert f.read_bytes()==data
        print(name,v.digest(data))


if __name__=='__main__':
    main(*map(Path,sys.argv[1:3]))
    if '--register' in sys.argv:
        assert HERE==Path(PACKET).resolve()
        sys.path.insert(0,str(BASE/'RE-006-node115-orderbook-fde-rebuild'))
        import register as reg
        reg.PACKET,reg.PREFIX = PACKET,PREFIX
        reg.DEFAULT_SHARD = 'research/byte-windows/dep-rust-core-01.json'
        reg.PINNED = ('README.md','check.py','names.rs','build.sh','windows.json','bodies.bin')
        reg.main()

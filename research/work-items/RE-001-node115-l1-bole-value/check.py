"""Static exchange account classes and valuation groups, RE-001 #3929."""
from collections import Counter
from pathlib import Path
import io
import json
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
PACKET = 'research/work-items/RE-001-node115-l1-bole-value'
PREFIX = 'node115-l1-bole-value-'
sys.path.insert(0,str(BASE/'RE-010-node115-exchange-three-bodies'))
import verify as v
from fde_extents import eh_frame_records

# (length, expected E8 counts by start) in ELF VA coordinates.
GROUPS = [
    (86,{0x2bbbb40:1,0x5493020:2}),
    (2387,{0x2bbc750:9,0x5494720:14}),
    (1247,{0x2bb2ec0:2,0x547d430:2,0x547d910:2}),
    (3191,{0x2bba100:4,0x548f430:5}),
    (2989,{0x2bbbba0:3,0x5493080:3}),
    (2794,{0x2bbd0b0:3,0x5493c30:3}),
]
CLASS,VALUE,SPOT,AMOUNT,PAIR,SINGLE = [list(g) for _,g in GROUPS]
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Exchange account classes and their valuation calls', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'ELF virtual addresses and exclusive ends. Source base 34a84aa3ca,', 'with [guard](../RE-001-node115-l1-bole-delta/) and', '[update](../RE-001-node115-l1-bole-update/) packets. Can one Rust', 'classifier explain all three spot checks, and how many separate', 'exchange bodies does this path reach?', '', '## Observations', '', '[check.py](check.py) checks the full FDEs and scans .text for E8/E9', 'references to each start. It decodes each containing caller FDE from', 'its start. All 53 hits are calls, across 34 distinct caller starts.', 'No RELATIVE slot targets these 13 starts. [windows.json](windows.json)', 'has each caller digest, instruction sequence and site, all member', 'extents, and the destination of every E8 and RIP field. Groups agree', 'in all bytes outside those decoded four-byte fields. This comparison', 'between target copies helps identify families. It gives no Rust credit.', '', '| Inferred role | Starts | Bytes each | E8 sites into each | Fields each |', '| --- | --- | ---: | --- | ---: |', '| Class | 0x2bbbb40, 0x5493020 | 86 | 1, 2 | 1 |', '| Account | 0x2bbc750, 0x5494720 | 2387 | 9, 14 | 27 |', '| Spot check | 0x2bb2ec0, 0x547d430, 0x547d910 | 1247 | 2, 2, 2 | 19 |', '| Amount | 0x2bba100, 0x548f430 | 3191 | 4, 5 | 31 |', '| Two additional lookups | 0x2bbbba0, 0x5493080 | 2989 | 3, 3 | 30 |', '| One additional lookup | 0x2bbd0b0, 0x5493c30 | 2794 | 3, 3 | 32 |', '', 'The spot functions load spot_meta.rs 590:25 and call through', '0x64e6498 to 0x369a210. They pass RAX, RBP and R15 to the classifier', 'at 0x2bb30bf, 0x547d62f and 0x547db0f. Each tests AL bit zero', 'and stores DL at output +8 with tag 3 on error. The rel32 at +512', 'selects the classifier, +641 the amount body. The latter calls', 'the corresponding account body twice. Its two RIP references at', '+917 and +1122 name the same table, 0x60921c or 0x92656c. The', 'first four signed entries relative to table base resolve to instruction', 'starts at function offsets 0x46f, 0xbdc, 0x580 and 0x5c6 in both.', 'No claim about later entries.', '', "The last four bodies have three calls each from the guard packet's", '0x2bb7270, 0x55defd0, 0x2c62820 and 0x55e16d0 respectively.', 'They share both reserve searches with the account pair, a 40-byte', 'row iterator, six calls via 0x64e71b8 to the conversion, six calls', 'via 0x64e4ea8 to 0x4524e40, and qtys/mod.rs 833:1. Each side of the', 'family uses its own Location and iterator. The counts of references', 'to 0x24cb0a0 or 0x57f3ba0 distinguish the two groups. See', '[RE-006 family callers](../RE-006-node115-family-callers/),', '[spot borrow](../RE-010-node115-exchange-spot-borrow/) and', '[backstop withdrawal](../RE-010-node115-backstop-withdrawal/).', 'This combined call and data evidence supports provisional exchange', 'ownership even where risk or dispatch is the first upstream root.', 'The generic container bodies, shared quantity Locations and token', 'conversion are separate from the first-party valuation operations.', '', '## Rust comparison', '', '[account.rs](account.rs) uses the repository MIT L1Map iterator,', 'RE-010 leg probe and arithmetic, claim-settlement metadata conversion', 'and a reporting counter. Names, the unused reserve tail and the', 'summary type are inferred. [build.sh](build.sh) retains both', 'Option cases and additional map users. Four codegen units and', 'LLVM import limit 50 keep the two tree calls out of line. These', 'are probe settings. One codegen unit with the default import limit', 'inlined both and produced a 3180-byte private valuation in exploration.', '', 'The classifier calls with R8D zero. On failure it returns the byte', 'at +1. On success it compares debt at +8 against the three weighted', 'values in descending offset order +40, +32, +24. Strict unsigned', 'excess gives classes 0, 1 and 2 respectively, otherwise 3. Both', '[compiled comparisons](offline.log) give 84/86 raw, 82/82 outside', 'the sole PLT32 field at +20, addend -4. Placing that field at each', "target's observed account address reproduces all 86 bytes. The same", 'unlinked Rust body is stored once. Each 24-byte CIE and 36-byte FDE', "agrees after placing the FDE's CIE distance and initial PC. No LSDA.", 'All single-byte flips, short and long extents, swapped linked calls,', 'renamed callee and three independently compiled equality-boundary', 'changes are rejected for each copy.', '', 'The private valuation **fails** at both addresses, 2440 versus 2387', 'bytes. No aligned credit. The compiler emits five conversion and five', 'reporting sites versus six each. The target splits the borrow path', 'at 0x2bbca60 according to the supply destination. The direct call', 'field placement above does not resolve this discrepancy. Five callees', 'are checked from the same two builds without new registrations.', '', '| Destination | Role | Raw equal | Outside relocations |', '| --- | --- | ---: | ---: |', '| 0x35bf460 | tree search | 146/146 | 146/146 |', '| 0x4556410 | ring search | 308/308 | 308/308 |', '| 0x2388380, 0x513f0b0 | tree next, each | 532/548 | 532/532 |', '| 0x434f790 | token conversion | 349/369 | 349/349 |', '', 'The helper records list every PC32 Location and GOTPCREL slot.', 'Target Locations and both iterator line/column pairs are checked.', 'The conversion uses different probe source Locations. Target data', 'and the reporting backend are not reproduced.', '', '## Inventory and limitations', '', '[inventory.py](inventory.py) reruns the guard snapshot 5b75fa47b9', 'with [15 additions](additions.tsv), including the two update failures.', 'It checks target digests, registration exclusions and extent overlap.', 'The export has one member per distinct start, including separately', 'called copies. The comparison column includes failed attempts.', '[inventory.log](inventory.log) pins the full member and residual exports.', '', '| Proposed scope | Members | Compared | Failed within compared | Open |', '| --- | ---: | ---: | ---: | ---: |', '| action-wire | 4165 | 4154 | 1 | 11 |', '| action-dispatch | 717 | 666 | 0 | 51 |', '| exchange | 918 | 893 | 7 | 25 |', '| orderbook | 1316 | 1310 | 28 | 6 |', '| risk | 906 | 901 | 25 | 5 |', '| assets | 831 | 823 | 4 | 8 |', '| fees | 422 | 422 | 6 | 0 |', '| vaults | 260 | 260 | 0 | 0 |', '| Union | 9535 | 9429 | 71 | 106 |', '', '2,465 raw, 6,893 relocation-only, 13 aligned differences and 58', 'extent mismatches. The broader caller, pointer, vtable, Location', 'and vendor walk still leaves 2,814 unresolved starts. Other indirect', 'callers, ownership, integration, unwind outside the classifier and', 'behavior remain open. No gate change. Next isolate the split borrow', 'paths and the order of the three weighted additions.', '', '## Replay', '', 'Static only from the root, Linux x86-64, rustc 1.95.0, Python 3.12.3,', 'Capstone 5.0.7, pyelftools 0.33 and the snapshot in Git history.', 'Use fresh output paths. Append --register to check.py for registration', 'followed by make catalogue.', '', '```sh', 'set -eu', 'p=research/work-items/RE-001-node115-l1-bole-value', 'bash "$p/build.sh" work/value83-a', 'bash "$p/build.sh" work/value83-b', 'python3 "$p/check.py" work/value83-a work/value83-b >work/value83.log', 'cmp "$p/offline.log" work/value83.log', 'python3 "$p/inventory.py" --export work/value83-live >work/value83-inventory.log', 'cmp "$p/inventory.log" work/value83-inventory.log', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check reproduce', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['40f2a958dcb7901116d1a010529ea6b1edad7dfce67b394c8fc46d281026398a  README.md', '3a249698ef6b9d6325ee330139f3caac2092ec124434f207e8a3262947cb6da0  account.rs', 'e998c015cef36194c5d397ba1de59226402b643cda6b24cd4eff849470d2c1db  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '9fd9f431e42c2d9affb9340b6b6cc2da1362fde857d25e3af85d7bec8391b5e6  inventory.py', 'c8a5ce8cd05b06b8bb1886d036b23b97adc2b527d2cf70853824f35e2c733ba0  additions.tsv', '0423ea60da21be3b8f7492029725ddd912f637506731483627ded089bc714a0e  bodies.bin', '6fa326a5bcdf24fe810b2923fb5fbbd8b11772f86beffbd88f8ac1324c1b565b  windows.json', 'a8541337b58958dc16699a8311d868fc08ecc98ae0f5944366377902b1a033be  inventory.log', 'd5858a13b2bb6ec7117d923496ae17c550a1655c312524f7b09b9df9db22e5a9  offline.log']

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
    i = im.offset(a)
    return im.blob[i:i+n]


def decode(raw,a):
    ins = list(md.disasm(raw,a))
    assert sum(x.size for x in ins)==len(raw)
    return ins


def incoming(im):
    expected = {k:n for _,g in GROUPS for k,n in g.items()}
    assert not set(expected).intersection(im.relative().values())
    a,text = im.text_bytes()
    rows = []
    for m in re.finditer(rb'[\xe8\xe9]',text[:-4]):
        i = m.start()
        dest = a+i+5+struct.unpack_from('<i',text,i+1)[0]
        if dest not in expected:
            continue
        start,end = im.fde(a+i)
        data = text[start-a:end-a]
        ins = decode(data,start)
        k, = [j for j,x in enumerate(ins) if x.address==a+i]
        x = ins[k]
        assert x.mnemonic=='call' and x.op_str==hex(dest)
        if dest in CLASS:
            assert [(y.mnemonic,y.op_str) for y in ins[k-3:k+2] if y!=x]==[
                ('mov','rdi, rax'),('mov','rsi, rbp'),('mov','rdx, r15'),('test','al, 1')]
            assert ins[k+4].op_str=='byte ptr [rdi + 8], dl'
            assert ins[k+5].op_str=='qword ptr [rdi], 3'
        lo,hi = ins[max(k-6,0)].address,ins[k+5].address+ins[k+5].size
        rows.append(dict(caller=start,end=end,sha256=v.digest(data),site=a+i,target=dest,
                         sequence_start=lo,sequence=text[lo-a:hi-a].hex()))
    assert Counter(r['target'] for r in rows)==expected
    for group,roots in [(PAIR,[0x2bb7270,0x55defd0]),(SINGLE,[0x2c62820,0x55e16d0])]:
        for target,root in zip(group,roots):
            assert {r['caller'] for r in rows if r['target']==target}=={root}
    print('E8',len(rows),'parents',len({r['caller'] for r in rows}),'RELATIVE incoming 0')
    return rows


def family(im,rel):
    members = []
    for n,group in GROUPS:
        reference = None
        for j,a in enumerate(group):
            assert im.exact_fde(a)==(a,a+n)
            body = read(im,a,n)
            ins = decode(body,a)
            fields = {}
            local = bytearray(body)
            for x in ins:
                if x.mnemonic=='call' and x.op_str.startswith('0x'):
                    assert x.imm_size==4
                    off,dest = x.address-a+x.imm_offset,x.operands[0].imm
                    assert im.exact_fde(dest)[0]==dest
                elif 'rip' in x.op_str:
                    assert x.disp_size==4
                    off,dest = x.address-a+x.disp_offset,x.address+x.size+x.disp
                else:
                    continue
                fields[off] = dest
                local[off:off+4] = bytes(4)
            if reference is None:
                reference,base,offsets = local,body,set(fields)
            assert offsets==set(fields) and reference==local
            diff = sum(x!=y for x,y in zip(body,base))
            row = dict(start=a,end=a+n,sha256=v.digest(body),fields=fields,
                       relative={x:rel[x] for x in fields.values() if x in rel},
                       family=next(iter(group)),different_bytes=diff)
            if a in SPOT:
                side = int(j>0)
                assert (fields[512],fields[641])==(CLASS[side],AMOUNT[side])
                assert im.location(fields[1195],rel)==('l1/src/spot_meta.rs',590,25)
                assert rel[fields[493]]==0x369a210
            if a in AMOUNT:
                assert fields[769]==fields[1864]==VALUE[j]
                tab = fields[917]
                assert fields[1122]==tab
                offsets4 = [tab+d-a for d in struct.unpack('<4i',read(im,tab,16))]
                assert offsets4==[0x46f,0xbdc,0x580,0x5c6]
                assert all(a+d in {x.address for x in ins} for d in offsets4)
                row.update(table=tab,table_bytes=read(im,tab,16).hex(),targets=offsets4)
            if a in VALUE+PAIR+SINGLE:
                counts = Counter(fields.values())
                assert counts[0x64e71b8]==counts[0x64e4ea8]==6
                assert counts[0x35bf460]==counts[0x4556410]==1
                loc = (0x644d5f0,0x64aa2c0)[j]
                assert counts[loc]==6 and im.location(loc,rel)==('l1/src/qtys/mod.rs',833,1)
                assert counts[(0x2388380,0x513f0b0)[j]]==1
                assert counts[(0x24cb0a0,0x57f3ba0)[j]]==(2 if a in PAIR else int(a in SINGLE))
            print('member',hex(a),n,len(fields),'diff vs first',diff)
            members.append(row)
    return members


def frame(im,objects,rows,a):
    matches = []
    for obj in objects:
        elf = ELFFile(io.BytesIO(obj))
        tab = elf.get_section_by_name('.symtab')
        for s in tab.iter_symbols():
            if '6health17h' in s.name and s['st_info']['type']=='STT_FUNC':
                matches.append((elf,tab,s))
    elf,tab,s = matches[0]
    assert len(matches)==1 and s['st_size']==86 and s['st_value']==0
    r, = [x for x in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
          if tab.get_symbol(x['r_info_sym'])['st_shndx']==s['st_shndx']]
    assert (r['r_info_type'],r['r_addend'])==(2,0)
    data = elf.get_section_by_name('.eh_frame').data()
    pos = r['r_offset']-8
    size,back,pc,length = struct.unpack_from('<4I',data,pos)
    assert (size,pc,length)==(32,0,86)
    cie = pos+4-back
    row, = [x for x in rows if x['start']==a]
    assert row['lsda'] is None and data[cie:cie+24]==read(im,row['cie'],24)
    f = row['fde']
    placed = bytearray(data[pos:pos+36])
    struct.pack_into('<Ii',placed,4,f+4-row['cie'],a-f-8)
    assert placed==read(im,f,36)
    print('unwind',hex(a),hex(row['cie']),hex(f),'24+36')
    return dict(row,cie_hex=data[cie:cie+24].hex(),source=data[pos:pos+36].hex(),placed=placed.hex())


def save(name,data):
    path = HERE/name
    if '--write' in sys.argv:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(name,v.digest(data))


def main(left,right):
    assert left.resolve()!=right.resolve()
    im = v.load_image(expected=v.TARGET)
    print(v.TARGET)
    rel = im.relative()
    assert rel[0x64e71b8]==0x434f790 and rel[0x64e4ea8]==0x4524e40
    members = family(im,rel)
    calls = incoming(im)
    frames = eh_frame_records(im.blob)[1]

    def objects(name):
        files = sorted(left.glob(name+'*.o'))
        assert files
        result = [p.read_bytes() for p in files]
        assert result==[p.read_bytes() for p in sorted(right.glob(name+'*.o'))]
        return result

    def compare(a,body,ops,fields):
        assert im.exact_fde(a)==(a,a+len(body))
        v.BODIES[a] = (a,a+len(body),'',fields)
        linked = read(im,a,len(body))
        bindings,masks,metrics = v.bind(a,body,ops,linked,im,rel)
        placed = bytearray(body)
        for i,(_,_,dest,_,_) in fields.items():
            assert placed[i:i+4]==bytes(4)
            struct.pack_into('<i',placed,i,dest-a-i-4)
        assert placed==linked
        print('compiled',hex(a),len(body),metrics['raw_equal_bytes'],metrics['equal_non_relocation_bytes'])
        return dict(start=a,end=a+len(body),body=body.hex(),source_body_sha256=v.digest(body),
                    target_body_sha256=v.digest(linked),placed=placed.hex(),relocations=masks,
                    comparison=metrics,bindings=bindings,symbols=[o[3] for o in ops])

    objs = objects('account')
    body,ops = v.function(objs,'6health17h')
    account,fields = v.function(objs,'7account17h')
    assert len(body)==86 and len(account)==2440 and len(fields)==24
    assert ops[0][4]==account
    records,windows = [],[]
    evidence = PACKET+'/windows.json'
    for i,(a,dest) in enumerate(zip(CLASS,VALUE)):
        rec = compare(a,body,ops,{20:(4,-4,dest,None,'7account17h')})
        rec['source_offset'] = 0
        rec['frame'] = frame(im,objs,frames,a)
        target = read(im,a,86)
        rec['controls'] = v.controls(a,body,ops,target,im,rel)
        for bad in [body[:-1],body+b'\0']:
            assert v.rejected(a,bad,ops,target,im,rel)=='extent'
        assert v.rejected(a,body,ops,read(im,CLASS[1-i],86),im,rel)=='linked operand'
        rec['edges'] = []
        for j in range(3):
            alt,other = v.function(objects('edge'+str(j)),'6health17h')
            assert v.rejected(a,alt,other,target,im,rel)=='instruction mismatch'
            diff = [k for k,(x,y) in enumerate(zip(body,alt,strict=True)) if x!=y]
            rec['edges'].append(dict(index=j,source=alt.hex(),different=diff))
        print('controls',rec['controls'],[r['different'] for r in rec['edges']])
        records.append(rec)
        windows.append(dict(id=PREFIX+f'{a:x}',component='exchange',target='node115',
            label=f'BOLE account class from three weighted collateral thresholds ({a:#x})',
            start=a,end=a+86,target_body_sha256=rec['target_body_sha256'],
            boundary_basis='Complete FDE and Rust STT_FUNC, direct spot caller, placed CIE/FDE',
            source_kind='Rust 1.95.0 layout probe with private valuation call, callee extent differs',
            source=dict(path=PACKET+'/bodies.bin',offset=0,length=86,encoding='binary',body_sha256=v.digest(body)),
            evidence=evidence,relocations=dict(path=evidence,pointer=['records',i,'relocations'])))

    # Check the actual account relocations against definitions in these same builds.
    native = objects('native')
    symbols = {s:b for o in objs+native for names,b,_ in v.object_functions(o) for s in names}
    helpers = []
    for a,role,n in [(0x35bf460,'search_tree',146),(0x4556410,'binary_search_by',308)]:
        sym, = [s for _,k,add,s,_ in fields if role in s and (k,add)==(4,-4)]
        assert symbols[sym]==read(im,a,n) and im.exact_fde(a)==(a,a+n)
        helpers.append(dict(start=a,end=a+n,symbol=sym,raw=v.digest(symbols[sym])))
        print('raw helper',hex(a),n)
    panic = (9,-4,0x64df830,0x1680c10,'unwrap_failed')
    for a,l1,l2 in [(0x2388380,0x642fbc0,0x642e318),(0x513f0b0,0x64a3718,0x64a2068),
                    (0x434f790,0x6476a48,0x64768d8)]:
        it = a!=0x434f790
        key = '4next17h' if it else '5value17h'
        raw,operands = v.function(objs if it else native,key)
        refs = [s for _,k,add,s,_ in fields if key in s and (k,add)==(4 if it else 9,-4)]
        assert len(refs)==(1 if it else 5) and all(symbols[s]==raw for s in refs)
        path = 'library/alloc/src/collections/btree/navigate.rs' if it else 'l1/src/spot_meta.rs'
        coords = [(534,47),(161,36)] if it else [(1206,57),(119,33)]
        roles = {} if it else {101:(9,-4,0x64dfaf8,0x63efec0,'__udivti3')}
        locations = []
        for (line,col),slot,off in zip(coords,[l1,l2],[521,536] if it else [346,359]):
            assert im.location(slot,rel)==(path,line,col)
            data, = [z for i,_,_,s,z in operands if i==off and '.data.rel.ro' in s]
            assert len(data)==24
            if it:
                assert struct.unpack_from('<II',data,16)==(line,col)
            locations.append(dict(address=slot,path=path,line=line,column=col,source=data.hex()))
            roles[off] = (2,-4,slot,None,path)
        for off in ([527,542] if it else [352,365]):
            roles[off] = panic
        helpers.append(dict(compare(a,raw,operands,roles),locations=locations))

    for a in VALUE:
        assert im.exact_fde(a)[1]-a!=len(account)
        print('extent mismatch',hex(a),2387,len(account))
    miss = dict(starts=VALUE,source=account.hex(),fields=[r[:4] for r in fields],
                targets=[read(im,a,2387).hex() for a in VALUE])
    doc = dict(target=dict(path='artifacts/node/115/hl-node',sha256=v.TARGET),
               windows=windows,records=records,valuation=miss,helpers=helpers,members=members,callers=calls)
    save('bodies.bin',body)
    save('windows.json',(json.dumps(doc,indent=1)+'\n').encode())


if __name__=='__main__':
    main(*map(Path,sys.argv[1:3]))
    if '--register' in sys.argv:
        assert HERE==Path(PACKET).resolve()
        sys.path.insert(0,str(BASE/'RE-006-node115-orderbook-fde-rebuild'))
        import register as reg
        reg.PACKET,reg.PREFIX = PACKET,PREFIX
        reg.DEFAULT_SHARD = 'research/byte-windows/fp-exchange.json'
        reg.PINNED = ('README.md','check.py','account.rs','build.sh','windows.json','bodies.bin')
        reg.main()

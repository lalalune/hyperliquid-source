"""RE-002 #11389. Compare full compiler symbols and ELF #115. MIT. No target execution."""
from pathlib import Path
from hashlib import sha256
import json
import mmap
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FEE, ACTION = 0x1d73fc0, 0x3b6a760
FDE = {FEE: 0x10ae990, ACTION: 0xe3c690, 0x1e41c80: 0x10c1ac0, 0x1daf420: 0x10b84dc,
       0x1d75420: 0x10aec4c, 0x3046740: 0xdb6484, 0x452a050: 0xeccf98, 0x3b5f020: 0xe3b6ec,
       0x5c4f380: 0xfdf148, 0x28cd7a0: 0x11568b8, 0x36bd1f0: 0xe02404, 0x2f98810: 0x11c2ef4,
       0x298d2f0: 0x11600b4, 0x298e150: 0x116014c, 0x58ca280: 0x1386bd8, 0x58cd140: 0x1387310,
       0x1f64de0: 0x10c6d5c, 0x1f4cb80: 0x10c6578, 0x48c1160: 0x12d9764, 0x48c9860: 0x12d9a08}
BIND = {
    FEE: {74:(4,0x1e41c80,'deserialize_struct'),102:(9,0x64df508,'memcpy'),
          202:(4,0x1d75420,'peek_error'),223:(4,0x1daf420,'NewFeeSchedule'),
          245:(9,0x64df4a0,'sdallocx'),270:(4,0x1daf420,'NewFeeSchedule'),
          278:(9,0x64df4c0,'panic_in_cleanup'),303:(9,0x64df4a0,'sdallocx'),
          311:(4,0x63f0a50,'_Unwind_Resume')},
    ACTION: {34:(2,0x6472b48,'data.rel.ro'),56:(9,0x64dfed0,'Unexpected'),
             78:(2,0x452a050,'Display'),90:(2,0x44f07a,'anon'),100:(4,0x3046740,'custom')}
}
def check(ok, note):
    if not ok:
        raise ValueError(note)

def sha(data):
    return sha256(data).hexdigest()

def rel32(addr):
    return addr + 4 + struct.unpack_from('<i', image, addr - 4096)[0]

def target(va):
    # Both CIEs in this bounded set use PC-relative signed four-byte initial_location.
    pos = FDE[va]
    length, cie, delta, size = struct.unpack_from('<IIiI', image, pos)
    check(pos + 4 - cie in (0xca6ed8,0x103d604) and length >= 12, 'CIE')
    check(pos + 8 + delta == va and 0x1419300 <= va < va+size <= 0x63f0a00, 'FDE')
    return image[va-4096:va-4096+size]

def compare(body, native, relocs):
    check(len(body) == len(native), 'extent')
    mask = set()
    for r in relocs:
        off = r['offset']
        check(0 <= off <= len(body)-4 and r['width'] == 4, 'field size')
        check(r['kind'] in (2,4,9,41,42), 'field kind')
        mask.update(range(off,off+4))
    check(len(mask) == len(relocs)*4, 'overlapping fields')
    bad = [i for i,(a,b) in enumerate(zip(body,native)) if a != b]
    return dict(raw_equal_bytes=len(body)-len(bad), raw_difference_offsets=bad,
                non_relocation_bytes=len(body)-len(mask),
                non_relocation_difference_offsets=sorted(set(bad)-mask))

def place(body, va, relocs, refs, corrupt=None):
    check(len(body)==len(target(va)) and len(relocs)==len(BIND[va])==len(refs), 'placement extent')
    check([r['offset'] for r in relocs] == list(BIND[va]), 'field coordinates')
    result = bytearray(body)
    for r,ref in zip(relocs,refs):
        off = r['offset']
        kind, dest, name = BIND[va][off]
        check(r == dict(kind=kind, width=4, offset=off, addend=-4) and name in ref, 'binding')
        check(body[off:off+4] == bytes(4), 'nonzero addend material')
        struct.pack_into('<i',result,off,dest + (8 if corrupt == off else 0) - 4 - va - off)
    check(bytes(result) == target(va), 'linked code')

def must_reject(operation, *args):
    try:
        operation(*args)
    except ValueError:
        return
    raise AssertionError('corruption accepted')

def prior():
    rows = {}
    for n, indices in [(2,[150,307,308]),(3,[224]),(0,[0,1])]:
        src = ITEMS/(f'RE-002-i3929-harness-same-extent-wave{n}' if n else 'RE-001-node115-alt-hhq-vec-visitors-58ca280')
        path = src/('census.json' if n else 'compiled.json')
        obj = json.loads(path.read_text())
        check(obj['target_sha256']==DIGEST,'prior digest')
        for idx in indices:
            row=obj['records'][idx]
            va=row['start']
            native=target(va)
            start=row['source_offset']
            with (src/'bodies.bin').open('rb') as f:
                f.seek(start)
                raw=f.read(len(native))
            check(row['end']==va+len(native) and sha(raw)==row['source_body_sha256']
                  and sha(native)==row['target_body_sha256'],'prior hashes')
            stats=compare(raw,native,row['relocations'])
            rows[va]=dict(path=str(path),index=idx,source_offset=start,source_sha256=sha(raw),
                          target_sha256=sha(native),source_symbol=row.get('source_symbol',row.get('symbol')),
                          start=va,end=row['end'],**stats)
            if va in (0x298d2f0,0x298e150):
                # The overlapping byte must have the same input provenance on both paths.
                index, src_off, dst_off, size = (578,32,56,20) if va==0x298d2f0 else (593,8,48,32)
                stores = bytes([0x89,0x44,0x24,dst_off,0x89,0x4c,0x24,dst_off+3])
                loads = bytes([0x8b,0x44,0x24,src_off,0x8b,0x4c,0x24,src_off+3])
                check(raw[index:index+8]==stores and native[index:index+8]==stores[4:]+stores[:4], 'store order')
                check(raw[index-8:index]==native[index-8:index]==loads,'overlapping loads')
                check(native[index-31:index-25]==bytes([0x41,0xb8,size,0,0,0]),'fixed size')
                check(rel32(va+index-23)==0x64e1e48,'shared decode')
                check(stats['non_relocation_difference_offsets']==[index+i for i in (1,3,5,7)], 'alloy diff')
                rows[va]['overlap']=dict(source_byte=src_off+3,destination_byte=dst_off+3,
                                       input_width=size,target_order=['ecx','eax'],compiler_order=['eax','ecx'])
            if va in (0x58ca280,0x58cd140):
                dest = 0x4c00430 if va==0x58ca280 else 0x4bec580
                check(rel32(va+266)==dest and rel32(va+638)==rel32(va+749)==0x5b0d830,'tuple callees')
                check(native[612:616]==bytes.fromhex('4883c708') and native[630:634]==bytes.fromhex('4c8d7768'), 'tuple skip')
                rows[va]['element']=dict(reader=dest,drop=0x5b0d830,offset=8,stride=104,
                    old_bytes=raw[610:638].hex(),new_bytes=native[610:638].hex())
    return sorted(rows.values(),key=lambda r:-len(r['non_relocation_difference_offsets']))

def callers():
    cases=[(0x28cd7a0,0x28d12e1,FEE),(0x2f98810,0x2f988e3,0x36bd1f0),
           (0x36bd1f0,0x36bd243,ACTION),(0x1f64de0,0x1f653ad,0x298d2f0),
           (0x1f4cb80,0x1f4cd4b,0x298e150),(0x48c1160,0x48c1317,0x58ca280),
           (0x48c9860,0x48c9a17,0x58cd140)]
    md=Cs(CS_ARCH_X86, CS_MODE_64)
    for va,site,dest in cases:
        code=target(va)
        check(any(addr==site and op=='call' and size==5 for addr,size,op,_ in md.disasm_lite(code,va)), 'call site')
        check(rel32(site+1)==dest,'caller')
    check(target(0x2f98810)[0xca:0xce]==bytes.fromhex('0fb67500'),'byte load')
    check(rel32(0x36bd200)==0x45a144 and image[0x45a144:0x45a148]==b'type','key')
    check(rel32(0x36bd21b)==0x79da77 and image[0x79da77:0x79da94]==b'internally tagged enum Action','expected')
    return [dict(caller=va,call_site=site,callee=dest) for va,site,dest in cases]

def dynamic():
    elf=ELFFile(image)
    links={0x64df508:(6,0,'memcpy'),0x64ee178:(7,0,'_Unwind_Resume'),0x6472b60:(8,0x3b5f020,''),
           0x64dfed0:(8,0x5c4f380,''),0x64df4a0:(8,0x635de30,''),0x64df4c0:(8,0x1680cab,''),
           0x64e1e48:(8,0x167a9c0,'')}
    seen={}
    for section in ('.rela.dyn','.rela.plt'):
        sec = elf.get_section_by_name(section)
        for pos,info,add in struct.iter_unpack('<QQq',sec.data()):
            if pos in links or 0x6472b48<=pos<0x6472b68:
                seen[pos]=(info&0xffffffff,add,elf.get_section(sec['sh_link']).get_symbol(info>>32).name)
    check(seen==links and rel32(0x63f0a52)==0x64ee178,'GOT and vtable')
    return {hex(k):v for k,v in sorted(seen.items())}

def archived_custom():
    # Separate archived compiler evidence, no use of node bytes as source.
    root = ITEMS / 'RE-002-node115-rmp-shared-link'
    report = json.loads((root/'linked-comparison.json').read_text())
    check(report['target_sha256']==DIGEST, 'archived target')
    record = next(r for r in report['records'] if r['id']=='node115-ser-w14-4892290')
    start = record['offset']
    source = (root/'linked-code.bin').read_bytes()[start:start+record['length']]
    check(sha(source)==record['linked_sha256'] and len(source)==154, 'linked source hash')
    # Recover compiler-zero RELA fields from the archive using only its placement records.
    raw = bytearray(source)
    va = 0x3046740
    check([r['offset'] for r in record['fields']]==[31,50,73,150], 'custom fields')
    for r in record['fields']:
        off = r['offset']
        check(r['kind']==9 and r['addend']==-4 and
              0x4892290+off+4+struct.unpack_from('<i',source,off)[0]==r['destination'], 'previous placement')
        raw[off:off+4] = bytes(4)
    check(sha(raw)==record['unlinked_sha256'],'archived unlinked source')
    placed = bytearray(raw)
    for r in record['fields']:
        off = r['offset']
        struct.pack_into('<i',placed,off,r['destination']-4-va-off)
    check(placed==target(va),'independent Error::custom at second site')
    print('archived alternate Error::custom:',len(raw),'placed at',hex(va))
    return dict(evidence=str(root/'linked-comparison.json'),id=record['id'],source_sha256=sha(raw),
                placed_sha256=sha(placed),start=va,end=va+len(raw),fields=record['fields'])


def symbols(folder):
    """Select complete post-LTO bodies and their SHT_RELA records."""
    found = {}
    for path in sorted(folder.glob('*.rcgu.o')):
        with path.open('rb') as f:
            if f.read(4)!=b'\x7fELF':
                continue
            f.seek(0)
            elf=ELFFile(f)
            check(elf['e_type']=='ET_REL' and elf['e_machine']=='EM_X86_64','source target')
            sy=elf.get_section_by_name('.symtab')
            sections={}
            for sec in elf.iter_sections():
                if sec['sh_type']=='SHT_RELA':
                    sections[sec['sh_info']]=sec
            for s in sy.iter_symbols():
                n=s.name
                if not s['st_size'] or s['st_size'] not in (315,120,102,8213,215,705,24,16,30,154,157):
                    continue
                if not any(k in n for k in ('reject_', 'from_trait','deserialize_struct','NewFeeSchedule',
                                             'peek_error','Unexpected','Expected','Display','custom','anon')):
                    continue
                idx=s['st_shndx']
                sec=elf.get_section(idx)
                body=sec.data()
                if not (s['st_value']==0 and len(body)==s['st_size']):
                    continue
                fields, refs=[],[]
                for r in (sections[idx].iter_relocations() if idx in sections else []):
                    dest=sy.get_symbol(r['r_info_sym'])
                    ref=dest.name or elf.get_section(dest['st_shndx']).name
                    if n=='reject_unsigned' and r['r_offset']==34:
                        v=dest['st_shndx']
                        check(elf.get_section(v).data()==image[0x6470b48:0x6470b68]==struct.pack('<QQQQ',0,32,8,0),
                              'visitor size/align')
                        entries=list(sections[v].iter_relocations())
                        check(len(entries)==1,'vtable relocation count')
                        entry=entries[0]
                        fmt=sy.get_symbol(entry['r_info_sym']).name
                        check((entry['r_offset'],entry['r_info_type'],entry['r_addend'])==(24,1,0)
                              and 'Expected' in fmt, 'visitor vtable')
                        found['vtable method']=fmt
                    fields.append(dict(offset=r['r_offset'],width=4,kind=r['r_info_type'],addend=r['r_addend']))
                    refs.append(ref)
                found[n]=(body,fields,refs)
    return found

def scan(base):
    records, data, helpers = [], bytearray(), []
    for name,va in [('fees', FEE),('unsigned',ACTION)]:
        sy=symbols(base/name)
        choices=[n for n in sy if ('10from_trait' in n if va==FEE else n=='reject_unsigned')]
        check(len(choices)==1,'unique '+name)
        symbol=choices[0]
        raw, fields, refs=sy[symbol]
        by_offset={r['offset']:ref for r,ref in zip(fields,refs)}
        native=target(va)
        place(raw,va,fields,refs)
        for i in range(len(raw)):
            bad=bytearray(raw)
            bad[i]^=1
            must_reject(place,bad,va,fields,refs)
        for i,r in enumerate(fields):
            must_reject(place,raw,va,fields,refs,r['offset'])
            for key in ('kind','addend','offset'):
                bad=[dict(item) for item in fields]
                bad[i][key]+=1
                must_reject(place,raw,va,bad,refs)
        for bad in [raw[1:],raw[:-1],raw+b'\0',b'\0'+raw]:
            must_reject(place,bad,va,fields,refs)
        for bad in [fields[:-1],fields+fields[:1]]:
            must_reject(place,raw,va,bad,refs)
        check(not compare(raw,native,fields)['non_relocation_difference_offsets'],'unmasked difference')
        print(f'{symbol}: {hex(va)} full {len(raw)} raw {compare(raw,native,fields)["raw_equal_bytes"]} '
              f'fixed {len(raw)-4*len(fields)} placed {len(raw)} fields {len(fields)}')
        records.append(dict(start=va,end=va+len(raw),target_body_sha256=sha(native),source_offset=len(data),
                    source_length=len(raw),source_body_sha256=sha(raw),symbol=symbol,
                    relocations=fields,relocation_symbols=refs,destinations=[v[1] for v in BIND[va].values()],
                    placed_sha256=sha(native),**compare(raw,native,fields)))
        data.extend(raw)
        if va==FEE:
            check(by_offset[223]==by_offset[270], 'drop pair')
            support={0x1e41c80:by_offset[74],0x1d75420:by_offset[202],0x1daf420:by_offset[223]}
        else:
            check(sy[by_offset[90]][0]==image[0x44f07a:0x44f098],'error descriptor')
            control, crels, _=sy['reject_signed']
            stats=compare(control,native,crels)
            check(stats['non_relocation_difference_offsets']==[8,10,21],'signed comparison')
            signed=dict(source_hex=control.hex(),source_sha256=sha(control),relocations=crels,**stats)
            print('signed alternative differing fixed offsets',stats['non_relocation_difference_offsets'])
            support={0x3b5f020:sy['vtable method'],0x452a050:by_offset[78],
                     0x5c4f380:by_offset[56],0x3046740:by_offset[100]}
        for addr,key in support.items():
            body,r,rr=sy[key]
            tgt=target(addr)
            item=dict(start=addr,symbol=key,source_length=len(body),source_sha256=sha(body),
                      target_length=len(tgt),target_sha256=sha(tgt))
            if len(body)==len(tgt):
                stats=compare(body,tgt,r)
                check(not stats['non_relocation_difference_offsets'],'support difference '+hex(addr))
                item.update(stats,relocations=r,relocation_symbols=rr)
                print('support',hex(addr),'equal outside fields',stats['non_relocation_bytes'],'of',len(tgt))
            else:
                check((addr,len(body),len(tgt))==(0x3046740,157,154),'unexpected extent mismatch')
                item.update(status='extent-mismatch',source_hex=body.hex(),target_hex=tgt.hex())
                print('support',hex(addr),'unmatched extent',len(body),'vs',len(tgt))
            helpers.append(item)
    return bytes(data),records,helpers,signed

if __name__=='__main__':
    with open('artifacts/node/115/hl-node','rb') as f:
        image=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
        check(sha(image)==DIGEST,'target SHA-256')
        print(HERE.name, DIGEST)
        print('python3 -B "$p/replay.py" "$d/a" "$d/b"')
        old=prior()
        for row in old:
            print('prior',hex(row['start']),'fixed differences',len(row['non_relocation_difference_offsets']))
        edges=callers()
        links=dynamic()
        a=scan(Path(sys.argv[1]))
        b=scan(Path(sys.argv[2]))
        check(a==b and Path(sys.argv[1]).resolve()!=Path(sys.argv[2]).resolve(),'two compilations')
        blob,records,helpers,signed=a
        report=dict(target_sha256=DIGEST,records=records,prior_candidates=old,helpers=helpers,
                    callers=edges,dynamic=links,signed_control=signed,alternate_custom=archived_custom())
        outputs={'bodies.bin':blob,'comparison.json':(json.dumps(report,indent=2)+'\n').encode()}
        for name,data in outputs.items():
            if sys.argv[3:]==['--record']:
                (HERE/name).write_bytes(data)
            check((HERE/name).read_bytes()==data,'packet '+name)
            print(name,sha(data))
        print('PASS 2 post-LTO codegen runs, 435 single-byte mutations, 42 field metadata controls, '
              '14 shifted destinations, 8 extent changes, 4 field count changes')

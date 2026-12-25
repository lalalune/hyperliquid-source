"""RE-009 #3910. Compare real probe ELFs and compiler objects without node bytes."""
from collections import defaultdict
import io
import itertools
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

from experiment import OLD, FAMILIES, source
sys.path.insert(0,str(OLD))
from capture import capture, check, i32, label, one, relas, sha


def follow(row, part, count):
    fields=[(off,label(name.removeprefix('.text.'))) for off,name,typ,add in row['fields']
            if part in name and (typ,add)==(4,-4)]
    check(len(fields)==count, 'wrong call multiplicity '+part)
    target=one(set(name for off,name in fields))
    return target,[off for off,name in fields]


def role(raw):
    return ':'.join(f'{o}+{t}/{a}' for o,_,t,a in raw['fields'])


def cfi(row):
    # The object-relative CIE pointer changes with section order. capture()
    # checks the pointer, personality, both RELAs and the complete FDE size.
    fde = bytes.fromhex(row.get('fde',''))
    return row.get('cie'), fde[:4]+fde[8:], row.get('lsda')


def original(record, peer):
    return record['raw']==peer['raw'] and role(record)==role(peer) and cfi(record)==cfi(peer)


def read_work(path):
    data=(path/'probe').read_bytes()
    obj=capture(path)
    facts=obj['functions']
    elf=ELFFile(io.BytesIO(data))
    check(elf['e_machine']=='EM_X86_64' and elf['e_type']=='ET_DYN','PIE')
    symtab=defaultdict(list)
    for symbol in elf.get_section_by_name('.symtab').iter_symbols():
        if symbol['st_info']['type']=='STT_FUNC':
            symtab[label(symbol.name)].append((symbol['st_value'],symbol['st_size']))
    aux={}
    for filename in sorted(path.glob('*.o')):
        unit=int(re.search(r'-cgu\.(\d+)\.',filename.name)[1])
        module=ELFFile(io.BytesIO(filename.read_bytes()))
        for sym in module.get_section_by_name('.symtab').iter_symbols():
            name=sym.name
            if sym['st_info']['type']!='STT_FUNC' or not isinstance(sym['st_shndx'],int):
                continue
            if not any(s in name for s in ['6helper17h','12consume_iter17h','7element17h',
                                           '15account_element17h','16contract_element17h']):
                continue
            sec=module.get_section(sym['st_shndx'])
            check(sec.name=='.text.'+name and sym['st_value']==0 and sec.data_size==sym['st_size'],
                  'whole compiler section')
            if label(name) in symtab:
                check(label(name) not in aux,'duplicate local definition')
                aux[label(name)]=dict(unit=unit,section=sym['st_shndx'],symbol=label(name),
                                      raw=sec.data().hex(),fields=relas(module,sec.name))
    for k in FAMILIES:
        bridge,_=follow(facts[k+'_extend'],'bridge_producer_consumer6helper17h',1)
        facts[k+'_bridge']=aux[bridge]
        if any('12consume_iter17h' in n for _,n,_,_ in aux[bridge]['fields']):
            consumer,_=follow(aux[bridge],'12consume_iter17h',1)
            facts[k+'_consumer']=aux[consumer]
        hint='7element17h' if k=='slot' else k+'_element17h'
        facts[k+'_encoder']=one(v for n,v in aux.items() if hint in n and n.startswith('_ZN5probe'))
    return data, elf, facts, symtab


def summary(path):
    data,elf,rows,symbols=read_work(path)
    old=json.loads((OLD/'object.json').read_text())['functions']
    base=elf.get_section_by_name('.text')['sh_addr']
    text=elf.get_section_by_name('.text').data()
    details={}
    for k,row in rows.items():
        sym=row['symbol']
        va,n=one(symbols[sym])
        raw=bytes.fromhex(row['raw'])
        check(n==len(raw),'complete linked function length '+k)
        observed=bytearray(text[va-base:va-base+n])
        for off,_,typ,add in row['fields']:
            check(typ in (2,4,9) and add==-4 and raw[off:off+4]==bytes(4),'relocation form')
            observed[off:off+4]=bytes(4)
        check(bytes(observed)==raw,'link changed bytes outside fields '+k)
        rec=dict(va=hex(va),size=n,cgu=row['unit'],section=row['section'],
                 raw_sha256=sha(raw),fields=len(row['fields']),name=sym)
        if k in old:
            check(original(row,old[k]),'different compiler template or FDE '+k)
        details[k]=rec
    families=['scan','decode','extend','fold','bridge','encoder']
    if all(k+'_consumer' in rows for k in FAMILIES):
        families.append('consumer')
    orders={}
    sites=[]
    for family in families:
        ends='' if family=='scan' else '_'+family
        choices={k:details[k+ends] for k in FAMILIES}
        ordered=sorted(choices,key=lambda k:int(choices[k]['va'],16))
        orders[family]=''.join(k[0] for k in ordered)
        for key in ('section','name'):
            check(ordered==sorted(choices,key=lambda k:choices[k][key]),'inconsistent symbol order '+family)
        check(len({v['cgu'] for v in choices.values()})==1,'family split across units '+family)
    for k in FAMILIES:
        tests=[(k,'5apply17h',2,'_fold'),(k+'_fold','10par_extend17h',1,'_extend'),
               (k,'6decode17h',1,'_decode'),(k+'_extend','bridge_producer_consumer6helper17h',1,'_bridge')]
        if k+'_consumer' in rows:
            tests.append((k+'_bridge','12consume_iter17h',1,'_consumer'))
        for parent,part,num,suffix in tests:
            child,offsets=follow(rows[parent],part,num)
            check(child==rows[k+suffix]['symbol'],'role-changing edge')
            if suffix=='_extend':
                check(offsets==[0x97],'unexpected dispatcher PC')
            for off in offsets:
                location=int(details[parent]['va'],16)+off
                target=int(details[k+suffix]['va'],16)
                check(text[location-base-1]==0xe8,'direct call expected')
                value=text[location-base:location-base+4]
                check(i32(value)+location+4==target,'disagreeing linked call')
                sites.append(dict(parent=parent,child=k+suffix,at=hex(location),dest=hex(target),
                                  bytes=value.hex(),hidden=suffix in ('_fold','_extend')))
    fields={int(s['at'],16) for s in sites if s['hidden']}
    check(len(fields)==9,'three + six fields')
    masked=bytearray(text)
    for field in fields:
        masked[field-base:field-base+4]=bytes(4)
    return dict(orders=orders,elf_sha256=sha(data),code_sha256=sha(text),masked_sha256=sha(masked),
                text_bytes=len(text),base=hex(base),sites=sites,details=details),elf

def packet(elf):
    # Include all inter-section padding, headers, program headers and all
    # file-backed load bytes. Preserve the layout of the zero-filled tails.
    segments = [(s['p_vaddr'],s['p_offset'],s['p_filesz'],s['p_memsz'],s['p_align'],s['p_flags'],s.data())
                for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
    note=elf.get_section_by_name('.note.gnu.build-id')
    check(note.data()[:16]==bytes.fromhex('040000001400000003000000474e5500') and
          note.data_size==36,'unexpected build-id note')
    return segments, note['sh_addr']+16, note.data()[16:]


def project(segments, offsets, digest_va):
    positions=[(o,4) for o in sorted(offsets)]+[(digest_va,20)]
    check(len(offsets)==9 and len({p for o,n in positions for p in range(o,o+n)})==56,
          'nine disjoint operands and build ID')
    image=bytearray()
    seen=0
    for a,_,n,_,_,_,data in segments:
        buf=bytearray(data)
        check(len(buf)==n,'file extent')
        for p,m in positions:
            if a<=p and p+m<=a+n:
                buf[p-a:p-a+m]=bytes(m)
                seen+=1
        image.extend(buf)
    check(seen==10,'mask at a non-load address')
    return bytes(image)


def same_layout(before,after):
    check([s[:-1] for s in before]==[s[:-1] for s in after],'PT_LOAD layout changed')


def compare_sections(left,right):
    differences={}
    for a,b in zip(left.iter_sections(),right.iter_sections(),strict=True):
        check(a.name==b.name and a.header==b.header,'section headers changed')
        if a['sh_type']=='SHT_NOBITS' or a.data_size==0:
            continue
        if a.data()!=b.data():
            differences[a.name]=sum(x!=y for x,y in zip(a.data(),b.data(),strict=True))
    check(set(differences).issubset({'.text','.symtab','.strtab','.note.gnu.build-id'}),
          'changed data/unwind sections')
    return differences


def check_equivalence(baseline, candidate):
    check(baseline==candidate,'masked PT_LOAD bytes differ')


def run(work):
    result={}
    variants=[''.join(o)+'-'+m for o in itertools.permutations('TFG') for m in ['kv','vk']]
    symbols=set()
    for variant in variants:
        path=work/('fp-68-'+variant)
        generated=source(variant).encode()
        check(generated==(path/'probe.rs').read_bytes(),'source content changed')
        row,elf=summary(path)
        segments,id_va,build_id=packet(elf)
        hidden=sorted([s for s in row['sites'] if s['hidden']],key=lambda s:int(s['at'],16))
        fields={int(s['at'],16) for s in hidden}
        roles=row['details']
        folds={k:roles[k+'_fold'] for k in FAMILIES}
        symbols.update(v['name'] for v in folds.values())
        check(len(roles)==26 and all(v['size']==639 for v in folds.values()),
              'missing parent or local rows')
        exterior={k:v for k,v in roles.items() if not k.endswith('_fold')}
        orders={k:v for k,v in row['orders'].items() if k!='fold'}
        check(orders['scan']==orders['decode']=='sac' and orders['extend']=='acs',
              'target-conditioned ordering failed')
        slots=sorted(int(v['va'],16) for v in folds.values())
        check(slots==[slots[0],slots[0]+640,slots[0]+1280],'fold padding or placement')
        view=project(segments,fields,id_va)
        if variant==variants[0]:
            ref=elf
            left=segments
            digest_position=id_va
            outside=exterior
            stable=orders
            addresses=fields
            baseline=view
            first_sites=hidden
            text_sha=row['masked_sha256']
            control=row
            descriptors={k:sha(ref.get_section_by_name(k).data()) for k in
                         ['.rodata','.data.rel.ro','.got','.eh_frame','.eh_frame_hdr',
                          '.gcc_except_table','.rela.dyn','.rela.plt']}
        same_layout(left,segments)
        check(id_va==digest_position and fields==addresses,'field positions changed')
        check(orders==stable and exterior==outside,'observable functions changed')
        check(row['masked_sha256']==text_sha,'different .text outside nine operands')
        check_equivalence(baseline,view)
        changed=compare_sections(ref,elf)
        diffs=[]
        for a,b in zip(first_sites,hidden,strict=True):
            check(a['at']==b['at'],'paired PC')
            for i,(x,y) in enumerate(zip(bytes.fromhex(a['bytes']),bytes.fromhex(b['bytes']),strict=True)):
                if x!=y:
                    diffs.append([hex(int(a['at'],16)+i),x,y])
        check(len(diffs)==changed.get('.text',0),'changed text outside operand ledger')
        result[variant]=dict(fold=row['orders']['fold'],source_sha256=sha(generated),elf_sha256=row['elf_sha256'],
                             build_id=build_id.hex(),text_sha256=row['code_sha256'],folds=folds,
                             differences_from_first=changed,text_byte_deltas=diffs,
                             calls=[[s['at'],s['bytes'],s['dest']] for s in hidden])
    layouts=set(''.join(x) for x in itertools.permutations('sac'))
    check({v['fold'] for v in result.values()}==layouts,'missing fold permutation')
    check(len(symbols)==36,'private symbol collision')
    check(len({v['text_sha256'] for v in result.values()})==6,'unexpected .text equivalence classes')
    for tag in layouts:
        matched=[v for v in result.values() if v['fold']==tag]
        check(len({v['text_sha256'] for v in matched})==1, 'same assignment must give same text')
    # Retain the build-ID distinction explicitly. It is downstream of the
    # unknown bytes and is not an independent function-order observation.
    check(len({v['build_id'] for v in result.values()})==12,'link identity collision')
    return dict(variants=result,source='RE-009-i3910-checkpoint-placement/probe.rs',
                metadata='fp-68',baseline=control,stable_sections=descriptors,
                load_headers=[list(x[:-1]) for x in left],build_id_va=hex(digest_position),
                load_bytes=len(baseline),masked_load_sha256=sha(baseline),
                masked_text_sha256=text_sha,relocation_fields=sorted(map(hex,addresses)),
                parent_rows=20,fold_orders=sorted(layouts),exterior=stable)


if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1])),indent=2,sort_keys=True))

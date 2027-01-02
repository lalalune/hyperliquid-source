"""Follow the two JSON Result branches and the Hardfork arm in #115. MIT."""
from pathlib import Path
import csv
import gzip
import io
import json
import re
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-001-node115-clocked-writers')
sys.path.insert(0, str(BASE))
from census import Image, SHA, TARGET, dest, eh_frame_records, inv, load_fdes, read, sha, unwind

ERR, RESULT, FIELD, ENTRY = 0x5a72eb0, 0x59f6ce0, 0x5ab1af0, 0x50878e0
FORK, STATUS, RANGE = 0x4d6de30, 0x4faea70, 0x4faed00
GOT = {0x64df730: 0x1680e60, 0x64e0b08: 0x5c54800}
ESC, RESERVE = 0x50a3510, 0x5963a10
PANIC = b'internal error: entered unreachable code'
TAIL = [0x64e0b08, RESERVE, RESERVE]
LAYOUT = {
    RESULT: [0x93a179, ESC, ERR, 0x93a177, ESC, STATUS] + [RESERVE]*9,
    FIELD: [ENTRY, 0x93a10d, 0x64baed0, 0x64df730],
    ENTRY: [ESC, FORK, 0x91c251, 0x64a1ea0, 0x64df730] + [RESERVE]*4,
    FORK: [0x916940, 0x5077210, 0x9160ff, 0x50783d0] + TAIL,
    STATUS: [0x91996f, 0x5077210, 0x919970, 0x5090aa0] + TAIL,
    RANGE: [0x91997f, 0x50783d0, 0x455420, 0x5073b20] + TAIL,
}
LITERALS = {0x93a179:b'Err', 0x93a177:b'Ok', 0x93a10d:PANIC, 0x91c251:PANIC,
            0x916940:b'version', 0x9160ff:b'round', 0x91996f:b'n', 0x919970:b'last_block_hash',
            0x91997f:b'after_round', 0x455420:b'until_block_hash'}
ROLES = {0x64df730:'panicking5panic', 0x64e0b08:'Error6syntax', ESC:'format_escaped_str_contents',
         RESERVE:'do_reserve_and_handle', **{k:'SerializeMap15serialize_entry'
                                           for k in (0x5077210, 0x50783d0, 0x5090aa0, 0x5073b20)}}


def symbols(folder):
    out = {}
    for p in sorted(folder.glob('*.o')):
        e = ELFFile(io.BytesIO(p.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type']!='STT_FUNC' or not s['st_size']:
                continue
            if not any(k in s.name for k in ('9serialize17h','15serialize_field17h','15serialize_entry17h','7records3put17h')):
                continue
            sec = e.get_section(s['st_shndx'])
            if not (s['st_value']==0 and s['st_size']==sec.data_size):
                raise AssertionError()
            if not (s.name not in out):
                raise AssertionError()
            out[s.name] = e, sec
    return out


def relocs(obj):
    elf, sec = obj
    syms = elf.get_section_by_name('.symtab')
    for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        if not (r['r_addend']==-4):
            raise AssertionError()
        yield r['r_offset'], r['r_info_type'], syms.get_symbol(r['r_info_sym'])


def ref_name(elf, sym):
    return sym.name or elf.get_section(sym['st_shndx']).name.removeprefix('.text.')


def data(elf, sym):
    raw = elf.get_section(sym['st_shndx']).data()
    i = sym['st_value']
    return raw[i:i+(sym['st_size'] or len(raw))]


def location(img, elf, sym, addr):
    sec = elf.get_section(sym['st_shndx'])
    r, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
    if not (r['r_offset']==sym['st_value'] and r['r_info_type']==1):
        raise AssertionError()
    s = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    start = s['st_value']+r['r_addend']
    ref = read(img, addr, 24)
    src = data(elf, sym)
    if not (len(src)==24 and src[16:]==ref[16:]):
        raise AssertionError()
    path = elf.get_section(s['st_shndx']).data()[start:start+int.from_bytes(src[8:16],'little')]
    orig = read(img,img.relative[addr],int.from_bytes(ref[8:16],'little'))
    if not (path==b'vendor/serde_json-1.0.154/src/ser.rs' and orig.endswith(b'/serde_json/src/ser.rs')):
        raise AssertionError()
    return dict(path=path.decode(), target_path=orig.decode(), line_column=struct.unpack('<II',ref[16:]))


def compare(img, frames, ends, objs, names, a, seen):
    elf, sec = objs[names[a]]
    raw = sec.data()
    if not (a+len(raw)==ends[a]):
        raise AssertionError()
    target = read(img,a,len(raw))
    fields, mask = [], set()
    for (o,k,s),d in zip(relocs((elf,sec)), LAYOUT[a], strict=True):
        row = dict(offset=o,kind=k,addend=-4,destination=d)
        if not (raw[o:o+4]==bytes(4)):
            raise AssertionError()
        if d in LITERALS or d in (0x64baed0,0x64a1ea0):
            if not (k==2 and raw[o-3:o] in (b'\x48\x8d\x35',b'\x48\x8d\x3d',b'\x48\x8d\x15')):
                raise AssertionError()
            if d in LITERALS:
                text = LITERALS[d]
                if not (data(elf,s)==text==read(img,d,len(text))):
                    raise AssertionError()
                row['literal'] = text.decode()
            else:
                row.update(location(img,elf,s,d))
        else:
            if d in GOT:
                if not (k==9 and raw[o-2:o]==b'\xff\x15' and img.relative[d]==GOT[d]):
                    raise AssertionError()
                row['relative'] = GOT[d]
            else:
                if not (d in ends and k==4 and raw[o-1]==(0xe9 if (a,d) in ((FIELD,ENTRY),(ENTRY,FORK)) else 0xe8)):
                    raise AssertionError()
            if d in names:
                if not (names[d]==ref_name(elf,s)):
                    raise AssertionError()
            else:
                if not (ROLES[d] in ref_name(elf,s)):
                    raise AssertionError()
            label = re.sub(r'\.llvm\.\d+$','',ref_name(elf,s))
            if not (seen.setdefault(label,d)==d):
                raise AssertionError()
            row['symbol'] = label
        fields.append(row)
        mask.update(range(o,o+4))
    if not (len(mask)==len(fields)*4):
        raise AssertionError()

    def accept(b):
        return (len(b)==len(raw) and all(i in mask or b[i]==v for i,v in enumerate(raw))
                and all(dest(b,a,f['offset'])==f['destination'] for f in fields))

    if not (accept(target) and not accept(target[:-1]) and not accept(target+b'\0')):
        raise AssertionError()
    for i in range(len(raw)):
        bad=bytearray(target)
        bad[i]^=1
        if not (not accept(bad)):
            raise AssertionError()
    return dict(start=a,end=ends[a],symbol=names[a],fields=fields,source_hex=raw.hex(),target_hex=target.hex(),
                fixed=len(raw)-len(mask),raw=sum(x==y for x,y in zip(raw,target)),
                frame=unwind(img,elf,sec,frames[a]))


def table(img, obj, names, ends):
    elf, sec = obj
    source = sec.data()
    target = read(img,ERR,ends[ERR]-ERR)
    if not ((len(source),len(target))==(10480,10812)):
        raise AssertionError()
    fields = list(relocs(obj))
    off,kind,s = fields[0]
    if not ((off,kind)==(26,2)):
        raise AssertionError()
    ro = elf.get_section(s['st_shndx'])
    syms = elf.get_section_by_name('.symtab')
    offsets = []
    for r in elf.get_section_by_name('.rela'+ro.name).iter_relocations():
        if not (r['r_offset']==4*len(offsets) and r['r_info_type']==2):
            raise AssertionError()
        if not (syms.get_symbol(r['r_info_sym'])['st_shndx']==elf.get_section_index(sec.name)):
            raise AssertionError()
        offsets.append(r['r_addend']-r['r_offset'])
    if not (len(set(offsets))==len(offsets)==46 and ro.data_size==184):
        raise AssertionError()
    j = dest(target,ERR,off)
    if not (j==0x939740 and source[:26]==target[:26] and source[30:39]==target[30:39]):
        raise AssertionError()
    raw_table = read(img,j,184)
    targets = [j+x for x in struct.unpack('<46i',raw_table)]
    variants = re.findall(r'^    (\w+)',(HERE/'diag.rs').read_text().split('pub enum ConsensusError {')[1].split('\n}')[0],re.M)
    if not (len(variants)==len(set(targets))==46):
        raise AssertionError()
    if not (sorted(range(46),key=offsets.__getitem__)==sorted(range(46),key=targets.__getitem__)):
        raise AssertionError()
    dis = Cs(CS_ARCH_X86,CS_MODE_64)
    decoded = {i.address:i for i in dis.disasm(target,ERR)}
    starts = {i.address for i in dis.disasm(source,0)}
    rows = []
    for n,(name,pc,src) in enumerate(zip(variants,targets,offsets,strict=True)):
        if not (pc in decoded and src in starts):
            raise AssertionError()
        p = pc
        for _ in range(32):
            i=decoded[p]
            if not (i.mnemonic not in ('jmp','call','ret')):
                raise AssertionError()
            if i.mnemonic=='lea' and i.op_str.startswith('rsi, [rip'):
                break
            p+=i.size
        else:
            raise AssertionError(name)
        va=dest(target,ERR,p-ERR+3)
        size_op=decoded[p+i.size]
        if size_op.mnemonic=='jmp':
            if not (n==37 and int(size_op.op_str,16)==0x5a745bb):
                raise AssertionError()
            size_op=decoded[0x5a745bb]
        if not (size_op.bytes==b'\xba'+struct.pack('<I',len(name))):
            raise AssertionError()
        ref=read(img,va,len(name))
        if not (ref==name.encode()):
            raise AssertionError((name,ref))
        first=next((o,s) for o,k,s in fields if o>src and k==2)
        if not (first[0]<min([x for x in offsets if x>src]+[len(source)])):
            raise AssertionError()
        if not (data(elf,first[1])==ref):
            raise AssertionError()
        rows.append(dict(tag=n,name=name,arm=pc,lea=p,text=va,object_offset=src,object_text_operand=first[0]))
    for idx,addr in ((4,ENTRY),(6,FIELD)):
        o,k,s = fields[idx]
        if not (k==4 and ref_name(elf,s)==names[addr] and source[o-1]==target[o-1]==0xe8):
            raise AssertionError()
        if not (dest(target,ERR,o)==addr):
            raise AssertionError()
    for idx,text in ((3,b'hardfork'),(5,b'expected')):
        o,k,s = fields[idx]
        if not (k==2 and data(elf,s)==text==read(img,dest(target,ERR,o),8)):
            raise AssertionError()
    return dict(start=ERR,end=ends[ERR],table=j,table_hex=raw_table.hex(),tags=rows,
                object_hex=source.hex(),target_hex=target.hex(),object_symbol=names[ERR])


def inventory(ends,edges,inc,slots,shape,strict,records):
    def load(file):
        with gzip.open(BASE/(file+'.tsv.gzip'),'rt') as f:
            return {int(r['start'],16):r for r in csv.DictReader(f,delimiter='\t')}
    members=load('members')
    frontier=load('frontier')
    if not (len(members)==9816 and len(frontier)==1846):
        raise AssertionError()
    if not (FIELD in frontier and FIELD not in members and ENTRY not in members and RESULT not in members):
        raise AssertionError()
    if not (inc[FIELD]=={ERR} and inc[ERR]=={RESULT} and inc[FORK]=={ENTRY}):
        raise AssertionError()
    if not (inc[RESULT]=={0x50e8120,0x50e8540}):
        raise AssertionError()
    if not ({0x50e8120,0x50e8540}<=inc[RANGE]):
        raise AssertionError()
    if not (not any(slots[a] for a in records)):
        raise AssertionError()
    if not (members[ERR]['comparison']=='open'):
        raise AssertionError()
    members[ERR]['comparison']='extent'
    subset = {}
    for a in records:
        prior = members.get(a)
        if prior:
            if not (int(prior['end'],16)==ends[a]):
                raise AssertionError()
        callers=[[src,pc,k] for src in sorted(inc[a]) for pc,k,d,_ in sorted(edges[src]) if d==a]
        subset[hex(a)]=dict(end=ends[a],owner=prior['member'] if prior else 'dependency',
                           comparison=prior['comparison'] if prior else 'supplemental-reloc',
                           callers=callers,shape=shape[a],with_targets=strict[a],
                           shape_count=sum(shape[i]==shape[a] for i in ends))
    if not (subset[hex(ENTRY)]['shape_count']==150):
        raise AssertionError()
    from collections import Counter
    total=Counter(x['comparison'] for x in members.values())
    cs=Counter(x['comparison'] for x in members.values() if x['member']=='consensus')
    external={d for a,r in members.items() if r['member']=='consensus'
              for _,_,d,_ in edges[a] if d in frontier and d!=FIELD}
    print('consensus',sum(cs.values()),sorted(cs.items()),'remaining external targets',len(external))
    print('all',sum(total.values()),sorted(total.items()),'remaining frontier',len(frontier)-1)
    return dict(rows=subset,consensus=cs,all=total,external=len(external),frontier=len(frontier)-1)


def verify(root):
    img = Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    ends=dict(load_fdes(img.data))
    frames={r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in LAYOUT}
    objs=symbols(root/'positive')
    bad=symbols(root/'negative')
    def find(part,lib=objs):
        name,=[k for k in lib if part in k]
        return name
    names={a:find('diag..'+label+'$GT$9serialize') for a,label in
           [(ERR,'ConsensusError'),(FORK,'Hardfork'),(STATUS,'Status'),(RANGE,'Range')]}
    names[RESULT]=find('result..Result')
    enum=objs[names[ERR]]
    refs=list(relocs(enum))
    names[ENTRY]=refs[4][2].name
    names[FIELD]=ref_name(enum[0],refs[6][2])
    if not ('SerializeMap15serialize_entry' in names[ENTRY] and 'SerializeStructVariant$GT$15serialize_field' in names[FIELD]):
        raise AssertionError()
    neg=bad[find('diag..ConsensusError$GT$9serialize',bad)]
    if not (neg[1].data_size==10485):
        raise AssertionError()
    if not (not any('SerializeStructVariant' in k and sec.data_size==44 for k,(_,sec) in bad.items())):
        raise AssertionError()
    print('node 115',SHA)
    seen={}
    results={}
    for a in LAYOUT:
        r=compare(img,frames,ends,objs,names,a,seen)
        print(hex(a),ends[a]-a,'raw',r['raw'],'fixed',r['fixed'],'fields',len(r['fields']),'fixed CFI',r['frame']['same_fixed'])
        results[a]=r
    twins=[k for k,(_,sec) in objs.items() if 'SerializeMap15serialize_entry' in k
           and sec.data()==objs[names[ENTRY]][1].data() and k!=names[ENTRY]]
    twin,=twins
    other=list(relocs(objs[twin]))[1][2].name
    if not ('Ipv4Addr' in other and other!=names[FORK]):
        raise AssertionError()
    # The source sections are identical. The map selection must reject the IPv4 tail.
    wrong=dict(names)
    wrong[ENTRY]=twin
    try:
        compare(img,frames,ends,objs,wrong,ENTRY,{})
    except AssertionError:
        pass
    else:
        raise AssertionError('accepted IPv4 tail in Hardfork map')
    dispatch=table(img,enum,names,ends)
    print('46 tags, 10480 / 10812 bytes. Negative build 10485, no 44-byte field. Rejected wrong map, truncations, extensions and bit flips.')
    edges,inc,_,_,_,slots,_,_,_,shape,strict=inv.graph(img,ends,{})
    counts=inventory(ends,edges,inc,slots,shape,strict,names)
    writers={}
    for a,with_key in [(0x50e8120,False),(0x50e8540,True)]:
        matched=[]
        for key,obj in objs.items():
            if '7records3put17h' not in key:
                continue
            calls=[ref_name(obj[0],s) for _,k,s in relocs(obj) if k in (4,9)]
            if names[RANGE] in calls and names[RESULT] in calls:
                if any('serialize_raw' in c for c in calls)==with_key:
                    matched.append((key,obj))
        (key,obj),=matched
        raw=obj[1].data()
        if not (len(raw)!=ends[a]-a):
            raise AssertionError()
        writers[hex(a)]=dict(end=ends[a],symbol=key,object_hex=raw.hex(),
                             target_hex=read(img,a,ends[a]-a).hex())
        print(hex(a),'writer source/target',len(raw),ends[a]-a)
    return dict(sha256=SHA,records=list(results.values()),dispatch=dispatch,inventory=counts,
                writers=writers,wrong_map=twin,wrong_tail=other,negative_enum_hex=neg[1].data().hex())


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    path=HERE/'comparison.json'
    raw=json.dumps(verify(Path(sys.argv[1])),sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]==['--write']:
        path.write_text(raw)
    else:
        if not (path.read_text()==raw):
            raise AssertionError()

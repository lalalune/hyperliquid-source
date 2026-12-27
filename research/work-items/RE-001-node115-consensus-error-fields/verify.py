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
            assert s['st_value']==0 and s['st_size']==sec.data_size
            assert s.name not in out
            out[s.name] = e, sec
    return out


def relocs(obj):
    elf, sec = obj
    syms = elf.get_section_by_name('.symtab')
    for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        assert r['r_addend']==-4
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
    assert r['r_offset']==sym['st_value'] and r['r_info_type']==1
    s = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    start = s['st_value']+r['r_addend']
    ref = read(img, addr, 24)
    src = data(elf, sym)
    assert len(src)==24 and src[16:]==ref[16:]
    path = elf.get_section(s['st_shndx']).data()[start:start+int.from_bytes(src[8:16],'little')]
    orig = read(img,img.relative[addr],int.from_bytes(ref[8:16],'little'))
    assert path==b'vendor/serde_json-1.0.154/src/ser.rs' and orig.endswith(b'/serde_json/src/ser.rs')
    return dict(path=path.decode(), target_path=orig.decode(), line_column=struct.unpack('<II',ref[16:]))


def compare(img, frames, ends, objs, names, a, seen):
    elf, sec = objs[names[a]]
    raw = sec.data()
    assert a+len(raw)==ends[a]
    target = read(img,a,len(raw))
    fields, mask = [], set()
    for (o,k,s),d in zip(relocs((elf,sec)), LAYOUT[a], strict=True):
        row = dict(offset=o,kind=k,addend=-4,destination=d)
        assert raw[o:o+4]==bytes(4)
        if d in LITERALS or d in (0x64baed0,0x64a1ea0):
            assert k==2 and raw[o-3:o] in (b'\x48\x8d\x35',b'\x48\x8d\x3d',b'\x48\x8d\x15')
            if d in LITERALS:
                text = LITERALS[d]
                assert data(elf,s)==text==read(img,d,len(text))
                row['literal'] = text.decode()
            else:
                row.update(location(img,elf,s,d))
        else:
            if d in GOT:
                assert k==9 and raw[o-2:o]==b'\xff\x15' and img.relative[d]==GOT[d]
                row['relative'] = GOT[d]
            else:
                assert d in ends and k==4 and raw[o-1]==(0xe9 if (a,d) in ((FIELD,ENTRY),(ENTRY,FORK)) else 0xe8)
            if d in names:
                assert names[d]==ref_name(elf,s)
            else:
                assert ROLES[d] in ref_name(elf,s)
            label = re.sub(r'\.llvm\.\d+$','',ref_name(elf,s))
            assert seen.setdefault(label,d)==d
            row['symbol'] = label
        fields.append(row)
        mask.update(range(o,o+4))
    assert len(mask)==len(fields)*4

    def accept(b):
        return (len(b)==len(raw) and all(i in mask or b[i]==v for i,v in enumerate(raw))
                and all(dest(b,a,f['offset'])==f['destination'] for f in fields))

    assert accept(target) and not accept(target[:-1]) and not accept(target+b'\0')
    for i in range(len(raw)):
        bad=bytearray(target)
        bad[i]^=1
        assert not accept(bad)
    return dict(start=a,end=ends[a],symbol=names[a],fields=fields,source_hex=raw.hex(),target_hex=target.hex(),
                fixed=len(raw)-len(mask),raw=sum(x==y for x,y in zip(raw,target)),
                frame=unwind(img,elf,sec,frames[a]))


def table(img, obj, names, ends):
    elf, sec = obj
    source = sec.data()
    target = read(img,ERR,ends[ERR]-ERR)
    assert (len(source),len(target))==(10480,10812)
    fields = list(relocs(obj))
    off,kind,s = fields[0]
    assert (off,kind)==(26,2)
    ro = elf.get_section(s['st_shndx'])
    syms = elf.get_section_by_name('.symtab')
    offsets = []
    for r in elf.get_section_by_name('.rela'+ro.name).iter_relocations():
        assert r['r_offset']==4*len(offsets) and r['r_info_type']==2
        assert syms.get_symbol(r['r_info_sym'])['st_shndx']==elf.get_section_index(sec.name)
        offsets.append(r['r_addend']-r['r_offset'])
    assert len(set(offsets))==len(offsets)==46 and ro.data_size==184
    j = dest(target,ERR,off)
    assert j==0x939740 and source[:26]==target[:26] and source[30:39]==target[30:39]
    raw_table = read(img,j,184)
    targets = [j+x for x in struct.unpack('<46i',raw_table)]
    variants = re.findall(r'^    (\w+)',(HERE/'diag.rs').read_text().split('pub enum ConsensusError {')[1].split('\n}')[0],re.M)
    assert len(variants)==len(set(targets))==46
    assert sorted(range(46),key=offsets.__getitem__)==sorted(range(46),key=targets.__getitem__)
    dis = Cs(CS_ARCH_X86,CS_MODE_64)
    decoded = {i.address:i for i in dis.disasm(target,ERR)}
    starts = {i.address for i in dis.disasm(source,0)}
    rows = []
    for n,(name,pc,src) in enumerate(zip(variants,targets,offsets,strict=True)):
        assert pc in decoded and src in starts
        p = pc
        for _ in range(32):
            i=decoded[p]
            assert i.mnemonic not in ('jmp','call','ret')
            if i.mnemonic=='lea' and i.op_str.startswith('rsi, [rip'):
                break
            p+=i.size
        else:
            raise AssertionError(name)
        va=dest(target,ERR,p-ERR+3)
        size_op=decoded[p+i.size]
        if size_op.mnemonic=='jmp':
            assert n==37 and int(size_op.op_str,16)==0x5a745bb
            size_op=decoded[0x5a745bb]
        assert size_op.bytes==b'\xba'+struct.pack('<I',len(name))
        ref=read(img,va,len(name))
        assert ref==name.encode(), (name,ref)
        first=next((o,s) for o,k,s in fields if o>src and k==2)
        assert first[0]<min([x for x in offsets if x>src]+[len(source)])
        assert data(elf,first[1])==ref
        rows.append(dict(tag=n,name=name,arm=pc,lea=p,text=va,object_offset=src,object_text_operand=first[0]))
    for idx,addr in ((4,ENTRY),(6,FIELD)):
        o,k,s = fields[idx]
        assert k==4 and ref_name(elf,s)==names[addr] and source[o-1]==target[o-1]==0xe8
        assert dest(target,ERR,o)==addr
    for idx,text in ((3,b'hardfork'),(5,b'expected')):
        o,k,s = fields[idx]
        assert k==2 and data(elf,s)==text==read(img,dest(target,ERR,o),8)
    return dict(start=ERR,end=ends[ERR],table=j,table_hex=raw_table.hex(),tags=rows,
                object_hex=source.hex(),target_hex=target.hex(),object_symbol=names[ERR])


def inventory(ends,edges,inc,slots,shape,strict,records):
    def load(file):
        with gzip.open(BASE/(file+'.tsv.gzip'),'rt') as f:
            return {int(r['start'],16):r for r in csv.DictReader(f,delimiter='\t')}
    members=load('members')
    frontier=load('frontier')
    assert len(members)==9816 and len(frontier)==1846
    assert FIELD in frontier and FIELD not in members and ENTRY not in members and RESULT not in members
    assert inc[FIELD]=={ERR} and inc[ERR]=={RESULT} and inc[FORK]=={ENTRY}
    assert inc[RESULT]=={0x50e8120,0x50e8540}
    assert {0x50e8120,0x50e8540}<=inc[RANGE]
    assert not any(slots[a] for a in records)
    assert members[ERR]['comparison']=='open'
    members[ERR]['comparison']='extent'
    subset = {}
    for a in records:
        prior = members.get(a)
        if prior:
            assert int(prior['end'],16)==ends[a]
        callers=[[src,pc,k] for src in sorted(inc[a]) for pc,k,d,_ in sorted(edges[src]) if d==a]
        subset[hex(a)]=dict(end=ends[a],owner=prior['member'] if prior else 'dependency',
                           comparison=prior['comparison'] if prior else 'supplemental-reloc',
                           callers=callers,shape=shape[a],with_targets=strict[a],
                           shape_count=sum(shape[i]==shape[a] for i in ends))
    assert subset[hex(ENTRY)]['shape_count']==150
    from collections import Counter
    total=Counter(x['comparison'] for x in members.values())
    cs=Counter(x['comparison'] for x in members.values() if x['member']=='consensus')
    external={d for a,r in members.items() if r['member']=='consensus'
              for _,_,d,_ in edges[a] if d in frontier and d!=FIELD}
    print('consensus',sum(cs.values()),sorted(cs.items()),'remaining external targets',len(external))
    print('all',sum(total.values()),sorted(total.items()),'remaining frontier',len(frontier)-1)
    return dict(rows=subset,consensus=cs,all=total,external=len(external),frontier=len(frontier)-1)


EXPECTED_OFFLINE_LOG_EXACT = ['node 115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x59f6ce0 691 raw 632 fixed 631 fields 15 fixed CFI True', '0x5ab1af0 44 raw 30 fixed 28 fields 4 fixed CFI True', '0x50878e0 384 raw 353 fixed 348 fields 9 fixed CFI True', '0x4d6de30 284 raw 260 fixed 256 fields 7 fixed CFI True', '0x4faea70 284 raw 260 fixed 256 fields 7 fixed CFI True', '0x4faed00 281 raw 257 fixed 253 fields 7 fixed CFI True', '46 tags, 10480 / 10812 bytes. Negative build 10485, no 44-byte field. Rejected wrong map, truncations, extensions and bit flips.', "consensus 670 [('extent', 1), ('open', 38), ('raw', 170), ('reloc', 461)] remaining external targets 225", "all 9816 [('extent', 15), ('open', 295), ('placed', 2), ('raw', 1369), ('reloc', 8135)] remaining frontier 1845", '0x50e8120 writer source/target 1057 1043', '0x50e8540 writer source/target 1056 1161']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def verify(root):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    img = Image(TARGET.read_bytes())
    assert sha(img.data)==SHA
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
    assert 'SerializeMap15serialize_entry' in names[ENTRY] and 'SerializeStructVariant$GT$15serialize_field' in names[FIELD]
    neg=bad[find('diag..ConsensusError$GT$9serialize',bad)]
    assert neg[1].data_size==10485
    assert not any('SerializeStructVariant' in k and sec.data_size==44 for k,(_,sec) in bad.items())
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
    assert 'Ipv4Addr' in other and other!=names[FORK]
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
        assert len(raw)!=ends[a]-a
        writers[hex(a)]=dict(end=ends[a],symbol=key,object_hex=raw.hex(),
                             target_hex=read(img,a,ends[a]-a).hex())
        print(hex(a),'writer source/target',len(raw),ends[a]-a)
    return dict(sha256=SHA,records=list(results.values()),dispatch=dispatch,inventory=counts,
                writers=writers,wrong_map=twin,wrong_tail=other,negative_enum_hex=neg[1].data().hex())


if __name__=='__main__':
    assert __debug__
    path=HERE/'comparison.json'
    raw=json.dumps(verify(Path(sys.argv[1])),sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]==['--write']:
        path.write_text(raw)
    else:
        assert path.read_text()==raw

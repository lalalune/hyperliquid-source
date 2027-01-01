"""RE-001 #3929. Verify two StrRead struct decoders, including their data."""
import json
from pathlib import Path
import sys
from collections import Counter
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-envelope'))
from verify import ROOT, own, sha, check, symbols, ELFFile, extract, compare, dest
from pair.verify import data, refs, section
import unwind_compare_115 as uw

WORK = ROOT/'work/l1-vault-json152'
VAULT, TRACKER, ROW = 0x1ec1710, 0x1f368f0, 0x1f70680
READERS = {VAULT:'5VaultN', TRACKER:'17SubAccountTracker', ROW:'10SubAccountN'}
GOT = {0x64df4a0:('_rjem_sdallocx',0x635de30), 0x64df4c0:('panic_in_cleanup',0x1680cab),
       0x64df520:('add_overflow',0x1681da0), 0x64df848:('sub_overflow',0x1681e40),
       0x64e08f8:('parse_str',0x5c56b60)}
KEYS = {VAULT:{0x2860430:'visit_str',0x1d6e2e0:'8Duration',0x1ed3f10:'17VaultRelationship',
               0x1d6fc60:'17VaultRelationship',0x1d70ce0:'11VaultStatus'},
        TRACKER:{0x1e37a20:'10SubAccount',0x1e31a30:'4User',0x2327200:'10SubAccount'}}
METHODS = {0x6420058:0x5c4f180,0x6425490:0x292cf30,0x64262b0:0x2773170}


def save(file,raw):
    if sys.argv[1:]==['--write']:
        (HERE/file).write_bytes(raw)
    check((HERE/file).read_bytes()==raw,file)
    print(file,sha(raw))


def read(at,n):
    off = im.offset(at)
    return im.data[off:off+n]


def find(folder):
    results, defs = {}, {}
    for path in sorted(folder.glob('alt_state_decode_bin-*.rcgu.o')):
        raw = path.read_bytes()
        if not raw.startswith(b'\x7fELF'):
            continue
        o = ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            if not s['st_size'] or not s.name:
                continue
            if s['st_info']['bind']!='STB_LOCAL':
                defs.setdefault(s.name,[]).append((o,s,path))
            if '18deserialize_struct' not in s.name or '7StrRead' not in s.name:
                continue
            for a,key in READERS.items():
                if key in s.name and '11deserialize9___Visitor' in s.name:
                    check(a not in results,hex(a))
                    results[a] = o,s,path
    check(results.keys()==READERS.keys(),'readers')
    return results,defs


def resolve(o,s,defs):
    if s['st_shndx']=='SHN_UNDEF':
        (o,s,_), = defs[s.name]
    return o,s


def datum(o,s,v,a,body,defs):
    o,s = resolve(o,s,defs)
    raw = data(o,s)
    if v==0x5d0cb0:
        check(a==VAULT and raw==bytes(56),'dispatch')
        arms = []
        labels = {ins.address for ins in capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64).disasm(body,a)}
        for r,y in refs(o,section(o,s)):
            j = len(arms)*4
            code = v + int.from_bytes(read(v+j,4),'little',signed=True)
            check(r['r_offset']==j and r['r_info_type']==2 and code in labels and
                  section(o,y).name=='.text.'+section(o,s).name.removeprefix('.rodata.') and
                  code==a+r['r_addend']-j,'table')
            arms.append(hex(code))
        check(len(arms)==14,'arms')
        return dict(arms=arms,raw=read(v,56).hex())
    if im.within(v,'.rodata'):
        if v==0x456390:
            check(s.name.startswith('.LCPI') and raw[:4]==b'unts',s.name)
            raw = raw[:16]
        check(raw and read(v,len(raw))==raw,(hex(v),raw[:24]))
        return dict(literal_hex=raw.hex())
    check(im.within(v,'.data.rel.ro'),hex(v))
    buf = read(v,len(raw))
    (r,y), = refs(o,section(o,s))
    i = r['r_offset']
    check(r['r_info_type']==1 and not r['r_addend'] and i in (0,24),hex(v))
    ptr = im.relative[v+i]
    out = dict(pointer=hex(ptr),slot=hex(v+i),source=raw.hex(),target=buf.hex())
    if i==24:
        check(raw==buf and ptr==METHODS[v] and ptr in ends,hex(v))
        out['method'] = y.name
    else:
        n = int.from_bytes(raw[8:16],'little')
        src = data(*resolve(o,y,defs))[:n]
        linked = read(ptr,int.from_bytes(buf[8:16],'little'))
        if len(raw)==16:
            check(src==linked and raw==buf and src in
                  [b'struct Vault with 13 elements', b'struct SubAccountTracker with 2 elements'],src)
            out['context'] = src.decode()
        else:
            check(len(raw)==24 and raw[16:]==buf[16:] and
                  src.split(b'/src/')[-1]==linked.split(b'/src/')[-1] and
                  any(k in src and k in linked for k in [b'serde_json',b'hashbrown']),hex(v))
            out.update(file=src.split(b'/src/')[-1].decode(),line=int.from_bytes(raw[16:20],'little'),
                       column=int.from_bytes(raw[20:],'little'),target_path_sha256=sha(linked))
    return out


def imported(slot,kind,key):
    elf = ELFFile.load_from_path(str(own.TARGET))
    sec = elf.get_section_by_name('.rela.plt' if kind==7 else '.rela.dyn')
    item, = [r for r in sec.iter_relocations() if r['r_offset']==slot]
    check(item['r_info_type']==kind and not item['r_addend'] and
          elf.get_section_by_name('.dynsym').get_symbol(item['r_info_sym']).name==key,key)


def run(a,entry,defs,offset):
    o,s,path = entry
    b,rel = extract(o,s)
    target = read(a,ends[a]-a)
    check(len(target)==len(b) and len(rel)==(249 if a==VAULT else 101),'extent')
    stats = compare(b,target,rel)
    check(stats['relocation_qualified'],hex(a))
    have = uw.Object(path.read_bytes()).frame(s['st_shndx'],0)
    want = frames.frame(a)
    check(not uw.differences(have,want) and have['sites']==want['sites'],'frame')
    frame = {k:(v.hex() if isinstance(v,bytes) else v) for k,v in want.items()}
    bases,details,sites = {},{},{}
    for r,(_,y) in zip(rel,refs(o,section(o,s)),strict=True):
        k,i,kind = r['symbol'],r['offset'],r['type']
        v = dest(target,a,i)
        check(kind in (2,4,9) and r['addend']==-4 and b[i:i+4]==bytes(4) and
              bases.setdefault(k,v)==v and target[i:i+4]!=bytes(4),k)
        bad = bytearray(target)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,rel)['relocation_qualified'],i)
        sites.setdefault(hex(v),[]).append(i)
        if v in KEYS[a]:
            check(KEYS[a][v] in k,k)
        if hex(v) in details:
            continue
        if v==0x64df508:
            check(k=='memcpy' and kind==9,k)
            imported(v,6,k)
            d = dict(import_name=k)
        elif v==0x63f0a50:
            check(k=='_Unwind_Resume' and kind==4 and read(v,2)==b'\xff\x25' and
                  dest(read(v,6),v,2)==0x64ee178,k)
            imported(0x64ee178,7,k)
            d = dict(plt=k)
        elif kind in (4,9) or v in ends:
            fn = v
            if kind==9:
                label,fn = GOT[v]
                check(im.relative[v]==fn and label in k,k)
            check(fn in ends,hex(fn))
            d = dict(function=hex(fn),end=hex(ends[fn]))
        else:
            d = datum(o,y,v,a,target,defs)
        details[hex(v)] = d
    check(KEYS[a].keys()<=set(bases.values()) and len(bases)==len(details),'binding')
    for i in (0,1,2):
        bad = bytearray(target)
        bad[i] ^= 1
        check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
    return dict(start=a,end=ends[a],symbol=s.name,source_hex=b.hex(),target_hex=target.hex(),
                source_body_sha256=sha(b),target_body_sha256=sha(target),source_offset=offset,
                relocations=rel,destinations=details,sites=sites,unwind=frame,**stats)


def rebuild(folder,control=False):
    found,defs = find(folder)
    out = []
    for a in READERS:
        if not control and a!=ROW:
            out.append(run(a,found[a],defs,0 if a==VAULT else ends[VAULT]-VAULT))
            continue
        o,s,_ = found[a]
        b,rel = extract(o,s)
        check(len(b)=={VAULT:11514,TRACKER:5679,ROW:3956}[a],s.name)
        record = dict(start=a,symbol=s.name,source_hex=b.hex(),relocations=rel)
        if a==TRACKER:
            check(compare(b,read(a,5679),rel)['relocation_qualified'],'negative text')
            (_,y), = [(r,y) for r,y in refs(o,section(o,s)) if r['r_offset']==2020]
            check(data(o,y)==b'user_to_sub_accountX' and read(0x5d2ef7,20)==b'user_to_sub_accounts','key')
            record['wrong_key'] = data(o,y).decode()
        out.append(record)
    return out


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA,'digest')
    ends = {r['start']:r['end'] for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    check([ends[a] for a in READERS]==[0x1ec4453,0x1f37f1f,0x1f715f6],'FDE')
    frames = uw.load_target()
    first,second = [ROOT/(WORK/(run+'.path')).read_text().strip() for run in ('first','second')]
    result = rebuild(first/'build/release/deps')
    check(result==rebuild(second/'build/release/deps'),'repeat')
    controls = rebuild(first/'control',True)
    print(own.SHA)
    for r in result[:2]:
        print(hex(r['start']),r['bytes'],r['raw_equal_bytes'],r['equal_non_relocation_bytes'],
              Counter(x['type'] for x in r['relocations']),len(r['sites']),len(r['unwind']['sites']))
    print('controls',[(hex(r['start']),len(r['source_hex'])//2,r.get('wrong_key')) for r in controls])
    doc = dict(sha256=own.SHA,records=result[:2],row=result[2],controls=controls)
    save('comparison.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode())
    save('bodies.bin',b''.join(bytes.fromhex(r['source_hex']) for r in result[:2]))

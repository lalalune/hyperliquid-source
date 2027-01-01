"""RE-001 #3929. Check the Vault RMP visitor and the required duration."""
import json
from pathlib import Path
import sys
from collections import Counter
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-envelope'))
from verify import ROOT, own, sha, check, symbols, ELFFile, extract, compare, dest
from pair.verify import data, name, refs, section
import unwind_compare_115 as uw

WORK = ROOT/'work/l1-vault-lockup'
START, END = 0x498ca00, 0x4990772
TABLE = 0x84b9bc
BASES = (0,900,972,1872)
KEYS = {0x4add620:'17VaultRelationship',0x5656770:'8Duration',0x56568c0:'MissingFieldDeserializer',
        0x488d720:'8Duration',0x47d2d20:'14invalid_length',0x4d60650:'visit_bytes',0x4d60c90:'visit_str'}


def save(file,raw):
    if sys.argv[1:]==['--write']:
        (HERE/file).write_bytes(raw)
    check((HERE/file).read_bytes()==raw,file)
    print(file,sha(raw))


def read(at,n):
    off = im.offset(at)
    return im.data[off:off+n]


def find(folder):
    results = []
    for path in folder.glob('alt_state_decode_bin-*.rcgu.o'):
        raw = path.read_bytes()
        if not raw.startswith(b'\x7fELF') or b'5VaultN' not in raw:
            continue
        o = ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            if (s['st_size'] and s['st_info']['type']=='STT_FUNC' and '5VaultN' in s.name and
                    '9any_inner' in s.name and '11deserialize9___Visitor' in s.name):
                results.append((o,s,path))
    result, = results
    return result


def imported(slot,kind,key):
    elf = ELFFile.load_from_path(str(own.TARGET))
    sec = elf.get_section_by_name('.rela.plt' if kind==7 else '.rela.dyn')
    item, = [r for r in sec.iter_relocations() if r['r_offset']==slot]
    check(item['r_info_type']==kind and not item['r_addend'] and
          elf.get_section_by_name('.dynsym').get_symbol(item['r_info_sym']).name==key,key)


def jumps(o,s):
    raw = data(o,s)
    linked = read(TABLE,len(raw))
    fields = refs(o,section(o,s))
    check(len(fields)==482 and raw==bytes(1928),'table extent')
    labels = {i.address-START for i in capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64).disasm(target,START)}
    offsets = []
    for j,(r,y) in enumerate(fields):
        at = 4*j
        base = max(b for b in BASES if b<=at)
        code = r['r_addend']-at+base
        actual = TABLE+base+int.from_bytes(linked[at:at+4],'little',signed=True)-START
        check(r['r_offset']==at and r['r_info_type']==2 and section(o,y).name=='.text.'+symbol and
              actual==code and code in labels,('jump',j))
        offsets.append(code)
    return dict(bases=BASES,offsets=offsets,linked_hex=linked.hex())


def datum(o,s,v):
    raw = data(o,s)
    buf = read(v,len(raw))
    if v==TABLE:
        return jumps(o,s)
    if im.within(v,'.rodata'):
        check(raw==buf and raw,hex(v))
        return dict(literal_hex=raw.hex())
    check(im.within(v,'.data.rel.ro'),hex(v))
    (r,y), = refs(o,section(o,s))
    index = r['r_offset']
    check(index in (0,24) and r['r_info_type']==1 and not r['r_addend'],hex(v))
    ptr = im.relative[v+index]
    out = dict(slot=hex(v+index),pointer=hex(ptr),source=raw.hex(),target=buf.hex())
    if index==24:
        check(raw==buf and ptr==0x5c4f180 and '8Expected3fmt' in y.name,'Expected')
        out['method'] = y.name
    elif v in (0x6497718,0x6497918):
        literal = data(o,y)
        check(raw==buf and read(ptr,len(literal))==literal and literal in
              (b'failed to fill whole buffer',b'struct Vault with 13 elements'),'context')
        out['literal'] = literal.decode()
    else:
        path = data(o,y)[:int.from_bytes(raw[8:16],'little')]
        linked = read(ptr,int.from_bytes(buf[8:16],'little'))
        check(len(raw)==24 and raw[16:]==buf[16:] and path.endswith(b'rmp-serde-1.3.0/src/decode.rs')
              and linked.endswith(b'rmp-serde/src/decode.rs'),'Location')
        out.update(line=int.from_bytes(raw[16:20],'little'),column=int.from_bytes(raw[20:],'little'),
                   target_path_sha256=sha(linked))
    return out


def arguments(body,rel):
    lengths = []
    for r in rel:
        if '14invalid_length' not in r['symbol']:
            continue
        i = r['offset']-1
        check(body[i]==232,'call')
        if body[i-2:i]==b'\x31\xf6':
            lengths.append(0)
        else:
            check(body[i-5]==190,hex(i))
            lengths.append(int.from_bytes(body[i-4:i],'little'))
    return sorted(lengths)


def run(folder):
    global symbol
    o,s,path = find(folder)
    symbol = s.name
    b,rel = extract(o,s)
    check(len(b)==len(target) and len(rel)==237,'extent')
    stats = compare(b,target,rel)
    check(stats['relocation_qualified'] and stats['non_relocation_bytes']==14782,stats)
    have = uw.Object(path.read_bytes()).frame(s['st_shndx'],0)
    check(not uw.differences(have,want) and have['sites']==want['sites'] and len(have['sites'])==47,'CFI')
    frame = {k:(v.hex() if isinstance(v,bytes) else v) for k,v in want.items()}
    bases,details,sites = {},{},{}
    seen = set()
    for j,(r,(_,y)) in enumerate(zip(rel,refs(o,section(o,s)),strict=True)):
        k,i,kind,add = r['symbol'],r['offset'],r['type'],r['addend']
        v = dest(target,START,i)-add-4
        check(kind in (2,4,9) and b[i:i+4]==bytes(4) and bases.setdefault(k,v)==v,k)
        check(add==-4 or (v==TABLE and add+4 in BASES),r)
        check(any(i<=n<i+4 for n in compare(b,target,rel[:j]+rel[j+1:])['non_relocation_difference_offsets']),i)
        sites.setdefault(hex(v),[]).append(i)
        if v in KEYS:
            check(KEYS[v] in k,k)
            seen.add(v)
        if hex(v) in details:
            continue
        if kind==9 and v==0x64df508:
            check(k=='memcpy',k)
            imported(v,6,k)
            d = dict(import_name=k)
        elif v==0x63f0a50:
            check(k=='_Unwind_Resume' and kind==4 and read(v,2)==b'\xff\x25' and
                  dest(read(v,6),v,2)==0x64ee178,k)
            imported(0x64ee178,7,k)
            d = dict(plt=k)
        elif kind in (9,4) or v in ends:
            fn = im.relative[v] if kind==9 else v
            check(fn in ends,hex(fn))
            d = dict(function=hex(fn),end=hex(ends[fn]))
        else:
            d = datum(o,y,v)
        details[hex(v)] = d
    check(seen==set(KEYS) and len(bases)==66 and len(details)==66,'bindings')
    check(sites['0x4add620']==[0xfcb,0x2e22] and sites['0x56568c0']==[0x1c65] and
          read(0x90e3e7,15)==b'lockup_duration' and sites['0x90e3e7']==[0x1c53,0x3118],'contract')
    check(arguments(target,rel)==arguments(b,rel)==list(range(9))+[10],'required fields')
    for i in [0,0x1c5f,0x39ff,len(b)-5]:
        bad = bytearray(target)
        bad[i] ^= 1
        check(compare(b,bad,rel)['non_relocation_difference_offsets']==[i],i)
    for i in (0xfcb,0x1c53,0x1c65,0x3a05):
        bad = bytearray(target)
        bad[i] ^= 1
        check(compare(b,bad,rel)['relocation_qualified'] and dest(bad,START,i)!=dest(target,START,i),i)
    return dict(start=START,end=END,symbol=symbol,source_hex=b.hex(),target_hex=target.hex(),
                source_body_sha256=sha(b),target_body_sha256=sha(target),source_offset=0,relocations=rel,
                destinations=details,sites=sites,unwind=frame,lengths=arguments(b,rel),**stats)


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA,'digest')
    ends = {r['start']:r['end'] for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    check(ends[START]==END,'FDE')
    target = read(START,END-START)
    want = uw.load_target().frame(START)
    first,second = [ROOT/(WORK/(run+'.path')).read_text().strip() for run in ('first','second')]
    r = run(first/'build/release/deps')
    check(r==run(second/'build/release/deps'),'repeat')
    obj,sym,_ = find(first/'default')
    b,rel = extract(obj,sym)
    check(len(b)==15700 and arguments(b,rel)==list(range(8))+[10] and
          not any('MissingFieldDeserializer' in x['symbol'] and '8Duration' in x['symbol'] for x in rel),'default')
    control = dict(symbol=sym.name,source_hex=b.hex(),lengths=arguments(b,rel),relocations=rel)
    print(own.SHA,hex(START),hex(END))
    print(r['bytes'],r['raw_equal_bytes'],r['equal_non_relocation_bytes'],Counter(x['type'] for x in r['relocations']))
    print('default',len(b),control['lengths'],'required',r['lengths'])
    print('symbols',len(r['sites']),'jumps',len(r['destinations'][hex(TABLE)]['offsets']),
          'LSDA bytes',len(want['lsda']),'sites',len(want['sites']))
    save('comparison.json',(json.dumps(dict(sha256=own.SHA,records=[r],control=control),indent=2, sort_keys=True)+'\n').encode())
    save('bodies.bin',bytes.fromhex(r['source_hex']))

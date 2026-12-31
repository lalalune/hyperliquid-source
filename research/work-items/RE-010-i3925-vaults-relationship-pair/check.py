"""RE-010 #3925. Joint VaultRelationship and Parent pretty JSON placement."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/RE-010-i3925-vaults-relationship-pair'
lib = runpy.run_path('research/work-items/RE-010-i3925-vaults-tracker-entry/check.py')
v, reg, extents, frame, relatives, location, link = (
    lib[k] for k in ('v','reg','extents','frame','relatives','location','link'))
# Outer and content hypotheses, Vault JSON, relationship RMP, pretty close brace.
CASES = [
    (0x28bb8a0,0x2868d80,0x28ba160,0x293f740,0x28a6760),
    (0x44a8150,0x444c4b0,0x44a6320,0x44f8060,0x4484470),
    (0x4d800c0,0x4d63610,0x4d7ea60,0x4e0cbf0,0x4d6e0f0),
]
TAGS = [b'normal',b'child',b'parent']


def objects(directory):
    funcs = {}
    for path in sorted((directory/'deps').glob('*.trading_state_encoders-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        tab = obj.get_section_by_name('.symtab')
        for sym in tab.iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or sym['st_size'] not in (1520,607,520,1431,142,106,307):
                continue
            sec = obj.get_section(sym['st_shndx'])
            assert sym['st_value']==0 and sym['st_size']==sec['sh_size']
            rela = obj.get_section_by_name('.rela'+sec.name)
            if not rela:
                continue
            assert rela['sh_info']==sym['st_shndx']
            slots = []
            for r in rela.iter_relocations():
                y = tab.get_symbol(r['r_info_sym'])
                name = y.name or obj.get_section(y['st_shndx']).name
                slots.append(dict(offset=r['r_offset'],kind=r['r_info_type'],width=4,
                                  addend=r['r_addend'],symbol=name,rodata_bytes=None))
            funcs[sym.name] = sec.data(),slots
    return funcs


def tag(blob,rel,a,index):
    row = v.va_bytes(blob,a,40)
    assert row==struct.pack('<5Q',0,17,0,len(TAGS[index]),index)
    assert v.va_bytes(blob,rel[a],17)==b'VaultRelationship'
    assert v.va_bytes(blob,rel[a+16],len(TAGS[index]))==TAGS[index]
    return dict(record=row.hex(),enum_va=rel[a],variant_va=rel[a+16],index=index)


def build(out):
    directory = out/'x86_64-unknown-linux-gnu/release'
    funcs = objects(directory)
    exe = (directory/'trading_state_encoders_bin').read_bytes()
    elf = ELFFile(io.BytesIO(exe))
    tab = elf.get_section_by_name('.symtab')
    fs,rel = extents(exe),relatives(elf)
    results,helpers = {},{}
    for n in (607,1520):
        name, = [s for s,(b,_) in funcs.items() if 'VaultRelationship' in s and len(b)==n]
        b,rs = funcs[name]
        assert len(rs)=={607:16,1520:36}[n]
        sym, = tab.get_symbol_by_name(name)
        a = sym['st_value']
        row = fs[a]
        assert sym['st_size']==n==row['end']-a and row['lsda'] is None
        raw = v.va_bytes(exe,a,n)
        assert v.bp.compare(b,raw,rs)['relocation_qualified']
        for r in rs:
            i,s = r['offset'],r['symbol']
            assert b[i:i+4]==bytes(4) and r['addend']==-4 and r['kind'] in (2,4,9)
            d = a+i+4+struct.unpack_from('<i',raw,i)[0]
            if r['kind']==4:
                assert b[i-1]==0xe8
                t, = tab.get_symbol_by_name(s)
                assert t['st_value']==d
                if t['st_size']==607:
                    assert s==results[607][0] and i==714
                else:
                    helpers[s] = funcs[s]
            if r['kind']!=2:
                continue
            if i in (113,344,578):
                index = {113:1,344:0,578:2}[i]
                r['tag'] = tag(exe,rel,d,index)['index']
            elif i in (461,584,597,1341,1497,1510):
                r['location'] = location(exe,rel,d)
            else:
                size = {87:14,454:40,106:4,337:4,571:4,629:4,770:1,1334:40}[i]
                r['rodata_bytes'] = v.va_bytes(exe,d,size).hex()
        results[n] = name,b,rs,frame(exe,row,'cie'),frame(exe,row,'fde')
    return v.sha(exe),results,helpers


def predict(data,fs,rel,case):
    outer,content,vault,rmp,end = case
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    witnesses = {}

    def size(a):
        return fs[a]['end']-a if a in fs else 0

    def edges(a,save=True):
        refs = []
        for i in md.disasm(v.va_bytes(data,a,size(a)),a):
            if 'rip' in i.op_str:
                refs.append((i.address,i.address+i.size+i.disp))
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                refs.append((i.address,i.operands[0].imm))
        if save:
            assert i.address+i.size==fs[a]['end']
            witnesses[a] = refs
        return [x for _,x in refs]

    assert size(vault)==976 and size(rmp)==798
    w = edges(vault)
    caller,key,address,string = w[21],w[5],w[9],w[1]
    field,k,call,syntax,panic,panicloc,panicgot,reserve = edges(caller)
    assert size(caller)==201 and call==outer and k==key and size(key)==520
    assert size(address)==260 and size(reserve)==142 and size(string)==322
    assert v.va_bytes(data,field,12)==b'relationship'
    assert (caller+90,outer) in witnesses[caller]
    r = edges(rmp)
    assert r[0]==field and r[6]==r[11]==r[16]
    tokens = {v.va_bytes(data,r[i],n):r[i] for i,n in ((6,4),(20,4),(24,14))}
    assert set(tokens)=={b'type',b'data',b'childAddresses'}
    tags = []
    for j,i in enumerate((13,8,18)):
        p, = [a-16 for a,d in rel.items() if d==r[i] and a-16 in rel and
              v.va_bytes(data,rel[a-16],17)==b'VaultRelationship']
        tags.append(dict(va=p,**tag(data,rel,p,j)))
    close = edges(end)
    newline,extend,memcpy,res,err = close[next(i for i,a in enumerate(close)
                                              if a<0x1000000 and v.va_bytes(data,a,1)==b'\n'):][:5]
    assert res==reserve and err==syntax and size(extend)==106
    add,addgot,sub,subgot = close[-4:]
    assert w[-2:]==[add,addgot]
    entries,collectors = [],[]
    for a,f in fs.items():
        if f['section']!='.text' or size(a) not in (322,1085):
            continue
        refs = edges(a,False)
        if size(a)==322 and refs[:1]==[key] and a!=string and refs[1:]==edges(string,False)[1:]:
            entries.append(a)
        if size(a)==1085 and address in refs and reserve in refs and memcpy in refs:
            collectors.append(a)
    entry, = entries
    assert len(collectors)==3
    for a in (entry,string,*collectors):
        edges(a)
    # Each symbol has a single binding across the two rebuilt functions.
    outer_refs = []
    for j in (1,0,2):
        outer_refs.extend([tokens[b'type'],tags[j]['va'],entry])
        if j!=2:
            outer_refs.append(memcpy)
    outer_refs += [tokens[b'data'],key,content,newline,extend,memcpy,reserve,syntax]+[reserve]*6
    tail = [panic,panicloc,panicgot]
    overflow = [add,addgot,sub,subgot]
    outer_refs += tail+[reserve]*4+overflow
    options = [[tokens[b'childAddresses'],key,c,memcpy,reserve,reserve]+tail+[reserve]*3+overflow
               for c in collectors]
    return dict(witnesses=witnesses,tags=tags,outer=outer_refs,content=options)


def bindings(data,rel,rs,dsts,known):
    result = dict(known)
    for r,d in zip(rs,dsts,strict=True):
        assert result.setdefault(r['symbol'],d)==d
        if 'location' in r:
            assert location(data,rel,d)==r['location']
        elif 'tag' in r:
            tag(data,rel,d,r['tag'])
        elif r['rodata_bytes']:
            lit = bytes.fromhex(r['rodata_bytes'])
            assert v.va_bytes(data,d,len(lit))==lit
        elif r['kind']==9:
            assert (d in rel)==(r['symbol']!='memcpy')
        else:
            assert r['kind']==4
    return result


def evaluate(data,fs,rel,a,result,choices,known):
    name,b,rs,cie,fde = result
    n = len(b)
    f = fs[a]
    assert f['end']==a+n and f['section']=='.text' and f['lsda'] is None
    t = v.va_bytes(data,a,n)
    trials = []
    for dsts in choices:
        bound = bindings(data,rel,rs,dsts,known)
        code = link(a,b,rs,bound)
        assert v.bp.compare(code,t,rs)['relocation_qualified']
        trials.append((code,dsts,bound))
    (code,dsts,bound), = [x for x in trials if x[0]==t]
    assert v.masked_hits(data,code,[])==[a]
    if n==1520:
        wrong = dict(bound)
        u,z = rs[1]['symbol'],rs[5]['symbol']
        wrong[u],wrong[z] = wrong[z],wrong[u]
        crossed = link(a,b,rs,wrong)
        assert crossed!=t and v.bp.compare(crossed,t,rs)['relocation_qualified']
    before,actual,lits,negative = v.check(data,a,b,rs)
    count = n-4*len(rs)
    assert negative==dict(bit_flip_sites=count,bit_flips_rejected=count,
                          reloc_shifts_rejected=len(rs),truncation_rejected=1)
    assert dsts==actual and lits=={607:2,1520:6}[n]
    assert not v.bp.compare(b,v.va_bytes(data,a+1,n),rs)['relocation_qualified']
    for r in rs:
        bad = bytearray(code)
        bad[r['offset']] ^= 1
        assert bad!=t
    assert frame(data,f,'cie')==cie
    moved = bytearray(fde)
    struct.pack_into('<Ii',moved,4,f['fde']+4-f['cie'],a-f['fde']-8)
    assert frame(data,f,'fde')==moved
    print(hex(a),n,before['raw_equal_bytes'],len(rs),'exact 1 of',len(choices),
          'cie/fde',len(cie),len(moved),v.sha(code))
    rec = dict(start=a,end=a+n,symbol=name,object_sha256=v.sha(b),slots=rs,destinations=dsts,
               placed_sha256=v.sha(code),trial_sha256=[v.sha(x[0]) for x in trials],
               target_frame=f,cie=cie.hex(),placed_fde=moved.hex(),before=before,controls=negative)
    return rec,code,bound


def replacement(existing,a,b,code,off):
    n = len(code)
    old, = [w for w in existing if w['target']=='node115' and w['start']<a+n and w['end']>a]
    if old.get('placement_evidence')==PACKET+'/records.json':
        old = old['prior_candidate']
    assert old['component']=='vaults' and old['relocations']
    assert old['start']==a and old['end']==a+n and old['target_body_sha256']==v.sha(code)
    s = old['source']
    assert s['body_sha256']==v.sha(b) and Path(s['path']).read_bytes()[s['offset']:s['offset']+n]==b
    src = dict(path=PACKET+'/placed.bin',encoding='binary',offset=off,length=n,body_sha256=v.sha(code))
    new = dict(old,source=src,prior_candidate=old,placement_evidence=PACKET+'/records.json',
               boundary_basis='Full .text FDE and Rust STT_FUNC, joint VaultRelationship and Parent placement, tag and CIE/FDE replay')
    del new['relocations']
    return new


def stable(doc):
    # Crate hashes vary by checkout. Retain symbol names and binding groups.
    import re
    doc = json.loads(doc)
    for region in doc['regions']:
        ids = {}
        for record in region['records']:
            for field in (record,*record['slots']):
                sym = field['symbol']
                field['symbol'] = [ids.setdefault(sym,len(ids)),
                                   re.sub(r'[a-f0-9]{16,32}|(?<=\.llvm\.)\d+', '<hash>', sym)]
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs',nargs=2,type=Path)
    ap.add_argument('--write',action='store_true')
    ap.add_argument('--register',action='store_true')
    args = ap.parse_args()
    assert args.dirs[0].resolve()!=args.dirs[1].resolve()
    checksum,results,helpers = build(args.dirs[0])
    assert (checksum,results,helpers)==build(args.dirs[1])
    data = v.load_target()
    fs = extents(data)
    print(v.TARGET_SHA256,'two Rust builds agree')
    rel = relatives(ELFFile(io.BytesIO(data)))
    text = v.TextView(data)
    base = data.index(text.blob)-text.va
    blind = bytearray(data)
    for j,n in enumerate((1520,607)):
        name,b,rs,_,_ = results[n]
        hits = v.masked_hits(data,b,rs)
        assert hits==[c[j] for c in CASES]
        print('object',n,v.sha(b),'masked hits',*[hex(x) for x in hits])
        for a in hits:
            blind[base+a:base+a+n] = bytes(n)
    for a,c,*_ in CASES:
        assert v.va_bytes(blind,a,1520)==bytes(1520) and v.va_bytes(blind,c,607)==bytes(607)
    elf = ELFFile(io.BytesIO(data))
    dyn = elf.get_section_by_name('.rela.dyn')
    names = elf.get_section(dyn['sh_link'])
    memcpy, = [a for a,k,_ in struct.iter_unpack('<QQq',dyn.data())
               if k & 0xffffffff==6 and names.get_symbol(k>>32).name=='memcpy']
    predictions = [predict(bytes(blind),fs,rel,case) for case in CASES]
    existing = reg.load()['windows']
    regions,windows,placed = [],[],b''
    for (a,c,*_),proof in zip(CASES,predictions,strict=True):
        assert proof['outer'][3]==memcpy
        known,records = {},[]
        for p,n,opts in ((a,1520,[proof['outer']]),(c,607,proof['content'])):
            rec,code,known = evaluate(data,fs,rel,p,results[n],opts,known)
            rec['offset'] = len(placed)
            records.append(rec)
            windows.append(replacement(existing,p,results[n][1],code,len(placed)))
            placed += code
        comparisons = []
        for s,(b,rs) in sorted(helpers.items(),key=lambda item:len(item[1][0])):
            dst = known[s]
            length = fs[dst]['end']-dst
            target = v.va_bytes(data,dst,length)
            result = v.bp.compare(b,target,rs) if len(b)==length else None
            if result:
                assert result['relocation_qualified']
            else:
                assert (len(b),length) in ((307,322),(1431,1085))
            comparisons.append(dict(start=dst,end=dst+length,source_size=len(b),object_sha256=v.sha(b),
                                    target_sha256=v.sha(target),fields=[r['offset'] for r in rs],comparison=result))
            print('direct',hex(dst),len(b),length,result['relocation_qualified'] if result else 'extent')
        regions.append(dict(prediction=proof,records=records,helpers=comparisons))
    print('rejected shifted starts, shifted masks, truncations, low-bit flips, swapped tags and six collector alternatives')
    print('total',sum(r['before']['raw_equal_bytes'] for x in regions for r in x['records']),len(placed))
    doc = dict(target_sha256=v.TARGET_SHA256,regions=regions)
    files = {'placed.bin':placed,'object.bin':results[1520][1]+results[607][1],
             'records.json':(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode()}
    for key,b in files.items():
        if args.write:
            (HERE/key).write_bytes(b)
        saved = (HERE/key).read_bytes()
        if key=='records.json':
            assert stable(saved)==stable(b)
        else:
            assert saved==b
    if args.register:
        reg.replace_windows(windows,evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files})


if __name__=='__main__':
    main()

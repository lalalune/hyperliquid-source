"""Compare fee model corrections across the tuple, result cleanup, and insertion."""
from pathlib import Path
import json
import sys
import subprocess
import re

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = ROOT/'research/work-items/RE-001-node115-l1-user-inserts'
sys.path.insert(0,str(PREVIOUS))
from users import (tr, own, q, stable, uw, sha, check, read, record, compare, extract,
                   helper, dest, refs, section, symbols, capstone, imported)
from visitors import formatter

A, P, T, D = 0x4ef16f0, 0x4b28ef0, 0x4aae500, 0x4856fc0
SEQ, COPIED = 0x4ee2880, 0x4ee2410
SLOTS = q.GOT | {0x64e63d8:('grow_one',0x43bd390),0x64e63e0:('reserve_rehash',0x3ed89a0),
                 0x64df4a0:('_rjem_sdallocx',0x635de30),0x64dfca8:('from_utf8',0x16815e0),0x64e43b8:('12FeeUserState',0x3405560)}
MD = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)


def save(name,buf):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(buf)
    check((HERE/name).read_bytes()==buf,name)
    print(name,sha(buf))


def find(folder):
    out = {}
    for path in sorted(folder.glob('seqmap_json_visitors-*.alt_state_decode-*.rcgu.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':
            continue
        o = tr.ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            n = s.name
            if not s['st_size'] or s['st_info']['type']!='STT_FUNC' or '12FeeUserState' not in n:
                continue
            if '11insert_full' in n:
                a = A
            elif '9any_inner' in n and '13ReadRefReader' in n and '12TupleVisitor' in n:
                a = T
            elif '6SeqMapppp' in n and '9any_inner' in n and '13ReadRefReader' in n:
                a = P
            elif '6SeqMapppp' in n and '9visit_seq' in n:
                a = COPIED if '6Copied' in n else SEQ
            else:
                continue
            check(a not in out,n)
            out[a] = o,s,path
    o,s,path = out[T]
    calls = [helper(o,y,defs) for r,y in refs(o,section(o,s)) if r['r_offset'] in (3254,3272,3290)]
    check(len(calls)==3 and len({z.name for _,z in calls})==1,'cleanup calls')
    u,z = calls[0]
    check('drop_in_place' in z.name and '6Result' in z.name and '12FeeUserState' in z.name,z.name)
    out[D] = u,z,Path(u.stream.name) if hasattr(u.stream,'name') else path
    return out


def jump(o,s,y,a,v):
    u,z = q.resolve(o,y,defs)
    size = len(q.data(u,z))
    check(size%4==0 and q.data(u,z)==bytes(size),size)
    reloc = refs(u,section(u,z))
    check(len(reloc)*4==size,size)
    boundaries = {pc for pc,_,_,_ in MD.disasm_lite(read(a,tr.ends[a]-a),a)}
    entries = []
    for i,(r,m) in enumerate(reloc):
        off = 4*i
        check(r['r_offset']==off and r['r_info_type']==2 and m['st_shndx']==s['st_shndx'],off)
        target = a+r["r_addend"]-off+(900 if a==T and off>=900 else 0)
        base = v+(900 if a==T and off>=900 else 0)
        actual = base+int.from_bytes(read(v+off,4),'little',signed=True)
        check(actual==target and actual in boundaries,(hex(a),off,hex(target),hex(actual)))
        entries.append(r['r_addend'])
    return dict(address=hex(v),raw=read(v,size).hex(),addends=entries)


def datum(o,y,v):
    u,z = q.resolve(o,y,defs)
    raw = q.data(u,z)
    (r,m), = refs(u,section(u,z))
    off = r['r_offset']
    linked = read(v,len(raw))
    check(raw[:8]==linked[:8] and raw[16:]==linked[16:] and r['r_info_type']==1 and not r['r_addend'],hex(v))
    ptr = tr.im.relative[v+off]
    if v==0x6498348:
        check(raw==linked and off==24 and ptr==0x5941c90 and 'Expected3fmt' in m.name,hex(ptr))
        return dict(raw=raw.hex(),method=formatter(*helper(u,m,defs),ptr,defs,'a tuple of size 2'))
    check(off==0 and len(raw)==24,hex(v))
    size = int.from_bytes(raw[8:16],'little')
    src,tgt = q.data(*q.resolve(u,m,defs))[:size],read(ptr,int.from_bytes(linked[8:16],'little'))
    check(src.split(b'/src/')[-1]==tgt.split(b'/src/')[-1],(src,tgt))
    return dict(raw=linked.hex(),pointer=hex(ptr),file=tgt.split(b'/src/')[-1].decode())


def body(a,entry):
    o,s,path = entry
    row = record(a,o,s)
    row['unwind'] = q.frame(path,s,a)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    details = {}
    for x,(_,y) in zip(row['relocations'],refs(o,section(o,s)),strict=True):
        i,k,n = x['offset'],x['type'],x['symbol']
        v = dest(t,a,i)
        check(x['addend']==(896 if a==T and i==206 else -4) and b[i:i+4]==bytes(4),i)
        if k==2 and a==A:
            d = q.location(o,y,v,defs,False)
            d.pop('source_sha256')
            d['source_line_column'] = d.pop('source')[32:]
        elif k==2 and (a==D or i in (140,206)):
            check(v==(0x89c5ac if i==206 else 0x89c228) or a==D,hex(v))
            d = jump(o,s,y,a,v) if i!=206 else dict(table=hex(v-900),offset=900)
        elif k==2:
            d = datum(o,y,v)
        elif k==9 and v==0x64df508:
            check(n=='memcpy',n)
            imported(v,6,n)
            d = dict(external=n)
        elif k==9:
            label,fn = SLOTS[v]
            check(tr.im.relative[v]==fn and label in n,n)
            d = dict(function=hex(fn),end=hex(tr.ends[fn]))
        elif k==4 and n=='_Unwind_Resume':
            check(v==0x63f0a50 and read(v,2)==b'\xff\x25' and dest(read(v,6),v,2)==0x64ee178,n)
            imported(0x64ee178,7,n)
            d = dict(plt=n)
        elif k==4 and a==A:
            u,z = helper(o,y,defs)
            check({0x4ef4560:'6digest',0x5963980:'try_reserve_exact',0x5963800:'13reserve_exact',
                   0x4e50ce0:'12FeeUserState'}[v] in n,n)
            d = record(v,u,z)
        elif k==4 and v==0x4b34790:
            u,z = helper(o,y,defs)
            code,rel = extract(u,z)
            check('12FeeUserState' in z.name and (len(code),tr.ends[v]-v)==(8980,8991),n)
            d = dict(status='extent mismatch',source_hex=code.hex(),target_hex=read(v,8991).hex(),fields=rel)
        else:
            check(k==4 and v in tr.ends and t[i-1] in (232,233),hex(v))
            d = dict(end=hex(tr.ends[v]))
        group = details.setdefault(hex(v),dict(binding=d,fields=[]))
        check(group['binding']==d,v)
        group['fields'].append(i)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,row['relocations'])['relocation_qualified'],i)
    for i in (0,len(b)//2,len(b)-1):
        if any(x['offset']<=i<x['offset']+4 for x in row['relocations']):
            continue
        bad = bytearray(t)
        bad[i] ^= 1
        check(compare(b,bad,row['relocations'])['non_relocation_difference_offsets']==[i],i)
    row['destinations'] = details
    return row


def names(doc):
    # Rust v0 encodes back-reference offsets after variable-width crate IDs.
    fields = []
    def collect(obj):
        if isinstance(obj,dict):
            if 'symbol' in obj and '_R' in obj['symbol']:
                fields.append(obj)
            for value in obj.values():
                collect(value)
        elif isinstance(obj,list):
            for value in obj:
                collect(value)
    collect(doc)
    labels = [re.sub(r'\.llvm\.[0-9]+$', '', r['symbol']) for r in fields]
    text = ''.join(n[n.index('_R'):]+'\n' for n in labels)
    result = subprocess.run(['c++filt','-s','rust','-i'],input=text,text=True,
                             capture_output=True,check=True)
    for field,label,demangled in zip(fields,labels,result.stdout.splitlines(),strict=True):
        field['symbol'] = label[:label.index('_R')]+demangled
    return stable(doc)


def run(folder):
    global defs
    defs = tr.find(folder)[2]
    f = find(folder)
    rows = [body(a,f[a]) for a in (A,T,D)]
    check(rows[1]['destinations'][hex(D)]['fields']==[3254,3272,3290],'drop targets')
    check(rows[2]['destinations']['0x48756d0']['fields']==[46] and
          rows[2]['destinations']['0x48722a0']['fields']==[37],'cleanup tails')
    o,s,p = f[P]
    parent = record(P,o,s)
    parent['unwind'] = q.frame(p,s,P)
    paths = {}
    for v in (SEQ,COPIED):
        u,z,_ = f[v]
        x, = [x for x in parent['relocations'] if x['symbol'].removeprefix('.text.')==z.name]
        check(dest(bytes.fromhex(parent['target_hex']),P,x['offset'])==v,hex(v))
        b,r = extract(u,z)
        t = read(v,tr.ends[v]-v)
        calls = {int(op,16):pc for pc,n,m,op in MD.disasm_lite(t,v) if m=='call' and op.startswith('0x')}
        check(len(b)!=len(t) and calls[0x4efeeb0]<calls[A],hex(v))
        fields = {}
        for a in ((T,A) if v==SEQ else (A,)):
            y, = [x for x in r if x['symbol'].removeprefix('.text.')==f[a][1].name]
            check(b[y['offset']-1]==232,hex(a))
            fields[hex(a)] = dict(call=hex(calls[a]),field=y['offset'])
        if v==SEQ:
            check(calls[T]<calls[A] and fields[hex(T)]['field']<fields[hex(A)]['field'],'tuple order')
        paths[hex(v)] = dict(fields=fields,from_field=x['offset'],source_hex=b.hex(),target_hex=t.hex(),relocations=r)
    return names(dict(records=rows,paths=paths,parent=parent,sha256=own.SHA))


def date_reader(folder):
    global defs
    defs = tr.find(folder)[2]
    o,s,_ = find(folder)[T]
    anchor = record(T,o,s)
    (x,y), = [(x,y) for x,y in refs(o,section(o,s)) if x['r_offset']==1194]
    a = 0x4b34790
    check(dest(bytes.fromhex(anchor['target_hex']),T,1194)==a,'tuple calls state')
    u,z = helper(o,y,defs)
    check('12FeeUserState' in z.name and '9any_inner' in z.name,z.name)
    row = record(a,u,z)
    # The tuple and nested reader can end up in different CGUs.
    path, = [p for p in folder.glob('seqmap_json_visitors-*.rcgu.o')
             if p.read_bytes()[:4]==b'\x7fELF' and any(sym.name==z.name and sym['st_size']
             for sym in symbols(tr.ELFFile.load_from_path(str(p))).iter_symbols())]
    row['unwind'] = q.frame(path,z,a)
    b,t = bytes.fromhex(row['source_hex']),bytes.fromhex(row['target_hex'])
    tables = [0,900,972,1872,2052,2124,2304,2484]
    starts = {pc for pc,_,_,_ in MD.disasm_lite(t,a)}
    calls,bindings,bases = {},{},set()
    for f,(_,y) in zip(row['relocations'],refs(u,section(u,z)),strict=True):
        i,k,n = f['offset'],f['type'],f['symbol']
        v = dest(t,a,i)
        check(b[i:i+4]==bytes(4),i)
        bad = bytearray(t)
        bad[i] ^= 1
        check(dest(bad,a,i)!=v and compare(b,bad,row['relocations'])['relocation_qualified'],i)
        calls[str(i)] = hex(v)
        if k==2 and v-0x8c3f20 in tables:
            offset = v-0x8c3f20
            check(f['addend']==offset-4,'table offset')
            bases.add(offset)
            if offset:
                continue
            g,j = q.resolve(u,y,defs)
            group = refs(g,section(g,j))
            check(q.data(g,j)==bytes(4*len(group)),'empty dispatch')
            addends = []
            for idx,(r,m) in enumerate(group):
                off = idx*4
                base = max(b for b in tables if b<=off)
                check(r['r_offset']==off and r['r_info_type']==2 and m['st_shndx']==z['st_shndx'],off)
                target = a+r['r_addend']-(off-base)
                actual = v+base+int.from_bytes(read(v+off,4),'little',signed=True)
                check(actual==target and actual in starts,(off,hex(target),hex(actual)))
                addends.append(r['r_addend'])
            bindings[hex(v)] = dict(raw=read(v,len(group)*4).hex(),addends=addends,bases=tables)
            continue
        check(f['addend']==-4,i)
        if v==0x459fd0:
            check(i==4827 and k==2 and q.data(*q.resolve(u,y,defs))==read(v,4)==b'Date','Date')
            bindings[hex(v)] = 'Date'
        elif v==0x47b2390:
            check(i==4832 and k==4 and '4Date' in n,n)
            bindings[hex(v)] = record(v,*helper(u,y,defs))
        elif v in (0x4a06570,0x47e4d60):
            g,j = helper(u,y,defs)
            code,rel = extract(g,j)
            target = read(v,tr.ends[v]-v)
            check((len(code),len(target))=={0x4a06570:(7223,7199),0x47e4d60:(1847,1872)}[v],hex(v))
            bindings[hex(v)] = dict(source_hex=code.hex(),target_hex=target.hex(),relocations=rel)
        elif k==2 and v in (0x6497718,0x649a3a8,0x649a3c0,0x649a3d8,0x649a3f0):
            bindings[hex(v)] = datum(u,y,v)
        elif k==4:
            check(v in tr.ends or v==0x63f0a50,hex(v))
        elif k==9 and v in tr.im.relative:
            bindings[hex(v)] = dict(pointer=hex(tr.im.relative[v]))
    check(set(tables)==bases and all(hex(v) in bindings for v in
          (0x459fd0,0x47b2390,0x4a06570,0x47e4d60)),'reader references')
    for off in (0,4824,4831):
        bad = bytearray(t)
        bad[off] ^= 1
        check(compare(b,bad,row['relocations'])['non_relocation_difference_offsets']==[off],off)
    row.update(bindings=bindings,targets=calls)
    return names(row)


def main():
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    q.frames = uw.load_target()
    date = ROOT/'work/l1-fee-date'
    dirs = [ROOT/(date/(key+'.path')).read_text().strip()/'release/deps' for key in ('first','second')]
    reader = date_reader(dirs[0])
    check(dirs[0]!=dirs[1] and reader==date_reader(dirs[1]),'date rebuild')
    print('date dispatch',len(reader['bindings']['0x8c3f20']['addends']))
    work = ROOT/'work/l1-fee-insert'
    dirs = [ROOT/(work/(key+'.path')).read_text().strip()/'release/deps' for key in ('first','second')]
    check(dirs[0]!=dirs[1],'rebuild')
    doc = run(dirs[0])
    check(doc==run(dirs[1]),'second build')
    doc['records'].append(reader)
    control = json.loads((PREVIOUS/'census.json').read_bytes())['fee']
    t = bytes.fromhex(doc['records'][0]['target_hex'])
    b = bytes.fromhex(control['source_hex'])
    check(control['target_hex']==t.hex() and len(b)==len(t) and len(control['differences'])==52 and
          compare(b,t,control['fields'])['non_relocation_difference_offsets']==control['differences'],'control')
    print(own.SHA)
    bodies = bytearray()
    for r in doc['records']:
        r['source_offset'] = len(bodies)
        bodies.extend(bytes.fromhex(r['source_hex']))
        print(hex(r['start']),hex(r['end']),r['end']-r['start'],r['raw_equal_bytes'],r['non_relocation_bytes'],
              len(r['relocations']),len(r['unwind']['sites'] or []))
    print('control',len(control['differences']))
    for v,row in doc['paths'].items():
        print(v,row['fields'],len(row['source_hex'])//2,len(row['target_hex'])//2)
    save('bodies.bin',bodies)
    save('census.json',(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode())


if __name__=='__main__':
    main()

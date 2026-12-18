"""Trace both NodeIp paths beyond the first registered set reader."""
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS / 'RE-001-node115-staking-json-peer-sets'))
from compare import base, frame, frames, referent, resolve, select, sha
import closure

PAIRS = [('low70',0x1e34300,0x26fd470,589),('high70',0x3fc25f0,0x4230060,611)]
SYMBOL = '<alt_state_decode::NodeIp as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>'


def decoder(label, symbol=SYMBOL):
    folder = Path('work/json5')/label/'x86_64-unknown-linux-gnu/release/deps'
    pairs = []
    for path in base.objects(folder,'alt_state_decode'):
        if b'NodeIp' not in path.read_bytes():
            continue
        obj = base.Obj(path)
        pairs.extend((obj,f) for f in obj.funcs if 'NodeIp' in f[0] and base.demangle([f[0]])[0]==symbol)
    (pair,) = pairs
    return pair


def callers(t,g,a):
    out = []
    for f in sorted(g.referrers(a)):
        sites = []
        for b,k,pc in g.sites[f]:
            if b != a:
                continue
            assert k=='call' and f<=pc<=g.end[f]-5 and t.read(pc,1)==b'\xe8'
            assert resolve(t,pc+1)==a!=resolve(t,pc+2)
            sites.append([hex(pc),t.read(pc,5).hex()])
        assert sites
        out.append(dict(start=hex(f),end=hex(g.end[f]),sites=sites))
    return out


def data_refs(t,g,a):
    rows = []
    for b,k,pc in sorted(g.sites[a],key=lambda r:r[2]):
        if k!='ref':
            continue
        assert t.read(pc,2)==b'\x48\x8d' and resolve(t,pc+3)==b
        row = dict(site=hex(pc),target=hex(b),instruction=t.read(pc,7).hex())
        if b in t.rel:
            n,line,column = struct.unpack('<QII',t.read(b+8,16))
            value = t.read(t.rel[b],n)
            if value==b'newtype variant':
                row['value'] = value.decode()
            else:
                assert value.split(b'/')[-3:-1]==[b'serde_json',b'src']
                row['location'] = [value.split(b'/')[-1].decode(),line,column]
        elif b+24 in t.rel:
            assert t.read(b,24)==struct.pack('<QQQ',0,16,8)
            method = t.rel[b+24]
            assert method==0x5c4f180 and method in g.end
            row['method'] = [hex(method),hex(g.end[method])]
        else:
            assert t.read(b,12)==b'IPv4 address'!=t.read(b+1,12)
            row['value'] = t.read(b,12).decode()
        rows.append(row)
    assert sorted(r['value'] for r in rows if 'value' in r)==['IPv4 address','newtype variant']
    assert [r['location'] for r in rows if 'location' in r]==[['read.rs',570,9],['de.rs',1882,17],['de.rs',1882,17]]
    assert len(rows)==6 and sum('method' in r for r in rows)==1
    return rows


ENUM = ('<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as '
        'serde_core::de::Deserializer>::deserialize_enum::<<alt_state_decode::NodeIp as '
        'serde_core::de::Deserialize>::deserialize::__Visitor>')


def inspect_pair(t,g,label,parent,a,size,suffix):
    assert g.end[a]==t.fde[a]==a+size and a+1 not in g.end
    dst = t.read(a,size)
    obj,f = select(label+suffix)['NodeIp']
    (site,) = [(off,k,d) for off,k,s,d in f[2] if referent(obj,s)==SYMBOL]
    assert site==(282,4,-4) and resolve(t,parent+282)==a
    assert base.byte_progress.compare(f[1],t.read(parent,len(f[1])),base.rows_for(f))['relocation_qualified']
    unit,method = decoder(label+suffix)
    assert len(method[1])==592!=size
    refs = callers(t,g,a)
    assert len(refs)==(6 if size==589 else 4)
    assert sum(len(r['sites']) for r in refs)==len(refs)+1
    assert any(r['start']==hex(parent) and r['sites'][0][0]==hex(parent+281) for r in refs)
    return dict(start=hex(a),end=hex(g.end[a]),target_sha256=sha(dst),referrers=refs,
                data=data_refs(t,g,a),parent=hex(parent),parent_site=hex(parent+281),
                parent_symbol=base.demangle([f[0]])[0],parent_body=sha(f[1]),
                callee=SYMBOL,extent_miss=dict(length=len(method[1]),sha256=sha(method[1])),
                transfers=[[hex(pc),hex(b),hex(t.rel[b]) if b in t.rel else None]
                           for b,k,pc in sorted(g.sites[a],key=lambda r:r[2]) if k=='call'])


def helper(t,folder,obj,s,b):
    if isinstance(s['st_shndx'],int):
        pairs = [(obj,h) for h in obj.funcs if h[3]==s['st_shndx'] and h[4]==s['st_value']]
    else:
        pairs = []
        for path in sorted(folder.glob('alt_state_decode_bin-*.rcgu.o.rcgu.o')):
            if s.name.encode() in path.read_bytes():
                unit = base.Obj(path)
                pairs.extend((unit,h) for h in unit.funcs if h[0]==s.name)
    size = t.fde[b]-b
    row = dict(length=size,target_sha256=sha(t.read(b,size)))
    if not pairs:
        return dict(row,status='external')
    ((unit,h),) = pairs
    row.update(source_sha256=sha(h[1]),source_length=len(h[1]))
    if len(h[1])!=size:
        return dict(row,status='extent')
    masks = base.rows_for(h)
    cmp = base.byte_progress.compare(h[1],t.read(b,size),masks)
    counts,bad,_ = base.operand_check(t,unit,h,b)
    status = 'qualified' if cmp['relocation_qualified'] and not bad else 'different'
    return dict(row,status=status,comparison=cmp,relocations=masks,counts=dict(counts),bad=bad)


def constant(t,folder,s,off,b):
    # These three constants live in other compilation units.
    matches = []
    for path in sorted(folder.glob('alt_state_decode_bin-*.rcgu.o.rcgu.o')):
        if s.name.encode() not in path.read_bytes():
            continue
        obj = base.Obj(path)
        for sym in obj.st.get_symbol_by_name(s.name) or []:
            ref = obj.referent(sym,0)
            if ref:
                matches.append((obj,ref))
    ((obj,(sec,start,n)),) = matches
    data = obj.bytes(sec)[start:start+n]
    assert n=={244:12,445:16,452:32}[off] and data==t.read(b,n)
    result = dict(length=n,raw=data.hex())
    relocs = [(x-start,k,q,d) for x,(k,q,d) in obj.relocs[sec].items() if start<=x<start+n]
    if off==244:
        assert not relocs and data==b'IPv4 address'
        return result
    ((x,k,q,d),) = relocs
    assert k==1 and x==(0 if off==445 else 24)
    dest = t.rel[b+x]
    result.update(offset=x,points_to=hex(dest))
    if off==445:
        i,j,size = obj.referent(q,d)
        assert obj.bytes(i)[j:j+size]==b'newtype variant'==t.read(dest,size)
    else:
        assert referent(obj,q)=='<&str as serde_core::de::Expected>::fmt'
        result['method'] = helper(t,folder,obj,q,dest)
        result['method']['symbol'] = referent(obj,q)
    return result


def unwind(t,obj,f,a):
    """Resolve the object FDE's two relocations and target PC-relative fields."""
    h,_,n,_ = t.sec['.eh_frame_hdr']
    hdr = t.read(h,n)
    assert hdr[:4].hex()=='011b033b'
    (va,) = [h+y for x,y in struct.iter_unpack('<ii',hdr[12:]) if h+x==a]
    size,back,pc,length,aug,rel = struct.unpack('<IIiIBi',t.read(va,21))
    assert va+8+pc==a and length==len(f[1]) and aug==4
    cie = va+4-back
    assert t.read(cie+9,5)==b'zPLR\0' and t.read(cie+18,1)==b'\x9b'
    slot = resolve(t,cie+19)-4
    assert slot==0x64efa28
    native = t.read(va,4+size)
    (eh,) = [i for i,s in enumerate(obj.sections) if s.name=='.eh_frame']
    (off,) = [x for x,(k,q,d) in obj.relocs[eh].items()
              if k==2 and q['st_shndx']==f[3] and d==f[4]]
    k,q,d = obj.relocs[eh][off+9]
    sec = q['st_shndx']
    assert k==2 and d==0 and obj.sections[sec].name=='.gcc_except_table.'+f[0]
    assert not obj.relocs[sec]
    raw = obj.bytes(eh)
    start = off-8
    code = raw[start:start+4+struct.unpack_from('<I',raw,start)[0]]
    assert code[12:17]==native[12:17]
    assert code[:4]==native[:4] and code[21:]==native[21:]
    lsda = obj.bytes(sec)
    addr = va+17+rel
    begin,_,n,_ = t.sec['.gcc_except_table']
    assert begin<=addr<=begin+n-len(lsda)
    assert lsda and t.read(addr,len(lsda))==lsda!=t.read(addr+1,len(lsda))
    return dict(fde=hex(va),target=native.hex(),source=code.hex(),
                personality_slot=hex(slot),lsda=hex(addr),exception_data=lsda.hex())


def build(t,label,program,band):
    a,n = PAIRS[band][2:]
    symbol = (ENUM, SYMBOL)[band]
    constants = ({244:0x5f1377,445:0x6422a70,452:0x6420058},
                 {275:0x7d9d82,141:0x647dd78,148:0x647b348})[band]
    positions = ((521,534,547),(541,554,567))[band]
    folder = Path('work/json5')/label/'x86_64-unknown-linux-gnu/release/deps'
    obj,f = decoder(label,symbol)
    src = f[1]
    dst = t.read(a,n)
    assert len(src)==n and frame((obj,f))==program
    masks = base.rows_for(f)
    result = base.byte_progress.compare(src,dst,masks)
    assert result['relocation_qualified'] and result['non_relocation_bytes']==n-72
    assert len(masks)==18 and not base.operand_check(t,obj,f,a)[1]
    # The final byte belongs to the GOT displacement. Keep that blind spot explicit.
    changed = dst[:-1]+bytes([dst[-1]^1])
    assert base.byte_progress.compare(src,changed,masks)['relocation_qualified']
    slot = a+n+int.from_bytes(changed[-4:],'little',signed=True)
    assert slot!=resolve(t,a+n-4) and slot not in t.rel
    for i in (0,300,n-5):
        bad = dst[:i]+bytes([dst[i]^1])+dst[i+1:]
        assert not base.byte_progress.compare(src,bad,masks)['relocation_qualified']
    fields,children = [],{}
    for off,k,s,d in f[2]:
        assert d==-4 and src[off:off+4]==bytes(4)
        b = resolve(t,a+off)
        row = dict(offset=off,target=hex(b),encoded=dst[off:off+4].hex())
        if k==2:
            if off in positions:
                sec,idx,_ = obj.referent(s,d+4)
                line,col = struct.unpack_from('<II',obj.bytes(sec),idx+16)
                row['source_position'] = [line,col]
                assert [line,col]==([597,9] if off==positions[0] else [1882,17])
            else:
                assert b==constants[off]
                row["constant"]=constant(t,folder,s,{275:244,141:445,148:452}.get(off,off),b)
        else:
            row['symbol'] = referent(obj,s)
            assert k in (4,9)
            if k==9:
                b=t.rel[b]
                row['resolved']=hex(b)
            if b in t.fde:
                if hex(b) not in children:
                    children[hex(b)] = helper(t,folder,obj,s,b)
                    children[hex(b)]['symbol'] = row['symbol']
                assert children[hex(b)]['symbol']==row['symbol']
            else:
                assert b==0x63f0a50 and row['symbol']=='_Unwind_Resume'
                assert t.read(b,2)==b'\xff\x25' and resolve(t,b+2)==0x64ee178
        fields.append(row)
    assert len(children)==10
    misses = ({'0x1d75420','0x1d77b20','0x26ae8e0'},{'0x3ef1a90','0x3ef3450','0x42327b0'})
    assert {b for b,r in children.items() if r['status']!='qualified'}==misses[band]
    window = dict(component='staking',dependency='vendored-crates',start=a,end=a+n,
                  symbol=('serde_json StrRead deserialize_enum NodeIp','NodeIp derived Deserialize via serde_json StrRead')[band],
                  raw_equal_bytes=result['raw_equal_bytes'],target_body_sha256=sha(dst),
                  body_sha256=sha(src),offset=0,relocations=masks)
    print(label,n,result['raw_equal_bytes'],[(b,r['status']) for b,r in children.items()],flush=True)
    return window,src,dict(comparison=result,fields=fields,symbol=symbol,
                           children=children,unwind=unwind(t,obj,f,a))


PAIR = 0x1de5140
ROWS = 0x27ce8d0
INDEX = 0x1d77620


def table(t,folder,obj,s,b,method,text):
    sec,pos,_ = obj.referent(s,0)
    assert obj.bytes(sec)[pos:pos+32]==t.read(b,32)==struct.pack('<QQQQ',0,0,1,0)
    k,q,d = obj.relocs[sec][pos+24]
    assert (k,d)==(1,0) and t.rel[b+24]==method and t.fde[method]==method+25
    assert t.read(method+18,7)==b'\xba'+struct.pack('<I',len(text))+b'\xff\xe0'
    ptr = resolve(t,method+14)
    assert t.read(ptr,len(text))==text!=t.read(ptr+1,len(text))
    return dict(table=hex(b),method=hex(method),literal=hex(ptr),text=text.decode(),
                symbol=referent(obj,q),body=helper(t,folder,obj,q,method))


def row_build(t,label,ty,programs):
    folder = Path('work/json5')/label/'x86_64-unknown-linux-gnu/release/deps'
    found = {}
    for path in base.objects(folder,'alt_state_decode'):
        obj = base.Obj(path)
        for f in obj.funcs:
            if len(f[1]) not in (376,777,389):
                continue
            name = base.demangle([f[0]])[0]
            if 'StrRead' not in name:
                continue
            if 'deserialize_number::<<'+ty+' as ' in name:
                key = INDEX
            elif 'NodeIp, '+ty in name and 'Rows<' in name and 'visit_seq::' in name:
                key = ROWS
            elif 'next_element_seed::' in name and 'PhantomData<(alt_state_decode::NodeIp, ' in name:
                if 'NodeIp, i64)' in name:
                    key = 'signed'
                elif 'NodeIp, '+ty+')' in name:
                    key = PAIR
                else:
                    continue
            else:
                continue
            assert key not in found
            found[key] = obj,f,name
    assert set(found)=={ROWS,PAIR,INDEX,'signed'}
    out = {}
    for key,(obj,f,name) in found.items():
        a = PAIR if key=='signed' else key
        src = f[1]
        assert t.fde[a]==a+len(src) and a+1 not in t.fde
        dst = t.read(a,len(src))
        masks = base.rows_for(f)
        r = base.byte_progress.compare(src,dst,masks)
        assert r['relocation_qualified'] and not base.operand_check(t,obj,f,a)[1]
        assert frame((obj,f))==programs[a]
        record = dict(symbol=name,start=hex(a),end=hex(t.fde[a]),source_sha256=sha(src),
                      target_sha256=sha(dst),comparison=r,fields=[],relocations=masks)
        out[str(key) if key=='signed' else hex(a)] = record
        for off,k,s,d in f[2]:
            assert d==-4 and k in (2,4,9) and src[off:off+4]==bytes(4)
            b = resolve(t,a+off)
            field = dict(offset=off,destination=hex(b),encoded=dst[off:off+4].hex())
            record['fields'].append(field)
            if k==2:
                if a==PAIR and off in (506,550,597):
                    assert b==0x64205b8
                    value = table(t,folder,obj,s,b,0x26a13d0,b'a tuple of size 2')
                    assert value['body']['status']=='qualified'
                    field['expected'] = value
                elif a==INDEX and off in (268,305,354):
                    assert b==(0x6435570 if off==268 else 0x6420000)
                    if off==268:
                        assert t.rel[b+24]==0x26a1c00
                    else:
                        value = table(t,folder,obj,s,b,0x26a1c00,b'usize')
                        assert value['body']['status']==('qualified' if ty=='usize' else 'different')
                        field['expected'] = value
                elif a==ROWS:
                    assert off==311 and t.read(b,13)==b'duplicate key'
                else:
                    n,line,col = struct.unpack('<QII',t.read(b+8,16))
                    path = t.read(t.rel[b],n).split(b'/')[-1].decode()
                    sec,pos,_ = obj.referent(s,0)
                    source = struct.unpack_from('<II',obj.bytes(sec),pos+16)
                    assert (path,line,col,source) in [
                        ('read.rs',570,9,(597,9)),('de.rs',1750,17,(1750,17))]
                    field.update(location=[path,line,col],source_position=list(source))
                continue
            if k==9:
                b = t.rel[b]
                field['resolved'] = hex(b)
            field['symbol'] = referent(obj,s)
            if b not in t.fde:
                assert b==0x63f0a50 and field['symbol']=='_Unwind_Resume'
                continue
            if key==PAIR or (key==ROWS and off in (116,255)) or (key=='signed' and off==424):
                child = helper(t,folder,obj,s,b)
                field['helper'] = child
                if a==ROWS:
                    if off==116:
                        assert b==PAIR and child['source_sha256']==sha(found[PAIR][1][1])
                    else:
                        assert b==0x2daa4d0 and child['length']==408 and child['source_length']==405
                if a==PAIR and off==424:
                    assert b==INDEX
                    if key=='signed':
                        assert child['status']=='extent' and child['source_length']==385
                    else:
                        assert child['source_sha256']==sha(found[INDEX][1][1])
                if a==PAIR and off==282:
                    assert b==0x26fd470 and field['symbol']==ENUM and child['status']=='qualified'
    obj,f,name = found[PAIR]
    src = f[1]
    assert src==found['signed'][1][1]
    record = out[hex(PAIR)]
    record['unwind'] = unwind(t,obj,f,PAIR)
    masks = record['relocations']
    dst = t.read(PAIR,777)
    assert len(masks)==28 and record['comparison']['non_relocation_bytes']==665
    for i in (0,280,772):
        bad = dst[:i]+bytes([dst[i]^1])+dst[i+1:]
        assert not base.byte_progress.compare(src,bad,masks)['relocation_qualified']
    bad = bytearray(dst)
    bad[424] ^= 1
    assert base.byte_progress.compare(src,bytes(bad),masks)['relocation_qualified']
    assert PAIR+428+struct.unpack_from('<i',bad,424)[0]!=INDEX
    window = dict(component='staking',dependency='vendored-crates',start=PAIR,end=PAIR+777,
                  symbol='serde_json StrRead SeqAccess next_element_seed (NodeIp, usize)',
                  raw_equal_bytes=record['comparison']['raw_equal_bytes'],target_body_sha256=sha(dst),
                  body_sha256=sha(src),offset=0,relocations=masks)
    print(label,ty,window['raw_equal_bytes'],flush=True)
    return window,src,out


def ownership(t,g):
    """The same key reader serves a staking set and the gossip priority map."""
    root = 0x1f20570
    packet = ITEMS/'RE-012-node115-priority-json-5260b00'
    evidence = json.loads((packet/'census.json').read_text())
    assert evidence['target_sha256']==base.SHA
    r = evidence['records'][0]
    length = 2749
    assert g.end[root]==t.fde[root]==root+length
    source = (packet/'bodies.bin').read_bytes()[:length]
    assert sha(source)==r['source_sha256']
    masks = r['source']['relocations']
    target = t.read(root,length)
    result = base.byte_progress.compare(source,target,masks)
    assert result['relocation_qualified'] and result['non_relocation_bytes']==2505
    assert {840,1337}<={x['offset'] for x in masks}
    edges = []
    for a,pc,b in [
        (root,0x1f208b7,0x2d94c50),(root,0x1f20aa8,0x2d94c50),
        (0x2d94c50,0x2d94d41,ROWS),(0x2d94c50,0x2d94e99,0x27bc430),
        (0x27bc430,0x27bc4c9,0x26fd470),(0x27bc430,0x27bc566,INDEX),
        (0x27bc430,0x27bc605,0x2daa4d0),(ROWS,0x27ce9ce,0x2daa4d0)]:
        assert (b,'call',pc) in map(tuple,g.sites[a])
        assert a<=pc<=t.fde[a]-5 and t.read(pc,1)==b'\xe8'
        assert resolve(t,pc+1)==b!=resolve(t,pc+2)
        edges.append([hex(a),hex(t.fde[a]),hex(pc),t.read(pc,5).hex(),hex(b)])
    refs = []
    for pc,value in [(0x1f20e52,b'ip_to_override_index'),(0x1f20ebd,b'enabled')]:
        b = resolve(t,pc+3)
        assert t.read(b,len(value))==value!=t.read(b+1,len(value))
        refs.append([hex(pc),hex(b),value.decode()])
    slot = resolve(t,0x1f20e1d+3)
    method = t.rel[slot+24]
    assert slot==0x6425f70 and method==0x2a8e070 and t.fde[method]==method+25
    assert t.read(method+18,7).hex()=='ba1f000000ffe0'
    ptr = resolve(t,method+14)
    assert t.read(ptr,31)==b'struct NodeGossipPriorityConfig'
    return dict(root=hex(root),end=hex(t.fde[root]),edges=edges,fields=refs,
                expected=[hex(slot),hex(method),hex(ptr),t.read(ptr,31).decode()],
                comparison=result,target_sha256=sha(target),source_sha256=sha(source),
                source_packet=packet.name,relocations=['records',0,'source','relocations'])


def main():
    t=base.Target()
    programs=frames.read('artifacts/node/115/hl-node',
                         {0x26fd470:589,0x4230060:611,ROWS:376,PAIR:777,INDEX:389})
    closure.WORK.mkdir(parents=True,exist_ok=True)
    g=closure.Graph(t.raw,'--cache' in sys.argv)
    def trace(suffix):
        return [inspect_pair(t,g,*pair,suffix) for pair in PAIRS]
    paths=trace('')
    assert paths==trace('b')
    doc=dict(target_sha256=base.SHA,windows=[],paths=paths,builds={},
             frames={hex(k):v for k,v in programs.items()})
    doc['gossip_context']=ownership(t,g)
    refs=callers(t,g,PAIR)
    assert len(refs)==1 and refs[0]['start']==hex(ROWS) and refs[0]['sites'][0][0]=='0x27ce943'
    doc['pair_callers']=refs
    w,src,rows=row_build(t,'usize11a','usize',programs)
    assert (w,src,rows)==row_build(t,'usize11b','usize',programs)
    alt,other,control=row_build(t,'row11a','u64',programs)
    assert (alt,other,control)==row_build(t,'row11b','u64',programs)
    assert other==src
    if '--third' in sys.argv:
        assert (w,src,rows)==row_build(t,'usize11c','usize',programs)
        assert (alt,other,control)==row_build(t,'row11c','u64',programs)
    doc['builds'][hex(PAIR)]=rows
    doc['u64_control']=control[hex(INDEX)]
    doc['windows'].append(w)
    # The other pair has its own caller and key reader. Do not reuse this source as credit.
    twin=0x525cf50
    assert t.fde[twin]==twin+777 and resolve(t,0x599d8ed+1)==twin
    assert resolve(t,twin+282)==0x5ab1510 and resolve(t,twin+424)==0x525a510
    doc['twin_control']=base.byte_progress.compare(src,t.read(twin,777),w['relocations'])
    assert doc['twin_control']['relocation_qualified']
    for band,label in enumerate(('direct10','enum11')):
        a=PAIRS[band][2]
        window,body,details=build(t,label+'a',programs[a],band)
        assert (window,body,details)==build(t,label+'b',programs[a],band)
        if band and '--third' in sys.argv:
            assert (window,body,details)==build(t,label+'c',programs[a],band)
        seed=(0x1ded430,0x3f803f0)[band]
        assert details['children'][hex(seed)]['status']=='qualified'
        table_va=resolve(t,seed+0x18a)
        ptr=t.rel[table_va]
        assert t.read(table_va+8,8)==struct.pack('<Q',2) and t.read(ptr,2)==b'Ip'!=t.read(ptr+1,2)
        details['variant']=[hex(seed),hex(table_va),hex(ptr),'Ip']
        window['offset']=len(src)
        src+=body
        doc['windows'].append(window)
        doc['builds'][hex(a)]=details
    doc.update(windows_total=len(doc['windows']),bytes_total=len(src),
               raw_equal_bytes=sum(x['raw_equal_bytes'] for x in doc['windows']))
    for name,data in [('census.json',(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode()),('bodies.bin',src)]:
        path=HERE/name
        if '--write' in sys.argv:
            path.write_bytes(data)
        assert path.read_bytes()==data
    base.HERE=HERE
    base.verify()


if __name__=='__main__':
    main()

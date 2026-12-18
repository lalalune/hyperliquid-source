"""RE-005 #3912. Compare PC32 referents of the four buffered readers."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
from buffered import HERE, ROOTS, check_frame, compare, demangle, encode, digest, require, rust, uw


def readers():
    data = json.loads((HERE/'decimal.json').read_bytes())['data']
    return {r['start']:r for m in ROOTS for r in data[m][:2]}


def extract(root,mode,*,helpers=None,helpers_by_va=None,units=16,location=b'src/private/de.rs',
            pattern='family_b_bin-*.family_b-*.rcgu.o.rcgu.o'):
    objects = []
    defs = defaultdict(list)
    roots = {}
    for p in sorted((root/mode/rust.TRIPLE/'release/deps').glob(pattern)):
        ob = uw.Object(p.read_bytes())
        objects.append(ob)
        first = next(s[7] for s in ob.sh if s[1]==2)
        for s,(_,kind,i,v,n) in enumerate(ob.syms):
            if s>=first and i and n:
                defs[ob.symbol(s)].append((ob,i,v,n))
            if kind!=2 or not i or not n:
                continue
            if helpers is not None:
                h = helpers.get((len(objects)-1,i))
                if h is not None:
                    require(v==0 and ob.body(i,v,n)[0].hex()==helpers_by_va[h]['code'],'helper body')
                    roots[h] = ob,i,v,n
                continue
            for h in ROOTS[mode]:
                if 2*n==len(rows[h]['code']) and ob.section(i)[v:v+n].hex()==rows[h]['code']:
                    if demangle(ob.symbol(s)) in rows[h]['symbols']:
                        require(h not in roots,'ambiguous root')
                        roots[h] = ob,i,v,n
    expected = ROOTS[mode] if helpers is None else helpers.values()
    require(len(objects)==units and set(roots)==set(expected),'missing reader')

    def resolve(ob,s):
        _,_,i,v,n = ob.syms[s]
        if i:
            return ob,i,v,n
        entry, = defs[ob.symbol(s)]
        return entry

    result = {}
    for h,(ob,i,v,n) in roots.items():
        refs = {}
        tables = defaultdict(list)
        for at,(k,s,a) in sorted(ob.relocations(i).items()):
            if k!=2 or not v<=at<v+n:
                continue
            off = at-v
            q,j,w,size = resolve(ob,s)
            pos = w+a+4
            part = q.section(j)
            end = w+size if size else len(part)
            require(0<=pos<end<=len(part),'referent extent')
            if q.section_name(j).startswith('.text'):
                require(pos==w,'function addend')
                name = demangle(ob.symbol(s))
                refs[off] = dict(kind='function',name=name,size=size)
                if name=='<&str as core::fmt::Display>::fmt':
                    code,mask = q.body(j,w,size)
                    require(mask==((15,4),),'fmt mask')
                    k,idx,add = q.relocations(j)[w+15]
                    fr = q.frame(j,w)
                    sh,start,stop,(cie,_),back = q._sites[j,w]
                    require(fr['range']==19 and fr['lsda'] is None,'fmt frame')
                    refs[off]['body'] = dict(start=0x24a7c50,code=code.hex(),cie=cie.hex(),
                        fields=[dict(offset=15,kind=k,addend=add,width=4)],callee=demangle(q.symbol(idx)),
                        fde=q.section(sh)[start:stop].hex(),cie_offset=back,fde_offset=start,
                        lsda=None,personality=fr['personality'])
                continue
            inner = q.relocations(j)
            if not inner:
                refs[off] = dict(kind='bytes',raw=part[pos:end].hex())
            elif all(k==2 for k,_,_ in inner.values()):
                require(q is ob and end==len(part),'local table')
                tables[j].append((pos,off))
            else:
                require(pos==0 and end==len(part),'record extent')
                record = dict(raw=part.hex())
                if list(inner)==[24]:
                    k,s,a = inner[24]
                    require(k==1 and a==0 and end==32,'method slot')
                    name = q.symbol(s) or q.section_name(q.syms[s][2]).removeprefix('.text.')
                    record.update(kind='vtable',method=demangle(name).split('.llvm.')[0])
                else:
                    strings = []
                    for t,(k,s,a) in sorted(inner.items()):
                        u,l,b,_ = resolve(q,s)
                        length = struct.unpack_from('<Q',part,t+8)[0]
                        text = u.section(l)[b+a:b+a+length]
                        require(k==1 and t==16*len(strings) and len(text)==length>0,'slice')
                        # The 24-byte short-read descriptor is a string plus an error kind.
                        is_location = end==24 and text!=b'failed to fill whole buffer'
                        if is_location:
                            # Only retain the crate-relative suffix of the build path.
                            text = text[text.rindex(location):]
                        strings.append(text.hex())
                    record.update(kind='location' if is_location else 'slices',strings=strings)
                refs[off] = record
        for j,starts in tables.items():
            items = sorted(starts)
            require(items[0][0]==0,'unreferenced table prefix')
            entries = ob.relocations(j)
            size = len(ob.section(j))
            require(sorted(entries)==list(range(0,size,4)),'table holes')
            for (base,off),(end,_) in zip(items,items[1:]+[(size,None)]):
                require(base<end and base%4==end%4==0,'bad subtable')
                offsets = []
                for t in range(base,end,4):
                    k,s,a = entries[t]
                    _,_,section,value,_ = ob.syms[s]
                    dest = value+a-(t-base)-v
                    require(k==2 and section==i and 0<=dest<n,'nonlocal table entry')
                    offsets.append(dest)
                refs[off] = dict(kind='table',offsets=offsets)
        result[h] = refs
    return result


def dispatch(raw,h,dest,offsets):
    return raw==b''.join(struct.pack('<i',h+x-dest) for x in offsets)


def verify(data,im,node,*,helper_rows=None,location=b'src/private/de.rs'):
    rows = readers() if helper_rows is None else helper_rows
    require(set(map(int,data))==set(rows),'roots')
    observations = {}
    for h,row in rows.items():
        refs = data[str(h)]
        fields = {f['offset'] for f in row['fields'] if f['kind']==2}
        require(fields==set(map(int,refs)),'PC32 census')
        out = {}
        for t in sorted(fields):
            r = refs[str(t)]
            dest = im.operand(h,t)
            entry = dict(destination=dest)
            out[t] = entry
            if r['kind']=='function':
                entry['target_length'] = im.ends[dest]-dest
                require(entry['target_length']==r['size'],'formatter extent')
                if dest==0x24a7c50:
                    body = r['body']
                    require(body['start']==dest and body['fields']==[dict(offset=15,kind=9,addend=-4,width=4)]
                            and body['callee']=='<core::fmt::Formatter>::pad','pad symbol')
                    entry['frame'] = check_frame(node,body)
                    entry['comparison'] = compare(bytes.fromhex(body['code']),im.body(dest),body['fields'])
                    require(entry['comparison']['relocation_qualified'] and im.operand(dest,15)==0x64df720
                            and im.pointers[0x64df720]==0x167fa70,'pad slot')
                else:
                    require(dest==0x2d49fb0 and 'body' not in r,'outside lane')
            elif r['kind']=='table':
                actual = im.at(dest,4*len(r['offsets']))
                offsets = r['offsets']
                require(all(0<=x<len(im.body(h)) for x in offsets) and dispatch(actual,h,dest,offsets)
                        and not dispatch(actual,h,dest,offsets[:-1])
                        and not dispatch(actual,h,dest,offsets[:-1]+[offsets[-1]^1]),'dispatch')
                entry['raw'] = actual.hex()
            else:
                raw = bytes.fromhex(r['raw'])
                actual = im.at(dest,len(raw))
                if r['kind']=='location':
                    entry['target_record'] = actual.hex()
                    require(actual[:8]==raw[:8] and actual[16:]==raw[16:],'line or column drift')
                else:
                    require(actual==raw,'data mismatch '+hex(dest))
                if r['kind']=='vtable':
                    entry['method'] = im.pointers[dest+24]
                    require(entry['method'] in im.ends,'method boundary')
                elif 'strings' in r:
                    entry['strings'] = []
                    for index,text in enumerate(r['strings']):
                        slot = dest+16*index
                        base = im.pointers[slot]
                        length = int.from_bytes(im.at(slot+8,8),'little')
                        saved = bytes.fromhex(text)
                        target = im.at(base,length)
                        if r['kind']=='location':
                            target = target[target.rindex(location):]
                        require(saved==target,'string contents')
                        entry['strings'].append(base)
        print(hex(h),len(out),dict(Counter(r['kind'] for r in refs.values())),
              'dispatch entries',sum(len(r.get('offsets',[])) for r in refs.values()))
        observations[h] = out
    if helper_rows is not None:
        return observations
    for h,a,b in [(0x2097210,515,620),(0x2115190,469,564),(0x20affa0,485,638),(0x20f4fe0,417,583)]:
        first,second = (observations[h][t] for t in (a,b))
        offsets = data[str(h)][str(a)]['offsets']
        require(offsets==data[str(h)][str(b)]['offsets'] and first['destination']!=second['destination']
                and first['raw']!=second['raw'] and not dispatch(bytes.fromhex(second['raw']),h,
                first['destination'],offsets),'duplicate table control')
    return observations


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects',type=Path,nargs=2,metavar=('RMP','JSON'))
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    rows = readers()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    path = HERE/'referents.json'
    if args.objects:
        data = {}
        for mode,root in zip(('rmp','json'),args.objects,strict=True):
            data.update(extract(root,mode))
        data = json.loads(encode(data))
    else:
        require(not args.write,'need objects')
        data = json.loads(path.read_bytes())['objects']
    report = encode(dict(target_sha256=rust.SHA,objects=data,observations=verify(data,im,node)))
    if args.write:
        path.write_bytes(report)
    if args.objects and report!=path.read_bytes():
        saved = json.loads(path.read_bytes())
        require(encode(verify(saved['objects'],im,node))==encode(saved['observations']),'saved observations')
        # Paths may differ in length and .eh_frame records move between builds.
        # Check each back-pointer and placed record above before comparing.
        def stable(record):
            for group in record['objects'].values():
                for r in group.values():
                    if r['kind']=='location':
                        r['raw'] = r['raw'][:16]+r['raw'][32:]
                    if 'body' in r:
                        b = r['body']
                        del b['fde_offset'],b['cie_offset']
                        b['fde'] = b['fde'][:8]+b['fde'][16:]
            return encode(record)
        require(stable(saved)==stable(json.loads(report)),'rebuild drift')
    else:
        require(report==path.read_bytes(),'referent drift')
    print(path.name,digest(report))

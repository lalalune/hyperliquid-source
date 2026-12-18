"""RE-005 #3912. Resolve every in-lane PLT32 edge of the buffered reader sample."""
import argparse
import json
from pathlib import Path
import struct
from buffered import HERE, SELECT, check_frame, compare, digest, encode, extract, require, rust, uw, unwind

CUSTOM, LENGTH, UNKNOWN = 0x18be120,0x17fbb40,0x17fbab0
LOCAL, SHARED, PAIR = 0x21d8eb0,0x230ce30,0x22faae0
VARIANT = 0x17fbba0
EXTRA = {CUSTOM,LENGTH,UNKNOWN,SHARED,PAIR,VARIANT}
TRACE = ('calls','definition','section','unit','dispatch','formats','imports')


def baseline(mode):
    rows = json.loads((HERE/'decimal.json').read_bytes())['data'][mode]
    by = {r['start']:r for r in rows}
    if mode=='rmp':
        for file,key in [('text','leaf'),('cleanup','drop')]:
            row = json.loads((HERE/(file+'.json')).read_bytes())[key]
            by[row['start']] = row
    return by


def delta(rows,mode,node):
    prior = baseline(mode)
    records = []
    for row in rows:
        h = row['start']
        if h in prior:
            old = prior[h]
            require(all(row[k]==old[k] for k in ('code','fields','symbols'))
                    and check_frame(node,row)==check_frame(node,old),'prior reader drift')
            records.append({k:row[k] for k in ('start',*TRACE) if k in row})
        else:
            require(h in EXTRA,'unexpected expansion')
            records.append(row)
    return records


def check(data,mode,im,node):
    prior = baseline(mode)
    rows = [{**prior.get(r['start'],{}),**r} for r in data]
    by = {r['start']:r for r in rows}
    expected = EXTRA if mode=='rmp' else {SHARED,PAIR}
    require(set(by)==set(prior)|expected and len(by)==len(rows),'graph')
    require([r['definition'] for r in rows]==list(range(len(rows))) and
            len({(r['unit'],r['section']) for r in rows})==len(rows),'definition reused')
    report = {}
    count = external = 0
    edges = {}
    slots = {}
    got_count = 0
    for row in rows:
        h = row['start']
        fields = {f['offset']:f['kind'] for f in row['fields']}
        wanted = {t for t,k in fields.items() if k==9 or (k==4 and str(t) not in row['calls'])}
        if h in (UNKNOWN,VARIANT):
            wanted.update([33,72])
        if h==LENGTH:
            wanted.add(58)
        require(set(map(int,row['imports']))==wanted,'import set')
        for at,name in row['imports'].items():
            t = int(at)
            dest = im.operand(h,t)
            got = im.pointers.get(dest,0)
            if fields[t]==9:
                got_count += 1
                require((got in im.ends if got else (dest,name)==(0x64df508,'memcpy')),'GOT')
            elif name=='_Unwind_Resume':
                require(dest==0x63f0a50 and im.at(dest,2)==b'\xff\x25' and
                        im.operand(dest,2)==0x64ee178,'resume PLT')
            else:
                require(dest in im.ends,'direct extent')
            require(slots.setdefault(name,(fields[t],dest,got))==(fields[t],dest,got),'symbol split')
            edges.setdefault((name,dest,got),[]).append((h,t))
        code = bytes.fromhex(row['code'])
        target = im.body(h)
        metric = compare(code,target,row['fields'])
        require(metric['relocation_qualified'] and
                not compare(unwind.flip(code,0),target,row['fields'])['relocation_qualified'],
                'body corruption '+hex(h))
        fr = check_frame(node,row)
        if h in EXTRA:
            report[h] = dict(end=im.ends[h],source=digest(code),target=digest(target),metric=metric,frame=fr)
        inside = {}
        outside = {}
        for f in row['fields']:
            if f['kind']!=4:
                continue
            t = f['offset']
            require(f['addend']==-4 and code[t-1] in (0xe8,0xe9),'direct')
            dest = im.operand(h,t)
            if 0x1400000<=dest<0x2624460:
                inside[t] = dest
            else:
                outside[t] = dest
        # A one-bit error in a PLT32 operand survives masking but changes the selected definition.
        if inside:
            at = min(inside)
            mutated = unwind.flip(target,at)
            require(compare(code,mutated,row['fields'])['relocation_qualified'] and
                    h+at+4+struct.unpack_from('<i',mutated,at)[0]!=inside[at],'masked call control')
        require(inside=={int(t):rows[i]['start'] for t,i in row['calls'].items()},'missing or wrong edge')
        count += len(inside)
        external += len(outside)
    for (name,dest,got),sites in sorted(edges.items()):
        print(mode,len(sites),hex(dest),hex(got),name)
    require(len(slots)==len(set(slots.values())),'collapsed imports')
    print(mode,len(rows),'definitions',count,'in-lane PLT32',external,'outside',got_count,'GOTPCREL')
    for h in (LOCAL,SHARED):
        r = by[h]
        expected_calls = {110:SHARED,160:SHARED,175:SHARED,189:h,203:h,305:SHARED,350:PAIR,398:SHARED}
        require({int(t):rows[i]['start'] for t,i in r['calls'].items()}==expected_calls,'recursion')
        base = im.operand(h,26)
        offsets = r['dispatch']
        require(len(offsets)==21 and all(0<=x<445 for x in offsets)
                and im.at(base,84)==b''.join(struct.pack('<i',h+x-base) for x in offsets),'drop dispatch')
        require(im.at(base,84)!=b''.join(struct.pack('<i',h+x-base) for x in offsets[:-1]+[offsets[-1]^1]),
                'dispatch corruption')
        print(hex(h),'unit',r['unit'],'section',r['section'],'dispatch',hex(base),offsets)
    require(by[LOCAL]['code']==by[SHARED]['code'] and by[LOCAL]['fields']==by[SHARED]['fields']
            and by[LOCAL]['dispatch']==by[SHARED]['dispatch']
            and by[LOCAL]['unit']!=by[SHARED]['unit']==by[PAIR]['unit'],'twin separation')
    require(by[LOCAL]['calls']['189']!=by[SHARED]['calls']['189']
            and by[LOCAL]['calls']['110']==by[SHARED]['calls']['110'],'swapped definition')
    require({int(t):rows[i]['start'] for t,i in by[PAIR]['calls'].items()}==
            {8:SHARED,27:SHARED,42:SHARED},'pair')
    if mode=='rmp':
        field,variant = by[UNKNOWN],by[VARIANT]
        require(field['code']==variant['code'] and field['fields']==variant['fields']
                and field['imports']==variant['imports'] and field['calls']==variant['calls']
                and field['symbols'][0].endswith('::unknown_field')
                and variant['symbols'][0].endswith('::unknown_variant'),'variant control')
        require({int(t) for t,i in by[0x20affa0]['calls'].items() if rows[i] is field}=={548,787}
                and not any(rows[i] is variant for r in rows for i in r['calls'].values()),
                'wrong constructor')
        candidates = [h for h,end in im.ends.items() if 0x1400000<=h<0x2624460 and end-h==132
                      and compare(bytes.fromhex(field['code']),im.body(h),field['fields'])['relocation_qualified']]
        require(sorted(candidates)==[0x14a1970,UNKNOWN,VARIANT],'unexpected candidates')
        for h in sorted(candidates):
            print('masked candidate',hex(h),[hex(im.operand(h,t)) for t in (33,45,72,94,106,119)])
        for h,sites,t in [(UNKNOWN,{45:0x444c91,106:0x443106},119),
                          (VARIANT,{45:0x43fdff,106:0x4365be},119),
                          (LENGTH,{70:0x44a7ff},80)]:
            formats = by[h]['formats']
            require(set(map(int,formats))==set(sites) and rows[by[h]['calls'][str(t)]] is by[CUSTOM],
                    'constructor')
            for at,dest in sites.items():
                raw = bytes.fromhex(formats[str(at)])
                require(im.operand(h,at)==dest and im.at(dest,len(raw))==raw,'error format')
                if h in (UNKNOWN,VARIANT):
                    other = VARIANT if h==UNKNOWN else UNKNOWN
                    require(im.at(im.operand(other,at),len(raw))!=raw,'swapped format')
                print(hex(h),at,hex(dest),raw)
    for h,result in report.items():
        print(hex(h),result['metric']['bytes'],result['metric']['raw_equal_bytes'],
              result['metric']['equal_non_relocation_bytes'],result['source'])
    return dict(added=report,inside=count,outside=external,imports=slots,got_count=got_count)


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects',type=Path,nargs=2,metavar=('RMP','JSON'))
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    path = HERE/'errors.json'
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    if args.objects:
        data = {}
        for mode,root in zip(('rmp','json'),args.objects,strict=True):
            rows = extract(root,mode,im,selection=SELECT|EXTRA,trace=True)
            data[mode] = delta(json.loads(encode(rows)),mode,node)
    else:
        require(not args.write,'objects required')
        data = json.loads(path.read_bytes())['data']
    results = {m:check(data[m],m,im,node) for m in ('rmp','json')}
    for name,entry in results['rmp']['imports'].items():
        require(results['json']['imports'].get(name,entry)==entry,'inconsistent external reference')
    report = encode(dict(target_sha256=rust.SHA,data=data,results=results))
    if args.write:
        path.write_bytes(report)
    if args.objects and report!=path.read_bytes():
        saved = json.loads(path.read_bytes())
        for mode in ('rmp','json'):
            expected = saved['data'][mode]
            require(encode(check(expected,mode,im,node))==encode(saved['results'][mode]),'saved report')
            for a,b in zip(expected,data[mode],strict=True):
                # Section ordering can change. The identity and frame checks above run on both.
                if a['section']!=b['section']:
                    print(mode,hex(a['start']),'sections',a['section'],b['section'])
                del a['section'],b['section']
        require(encode(saved)==encode(dict(target_sha256=rust.SHA,data=data,results=results)),'rebuild drift')
    else:
        require(report==path.read_bytes(),'graph drift')
    print(path.name,digest(report))

"""Extract direct Rust object and ELF bytes, and re-run the existing referent classifier offline."""
import sys, json, hashlib, struct, gzip, os
from pathlib import Path
from collections import Counter

root = Path(sys.argv[1]).resolve()
wi = root / 'research/work-items'
sys.path[:0] = [str(wi/'RE-009-i3910-storage-reference-check'),str(wi/'RE-009-i3910-marker-reference')]
sys.dont_write_bytecode=True
import verify, refs, linked
from refs import require, uc

SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MARKERS={'0x1692ca0','0x1692ff0','0x1696b10','0x1698c00'}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def equal(x,y):
    return sum(a==b for a,b in zip(x,y,strict=True))

def capture(folder, target, original, library):
    label=folder.name
    binary=folder/'linked.elf'
    elf=linked.Link(binary)
    image=elf.img
    ordinary=linked.Link(folder/'normal.elf')
    norm=ordinary.img
    ordinary_rows={}
    marker='0x1696b10'
    with_consumer=not (folder/'gc.log').read_text()
    rows=[]
    requested=[int(r['start'],16) for r in original]
    for r in refs.windows(folder/'objects',target,requested,library):
        # refs.windows 'body' can contain target displacements. It is never an input to this pass.
        r.pop('body')
        r['harness']='checkpoint-group'
        verify.check(target,r)
        rows.append(r)
    selected=refs.best(rows)
    assert len(selected)==29
    by_sym = {(r['symbol'],r['bytes']):r for r in selected}
    assert len(by_sym) == len(selected)
    report={}
    for p in sorted((folder/'objects').glob('*.o')):
        obj=uc.Object(p.read_bytes())
        for names,sec,start,n in obj.functions():
            key=sorted(names)[0]
            entry=by_sym.get((refs.plain(key),n))
            if not entry or n!=entry['bytes'] or key not in image.symbols:
                continue
            va=image.symbols[key]
            address=entry['start']
            pc=int(address,16)
            body, mask = obj.body(sec,start,n)
            expected=target.elf.body(pc,n)
            live=image.body(va,n)
            if not uc.same_code(body,mask,expected):
                continue
            assert all(not any(body[i:i+size]) and size==4 for i,size in mask)
            assert [(f['offset'],4) for f in entry['fields']] == list(mask)
            assert digest(body)==entry['sha256']
            assert image.fdes[va]['end']==va+n
            assert uc.same_code(body,mask,live), address
            assert obj.relaxed(sec,start,body,expected) and obj.relaxed(sec,start,body,live)
            if address==marker:
                text=norm.secs['.text']
                section=norm.data[text['offset']:text['offset']+text['size']]
                lead=body[:mask[0][0]]
                assert len(lead)>=4
                hits=[]
                at=section.find(lead)
                while at!=-1:
                    if at+n<=len(section) and uc.same_code(body, mask,section[at:at+n]):
                        hits.append(hex(text['address']+at))
                    at=section.find(lead,at+1)
                assert len(hits)==int(with_consumer), hits
                print('Normal link marker masked matches in all .text:', hits)
            frame=obj.frame(sec,start)
            if key in norm.symbols:
                addr=norm.symbols[key]
                src=norm.body(addr,n)
                assert norm.fdes[addr]['end']==addr+n and uc.same_code(body,mask,src)
                assert not uc.differences(frame,norm.frame(addr))
                ordinary_rows[address]=dict(va=hex(addr),linked=src.hex(),equal=equal(src,expected))
            assert not uc.differences(frame,image.frame(va)), address
            edges=[]
            for f in entry['fields']:
                if 'cell' not in f['compiled']:
                    try:
                        edges.append(elf.field(va,live,f))
                    except ValueError as issue:
                        print(label,'unverified',address,hex(f['offset']),f['class'],str(issue)[:120])
                        assert address not in MARKERS
                        edges.append(dict(offset=f['offset'],unverified=str(issue)))
                else:
                    at=f['offset']
                    disp=struct.unpack_from('<i', live,at)[0]
                    ref=va+at+4+disp-f['delta']
                    slot=elf.addr[ref] if elf.section(ref)=='.got' else ref
                    section=elf.section(slot)
                    assert section in ('.data','.bss'),(address,hex(at),hex(slot),section)
                    edge=dict(offset=at,slot=hex(ref),to=hex(slot),section=section,
                              operand=live[at:at+4].hex())
                    if slot in elf.addr and elf.addr[slot] in image.fdes:
                        init=elf.addr[slot]
                        edge.update(initializer=hex(init),size=image.fdes[init]['end']-init)
                    edges.append(edge)
            assert address not in report, address
            report[address] = dict(symbol=entry['symbol'], start=hex(va), file=p.name,
                sha256=digest(p.read_bytes()), code=body.hex(), linked=live.hex(),
                object_equal=equal(body, expected), linked_equal=equal(live,expected),
                unmasked=n-4*len(mask), edges=edges,
                unwind=uc.cause(frame,target.elf.frame(pc)),
                frame=linked.frame(frame), target_frame=linked.frame(target.elf.frame(pc)))
    print(label, 'hits',len(rows),'unique',len(selected),'linked',len(report),'unseen',sorted(r['start'] for r in selected if r['start'] not in report),flush=True)
    for r in selected:
        for f in r['fields']:
            if 'location' in f['compiled']:
                loc=f['compiled']['location']
                loc[0]=refs.path_tail(loc[0])
    if label=='exact':
        if original!=selected:
            for old,new in zip(original,selected,strict=True):
                if old!=new:
                    diff=[(hex(f['offset']),f['class'],g['class']) for f,g in zip(old['fields'],new['fields']) if f!=g]
                    print('different objects', old['start'], diff)
        assert original==selected
    assert len(report)==len(selected)
    print(verify.summary(selected))
    for k in sorted(MARKERS):
        rec=report[k]
        print(k, rec['object_equal'],rec['linked_equal'],rec['unmasked'],rec['unwind'])
    assert set(report)-set(ordinary_rows)==(set() if with_consumer else {marker})
    return dict(image_sha256=digest(image.data),rows=selected,proof=report,
                ordinary_sha256=digest(norm.data),ordinary=ordinary_rows)

target=refs.Target()
assert digest(target.elf.data)==SHA
library=refs.placer.library()
original=json.loads(Path('pr-records.json').read_bytes())
for folder in map(Path,sys.argv[2:]):
    result = capture(folder,target,original,library)
    raw=json.dumps(result,separators=(',',':'), sort_keys=True).encode()
    with (folder/'measurement.json.gz').open('wb') as out:
        out.write(gzip.compress(raw,mtime=0))

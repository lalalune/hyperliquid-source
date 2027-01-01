"""Read a real Rust ELF and compiler objects, independent of the PR's stand-in linker."""
from hashlib import sha256
from pathlib import Path
import csv, json, lzma, struct, sys
from compare import refs, verify, integration, work, incoming, NODE
sys.path.insert(0,str(work/'RE-009-i3910-marker-reference'))
import linked
from refs import uc

ARCHIVE={'0x2698000':1484,'0x231bc30':514,'0x26b51d0':696}
def digest(blob):
    return sha256(blob).hexdigest()

def field(image, pc, live, f):
    n=f['offset']
    disp,=struct.unpack_from('<i',live,n)
    slot=pc+n+4+disp-f['delta']
    dst=image.addr.get(slot,slot) if image.section(slot)=='.got' else slot
    info=dict(at=n,slot=hex(slot),dst=hex(dst))
    obj=f['compiled']
    if 'cell' in obj:
        section=image.section(dst)
        assert section in ('.data','.bss')
        info.update(section=section)
        if image.addr.get(dst) in image.img.fdes:
            start=image.addr[dst]
            info.update(initializer=hex(start),size=image.img.fdes[start]['end']-start)
    elif 'location' in obj:
        length,line,col=struct.unpack('<QII',image.read(dst+8,16))
        path=refs.path_tail(image.read(image.addr[dst],length).decode())
        info['location']=[path,line,col]
        assert info['location']==obj['location']
    else:
        try:
            edge=image.field(pc,live,f)
            for name in ('symbol','referent','bytes','linked_sha256','pointers'):
                if name in edge:
                    info[name]=edge[name]
            if not edge['to'].startswith('0x'):
                info['import']=edge['to']
        except (ValueError,SystemExit) as e:
            info['failure']=str(e)
    return info

def hits(text,origin,raw,mask):
    # Anchor on the longest unmasked run and verify the complete candidate for every hit.
    intervals=zip([0]+[x+n for x,n in mask],[x for x,_ in mask]+[len(raw)],strict=True)
    n,off=max((b-a,a) for a,b in intervals)
    assert n>=4
    anchor=raw[off:off+n]
    at=text.find(anchor)
    while at!=-1:
        p=at-off
        if p>=0 and p+len(raw)<=len(text) and uc.same_code(raw,mask,text[p:p+len(raw)]):
            yield origin+p
        at=text.find(anchor,at+1)

def special(objs,log,rows):
    # Check the emitted and discarded marker and the compiled gossip instantiation.
    picked={}
    for path in sorted(objs.glob('*.o')):
        if not ('.gossip_db-' in path.name or '.db-' in path.name):
            continue
        obj=uc.Object(path.read_bytes())
        for names,sec,at,size in obj.functions():
            name=sorted(names)[0]
            if not ('24mark_checkpoint_complete' in name or '11find_height' in name):
                continue
            code,mask=obj.body(sec,at,size)
            matches=[r['start'] for r in rows if r['symbol']==refs.plain(name) and r['bytes']==size
                     and r['sha256']==digest(code) and tuple((f['offset'],4) for f in r['fields'])==mask]
            assert matches and name not in picked
            assert all(code[o:o+w]==bytes(w) for o,w in mask)
            relocs=[(p-at,k) for p,(k,_,_) in sorted(obj.relocations(sec).items()) if at<=p<at+size]
            for r in rows:
                if r['start'] in matches:
                    assert relocs==[(f['offset'],f['kind']) for f in r['fields']]
            picked[name]=dict(file=path.name,sha256=digest(path.read_bytes()),matches=matches,
                              code_sha256=digest(code),size=size,fields=len(mask),
                              removed=[t.split('/')[-1] for t in log.splitlines() if '.text.'+name+')' in t])
    return picked

def capture(target,rows,binary,objs,log):
    assert digest(target.elf.data)==NODE
    image=linked.Link(binary)
    elf=image.img
    sect=elf.secs['.text']
    text=elf.data[sect['offset']:sect['offset']+sect['size']]
    out=dict(node=NODE,image=digest(elf.data),text=digest(text),text_bytes=len(text),
             objects=special(objs,log,rows),profiles={},archive={},other_symbols={})
    for row in rows:
        verify.check(target,row)
        key=row['start']
        addr=int(key,16)
        size=row['bytes']
        mask=[(f['offset'],4) for f in row['fields']]
        source=target.elf.body(addr,size)
        candidates=[]
        for pc in hits(text,sect['address'],source,mask):
            live=elf.body(pc,size)
            assert elf.fdes[pc]['end']==pc+size
            symbols=sorted(s for s in image.syms[pc] if refs.plain(s)==row['symbol'])
            if not symbols:
                out["other_symbols"].setdefault(key,[]).append([hex(pc),sorted(image.syms[pc])])
                continue
            assert digest(refs.raw_equal.closure.masked(live,mask))==row['sha256']
            slots=[field(image,pc,live,f) for f in row['fields']]
            candidates.append(dict(start=hex(pc),symbols=symbols,digest=digest(live),
                                   fields=[live[a:a+w].hex() for a,w in mask],edges=slots,
                                   frame=linked.frame(elf.frame(pc)),
                                   unwind=uc.cause(elf.frame(pc),target.elf.frame(addr))))
        out['profiles'][key]=candidates
        print(key,size,','.join(a['start'] for a in candidates) or 'absent')
    with (integration/'edges.tsv').open() as f:
        external=list(csv.reader(f,delimiter='\t', strict=True))
    for key,n in ARCHIVE.items():
        addr=int(key,16)
        mask=[(int(x[3],16)-addr,4) for x in external if x[1]==key]
        body=target.elf.body(addr,n)
        out['archive'][key]=dict(size=n,offsets=[x for x,_ in mask],
                hits=[hex(x) for x in hits(text,sect['address'],body,mask)])
    return out

if __name__=='__main__':
    source=Path(sys.argv[1])
    data=capture(refs.Target(),incoming(),source/'normal.elf',source/'objs',(source/'normal.log').read_text())
    (source/'live.json.xz').write_bytes(lzma.compress(json.dumps(data,separators=(',',':')).encode()))

import sys, json
from pathlib import Path
from sort import c, imports, sha, fde_extents, frame_check, destination, names, SORT, QUICK, COPY

Q, P, S = 0x42e9070, 0x435b990, 0x4382690
calls = {
    SORT: {**dict.fromkeys([408,1408,1536,2055], QUICK),
           **dict.fromkeys([1194,1648,1738,1877], COPY)},
    Q: {61:S,223:P,879:QUICK,1452:SORT,1497:0x7c95f1,1504:0x64840d0,
        1515:0x64df6b8,1522:0x64840e8,1537:0x64df570,
        **dict.fromkeys([280,445,508,558,673,812,1037,1094,1151,1252,1385],COPY)},
    P: dict.fromkeys([72,98,128],P),
    S: {1610:0x64dfb58,1642:0x63f0a50,**dict.fromkeys([244,616,701,987,1318,1562,1634],COPY)},
}
slots = {QUICK:Q,0x64df6b8:0x1680e80,0x64df570:0x16817e0,0x64dfb58:0x1686060}
def check(deps):
    t=c.Target()
    imports(t)
    print('seven units', c.SHA)
    frames={f['start']:f for f in fde_extents.eh_frame_records(t.raw)[1]}
    assert destination(t,0x36f2d20,183)==SORT
    assert t.read(0x7c95f1,9)==b'mid > len'
    for addr,line,col in [(0x64840d0,77,31),(0x64840e8,71,23)]:
        assert t.rel[addr]==0x440d59 and t.read(0x440d59,95).endswith(b'stable/quicksort.rs')
        assert int.from_bytes(t.read(addr+8,8),'little')==95
        assert int.from_bytes(t.read(addr+16,4),'little')==line
        assert int.from_bytes(t.read(addr+20,4),'little')==col
    t.bylen.clear()
    for a in calls:t.bylen[t.fde[a]-a].append(a)
    found=c.candidates(t,deps,'map_rows')
    symbols={}
    for a, fields in calls.items():
        [(obj,fn)]=found[a]
        name=c.demangle([fn[0]])[0]
        assert 'SpotMarket' in name and 'small_map::build::build' in name
        assert a==SORT or name==symbols[a]
        symbols[a]=name
        n=len(fn[1])
        assert frames[a]['end']==t.fde[a]==a+n
        source=fn[1]
        body=t.read(a,n)
        rows=c.rows_for(fn)
        assert not c.operand_check(t,obj,fn,a)[1]
        result=c.byte_progress.compare(source,body,rows)
        assert result['relocation_qualified']
        print(hex(a),name,sha(source),sha(body))
        print(json.dumps(result,sort_keys=True))
        print(json.dumps(frame_check(t,obj,fn,frames[a]),sort_keys=True))
        assert [r['offset'] for r in rows]==sorted(fields)
        for r,s in zip(rows,names(obj,fn),strict=True):
            off=r['offset']
            d=fields[off]
            assert destination(t,a,off)==d and r['addend']==-4
            assert r['type']==(9 if d in slots or d==COPY else 4 if d in calls or d==0x63f0a50 else 2)
            if d in slots:assert t.rel[d]==slots[d]
            if d==COPY:assert s=='memcpy'
            if d==0x63f0a50:assert s=='_Unwind_Resume'
            child=slots.get(d,d)
            if child in calls:
                prior=symbols.setdefault(child,s)
                assert prior==s
            print(off,r['type'],hex(d),hex(child))
        if a==Q:
            for off,kind,sym,addend in fn[2]:
                if kind!=2:continue
                i,o,_=obj.referent(sym,addend+4)
                dst=fields[off]
                if off==1497:
                    assert obj.bytes(i)[o:o+9]==t.read(dst,9)
                    continue
                k,ptr,add=obj.relocs[i][o]
                j,start,_=obj.referent(ptr,add)
                assert k==1 and obj.bytes(j)[start:start+95]==t.read(t.rel[dst],95)
                assert obj.bytes(i)[o+8:o+24]==t.read(dst+8,16)
                print('Location',hex(dst),t.read(dst+8,16).hex())
            assert body[0x22:0x26]==bytes.fromhex('4883fe21')
            control=bytearray(body)
            control[0x25]^=1
            assert not c.byte_progress.compare(source,control,rows)['relocation_qualified']
            print('reject 33 to 32')
        alt=bytearray(body)
        alt[0]^=1
        assert not c.byte_progress.compare(source,alt,rows)['relocation_qualified']
if __name__=='__main__':check(Path(sys.argv[1]))

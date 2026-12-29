"""Resolve the compute closure through the three constructor tables."""
from pathlib import Path
import json, runpy, struct, sys
from types import SimpleNamespace

here = Path(__file__).resolve().parent
r = SimpleNamespace(**runpy.run_path(str(here.parents[1]/'RE-012-node115-ip-prune/registry-release/replay.py')))
src = here/'profile.rs'
data, rel, place = r.data, r.rel, r.place
parents = [(0x47710e0,0x47714a3,0x6496578),(0x5ab1ce0,0x5ab1f64,0x64baf18),
           (0x5ab20d0,0x5ab238f,0x64baf48)]
layouts = [(0x4770550,0x476fee0,0x4771660,0x476f480),
           (0x5a4b8d0,0x5a35410,0x5ab2500,0x59dbfb0)]
shared = {'_rjem_sdallocx':0x64df4a0,'_Unwind_Resume':0x63f0a50,
          'observe':0x64e1020,'format_inner':0x64df6e8,'.Lanon':0x44c834,'.LCPI':0x4592b0}
assert rel[0x64e1020]==0x1548bb0 and rel[0x64df6e8]==0x141e3a0 and rel[0x64df720]==0x167fa70
for pc,name in [(0x2afa20d,'consensus_rpc'),(0x5a5e38b,'gossip_rpc'),(0x5a5e3af,'gossip_rpc_reserved_parent')]:
    code = data[pc-4096:pc-4096+29]
    addr = pc+7+struct.unpack_from('<i',code,3)[0]
    assert code[:3]==b'\x48\x8d\x0d' and data[addr:addr+len(name)]==name.encode()
    assert code[17:23]==b'\x41\xb8'+struct.pack('<I',len(name))
    assert code[23:]==bytes.fromhex('ff15')+struct.pack('<i',0x64e7520-pc-29) and rel[0x64e7520]==0x47710e0
    print(hex(pc),name,code.hex())

def tables(obj):
    _,_,sec,_ = r.key.select([obj],'7profile7factory17',0)
    table, = (s for _,k,_,(_,s,*_) in obj.rela(sec) if k==2 and s.startswith('.data.rel.ro'))
    raw = obj.data[table]
    assert raw==struct.pack('<6Q',0,24,8,0,0,0)
    entries = list(obj.rela(table))
    assert [(off,k,a) for off,k,a,_ in entries]==[(i,1,0) for i in (0,24,32,40)]
    assert entries[2][3]==entries[3][3]
    out = []
    for i,(pc,site,addr) in enumerate(parents):
        ins = r.target(pc)
        ref = ins[site]
        assert ref.mnemonic=='lea' and site+7+struct.unpack_from('<i',ref.bytes,3)[0]==addr
        assert ins[site+7].op_str in ('qword ptr [r14 + 0x80], rax','qword ptr [rbx + 0x88], rax')
        assert struct.pack('<d',0.8) in r.body(pc)
        drop,once,call,display = layouts[min(1,i)]
        # The constructor's own formatting supplies the local Display address.
        assert any(x.mnemonic=='lea' and len(x.bytes)==7 and x.address+7+
                   struct.unpack_from('<i',x.bytes,3)[0]==display for x in ins.values())
        r.known(drop)
        r.known(display)
        r.edge(r.target(once),once+32,call)
        rebuilt = bytearray(raw)
        symbols = []
        for (off,_,_,(sym,*_)),dest,match in zip(entries,[drop,once,call,call],
                    ['drop_in_place','vtable.shim','7profile7factory28','7profile7factory28'],strict=True):
            assert match in sym and rel[addr+off]==dest
            symbols.append([off,sym,dest])
            struct.pack_into('<Q',rebuilt,off,dest)
        original = data[addr-8192:addr-8192+48]
        assert original==raw
        print(hex(pc),hex(site),hex(addr),rebuilt.hex())
        out.append(dict(parent=pc,site=site,table=addr,raw=raw.hex(),fields=symbols,resolved=rebuilt.hex()))
    return out

def link(obj,fragment,pc,layout,owner):
    _,sym,sec,raw = r.key.select([obj],fragment,0)
    fields,bindings = [],[]
    for off,k,a,(name,s,v,n,_) in obj.rela(sec):
        assert raw[off:off+4]==bytes(4) and a==-4 and k in (2,4,9)
        dest, = (v for f,v in layout.items() if f in name)
        assert (k==9)==(dest>=0x64df000)
        if k==2 and name.startswith('.L'):
            length = n or 8
            assert obj.data[s][v:v+length]==data[dest:dest+length]
        fields.append((off,dest+a))
        bindings.append(dict(offset=off,kind=k,addend=a,symbol=name,destination=dest,
                             resolved=rel.get(dest) if k==9 else None))
    placed = place.link(raw,pc,fields)
    expected = r.body(pc)
    assert placed==expected, (hex(pc),len(raw))
    hits = [q for q,(n,_) in r.fdes.items() if n==len(raw) and place.link(raw,q,fields)==r.body(q)]
    for j,(off,value) in enumerate(fields):
        bad = fields.copy()
        bad[j] = (off,value+1)
        assert place.link(raw,pc,bad)!=expected
    for j in range(len(raw)):
        bad = bytearray(placed)
        bad[j] ^= 1
        assert bad!=expected
    count = sum(x==y for x,y in zip(raw,expected))
    print(hex(pc),fragment,count,len(raw),len(fields),'shifts and all mutations rejected',len(hits))
    return dict(label=fragment,start=pc,size=len(raw),fde=r.fdes[pc][1],ownership=owner,
                symbol=sym,source_sha256=r.sha(src.read_bytes()),source_body_sha256=r.sha(raw),
                raw=raw.hex(),target=expected.hex(),raw_equal=count,placed_equal=len(raw),
                target_body_sha256=r.sha(expected),bindings=bindings,hits=hits),placed

def run(directory):
    r.build(directory,src,250,True)
    obj = r.build(directory,src,250)
    result = dict(target_sha256=place.SHA,tables=tables(obj),records=[],data=[])
    for name,s,v,n,_ in obj.symbols:
        if name.startswith('.Lanon'):
            literal = obj.data[s][v:v+n]
            addr, = (q for q in [0x44c834,0x43be6f,0x438af2] if data[q:q+n]==literal)
            result['data'].append([addr,literal.hex()])
    assert len(result['data'])==3 and data[0x4592b0:0x4592b8]==struct.pack('<d',1.)
    blob = bytearray()
    for drop,once,call,display in layouts:
        link(obj,'drop_in_place',drop,shared,'cross-check')
        _,_,sec,raw = r.key.select([obj],'6StringNtNt',0)
        (off,k,a,(sym,*_)), = obj.rela(sec)
        assert (off,k,a)==(16,9,-4) and 'Display3fmt' in sym
        alt = place.link(raw,display,[(off,0x64df720+a)])
        expected = r.body(display)
        assert len(raw)==len(expected)==20 and alt!=expected
        result.setdefault('display_controls',[]).append(dict(start=display,raw=raw.hex(),
            wrong=alt.hex(),target=expected.hex(),actual_slot=0x64df720))
        assert display+20+struct.unpack_from('<i',expected,16)[0]==0x64df720
        print('different formatting ABI',hex(display),alt.hex(),expected.hex())
        for frag,pc,owner in [('7profile7factory28',call,'first-party'),('vtable.shim',once,'rust-core')]:
            row,placed = link(obj,frag,pc,{**shared,'Display3fmt':display,'7profile7factory28':call},owner)
            row['offset'] = len(blob)
            result['records'].append(row)
            blob.extend(placed)
            alt = next(x for x in layouts if x[2]!=call)
            bad = [(b['offset'],{display:alt[3],call:alt[2]}.get(b['destination'],b['destination'])-4)
                   for b in row['bindings']]
            assert place.link(bytes.fromhex(row['raw']),pc,bad)!=r.body(pc)
    print('all four cross-instance substitutions rejected')
    return result,blob

a,b = sys.argv[1:]
result,blob = run(a)
assert (result,blob)==run(b)
(here/'placed.hex').write_text(blob.hex()+'\n', encoding="utf-8")
(here/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")

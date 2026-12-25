"""Predict all six routers with the entire RPC constructor and every router erased."""
from pathlib import Path
import json
import struct
import sys

sys.path.insert(0,'research/work-items/RE-009-i3910-shard-placement')
import replay as shard
from extract import only, word
from replay import link, sha

HERE = Path(__file__).resolve().parent
GROUPS = (shard.GROUPS[1][1:], shard.GROUPS[3])
ROUTES = GROUPS[0] + GROUPS[1]
HIDDEN = 0x5b57a00
OFFSETS = (220,597,616,927,1038)
assert __debug__


def erase(image, fill):
    """The EH header directory and bounding intervals stay available."""
    elf = shard.ELFFile(shard.BytesIO(image))
    segs = [(s['p_vaddr'],s['p_vaddr']+s['p_filesz'],s['p_offset']-s['p_vaddr'])
            for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
    hd = elf.get_section_by_name('.eh_frame_hdr')
    base = hd['sh_addr']
    index = {base+pc:base+f for pc,f in struct.iter_unpack('<ii',hd.data()[12:])}
    buf = bytearray(image)
    hidden = [(HIDDEN,326)]
    for group, start in zip(GROUPS,(0x305248,0x3cd90c)):
        for i,pc in enumerate(group):
            hidden += [(pc,1056),(index[pc],84),(start+68*i,68)]
    for addr,n in hidden:
        off = only(addr+d for a,b,d in segs if a <= addr and addr+n <= b)
        buf[off:off+n] = bytes([fill])*n
    return bytes(buf), hidden


class Outside(shard.Witness):
    def __init__(self, image, prior, hidden):
        super().__init__(image,prior)
        # shard.Witness also masks six other windows. Preserve this extra
        # exclusion while restoring the requested fill for the routers.
        b = bytearray(self.buf)
        for addr,n in hidden:
            off = self.offset(addr,n)
            b[off:off+n] = image[off:off+n]
        self.buf = bytes(b)
        self.text = self.read(self.t0,len(self.text))
        self.hidden = hidden

    def read(self, addr, n):
        assert all(addr+n <= a or addr >= a+length for a,length in getattr(self,'hidden',()))
        return super().read(addr,n)


def common(w, c, ext):
    # Never use the 0x5b57a00 writer pair or either of its router calls.
    d = c['data']
    mode, config = w.ref(0x1692ff0,422,'lea'),w.ref(0x15474d0,8,'mov')
    assert w.ref(0x1692ff0,110,'mov') == w.ref(0x1692ff0,444,'lea') == mode+24
    assert w.dyn[mode] == 0x1568de0 and w.dyn[w.dyn[config]] == 0x17785f0
    assert w.read(mode+24,4) == w.read(w.dyn[config]+80,4) == struct.pack('<I',3)
    out = dict.fromkeys([50,121,132,160,765,850,878],mode)
    out[439] = config
    for field, owner, offset in ((167,0x1692ff0,451),(815,0x15474d0,60)):
        vt = w.ref(owner,offset,'lea')
        loc = w.ref(owner,offset+7,'lea')
        assert vt+40 == loc and w.read(vt,40).hex() == d[str(field)]['raw']
        assert w.ref(owner,offset+23) == only(v for k,v in ext.items() if k.endswith('Once4call'))
        w.location(loc,d[str(field+7)])
        for j,method in enumerate(d[str(field)]['methods']):
            panic = method['panic']
            at = min(q for q in shard.occurrences(w.read(loc,512),bytes.fromhex(panic['raw']))
                     if w.dyn.get(loc+q) == w.dyn[loc])
            shard.extra(w,w.dyn[vt+24+8*j],method,ext,
                        {method['fields'][0][0]:w.location(loc+at,panic)})
        out[field],out[field+7] = vt,loc
    out[885],out[892] = out[167],out[174]
    out[549] = only(w.literal(bytes.fromhex(d['549'])))
    writers = {}
    for off,name,at in ((597,'open',173),(616,'hourly',192)):
        # Unique unmeasured FDE of this shape and a disjoint caller's GOT.
        pc = only(w.search(c[name]))
        slot = w.ref(0x1545d20,at)
        assert w.dyn[slot] == pc and slot == w.got(pc)
        compiled = bytes.fromhex(c[name]['body'])
        assert compiled == (shard.ITEMS/'RE-001-node115-foundation-daily-liner'/name/'body.bin').read_bytes()
        mask = {j for i,*_ in c[name]['fields'] for j in range(i,i+4)}
        actual = w.body(pc)
        assert all(x==y or i in mask for i,(x,y) in enumerate(zip(compiled,actual)))
        out[off] = slot
        writers[name] = [pc,slot,len(compiled),len(compiled)-len(mask),sha(actual)]
    return out,writers


def owners(w, c, ext):
    """Use EVM builder consumers and the outer RPC caller, never the RPC constructor."""
    trees, alternatives = {}, {}
    for width,row in c['trees'].items():
        raw = bytes.fromhex(row['body'])
        assert len(raw)==849 and word(raw,92) == 10+11*int(width)
        assert word(raw,44) == (word(raw,92)+9) & ~7
        candidates = w.search(row)
        alternatives[width] = candidates
        for addr in candidates:
            assert addr not in trees
            trees[addr] = int(width)

    def drop_tree(drop,group):
        tail, unwind = [(78,121),(85,135)][group]
        pc = w.ref(drop,tail,'jmp')
        assert w.ref(drop,unwind) == pc and pc in trees
        return pc

    def selector(caller,at,kind):
        assert w.read(at-8,5) == b'\xbe'+struct.pack('<I',kind)
        return w.ref(caller,at+1-caller)

    selected = {}
    for kind,at,load in ((26,0x38c284a,0x38c2867),(27,0x38c287c,0x38c2899),
                         (28,0x38c28ae,0x38c28c8)):
        caller = 0x38c2690
        pc = selector(caller,at,kind)
        load_fn = w.ref(caller,load+1-caller)
        assert len(w.body(load_fn)) == 736 and pc in GROUPS[0]
        selected[pc] = drop_tree(w.ref(load_fn,718),0)

    # Five complete three-route owners agree. The first and second release
    # through one tree, with the supplied third using the other tree.
    sets = {}
    for caller in (0x2abe9e0,0x2ca2550,0x51c7130,0x563cfb0,0x5a544e0):
        assert len(w.body(caller)) == 288
        first = w.ref(caller,0x59)
        assert first == w.ref(caller,0xcc)
        second,third = w.ref(caller,0x65),w.ref(caller,0x71)
        assert second == w.ref(caller,0xd8) and third == w.ref(caller,0xf4)
        assert first == drop_tree(second,1)
        last = drop_tree(third,1)
        assert trees[first] == 48 and trees[last] == 32
        sets[caller] = [first,first,last]
    # Three independent release entries share the 194-byte release's writer.
    # A pair of their normal and unwind edges name the same 48-byte drop.
    writer = w.ref(0x5b0de90,49)
    assert len(w.body(0x5b0de90)) == 194 and writer == w.ref(0x5b0de90,145)
    releases = []
    for pc in w.starts:
        if pc in shard.WINDOWS or pc == HIDDEN:
            continue
        f = w.fde[pc]
        if word(w.read(f,16),12) != 153:
            continue
        data = w.body(pc)
        if data[59] == 0xe8 and pc+64+word(data,60) == writer:
            assert w.ref(pc,60) == w.ref(pc,112) == writer
            releases.append([pc,drop_tree(pc,1)])
    assert len(releases) == 3
    pair = only({tree for _,tree in releases if trees[tree]==48})
    third = only(tree for _,tree in releases if trees[tree]==32)
    assert [pair,pair,third] in sets.values()
    blocks = selector(0x51cf360,0x51d04e1,23)
    assert blocks in GROUPS[1]
    for pc in GROUPS[1]:
        selected[pc] = third if pc==blocks else pair
    assert set(selected)==set(ROUTES) and len(set(selected.values())) == 5
    for addr in sorted(set(selected.values())):
        row = c['trees'][str(trees[addr])]
        group = int(addr in (pair,third))
        loc = w.ref((0x38edac0,0x51b50f0)[group],835,'lea')
        w.location(loc,row['location'])
        shard.extra(w,addr,row,ext,{835:loc})
    return selected,dict(candidates=alternatives,owner_trees=sets,release_trees=releases,
                         widths={pc:trees[tree] for pc,tree in selected.items()})


def unwind(w, route, pc, personality):
    # Work backwards from the immediately following *external* FDE and
    # its LSDA. No interior frame fields select the placement.
    group = only(g for g in GROUPS if pc in g)
    f = w.fde[pc]
    count = len(group)-group.index(pc)
    end = f+count*84
    after = only(a for a,v in w.fde.items() if v==end)
    d = w.read(end,21)
    assert after not in ROUTES and after == end+8+word(d,8) and d[16] == 4
    cie = end+4-word(d,4)
    lsda = end+17+word(d,17)-count*68
    expect = bytearray.fromhex(route['cie'])
    shard.put(expect,19,personality-(cie+19))
    assert w.read(cie,len(expect)) == expect
    frame = bytearray.fromhex(route['fde'])
    assert len(frame)==84 and word(frame,12)==1056 and len(bytes.fromhex(route['lsda']))==68
    for offset,value in ((4,f+4-cie),(8,pc-f-8),(17,lsda-f-17)):
        shard.put(frame,offset,value)
    assert (lsda,68) in w.hidden and (f,84) in w.hidden
    return dict(successor=after,cie=cie,fde=f,lsda=lsda,frame=frame.hex())


def predict(image,hidden,c,prior):
    """Only data from the masked image and Rust compiler records reach this step."""
    w = Outside(image,prior,hidden)
    # The new profiles retain the previous code shape and all unwind data.
    old = prior['route48']
    route = c['route']
    assert all(route[k] == old[k] for k in ('body','cie','fde','lsda'))
    assert len(route['fields']) == len(old['fields']) == 37
    expected = {220:'shard_router6LOOKUP',597:'10open_daily',616:'11into_hourly'}
    for orig,cur in zip(old['fields'],route['fields']):
        assert orig[:3]+orig[4:] == cur[:3]+cur[4:]
        if orig[0] in expected:
            assert cur[3].endswith(expected[orig[0]])
        else:
            assert orig == cur
    assert c['data'] == dict(prior['route_data'],debug=prior['debug'],drop_table=prior['drop_table'])
    ext,_ = shard.external(w,prior)
    families,pools = shard.router_tables(w,prior,ext)
    same,writers = common(w,c,ext)
    trees,proof = owners(w,c,ext)
    proof.update(pools=pools,writers=writers,witnesses=w.proofs,helpers=w.extras)
    records,placed = [],b''
    for pc in ROUTES:
        group = only(i for i,g in enumerate(GROUPS) if pc in g)
        family = min(families,key=lambda g:abs(pc-g[534]))
        assert family==families[group]
        local = {**same,**family,1038:trees[pc]}
        body,fields = link(pc,route,lambda off,s:local[off] if off in local else ext[s])
        assert len(body)==1056
        records.append(dict(pc=pc,sha256=sha(body),fields=fields,
                            unwind=unwind(w,route,pc,ext["rust_eh_personality"])))
        placed += body
    return dict(target=shard.DIGEST,proof=proof,records=records,placed_sha256=sha(placed)),placed


def run(image,c):
    assert sha(image)==shard.DIGEST
    prior = json.loads((shard.HERE/'compiler.json').read_bytes())
    zero = predict(*erase(image,0),c,prior)
    shard.Witness.calls.cache_clear()
    other = predict(*erase(image,0xcc),c,prior)
    shard.Witness.calls.cache_clear()
    assert zero == other
    return zero


if __name__ == '__main__':
    c = json.loads(Path(sys.argv[1]).read_bytes())
    image = Path('artifacts/node/115/hl-node').read_bytes()
    evidence,placed = run(image,c)
    out = Path(sys.argv[2])
    out.mkdir()
    (out/'placed.bin').write_bytes(placed)
    (out/'comparison.json').write_text(json.dumps(evidence,sort_keys=True,separators=(',',':'))+'\n')
    print('Identical predictions under both erasures',sha(placed))

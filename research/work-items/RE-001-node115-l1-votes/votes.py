"""RE-001 #3929. Check paired dispatch roots, their operands and their shared callees."""
import json
import sys
from io import BytesIO
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-envelope'))
from verify import own, check, sha, extract, cfi, symbols, dest, ELFFile, compare

# Key vote, address vote, common caller, two wrappers, completion, third caller.
PAIRS = {
    'direct': (0x283cc50,0x285eb90,0x2bdbaa0,0x2c14de0,0x2c0d630,0x2c00e90,0x2beecd0),
    'timed': (0x5869820,0x58c32f0,0x55f99b0,0x5517080,0x5533a10,0x54ee070,0x54cae80),
    'recording': (0x5869b50,0x58c2f60,0x55faa80,0x552ea80,0x54fc9f0,0x54ee690,0x54ca6b0),
}
ADD, KEY, CREDIT = 0x44d6400, 0x36ca5b0, 0x44d6680
DIFF = [111,113,119,121]


def save(name, raw):
    if sys.argv[1:]==['--write']:
        (HERE/name).write_bytes(raw)
    check((HERE/name).read_bytes()==raw, name)
    print(name, sha(raw))


def objects(build, router):
    result = {}
    for path in (ROOT/'work/l1-votes'/build/router).glob('probe.*.rcgu.o'):
        raw = path.read_bytes()
        if not raw.startswith(b'\x7fELF'):
            continue
        obj = ELFFile(BytesIO(raw))
        for sym in symbols(obj).iter_symbols():
            for name in ['4vote','10by_address','6finish']:
                if '5probe'+name+'17h' in sym.name and sym['st_size']:
                    check(name not in result, name)
                    result[name] = obj, sym
    check(len(result)==3,router)
    return result


def key_stores(body, target):
    return (body[109:117]==target[117:125] and body[117:125]==target[109:117]
            and target[109:125].hex()=='0f118424830100000f118c2493010000')


def probe(im, fdes, build, router):
    found = objects(build,router)
    rows = []
    key, address, _, _, _, finish, _ = PAIRS[router]
    for a,n,name in [(key,812,'4vote'),(address,903,'10by_address')]:
        obj,sym = found[name]
        body, rels = extract(obj,sym)
        check(fdes[a]['end']==a+n and len(body)==n, 'extent')
        target = im.data[im.offset(a):im.offset(a)+n]
        stats = compare(body,target,rels)
        check(stats['non_relocation_difference_offsets']==(DIFF if a==key else []) and
              stats['relocation_qualified']==(a==address),hex(a))
        if a==key:
            # Pair of disjoint 16-byte stores. Neither store is a relocation.
            check(key_stores(body,target),'key stores')
        first = ('resolve',47,0x64e6478,KEY) if a==key else ('memcmp',78,0x64dfb50,None)
        bindings = [first,('add',250 if a==key else 373,0x64e6a30,ADD),
                    (found['6finish'][1].name,515 if a==key else 657,finish,finish)]
        for j,(r,(label,i,to,fn)) in enumerate(zip(rels,bindings,strict=True)):
            check(r['offset']==i and r['addend']==-4 and label in r['symbol']
                  and body[i:i+4]==bytes(4) and dest(target,a,i)==to,r)
            if label=='memcmp':
                check(r['type']==9 and body[i-3:i].hex()=='4c8b3d' and bytes.fromhex('41ffd7') in body,r)
            elif j<2:
                check(r['type']==9 and body[i-2:i]==b'\xff\x15',r)
                if fn:
                    check(im.relative[to]==fn,r)
            else:
                check(r['type']==4 and body[i-1]==232,r)
            if fn:
                check(fn in fdes and fdes[fn]['end']>fn,r)
            check(i in compare(body,target,rels[:j]+rels[j+1:])['non_relocation_difference_offsets'],r)
        mask = {i for r in rels for i in range(r['offset'],r['offset']+4)}
        for i in range(n):
            bad = bytearray(target)
            bad[i] ^= 1
            same = compare(body,bad,rels)['non_relocation_difference_offsets']==stats['non_relocation_difference_offsets']
            moved = any(dest(bad,a,k)!=v for _,k,v,_ in bindings)
            # At an existing difference, compare the differing bytes themselves too.
            if i in DIFF and a==key:
                check(not moved and not key_stores(body,bad),i)
            else:
                check(same==moved==(i in mask),i)
        rows.append(dict(start=a,end=a+n,router=router,symbol=sym.name,source_hex=body.hex(),
                         target_hex=target.hex(),relocations=rels,bindings=bindings,
                         unwind=cfi(obj,sym,im,fdes[a]),**stats))
    return rows


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA,'target')
    fdes = {r['start']:r for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    elf = ELFFile(BytesIO(im.data))
    imp, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
            if r['r_offset']==0x64dfb50]
    check(imp['r_info_type']==6 and not imp['r_addend'] and
          elf.get_section_by_name('.dynsym').get_symbol(imp['r_info_sym']).name=='memcmp','memcmp')
    print(own.SHA)
    records = []
    for router in PAIRS:
        pair = probe(im,fdes,'first',router)
        check(pair==probe(im,fdes,'second',router),router)
        records.extend(pair)
        for r in pair:
            print(router,hex(r['start']),r['bytes'],r['raw_equal_bytes'],
                  r['equal_non_relocation_bytes'],r['non_relocation_difference_offsets'])
    # The unplaced direct and timed bodies are indistinguishable, but finish differs.
    for i in (0,1):
        x,y,z = records[i::2]
        check(x['source_hex']==y['source_hex']!=z['source_hex'] and
              x['bindings'][-1][-1]!=y['bindings'][-1][-1],i)
    save('comparison.json',(json.dumps(dict(sha256=own.SHA,records=records),indent=2, sort_keys=True)+'\n').encode())

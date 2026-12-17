"""Compare Rust outputs with the selected #115 paths. Run from the repository root."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
import subprocess
import sys

from replay import (HERE, Home, IPv4Address,
                    REAL, SKIP, START, require, x)

IP = IPv4Address('192.0.2.19')
SIG = bytes.fromhex('000102030405060708090a0b0c0d0e0fbaadcafe')
KEY = bytes([11])*20


def case(chain=3,tag=0,signer=SIG,flag=1,ip=IP,storage=0,table=(),keys=(),ips=(),script='p'):
    word = int.from_bytes(bytes([flag])+ip.packed+b'\xff\x03\x88','little')
    return tuple(map(str,(chain,tag,signer.hex(),f'{word:016x}',storage,
                          ','.join((k+v).hex() for k,v in table),
                          ','.join(k.hex() for k in keys),','.join(map(str,ips)),script)))


def cases(keys):
    for n in range(256):
        yield case(tag=n,keys=[KEY],table=[(KEY,SIG)])
        yield case(chain=0,tag=1,flag=n,ips=[IP])
    for chain,tag,flag in product(range(4),(0,1),(2,3)):
        yield case(chain,tag,flag=flag,script='pprprpu')
    for n in range(20):
        changed = SIG[:n]+bytes([SIG[n]^128])+SIG[n+1:]
        yield case(signer=changed,keys=[KEY],table=[(KEY,SIG)])
        yield case(signer=changed,table=[(keys[0x64fdb30][0],SIG)])
        k = KEY[:n]+bytes([KEY[n]^1])+KEY[n+1:]
        yield case(keys=[k],table=[(KEY,SIG)])
    for chain,slot in enumerate((0x64fdb50,0x64fdb70,0x64fdb30),1):
        for other in keys.values():
            for key in other:
                yield case(chain=chain,flag=0,table=[(key,SIG)])
        for storage in ('T',0,5):
            for i in range(5):
                table = [(k,SIG if i==j else bytes([3-j])*20) for j,k in enumerate(keys[slot])]
                yield case(chain=chain,storage=storage,table=table,ips=[IP])
            yield case(chain=chain,storage=storage,table=[(k,SIG) for k in keys[slot]])
    for tag in (0,1):
        for ip in [IPv4Address(0),IPv4Address(2**32-1),IP,IPv4Address('127.0.0.1')]:
            for script in ('p','prp','rrp','ppp','pu','prprpu'):
                yield case(tag=tag,ip=ip,script=script)
    many = [bytes([b])*20 for b in range(1,18)]
    for i in range(len(many)+1):
        rows = [(k,SIG if i==j else bytes([j])*20) for j,k in enumerate(many)]
        for storage in ('T',0,7,18):
            yield case(storage=storage,table=rows,keys=[bytes(20),*many],script='prp')
        yield case(storage='T',table=rows,keys=[many[i%17]],ips=[IP])
    for key in keys[0x64fdb30]:
        rows = [(b,k) for b,k in zip(many,many)]
        rows.append((key,SIG))
        yield case(table=rows,storage='T',flag=0)
    ips = [IPv4Address(bytes([b,0,1,255-b])) for b in range(1,20)]
    for ip in [*ips,IP,IPv4Address(0),IPv4Address(2**32-1)]:
        yield case(ip=ip,ips=ips,keys=[KEY],table=[(KEY,SIG)])
    yield case(keys=[KEY],table=[(KEY,SIG)],ips=[IP])
    yield case(keys=[KEY],table=[(KEY,SIG)],ips=[IPv4Address('19.2.0.192')])
    yield case(keys=[KEY],storage='T')
    yield case(storage='T')
    yield case()


def mutations(keys):
    hit = case(keys=[KEY],table=[(KEY,SIG)])
    main = case(table=[(keys[0x64fdb30][0],SIG)],flag=0)
    ip = case(keys=[KEY],table=[(KEY,SIG)],ips=[IP])
    for pc,old,new,f in [
        (0x5a6cfcc,1,0,main),(0x5a6cfd5,17,16,main),(0x5a6cfdd,1,2,main),
        (0x5a6d03a,0x74,0x75,main),(0x5a6d05d,1,2,ip),(0x5a6d067,8,7,ip),
        (0x5a6d2b3,0x18,0x17,ip),(0x4fc4126,1,0,main),(0x4fc40f4,0x74,0x75,main),
        (0x3ced24a,0x4c,0x4b,main),(0x3ced253,0x3c,0x3d,main),(0x3ced25e,1,0,main),
        (0x4facb35,1,0,hit),(0x4facb3e,17,16,hit),(0x4facb47,1,2,hit),
        (0x4facc1e,0xa2,0xa3,hit),(0x4facc27,0x82,0x83,hit),(0x4facc30,0x92,0x91,hit),
        (0x4facc4c,0xff,0xfe,hit),(0x4facc50,0x75,0x74,hit),
        (0x3c3f6f0,0x4c,0x4b,hit),(0x3c3f6f9,0x3c,0x3d,hit),
        (0x5bb7ff3,0x80,0,hit),(0x5bb9305,4,5,hit),
        (0x46e83ea,0x76,0x77,main),
        (0x46e801a,0x11,0x12,case(chain=1,table=[(keys[0x64fdb50][0],SIG)],flag=0)),
        (0x46e87ea,0xfe,0xfd,case(chain=2,table=[(keys[0x64fdb70][0],SIG)],flag=0)),
    ]:
        yield pc,old,new,f


def controls(im,m,rows,actual):
    results = []
    for pc,old,new,fields in mutations(m.keys):
        require(m.read_code(pc,1)==bytes([old]),f'original at {pc:x}')
        index = rows.index(fields)
        mutant = Home(im,{pc:new})
        changed = mutant.evaluate(fields)
        require(pc in mutant.patches and any(p<=pc<p+i.size for p,i in mutant.cache.items()
                                            if p in mutant.seen),f'unvisited {pc:x}')
        require(changed!=actual[index],f'insensitive {pc:x}')
        results.append([hex(pc),old,new,index,changed])
    return results


def evidence(im,m):
    rel = im.relative()
    symbols = im.named['.dynsym']['offset']
    strings = im.named['.dynstr']['offset']
    imports = {}
    for slot,kind,_,sym in im.relocations():
        if slot in (0x64df508,0x64df568,0x64dfb50):
            require(kind==6,'dynamic function slot')
            at = symbols+24*sym
            name = strings+int.from_bytes(im.blob[at:at+4],'little')
            imports[hex(slot)] = im.blob[name:im.blob.index(0,name)].decode()
    require(imports=={'0x64df508':'memcpy','0x64df568':'memmove','0x64dfb50':'memcmp'},'GOT')
    require(rel[0x64e7448]==START,'launch target')
    for pc in (0x2aecd56,0x2cb8376):
        require(m.raw(pc,6)==b'\xff\x15'+(0x64e7448-pc-6).to_bytes(4,'little'),'launcher call')
    fdes = {}
    for pc in sorted(REAL|{0x2aeaef0,0x2cb6500,0x46e7e30,0x1680bd0,0x1680e80}):
        _,end = im.exact_fde(pc)
        seen = [a for a in m.seen if pc<=a<end and a not in SKIP]
        fdes[hex(pc)] = {'end':hex(end),'sha256':sha256(m.raw(pc,end-pc)).hexdigest(),
                         'sites':len(seen),'visited_bytes':sum(m.cache[a].size for a in seen)}
    return {
        'input':x.SHA256,'imports':imports,'fde_observations':fdes,
        'callers':['0x2aecd56','0x2cb8376'],
        'relocations':{hex(k):hex(v) for k,v in {**m.relocated,0x64e7448:START,
                                                0x6493698:rel[0x6493698]}.items()},
        'assumed_edges':{hex(a):hex(b) for a,b in SKIP.items()},
        'locations':{hex(a):im.location(a,rel) for a in
                     (0x64b8a98,0x64b8ab0,0x64b8ae8,0x64b8b00,0x649f978,0x649f990,0x6493830,0x64b81a8)},
        'keys':{hex(slot):[key.hex() for key in ks] for slot,ks in m.keys.items()},
    }


def main():
    im = x.load_image()
    m = Home(im)
    rows = list(dict.fromkeys(cases(m.keys)))
    raw = ''.join('\t'.join(row)+'\n' for row in rows).encode()
    actual,lookups = [],[]
    for fields in rows:
        actual.append(m.evaluate(fields))
        lookups.append(','.join(k.hex() for k in m.lookups))
    wanted = ('\n'.join(actual)+'\n').encode()
    values = evidence(im,m)
    values['changes'] = controls(im,m,rows,actual)
    values['cases'] = len(rows)
    values['outcomes'] = dict(Counter(r.split('\t')[2].split(':')[0] for r in actual))
    values['lookups_sha256'] = sha256(('\n'.join(lookups)+'\n').encode()).hexdigest()
    files = {'cases.tsv':raw,'target.tsv':wanted,
             'records.json':(json.dumps(values,indent=2,sort_keys=True)+'\n').encode()}
    print(x.SHA256,'cases',len(rows),'controls',len(values['changes']))
    print('visited instruction addresses',sum(r['sites'] for r in values['fde_observations'].values()))
    print(values['outcomes'])
    outputs = []
    for root in sys.argv[1:3]:
        driver = HERE.parents[2]/root/'target/release/verify-peer'
        observed = subprocess.run([driver],input=raw,capture_output=True,check=True,timeout=60).stdout
        require(observed==wanted,'comparison '+str(driver))
        outputs.append(observed)
        print(root,sha256(driver.read_bytes()).hexdigest(),len(observed),'output bytes',sha256(observed).hexdigest())
    require(len(outputs)==2,'two builds')
    files['rust.tsv'] = outputs[0]
    for name,data in files.items():
        if sys.argv[3:]==['--record']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)
    print('Both comparisons and the retained observations agree.')


if __name__=='__main__':
    main()

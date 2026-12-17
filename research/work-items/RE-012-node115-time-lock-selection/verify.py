"""Replay the node-side alerter startup and compare two offline builds."""
from hashlib import sha256
from itertools import product
import json
import subprocess
import sys

from replay import HERE, REAL, WORKER, Launch, require, x


def encode(text):
    if text is None:
        return '-'
    return (text.encode() if isinstance(text,str) else text).hex()


def case(chain=3,tag=0,switch=None,left='-',active=None,right='-',other=None):
    return (str(chain),str(tag),encode(switch),left,encode(active),right,encode(other))


SAMPLE = 'f9.json,f007.json,f+10.json,f1.json,f10.json,d31.json,f-2.json'
MAX = '18446744073709551615'
LARGE = 'f'+MAX+'.json,f'+str(2**64)+'.json,f0.json'


def cases():
    for tag in range(256):
        yield case(tag=tag)
    for chain,tag,switch in product(range(4),(0,2,255),(
        None,'true','false',' \ttrue\r\n',' false ','true false','null','"true"','1',
        'tr','',b'\xff','\u2003true','true\u00a0','truE','False','[]')):
        yield case(chain,tag,switch)
    for a,b in product(['-','','!',SAMPLE,LARGE,'f0.json','f-1.json,d6.json',
                        'f+1.json,f00001.json,l51.json,d99.json',
                        'f2.JSON,f2.dat,f+.json,f.json,f 4.json,f+0.json'],repeat=2):
        yield case(left=a,active='71' if a not in ('-','!') else None,
                   right=b,other='+09' if b not in ('-','!') else None)
    for text in [None,'',' ','01','+1','-1','+','-','\t','1.0','1\n2',MAX,'+'+MAX,
                 str(2**64),'1844674407370955161500x','1844674407370955162a',
                 '0'*37+'13','０','\u202f+7\u205f','\u3000'+MAX+'\u00a0',b'\x80',b'1\0']:
        yield case(left=SAMPLE,active=text,right=LARGE,other=text)
    for n in (1,2,4,5,10,11,12,15,16,17,20,21,22,23):
        yield case(left=','.join(f'f{i}.json' for i in range(n)),
                   right=','.join(f'f{i:03d}.json' for i in range(n)))
    for n in (0,1,3,8,9,10,11,99,100,998,999,1000,1001,9999,10000,99999,
              10**16-1,10**16,2**31,2**32,2**63,2**64-1,2**64,2**64+1):
        yield case(left=f'f{n}.json',active=str(n),right=f'f+00{n}.json',other=f' +{n}\t')
    yield case(left=SAMPLE,active='+12')
    yield case(left=LARGE,active=MAX)
    yield case(left='f7.json,f10.json')
    yield case(left='f+16.json')
    yield case(left='f10.json')
    yield case(left='!',right='!')


def controls(m,rows):
    default = case()
    yes = case(chain=0,switch='true')
    no = case(switch='false')
    pair = case(left='f7.json,f10.json')
    big = case(left=LARGE,active=MAX)
    small = case(left=SAMPLE,active='+12')
    changes = []
    for pc,old,new,row in [
        (0x5a69efb,3,2,case(switch='1')),
        (0x5a69f04,2,0,default),
        (0x5a69f05,0x75,0x74,default),
        (0x5a69f15,3,2,default),
        (0x5a69f1b,0x84,0x85,no),
        (0x5a69f29,1,0,yes),
        (0x5a69f2b,0x85,0x84,yes),
        (0x525f980,0x74,0x73,yes),
        (0x525f9ef,0x65,0x66,yes),
        (0x525f9ec,1,0,yes),
        (0x525f97a,0x66,0x67,no),
        (0x52586f8,32,31,case(switch=' false ')),
        (0x5a69f4a,0x85,0x84,default),
        (0x5aab095,1,0,default),
        (0x15625ce,0x73,0x72,pair),
        (0x156863f,43,44,case(left='f+16.json')),
        (0x1568673,0xd0,0xd1,case(left='f10.json')),
        (0x1568676,9,6,pair),
        (0x15686a1,10,11,big),
        (0x5961be7,0xd0,0xd1,case(left='f10.json')),
        (0x5961c1d,10,9,big),
        (0x5a69ff3,0xf8,0xf0,pair),
        (0x5a6a252,43,44,small),
        (0x5a6a286,0xd0,0xd1,small),
        (0x5a6a289,9,1,small),
        (0x5a6a2d0,10,9,big),
        (0x5a6a2e6,10,9,big),
        (0x5a6a2f4,0x73,0x72,big),
        (0x150cbda,32,31,case(left='f10.json',active='10',right='f+0010.json',other=' +10\t')),
    ]:
        require(m.read_code(pc,1)==bytes([old]),f'operand {pc:x}')
        changed = Launch(m.image,{pc:new})
        output = changed.evaluate(row)
        require(any(p<=pc<p+i.size for p,i in changed.cache.items() if p in changed.seen),
                f'not visited {pc:x}')
        require(output!=m.evaluate(row),f'no change {pc:x}')
        changes.append([hex(pc),old,new,rows.index(row),output])
    return changes


def evidence(m):
    from bodies import cli, LIMITED
    im = m.image
    for slot,symbol in ((0x64df508,'memcpy'),(0x64df9f8,'bcmp')):
        require(cli.imported(im,slot,'.rela.dyn',6)==symbol,'import')
    for pc in (0x2aebe8a,0x2cb74aa):
        require(m.raw(pc,2)==b'\xff\x15' and cli.rel32(m.raw(pc,6),pc,2)==0x64e7420,'caller')
    callers = (0x5a69d90,0x5a6a14b,0x5a6a3ad,0x5a3607c,0x5a365d9,0x5a36a5f,
               0x5a3780b,0x5a37f09,0x5a38564,0x5a388bb)
    for pc in callers:
        require(m.raw(pc,3)==b'\x48\x8d\x05' and cli.rel32(m.raw(pc,7),pc,3)==LIMITED,'warning')
    for pc,va,text in ((0x5a35fca,0x93add8,b'visor_staging_NOT_READY_FOR_USE'),
                       (0x5a35fd1,0x93adf7,b'validator-publisher/visor_staging_NOT_READY_FOR_USE')):
        require(cli.rel32(m.raw(pc,7),pc,3)==va and m.raw(va,len(text))==text,'staging')
    require(m.raw(0x5a35fbc,10).hex()=='ba1f000000b833000000','staging lengths')
    require(m.raw(0x64b87e8,16)==bytes.fromhex('18000000000000000800000000000000'),'task layout')
    rel = im.relative()
    slots = (0x64b8780,0x64b87c8,0x64b88c0,0x64b88d8,0x64b88f0,0x64b6800)
    fdes = {}
    for pc in sorted(REAL|{WORKER,0x2aeaef0,0x2cb6500,0x150bad0,0x15021d0,0x1540a40,
                           0x15b5b00,0x15b59e0,0x153f900,0x1500a60,0x1500d20,0x1500b90,0x5a2e340,LIMITED}):
        _,end = im.exact_fde(pc)
        sites = [a for a in m.seen if pc<=a<end]
        fdes[hex(pc)] = dict(end=hex(end),sha256=cli.digest(m.raw(pc,end-pc)),sites=len(sites),
                              visited_bytes=sum(m.cache[a].size for a in sites))
    return dict(input=x.SHA256,formatter_references=list(map(hex,callers)),
                fde_observations=fdes,locations={hex(s):im.location(s,rel) for s in slots},
                relocations={hex(k):hex(v) for k,v in {**m.relocated,0x64e0918:0x64f06c0}.items()})


def main():
    from bodies import check
    m = Launch(x.load_image())
    rows = list(dict.fromkeys(cases()))
    raw = ''.join('\t'.join(row)+'\n' for row in rows).encode()
    expected = [m.evaluate(row) for row in rows]
    wanted = ('\n'.join(expected)+'\n').encode()
    info = evidence(m)
    info.update(cases=len(rows),both_workers=sum('publisher-visor' in line for line in expected),
                changes=controls(m,rows))
    print(x.SHA256,'cases',len(rows),'both workers',info['both_workers'],'controls',len(info['changes']))
    print('visited instruction addresses',sum(r['sites'] for r in info['fde_observations'].values()))
    outputs = []
    for path in sys.argv[1:3]:
        root = HERE.parents[2]/path
        driver = root/'target/release/verify-peer'
        result = subprocess.run([driver],input=raw,capture_output=True,check=True,timeout=90).stdout
        require(result==wanted,'Rust comparison')
        records,source = check(m.image,root)
        outputs.append((records,source,result))
        print(path,sha256(driver.read_bytes()).hexdigest(),len(result),'output bytes',sha256(result).hexdigest())
    require(len(outputs)==2 and outputs[0]==outputs[1],'two builds')
    records,source,result = outputs[0]
    for row in records:
        print(hex(row['start']),row['comparison'])
    info['records'] = records
    files = {'records.json':(json.dumps(info,indent=2,sort_keys=True)+'\n').encode(),
             'rebuilt.hex':source.hex().encode()+b'\n','cases.tsv':raw,'target.tsv':wanted,'rust.tsv':result}
    for name,data in files.items():
        if sys.argv[3:]==['--record']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)
    print('Both comparisons and the retained observations agree.')


if __name__=='__main__':
    main()

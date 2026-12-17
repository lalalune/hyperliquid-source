"""Compare ordered monitor effects and the two retained counters."""
import json
from hashlib import sha256
from itertools import product
import subprocess
import sys

from monitor import HERE, REAL, WORKER, Monitor, require, x
from bodies import cli

MAX = 2**64-1


def case(c=3,t=0,last=0,active=0,latest=0,q=0,f='-',base='-',files='-'):
    return tuple(map(str,(c,t,last,active,latest,q,f,base,files)))


def cases():
    for c,t,b in product(range(4),range(2),['-','fixture:root/']):
        yield case(c,t,base=b)
        yield case(c,t,5,3,7,1,base=b)
        yield case(c,t,5,3,'-',base=b,files='2:255,3:1,4:2')
    for t,active,code in product([0,1],[0,2,3,11],list(range(48))+[255]):
        yield case(t=t,active=active,files=f'10:2,2:{code},1:4')
    for t,q,f in product([0,1],[0,1],['-','P','U','R','W',*(f'{kind}{i}' for kind in 'FVS' for i in (1,2,3))]):
        yield case(t=t,latest=3,q=q,f=f)
        yield case(t=t,latest=3,q=q,f=f,active=2,files='4:9,5:0,7:255')
    for n in [0,1,9,10,99,100,999,1000,9999,10000,99999999,10**8,10**16,2**32,2**63,MAX-1,MAX]:
        for q in [0,1]:
            yield case(last=max(0,n-1),active=n,latest=n,q=q)
        yield case(files=f'{n}:9')
        yield case(files=f'{n}:2',f='W')
    for f in ('-',f'S{MAX}',f'V{MAX}'):
        yield case(last=MAX,latest=MAX,q=1,f=f)
    for files in ['2:255,3:0,4:2','2:255,4:2','1:0,2:255,3:6,4:7','+2:1,02:0,2:255,7:2',
                  '3:1,2:0,10:255,4:9,5:8','3:1,2:2,10:255,4:9,5:8',
                  '4:2,04:0,+4:0','0:255,1:255','0002:2,3:9','+4:0,10:0,4:4,3:255']:
        yield case(files=files)
    for t in [0,1]:
        yield case(t=t,latest=1,q=1)
        yield case(t=t,latest=3,f='V2')
    for row in edits():
        yield row[-1]


def edits():
    hit = case(files='2:2')
    due = case(files='2:9')
    return [
        (0x5a35fbd,31,30,case()),
        (0x5a35fc2,51,50,case(t=1)),
        (0x5a360d0,0x44,0x45,case(latest=2)),
        (0x5a360d6,0x87,0x83,case(latest=1)),
        (0x5a360f6,0,1,case(latest=3)),
        (0x5a36185,0x84,0x85,case(latest=2)),
        (0x5a364ff,0x83,0x86,case(latest=3)),
        (0x5a36656,0x45,0x44,case(t=1)),
        (0x5a36991,0x84,0x85,case(f='U',files='2:2')),
        (0x5a36da1,0x85,0x84,case(files='1:255')),
        (0x5a36e54,1,0,case(files='2:0')),
        (0x5a36e58,0xec,0xed,case(files='2:1')),
        (0x5a36e61,0x74,0x75,hit),
        (0x5a37a8e,0x72,0x76,case(active=2,files='2:2')),
        (0x5a37cb4,0x84,0x85,case(files='1:6,2:2')),
        (0x5a381d9,0x74,0x75,hit),
        (0x5a3825b,0x80,0x81,due),
        (0x5a3825b,0x80,0x7f,case(files='2:17')),
        (0x5a382f8,0x84,0x85,due),
        (0x5a38809,0x84,0x85,case(f='W',files='2:2')),
        (0x5a38997,0x73,0x77,due),
        (0x5a389ef,0x75,0x74,case(files='2:1')),
        (0x5a389f5,0x84,0x85,case(files='2:8')),
    ]


def controls(m,rows,expected):
    changes = []
    for pc,old,new,row in edits():
        require(m.read_code(pc,1)==bytes([old]),f'old {pc:x}')
        changed = Monitor(m.image,{pc:new})
        i = rows.index(row)
        result = changed.evaluate(row)
        require(any(p<=pc<p+ins.size for p,ins in changed.cache.items() if p in changed.seen),
                f'unvisited {pc:x}')
        require(result!=expected[i],f'no change {pc:x}')
        changes.append([hex(pc),old,new,i,result])
    return changes


def evidence(m):
    im = m.image
    rel = im.relative()
    for slot,symbol in ((0x64e1248,'clock_gettime'),(0x64e11e8,'clock_nanosleep'),(0x64df508,'memcpy')):
        require(cli.imported(im,slot,'.rela.dyn',6)==symbol,'import')
    for pc,name in [(0x51ae6e2,b'seen_time'),(0x51ae75f,b'binary_hash'),
                    (0x51ae7f4,b'socially_verified'),(0x51ae81a,b'quorum_verified')]:
        require(m.raw(pc,3)==bytes.fromhex('488d35') and
                m.raw(cli.rel32(m.raw(pc,7),pc,3),len(name))==name,'field')
    for pc,code in [(0x15a2c59,'48c70302000000'),(0x15a3374,'48c70302000000'),
                    (0x5a3617c,'83bc24c002000002'),(0x526c03a,'4180e501'),
                    (0x526c28f,'4531ed'),(0x526bffd,'88432c44886b2d'),
                    (0x51ae7f0,'488d4b2c'),(0x51ae816,'4883c32d')]:
        require(m.raw(pc,len(code)//2).hex()==code,'tag and field widths')
    locations = {hex(s):im.location(s,rel) for s in range(0x64b8798,0x64b8920,8) if rel.get(s)==0x43bec9}
    hashes = {}
    for pc in sorted(m.real|{0x15880c0,0x15a20a0,0x15a12e0,0x1535930,0x1561970,0x1502b80,0x50dee20,
                              0x50dcaa0,0x51ae690,0x5258aa0,0x526b810,0x4ef71b0,0x2eabce0,
                              0x2eabb50,0x57a6f10,0x5bb78f0,0x156d7f0,0x15024a0,0x1502da0,0x4e03b50}):
        _,end = im.exact_fde(pc)
        sites = [a for a in m.seen if pc<=a<end]
        if sites or pc not in m.real:
            hashes[hex(pc)] = dict(end=hex(end),sha256=cli.digest(m.raw(pc,end-pc)),sites=len(sites),
                                   visited_bytes=sum(m.cache[a].size for a in sites))
    return dict(input=x.SHA256, fdes=hashes, locations=locations,
                relocations={hex(k):hex(v) for k,v in m.relocated.items()})


def main():
    m = Monitor(x.load_image())
    rows = list(dict.fromkeys(cases()))
    raw = ''.join('\t'.join(row)+'\n' for row in rows).encode()
    expected = [m.evaluate(row) for row in rows]
    wanted = ('\n'.join(expected)+'\n').encode()
    info = evidence(m)
    info.update(cases=len(rows),saves=sum('|A' in line for line in expected),
                changes=controls(m,rows,expected))
    print(x.SHA256,'cases',len(rows),'active writes attempted',info['saves'],'controls',len(info['changes']))
    print('worker',info['fdes'][hex(WORKER)],'all visited addresses',len(m.seen))
    outputs = []
    for path in sys.argv[1:3]:
        root = HERE.parents[2]/path
        driver = root/'target/release/verify-peer'
        result = subprocess.run([driver],input=raw,capture_output=True,check=True,timeout=90).stdout
        require(result==wanted,'Rust comparison')
        outputs.append(result)
        print(path,sha256(driver.read_bytes()).hexdigest(),len(result),'output bytes',sha256(result).hexdigest())
    require(len(outputs)==2 and outputs[0]==outputs[1],'two builds')
    files = {'records.json':(json.dumps(info,indent=2,sort_keys=True)+'\n').encode(),
             'cases.tsv':raw,'target.tsv':wanted,'rust.tsv':outputs[0]}
    for name,data in files.items():
        if sys.argv[3:]==['--record']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)
    print('Both monitor comparisons and retained results agree.')


if __name__=='__main__':
    main()

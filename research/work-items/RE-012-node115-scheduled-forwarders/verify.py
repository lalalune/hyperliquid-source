"""Replay node #115 date comparisons, timer arguments and suspended workers."""
from hashlib import sha256
from itertools import product
import json
import subprocess
import sys

from replay import HERE, REAL, WORKERS, Forward, require, x

ZERO = '2026-07-05T00:00:00'
LATER = '2026-07-05T00:00:01'
FRACTION = ZERO+'.125'
LONG = '2027-07-05T00:00:00'
PAST = '-0001-12-31T23:59:59'


def item(due=LATER,now=ZERO,r=0,w=0):
    return f'{r},{w},{due},{now}'


def case(k,*items,fail=0,close=0):
    return (str(k),str(fail),str(close),*items)


def cases():
    pairs = [
        (PAST,'0000-01-01T00:00:00'),(LONG,ZERO),(ZERO,FRACTION),
        ('+262142-12-31T23:59:59.999999999','-262143-01-01T00:00:00'),
        ('2000-03-01T00:00:00','1900-02-28T23:59:59.999999999'),
        ('2028-02-29T12:00:00','2028-02-28T12:00:00'),
        ('2016-12-31T23:59:60.8','2016-12-31T23:59:59.9'),
        ('2017-01-01T00:00:00','2016-12-31T23:59:60.5'),
        ('2026-01-01T00:00:00.000000001','2025-12-31T23:59:59.999999999'),
    ]
    for k in range(3):
        for r,w,fail in product((0,1,3),(0,1,2),(0,1,2,3)):
            yield case(k,item(FRACTION,ZERO,r,w),item(ZERO,LATER,w,r),
                       item(LONG,LATER,r,w),fail=fail,close=w)
            yield case(k,item(ZERO,ZERO,r,w),item(LATER,FRACTION,w,r),
                       item(FRACTION,LONG,r,w),fail=fail,close=r)
        for r in range(4):
            yield case(k,close=r)
        for due,now in pairs:
            for a,b in ((due,now),(now,due)):
                yield case(k,item(a,b,1,1))
                yield case(k,item(a,b),item(a,a),item(b,a),fail=2)
        for nano in [0,1,2,3,7,10,11,99,100,101,499,500,501,999,1000,65535,65536,1000000,
                     118000000,137000000,249999999,250000000,499999999,500000000,
                     500000001,900000001,999999998,999999999]:
            for sec in [ZERO,LATER,LONG]:
                yield case(k,item(f'{sec}.{nano:09d}',ZERO,0,2))
    for _,_,_,row in edits():
        yield row


def edits():
    for k,(date,sec,nano,div,choose) in enumerate([
        (0x2e07446,0x2e07453,0x2e07463,0x2e074ac,0x2e074c6),
        (0x2e07855,0x2e07862,0x2e07872,0x2e078bb,0x2e078d5),
        (0x5a7143b,0x5a71448,0x5a71458,0x5a714a3,0x5a714bd),
    ]):
        yield date,0x9c,0x92,case(k,item(ZERO,PAST))
        yield sec,0x92,0x93,case(k,item())
        yield nano,0x73,0x72,case(k,item(FRACTION))
        yield div,0x5e,0x59,case(k,item(FRACTION))
        yield choose,0x74,0x75,case(k,item())
    for k,pc in enumerate((0x2e07350,0x2e0776b)):
        yield pc,5,4,case(k,item(),item())
    yield 0x2d4f7c2,0x75,0x74,case(0,item())
    yield 0x5a2f582,0x75,0x74,case(2,item())


def controls(m,rows,expected):
    changes = []
    for pc,old,new,row in edits():
        require(m.read_code(pc,1)==bytes([old]),'old')
        changed = Forward(m.image,{pc:new})
        result = changed.evaluate(row)
        require(any(a<=pc<a+instr.size for a,instr in changed.cache.items() if a in changed.seen),
                f'unvisited {pc:x}')
        require(result!=expected[rows.index(row)],f'missed {pc:x}')
        changes.append([hex(pc),old,new,rows.index(row),result])
    for k in range(2):
        row = case(k,item(),item(),fail=1)
        for rejected in range(256):
            events = m.evaluate(row,rejected)
            require(('S2' in events)==(rejected==5),'send continuation')
    return changes


def evidence(m):
    im = m.image
    rel = im.relative()
    def dest(pc,opcode,target):
        prefix = bytes.fromhex(opcode)
        b = m.raw(pc,len(prefix)+4)
        require(b.startswith(prefix) and pc+len(b)+int.from_bytes(b[-4:],'little',signed=True)==target,
                f'reference {pc:x}')
    for pc,text in [(0x605f60,b'client block or tx'),(0x60f345,b'client block or tx'),
                    (0x6056b2,b'node_stream_connection'),(0x93b71a,b'external_tx_forwarder'),
                    (0x434b16,b'\xc0\x0a_forwarder\x00')]:
        require(m.raw(pc,len(text))==text,'name or suffix')
    tables = []
    for worker,slot,drop,size,pc,launch in [
        (WORKERS[0],0x6451ad8,0x2ddfd00,280,0x2e0702a,0x2e0703a),
        (WORKERS[1],0x6451ab8,0x2de04b0,264,0x2e06caa,0x2e06cba),
        (WORKERS[2],0x64b8c40,0x5a3ede0,264,0x5a7cc5c,0x5a7cc6c),
    ]:
        dest(pc,'488d0d',slot)
        dest(launch,'ff15',0x64e1758)
        require(rel[slot]==drop and rel[slot+24]==worker and
                m.r(slot+8,8)==size and m.r(slot+16,8)==8,'task layout')
        tables.append(dict(slot=hex(slot),size=size,drop=hex(drop),worker=hex(worker),launch=hex(launch)))
    for pc,name in [(0x2af0b57,0x605f60),(0x2cbc15c,0x60f345)]:
        dest(pc-25,'488d35',name)
        require(m.raw(pc-10,10).hex()=='ba12000000b901000000','named')
        dest(pc,'e8',0x2e06e40)
    for pc in (0x2ace102,0x2ad211e):
        dest(pc-22,'488d35',0x6056b2)
        require(m.raw(pc-7,7).hex()=='ba1600000031c9','unnamed')
        dest(pc,'e8',0x2e06ac0)
    for test in (0x2e06f27,0x2e06ba7):
        require(m.raw(test,5).hex()=='4084ed7457','branch')
        dest(test+27,'488d35',0x434b16)
    dest(0x5a7c7f1,'4c8d35',0x93b71a)
    dest(0x5a7cb6a,'488d35',0x434b16)
    require(m.raw(0x5a7c7f8,14).hex()=='4c8974246848c744247015000000' and
            m.raw(0x5a7cb4e,5).hex()=='488d442468','external label')
    for pc in (0x2e06e6e,0x2e06ec7,0x2e06aee,0x2e06b47):
        require(m.raw(pc,5).hex()=='b988130000','metadata')
    require(m.raw(0x5a7cc1b,12).hex()=='48c78424d801000088130000','inline metadata')
    fdes = {}
    for pc in sorted(REAL|{0x2e06e40,0x2e06ac0,0x5a7c7d0,0x15d6ef0,0x2ced920,0x2cee110,
                           0x2cef4d0,0x2cef6e0,0x2cef2c0,0x2cef0b0,0x2ce0f40,0x2cddeb0,0x581b4b0}):
        _,end = im.exact_fde(pc)
        visits = [a for a in m.seen if pc<=a<end]
        fdes[hex(pc)] = dict(end=hex(end),sha256=sha256(m.raw(pc,end-pc)).hexdigest(),
                              sites=len(visits),visited_bytes=sum(m.cache[a].size for a in visits))
    return dict(input=x.SHA256,tables=tables,fdes=fdes,
                locations={hex(s):im.location(s,rel) for s in (0x6451af8,0x6451b10,0x64b8c60,0x64bb1e8)},
                calls={hex(s):hex(t) for s,t in m.slots_used.items()})


def main():
    m = Forward(x.load_image())
    rows = list(dict.fromkeys(cases()))
    raw = ''.join('\t'.join(row)+'\n' for row in rows).encode()
    expected = [m.evaluate(row) for row in rows]
    wanted = ('\n'.join(expected)+'\n').encode()
    info = evidence(m)
    info.update(cases=len(rows),changes=controls(m,rows,expected),sender_tags=512)
    print(x.SHA256,'cases',len(rows),'instruction changes',len(info['changes']),'send tags',info['sender_tags'])
    for pc in WORKERS:
        print(hex(pc),info['fdes'][hex(pc)])
    outputs = []
    for path in sys.argv[1:3]:
        driver = HERE.parents[2]/path/'target/release/verify-peer'
        run = subprocess.run([driver],input=raw,capture_output=True,check=True,timeout=90)
        print(run.stderr.decode().strip())
        result = run.stdout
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
    print('Both worker comparisons and retained results agree.')


if __name__=='__main__':
    main()

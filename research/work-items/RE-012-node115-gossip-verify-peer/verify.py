"""Differential verification with offline socket schedules and target decoder bytes."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
import subprocess
from replay import (x, require, Poll, START, RPC, POLL, HERE, ROOT, FUNCTIONS)

def digest(data):
    return sha256(data).hexdigest()

def schedules():
    for attempt in (0,1,2,5,12):
        for pendings in product((0,1),repeat=5):
            c,s,w,r,g = ('pp'*n for n in pendings)
            first = (c+'f'+s+'s')*attempt
            if attempt:
                yield first+c+'fps'
            yield first+c+'ps'
            connected = first+c+'s'
            for end in ('ps','f'):
                yield connected+w+end
                yield connected+w+'s'+r+end
                yield connected+w+'s'+r+'s'+g+end
            yield connected+w+'s'+r+'s'+g+'s'

def corpus():
    for script in sorted(set(schedules())):
        yield script,b'\1\0'
    # A scripted readiness test. Successful connects and transfer polls
    # suspend twice, with matching controls ending on a timer or I/O error.
    replies = ['','03','ff','00','0002','000000','000000ff','0100','0100ee','0101',
               '010100010203040206','010101010203040106','010100010203040006',
               '0200','020000','0202','02010001020300','0201000102030100',
               '02010001020302','02','0201','fb0100fb0000','fc0100000000',
               '01fdffffffffffffffff','01fe','0201fc0000000002030400']
    replies += ['0001%02x'%i+suffix for i in range(9) for suffix in ('','00','0001','00010203')]
    for h in set_prefixes(replies):
        body = bytes.fromhex(h)
        yield 'sss',body
        yield 'ppppsspppps',body
    for length in (2,20,21,64,65,415,416,417):
        header = b'\1\xfb'+length.to_bytes(2,'little')
        row = bytes.fromhex('00010203040105')
        for count in (0,length-1,length):
            yield 'sss',header+row*count

def set_prefixes(rows):
    return sorted({row[:i] for row in rows for i in range(0,len(row)+1,2)})


def run(machine):
    rows = []
    counts = Counter()
    for script,body in corpus():
        # Add the optional second dial result only if the target asks for it.
        variable = script in ('sss','ppppsspppps')
        result = machine.case(script+'s' if variable else script,body,optional=variable)
        if variable and machine.events.endswith('G'):
            script += 's'
        require(len(script)==len(machine.events),'scheduler inputs')
        counts[result[-2:]] += 1
        counts.update(f'resume{a}.{b}' for a,b in machine.states)
        states = ','.join(f'{a}.{b}' for a,b in machine.states)
        rows.append((script,body.hex(),result,states,machine.reply))
    return rows,counts

def compare(rows,path):
    driver = path/'target/release/verify-peer'
    inputs = ''.join(f'{s}\t{b}\n' for s,b,*_ in rows).encode()
    wanted = ''.join(f'{r}\n' for _,_,r,*_ in rows).encode()
    p = subprocess.run([driver],input=inputs,stdout=subprocess.PIPE)
    if p.returncode or p.stdout!=wanted:
        seen = p.stdout.splitlines()
        mismatch = next((n for n,line in enumerate(seen) if line!=wanted.splitlines()[n]),len(seen))
        raise ValueError((mismatch, str(rows[mismatch])[:140], seen[mismatch:mismatch+1]))
    return dict(driver=digest(driver.read_bytes()),inputs=digest(inputs),outputs=digest(wanted))


def mutations(im,machine):
    # Single immediate or condition-byte substitutions below whole-file authentication.
    ready = ('ssss',b'\1\0')
    retry = ('fsssss',b'\1\0')
    oversized = ('sss',b'\1\xfb\xa1\1'+b'\0'*7*417)
    edits = [
        (0x2ae095a,1,2,ready),(0x2b69dbb,0xfa2,0xfa1,ready),
        (0x2b69f54,0xff,0x7f,ready),(0x2b69e4d,11,1,("fs"*12+"ssss",b"\1\0")),
        (0x2b6a8c8,1,0,ready),(0x2b6aae2,5,4,ready),
        (0x2b69f80,0xff,0x7f,ready),(0x2b69e58,0x40,0x41,retry),
        (0x2b6a66b,0,1,ready),(0x2e37394,1,2,ready),
        (0x2b6a7df,0x2710,0x2720,ready),(0x2b6a8dd,1,0,ready),
        (0x232cdc5,24,16,oversized),(0x2b6aa60,5,4,ready),
        (0x2b6abea,0x44,0x34,ready),(0x2ae0b0e,0x44,0x34,ready),
        (0x2ae0b6b,0xfa1,0xfa2,ready),(0x2ae10c7,0x44,0x34,ready),
        (0x2ae1012,0x34,0x44,('sssf',b'\2\0')),
        (0x2b6ab58,0x2f,0x34,('sss',b'\3')),
        (0x2ae05c7,0x2f,0x34,('ps',b'')),
        (0x2ae0996,3,4,('ppssss',b'\1\0')),
        (0x2ae0ebc,4,3,('ssspps',b'\1\0')),
        (0x2ae0ea6,0x74,0x75,('sssps',b'\1\0')),
        (0x2b6a981,0x74,0x75,('ps',b'')),
        (0x2b6a502,4,3,('fppsssss',b'\1\0')),
        (0x2b6a95d,5,4,('ssppss',b'\1\0')),
    ]
    rejected = []
    for addr,old,new,(script,body) in edits:
        baseline = machine.case(script,body)
        op = machine.cache[addr]
        data = machine.read_code(addr,op.size)
        index = data.rindex(old.to_bytes(2 if old>255 else 1,'little'))
        newbyte = new&255
        bad = Poll(im,{addr+index:newbyte})
        try:
            other = bad.case(script,body)
        except (ValueError,IndexError,x.Halt,x.EvidenceError):
            other = 'rejected'
        survives = addr in (0x2b69f54,0x2b69e4d,0x2b6a8c8,0x2b6aa60)
        require((other==baseline)==survives,f"control changed {addr:x}")
        rejected.append(dict(pc=hex(addr),original=data.hex(),offset=index,new=newbyte,
                             script=script,body=body.hex(),baseline=baseline,observed=other))
    return rejected


def binary_context(machine):
    im = machine.image
    direct = {0x2acd8c1:START,0x2ad028b:START,0x2ad17db:START,0x2ad42b3:START,
              0x2adacc4:RPC,0x2adee64:RPC,0x2ae097f:RPC,0x2ae0454:POLL,0x2cb2101:POLL,
              0x2ae0e75:0x2b782e0,0x2b6a3a4:0x2b782e0,0x2b6a6a6:0x2b7a290,
              0x2b6a93a:0x2b788e0,0x2b6aa53:0x26ff210,0x26ff3b3:0x2e466b0}
    raw = machine.raw
    for pc,addr in direct.items():
        b = raw(pc,5)
        require(b[0]==232 and 5+pc+int.from_bytes(b[1:],'little',signed=True)==addr,'call')
    literals = {0x605aac:b'gossip_rpc_request',0x605ad5:b'verify_peer',0x605abe:b'send gossip rpc request',
                0x441426:b'\x10gossip response \xc0\0',0x44045c:b'\rrequest err: \xc0\0',
                0x444d6d:b'\x16TcpRead::bincode err: \xc0\0',0x4326d0:b'\x0clu::timeout \xc0\x02: \xc0\0',
                0x605542:b'called `Result::unwrap()` on an `Err` value'}
    for addr,literal in literals.items():
        require(raw(addr,len(literal))==literal,f'literal {addr:x}')
    tables = {}
    for addr,n in [(0x604028,4),(0x604038,4),(0x604048,4),(0x604058,5),(0x60406c,4),(0x60407c,4),
                   (0x604b48,6),(0x604b60,4),(0x604b70,4),(0x604b80,4),(0x604b90,5)]:
        tables[hex(addr)] = [hex(addr+int.from_bytes(raw(addr+4*i,4),'little',signed=True)) for i in range(n)]
    slots = machine.relocated|{0x64e1068,0x64e14e8,0x64e14c0}
    targets = {a:im.relative()[a] for a in slots}
    require(all(machine.memory.statics[a]==targets[a] for a in machine.relocated),'slot')
    more = {0x2b7a290,0x2b788e0,0x2b782e0,0x2a90a50,0x2ab86b0,0x2ab9750,0x15b8aa0,
            0x2accee0,0x2ad0db0,0x2ad7140,0x2adce40,0x2cb1eb0}
    extents = {}
    for start in sorted(FUNCTIONS|more|set(targets.values())):
        _,end = im.exact_fde(start)
        extents[hex(start)] = dict(end=hex(end),file=im.offset(start),bytes=end-start,
                                   sha256=digest(raw(start,end-start)),visited=start in machine.seen)
    require(raw(0x2b7b291,14).hex()=='807b58007508f20f1005d1e88dfd','default write selector')
    require(machine.r(0x459b70,8)==x.to_bits(20.),'chunk seconds')
    blocks = [(0x2b7a2ca,0x2b7a2de),(0x2b7a30a,0x2b7a349),(0x2b7b28c,0x2b7b2a6),
              (0x2acd87a,0x2acd8dd),(0x2ad1774,0x2ad17ee),(0x2ad0260,0x2ad0290),
              (0x2ad4288,0x2ad42b8),(0x2ae0b0e,0x2ae0b89),(0x232cdc5,0x232cde5)]
    return dict(fdes=extents,calls={hex(k):hex(v) for k,v in direct.items()},tables=tables,
                slots={hex(k):hex(v) for k,v in targets.items()},
                literals={hex(a):b.hex() for a,b in literals.items()},
                spans={hex(a):raw(a,b-a).hex() for a,b in blocks})


def compare_code(m,path):
    from elf_index import sections
    driver = path/'target/release/verify-peer'
    elf = driver.read_bytes()
    section, = [s for s in sections(elf) if s['name']=='.text']
    names = subprocess.check_output(['nm','-S','-n','-C',driver],text=True).splitlines()
    negative = {}
    for pc,symbol in [(START,'node_runtime::gossip_rpc::verify::verify_peer::{{closure}}'),
                      (0x2e464f0,'<net_utils::gossip::ClientBlocksError as bincode_fork::de::Decode>::decode'),
                      (0x2cd79c0,'bincode_fork::de::DecoderImpl<R>::read_u32')]:
        row, = [row for row in names if row.endswith(' '+symbol)]
        va,n = [int(val,16) for val in row.split()[:2]]
        off = section['offset']+va-section['address']
        rebuilt = elf[off:off+n]
        old = m.raw(pc,m.image.exact_fde(pc)[1]-pc)
        require(len(rebuilt)==n and len(old)!=n,'changed comparison')
        negative[hex(pc)] = dict(symbol=symbol,start=hex(va),offset=off,size=n,target_size=len(old),
                                 rebuilt=rebuilt.hex(),target=old.hex(),equal=False)
    return negative

def main():
    import argparse
    from pathlib import Path
    parser = argparse.ArgumentParser()
    parser.add_argument('builds',nargs=2,type=Path)
    parser.add_argument('--record',action='store_true')
    args = parser.parse_args()
    left,right = [b.resolve() for b in args.builds]
    require(left!=right,'distinct build directories')
    im=x.load_image()
    m=Poll(im)
    rows,counts=run(m)
    results = [compare(rows,path) for path in (left,right)]
    require(results[0]==results[1],'builds disagree')
    cases = ''.join(f'{s}\t{b}\t{result}\t{states}\t{tag}\n' for s,b,result,states,tag in rows)
    records = binary_context(m)
    controls = mutations(im,Poll(im))
    records['controls'] = controls
    records['negative'] = compare_code(m,left)
    # Both success words take the same branch, including after a suspension.
    for s in ('ssss','ssppss','ssspps','ppssss'):
        other = Poll(im)
        require(other.case(s,b'\1\0',1)==other.case(s,b'\1\0',0),'success words')
    summary = dict(target=x.SHA256,cases=len(rows),counts=counts,controls=len(controls),
                   unchanged=sum(c['observed']==c['baseline'] for c in controls),steps=m.steps,
                   visited=len(m.seen),sha256=digest(cases.encode()),**results[0])
    records['summary'] = summary
    for name,contents in [('cases.tsv',cases),('records.json',json.dumps(records,indent=2,sort_keys=True)+'\n')]:
        p=HERE/name
        if args.record:
            p.write_text(contents, encoding="utf-8")
        else:
            require(p.read_text(encoding="utf-8")==contents,'stale '+name)
    print(json.dumps(summary,sort_keys=True))

if __name__=='__main__':
    main()


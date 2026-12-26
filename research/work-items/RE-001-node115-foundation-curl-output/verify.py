"""RE-001. Check output acquisition and retry in node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
curl = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-curl/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields, destination = (curl[k] for k in ('read','fields','destination'))
retry = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-sleep-retry/verify.py'))
OUTPUT, RETRY, DROP = 0x1535e50, 0x1561bb0, 0x15380c0
SLOTS = curl['GOT'] | {a:(token,ptr) for a,(ptr,token) in retry['SLOTS'].items()}
SLOTS.update({0x64e0960:('5bound4read17',0x1536720),
              0x64e0a28:('Temporary$GT$6remove',0x1502b80)})
LITERALS = retry['DATA'] | {0x466aa8:retry['SLOW']}
DIRECT = retry['DIRECT'] | {DROP:'curl..Prepared', RETRY:'11sleep_retry17'}
IMPORTS = {0x64e11e8:'clock_nanosleep',0x64df508:'memcpy'}
OPERANDS = {
    OUTPUT: [(18,0x466aa8),(29,RETRY),(49,0x64df4a0),(78,0x64e0a28),
             (118,0x64df4a0),(155,0x64df4a0),(163,0x63f0a50),(174,DROP),
             (182,0x63f0a50),(188,0x64df4c0)],
    RETRY: [(67,0x64df480),(96,0x64df508),(145,0x64e0960),(217,0x467738),
            (238,0x467750),(265,0x64e11e8),(296,0x64e0f70),(423,0x64df480),
            (452,0x64df508),(500,0x64e0960),(583,0x15ebba0),(605,0x15eae30),
            (627,0x64dfc28),(639,0x44b859),(658,0x64df6e8),(671,0x14cbdd0),
            (740,0x459e70),(747,0x64c3bc8),(762,0x64e11f0),(778,0x64df498),
            (794,0x64df498),(840,0x63f0a50),(846,0x64df4c0)],
    DROP: [(28,0x64df4a0),(60,0x64e0a28),(104,0x64df4a0),
           (136,0x64df4a0),(144,0x63f0a50)],
}


def callers(im,md,refs):
    section = im.named['.text']
    start = section['address']
    text = read(im,start,section['size'])
    slot = 0x64e0ed0
    require(refs[slot]==OUTPUT,'output slot')
    hits = {}
    i = -1
    while (i:=text.find(b'\xff\x15',i+1))>=0 and i+6<=len(text):
        pc = start+i
        if pc+6+struct.unpack_from('<i',text,i+2)[0]!=slot:
            continue
        a,end = im.fde(pc)
        data = read(im,a,end-a)
        require(any(p==pc and n==6 and op=='call' for p,n,op,_ in md.disasm_lite(data,a)),
                'call instruction')
        hits[a] = dict(start=a,end=end,pc=pc,body_sha256=digest(data))
    require([r['pc'] for r in hits.values()]==[0x1585cec,0x158669c,0x158706c,0x1587a5d,
                                               0x15882a6,0x50d99c3],'call sites')
    require(read(im,0x158826d,3)==b'\x48\x8d\x35' and
            0x1588274+struct.unpack('<i',read(im,0x1588270,4))[0]==0x4305a3 and
            read(im,0x4305a3,23)==b'\x14latest_remote_index_\xc0\x00','index label')
    return list(hits.values())


EXPECTED_DRIVER_RS_EXACT = ['use std::hint::black_box;', '#[global_allocator]', 'static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'fn main() {', '    black_box(backend::output as *const ());', '}']

def driver_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DRIVER_RS_EXACT else 'driver.rs'

EXPECTED_BACKEND_RS_EXACT = ['use bound::Temp;', 'use node115_base::curl::Prepared;', '#[inline(never)]', 'pub fn output(prepared: Prepared<Temp>, name: &str) -> anyhow::Result<String> {', '    prepared.output_with(name, bound::read)', '}']

def backend_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BACKEND_RS_EXACT else 'backend.rs'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if driver_rs_exact_mismatch(open(_exact_dir / 'driver.rs').read().splitlines()):
        raise AssertionError('driver.rs exact mismatch')
    if backend_rs_exact_mismatch(open(_exact_dir / 'backend.rs').read().splitlines()):
        raise AssertionError('backend.rs exact mismatch')
    index,symbols = curl['owned']['release']['inputs'](directory)
    refs = im.relative()
    imports = retry['liner']['imports'](im)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    incoming = callers(im,md,refs)
    secs = sections(im.blob)
    frames = {f['start']:f for f in eh_frame_records(im.blob,secs)[1] if f['start'] in OPERANDS}
    rows,raw,gaps,names = [],bytearray(),{},{}
    for a,token,role in [(OUTPUT,'backend6output17','curl output with guard'),
                         (RETRY,'11sleep_retry17','curl output retry'),
                         (DROP,'drop_in_place$LT$node115_base..curl..Prepared','prepared curl drop')]:
        name, = [n for n in index if token in n]
        require(names.setdefault(a,name)==name,'source call target')
        obj,sec = index[name]
        body = obj.data[sec]
        end = im.exact_fde(a)[1]
        target = read(im,a,end-a)
        masks = fields(obj,sec)
        result = compare(body,target,masks)
        require(result['relocation_qualified'],hex(a))
        edges = []
        for mask,(pos,k,d,(sym,section,v)),(off,dest) in zip(masks,obj.operands(sec),OPERANDS[a],strict=True):
            require(pos==off and d==(20 if dest==0x467750 else -4) and
                    destination(a,target,mask)==dest,'relocation')
            rec = dict(offset=pos,symbol=sym,destination=dest,addend=d)
            if dest in LITERALS or dest==0x64c3bc8:
                owner,s,i = (obj,section,v) if section else symbols[sym][:3]
                require(k==2,'literal kind')
                if dest in LITERALS:
                    value = LITERALS[dest]
                    require(value==owner.data[s][i:i+len(value)]==read(im,dest-d-4,len(value)),'data')
                    rec['data_hex'] = value.hex()
                else:
                    require(i==0,'location base')
                    rec.update(retry['location'](im,dest,owner,s))
            elif dest in SLOTS:
                token,addr = SLOTS[dest]
                require(k==9 and token in sym and refs[dest]==addr,'slot')
                rec['resolved'] = addr
            elif dest in IMPORTS:
                require(k==9 and imports[dest]==sym==IMPORTS[dest],'import')
            elif dest==0x63f0a50:
                require(k==4 and sym==retry['liner']['bucket']['plt_import'](im,dest)=='_Unwind_Resume','PLT')
            else:
                require(k==(2 if dest in (0x15ebba0,0x15eae30) else 4) and DIRECT[dest] in sym,'direct')
                names[dest] = sym.removeprefix('.text.')
            if dest in (0x64e0960,0x64e0a28,0x14cbdd0):
                addr = rec.get('resolved',dest)
                other,key = index[sym]
                code = other.data[key]
                size = im.exact_fde(addr)[1]-addr
                require(len(code)!=size,'review helper')
                gaps[hex(addr)] = dict(symbol=sym,source_hex=code.hex(),relocations=fields(other,key),
                                       target_size=size,target_body_sha256=digest(read(im,addr,size)))
            bad = bytearray(target)
            bad[pos] ^= 1
            require(destination(a,bad,mask)!=dest,'redirect')
            edges.append(rec)
        controls = [pc for pc,_,_,_ in md.disasm_lite(target,0)]
        for pos in controls:
            bad = bytearray(target)
            bad[pos] ^= 1
            require(not compare(body,bad,masks)['relocation_qualified'],'mutation')
        frame = frames[a]
        key = '.gcc_except_table.'+name
        table = obj.data[key]
        require(frame['lsda'] and not list(obj.operands(key)) and
                table==read(im,frame['lsda'],len(table)),'unwind')
        regions = [[e['start']-a,e['end']-a,e['landing'] and e['landing']-a,e['action']]
                   for e in parse_lsda(im.blob,secs,frame)]
        unwind = dict(address=frame['lsda'],table=table.hex(),regions=regions)
        rows.append(dict(start=a,end=end,method=role,dependency=None,symbol=name,
                         target_body_sha256=digest(target),source_body_sha256=digest(body),
                         source_offset=len(raw),comparison=result,relocations=masks,bindings=edges,
                         controls=controls,unwind=unwind))
        raw.extend(body)
    print(summarize([r['comparison'] for r in rows]))
    print(len(incoming),'calls,',sum(len(r['bindings']) for r in rows),'redirects,',
          sum(len(r['controls']) for r in rows),'mutations,',
          sum(len(r['unwind']['table'])//2 for r in rows),'unwind bytes.')
    for addr,r in gaps.items():
        print('Excluded',addr,len(r['source_hex'])//2,'vs',r['target_size'])
    return dict(target_sha256=SHA256,records=rows,callers=incoming,excluded=gaps),raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    doc,code = verify(load_image(),args.directory)
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content,f'changed {filename}')

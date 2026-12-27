"""RE-001. Follow the curl wait and failure edges in node #115."""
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
CONSUME, ERROR, FORMAT, DOWNLOAD = 0x1535d50, 0x15a3970, 0x15b1300, 0x15a3800
SLOTS = curl['GOT'] | {0x64dfc28:('fmt..Display',0x1457050), 0x64e0ec8:('7consume17',CONSUME)}
DATA = {0x466ae3:b'shell::wait_retry',0x466aa8:struct.pack('<3d',1,3,10),
        0x44f1f5:b'\x14failed to download: \xc0\0'}
OPERANDS = {
    DOWNLOAD: [(86,0x1535930),(149,0x64e0ec8),(208,0x15354f0),(273,0x64e0ec8),
               (286,ERROR),(308,0x64df4a0),(356,0x64df4a0),(364,0x63f0a50)],
    CONSUME: [(38,0x466ae3),(45,0x466aa8),(64,0x1561970),(89,0x64df4a0),(121,0x64e0a28),
              (156,0x64df4a0),(193,0x64df4a0),(201,0x63f0a50),(226,0x64df4a0),
              (238,0x15393c0),(246,0x63f0a50),(252,0x64df4c0)],
    ERROR: [(23,0x64dfc28),(35,0x44f1f5),(45,FORMAT),(88,0x63f0a50),(94,0x64df4c0)],
    FORMAT: [(26,0x64df6e8),(34,0x14cbdd0),(54,0x14cbe40)],
}
DIRECT = {0x1535930:'7prepare17',0x15354f0:'7prepare17',ERROR:'driver8download28',
          0x1561970:'11sleep_retry17',0x15393c0:'curl..Cleanup',FORMAT:'10format_err',
          0x63f0a50:'_Unwind_Resume',0x14cbdd0:'3msg17',0x14cbe40:'3msg17'}


def context(im,refs):
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    pcs = {0x15a1664:DOWNLOAD,0x15a16b3:DOWNLOAD,0x15a1824:CONSUME,0x15a3855:0x1535930,
           0x15a3893:CONSUME,0x15a38cf:0x15354f0,0x15a390f:CONSUME,0x15a391d:ERROR}
    evidence = []
    for start,size in [(0x15a12e0,3393),(DOWNLOAD,368)]:
        require(im.exact_fde(start)[1]==start+size,'caller FDE')
        data = read(im,start,size)
        for pc,n,op,_ in decoder.disasm_lite(data,start):
            if pc not in pcs:
                continue
            raw = data[pc-start:pc-start+n]
            require(op=='call' and (raw[:1]==b'\xe8' or raw[:2]==b'\xff\x15'),'edge')
            addr = pc+n+struct.unpack('<i',raw[-4:])[0]
            if n==6:
                require(addr==0x64e0ec8,'wait slot')
                addr = refs[addr]
            require(addr==pcs[pc],'destination')
            evidence.append(dict(start=start,pc=pc,target=addr,caller_sha256=digest(data)))
    require(len(evidence)==len(pcs),'missed call')
    for pc,addr,literal in [(0x15a1410,0x468a54,b'downloading new binary'),
                            (0x15a163c,0x435687,b'\xc0\x04.asc\x00'),
                            (0x15a175a,0x435687,b'\xc0\x04.asc\x00')]:
        op = read(im,pc,7)
        require(op[:3] in (b'\x48\x8d\x05',b'\x48\x8d\x35') and
                pc+7+struct.unpack('<i',op[3:])[0]==addr and read(im,addr,len(literal))==literal,
                'binary update context')
    return evidence


EXPECTED_BACKEND_RS_EXACT = ['pub use bound::Temp;', 'use node115_base::curl::Prepared;', '#[inline(never)]', 'pub fn consume(prepared: Prepared<Temp>) -> anyhow::Result<()> {', '    prepared.wait_with(|spec| bound::wait(spec))', '}']

def backend_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BACKEND_RS_EXACT else 'backend.rs'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if backend_rs_exact_mismatch(open(_exact_dir / 'backend.rs').read().splitlines()):
        raise AssertionError('backend.rs exact mismatch')
    index,_ = curl['owned']['release']['inputs'](directory)
    refs = im.relative()
    callers = context(im,refs)
    secs = sections(im.blob)
    frames = {f['start']:f for f in eh_frame_records(im.blob,secs)[1] if f['start'] in OPERANDS}
    rows,raw = [],bytearray()
    names = {}
    for a,token,role,dep,controls in [
            (CONSUME,'backend7consume17','curl wait with temporary',None,[9,34,53,62,99,127,210]),
            (DOWNLOAD,'driver8download17','binary download dispatch',None,[24,29,40,49,74,103,179,201,304]),
            (ERROR,'driver8download28','download failure',None,[10,18,53,75]),
            (FORMAT,'__private10format_err17','anyhow format_err','vendored-crates',[7,20,47])]:
        name, = [n for n in index if token in n]
        require(names.setdefault(a,name)==name,'call binding')
        obj,sec = index[name]
        body = obj.data[sec]
        end = im.exact_fde(a)[1]
        target = read(im,a,end-a)
        masks = fields(obj,sec)
        result = compare(body,target,masks)
        require(result['relocation_qualified'],hex(a))
        edges = []
        for mask,(pos,k,d,(sym,section,v)),(off,dest) in zip(masks,obj.operands(sec),OPERANDS[a],strict=True):
            require((pos,d)==(off,-4) and destination(a,target,mask)==dest,'relocation')
            rec = dict(offset=pos,symbol=sym,destination=dest)
            if dest in DATA:
                value = DATA[dest]
                require(k==2 and value==obj.data[section][v:v+len(value)]==read(im,dest,len(value)),'data')
                rec['data_hex'] = value.hex()
            elif dest in SLOTS:
                token,addr = SLOTS[dest]
                if dest==0x64e0a28:
                    token = 'Temporary$GT$6remove'
                require(k==9 and token in sym and refs[dest]==addr,'slot')
                if addr==CONSUME:
                    require(names[addr]==sym,'wait callback')
                rec['resolved'] = addr
            else:
                require(k==4 and DIRECT[dest] in sym,'direct')
                if dest!=0x63f0a50:
                    fn = sym.removeprefix('.text.').removeprefix('unlikely.')
                    names[dest] = fn
                    other,key = index[fn]
                    code = other.data[key]
                    size = im.exact_fde(dest)[1]-dest
                    linked = read(im,dest,size)
                    check = compare(code,linked,fields(other,key))
                    require(check['relocation_qualified'],'callee '+hex(dest))
                    rec.update(callee_sha256=digest(linked),callee_comparison=check)
            bad = bytearray(target)
            bad[pos] ^= 1
            require(destination(a,bad,mask)!=dest,'redirect')
            edges.append(rec)
        for pos in controls:
            bad = bytearray(target)
            bad[pos] ^= 1
            require(not compare(body,bad,masks)['relocation_qualified'],'mutation')
        frame = frames[a]
        key = '.gcc_except_table.'+name
        unwind = None
        if a!=FORMAT:
            table = obj.data[key]
            require(frame['lsda'] and not list(obj.operands(key)) and
                    table==read(im,frame['lsda'],len(table)),'unwind')
            regions = [[e['start']-a,e['end']-a,e['landing'] and e['landing']-a,e['action']]
                       for e in parse_lsda(im.blob,secs,frame)]
            unwind = dict(address=frame['lsda'],table=table.hex(),regions=regions)
        else:
            require(not frame['lsda'] and key not in obj.data,'format LSDA')
        rows.append(dict(start=a,end=end,method=role,dependency=dep,symbol=name,
                         target_body_sha256=digest(target),source_body_sha256=digest(body),
                         source_offset=len(raw),comparison=result,relocations=masks,bindings=edges,
                         controls=controls,unwind=unwind))
        raw.extend(body)
    print(summarize([r['comparison'] for r in rows]))
    print('8 caller edges, 28 redirects and 23 mutations checked.')
    print(sum(len(r['unwind']['table'])//2 for r in rows if r['unwind']),'unwind bytes.')
    return dict(target_sha256=SHA256,records=rows,callers=callers),raw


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

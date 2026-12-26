"""RE-001. Rebuild the wallet call paths used by the node #115 dispatcher."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
owned = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-owned/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read,fields,destination = (owned[k] for k in ('read','fields','destination'))
# In-memory tag: caller, dispatch slot, field offset, flag offset, producer.
CASES = {
    0x87: (0x43d4ed0, 0x64e8f10, 0x38, 0x54, 0x46e2d60),
    0x91: (0x4426720, 0x64e8f48, 0x20, 0x3c, 0x46e43e0),
    0xa3: (0x44fd670, 0x64e8f50, 0x68, 0x70, 0x46e3420),
    0xa8: (0x43d65a0, 0x64e8f60, 0x28, 0x44, 0x46e2b20),
    0xae: (0x44f58e0, 0x64e8f18, 0x50, 0x58, 0x46e3660),
    0xb6: (0x44fdda0, 0x64e8f30, 0x50, 0x58, 0x46e28e0),
    0xb7: (0x45023b0, 0x64e8ef8, 0x50, 0x58, 0x46e1a70),
    0xb8: (0x44f5560, 0x64e8f68, 0x40, 0x48, 0x46e4ce0),
    0xb9: (0x442a9b0, 0x64e8ef0, 0x38, 0x41, 0x46e26a0),
    0xbb: (0x4439280, 0x64e8f28, 0x38, 0x40, 0x46e3f60),
    0xbc: (0x442adf0, 0x64e8f20, 0x38, 0x54, 0x46e4aa0),
    0xc3: (0x44fe3f0, 0x64e8ee0, 0x28, 0x30, 0x46e41a0),
    0xc4: (0x44fd230, 0x64e8ed8, 0x28, 0x30, 0x46e3ae0),
    0xc5: (0x43d0cc0, 0x64e8f38, 0x20, 0x28, 0x46e31e0),
    0xcb: (0x44fe850, 0x64e8f40, 0xb0, 0xb8, 0x46e3d20),
    0xcf: (0x442d480, 0x64e8f58, 0x20, 0x3c, 0x46e4620),
    0xd1: (0x442cdc0, 0x64e8f00, 0xa8, 0xb5, 0x46e38a0),
    0xd2: (0x442dd30, 0x64e8f78, 0x20, 0x3c, 0x46e2220),
    0xd3: (0x442d800, 0x64e8f70, 0x20, 0x3d, 0x46e2fa0),
    0xdb: (0x443d250, 0x64e8ee8, 0x20, 0x3c, 0x46e4860),
    0xba: (0x3d37d70, 0x64e8f08, 0x40, 0x48, 0x46e2460),
}
FALLBACK = 0x36aaf10
SITE = 0x647dcb8
TABLE = 0x79b290
SLOTS = {0x64e1390:0x1588750,0x64df6a0:0x1680c30,0x64df4c0:0x1680cab,0x64df4a0:0x635de30}


def dispatch(im,refs):
    start = 0x36c5350
    body = read(im,start,im.exact_fde(start)[1]-start)
    require(len(body)==806 and digest(body)=='19f158b96c98c1a4622032b450f29f35a8226cd2c17dea6fdd80ccc0a8f12662',
            'dispatcher')
    require(read(im,0x36c5388,5).hex()=='e8835bfeff' and
            read(im,0x36c562c,6).hex()=='803c24007431' and
            read(im,0x36c5663,19).hex()=='4889df4c89f689ea4c89e14d89f8e912fdffff','fallback')
    table = read(im,TABLE,92*4)
    prefix = bytes.fromhex('4989f64883c6080fb6ea4889e789ea4989cc4d89c7ff15')
    entries = {}
    for tag,d in enumerate(struct.unpack('<92i',table),0x86):
        pc = TABLE+d
        if tag not in CASES:
            require(pc==0x36c5382,'default case')
            continue
        target,cell,word,flag,producer = CASES[tag]
        require(read(im,pc,23)==prefix and
                pc+27+struct.unpack('<i',read(im,pc+23,4))[0]==cell and refs[cell]==target,
                'payload at +8 and slot')
        q = pc+27
        if q != 0x36c562c:
            op = read(im,q,1)
            size = {b'\xeb':1,b'\xe9':4}[op]
            q += 1+size+int.from_bytes(read(im,q+1,size),'little',signed=True)
        require(q==0x36c562c,'join')
        entries[hex(tag)] = dict(arm=pc,slot=cell,target=target,field=word,flag=flag,producer=producer)
    require(len(entries)==21 and len({r['target'] for r in entries.values()})==21,'arm census')
    require(read(im,0x3c26a88,13).hex()=='41885e48488b44244849894640' and
            read(im,0x36aac32,13).hex()=='4080fd030f94c1b26228ca8810','adapter stores')
    require(im.location(SITE,refs)==('base/src/wallet.rs',38,55),'wallet site')
    require(refs[0x647dcd0]==0x3f41600 and refs[0x647dce8]==0x3fb6450 and
            struct.unpack('<QQ',read(im,0x647dcd8,16))==(24,8),'error layout')
    require(all(refs[k]==v for k,v in SLOTS.items()),'common calls')
    return dict(start=start,body_sha256=digest(body),table=TABLE,table_hex=table.hex(),
                entries=entries,location=im.location(SITE,refs))


def unwind(im,secs,fde,obj,n):
    pc,addr = fde['start'],fde['lsda']
    key = '.gcc_except_table.'+n
    data = obj.data[key]
    require(len(data)==(40 if pc==FALLBACK else 36) and not list(obj.operands(key)) and
            data==read(im,addr,len(data)),'unwind bytes')
    regions = [[e['start']-pc,e['end']-pc,e['landing'] and e['landing']-pc,e['action']]
               for e in parse_lsda(im.blob,secs,fde)]
    if pc==FALLBACK:
        expect = [[0,31,None,0],[31,85,177,0],[140,175,182,0],[185,193,224,1],[193,230,None,0]]
    else:
        size = im.exact_fde(pc)[1]-pc
        b = size-62
        expect = [[0,b,None,0],[b,b+35,b+37,0],[b+40,b+48,b+56,1],[b+48,size,None,0]]
    require(regions==expect,'unwind regions')
    return dict(address=addr,bytes=data.hex(),regions=regions)


def data_binding(im,symbols,name,dest,tag):
    obj,sec,i,size = symbols[name]
    data = obj.data[sec]
    require(i==0 and len(data)==size,'data extent')
    ops = list(obj.operands(sec))
    if dest==0x7c6275:
        require(not ops and data==read(im,dest,43)==b'called `Result::unwrap()` on an `Err` value','unwrap literal')
    elif dest==0x647dcd0:
        require(size==32 and data[8:24]==read(im,dest+8,16) and
                [op[:3] for op in ops]==[(0,1,0),(24,1,0)] and
                'drop_in_place$LT$wallet..Inner' in ops[0][3][0] and
                'wallet..Inner$u20$as$u20$core..fmt..Debug' in ops[1][3][0],'source vtable')
    else:
        (off,k,d,(_,path,base)), = ops
        _,length,line,col = struct.unpack('<QQII',data)
        filename = obj.data[path][base+d:base+d+length].decode()
        token = "unwrap()" if tag is None else f"operation!(id{tag:x},"
        require((dest,off,k)==(SITE,0,1) and Path(filename).resolve()==HERE/'wallet.rs' and
                (HERE/'wallet.rs').read_text().splitlines()[line-1][col-1:].startswith(token),
                'source site')
        return [line,col]


def targets(tag):
    sink = (9,0x64e1390,'7backend7consume17')
    free = (9,0x64df4a0,'_rjem_sdallocx')
    if tag is None:
        prefix = [(4,0x36aa9a0,'6driver5input17'),(4,0x46e1cb0,'8fallback7produce17'),sink,free]
    else:
        producer = (4,CASES[tag][4],f'4id{tag:x}7produce17')
        if tag==0xba:
            prefix = [(4,0x3c267e0,'4idba7project17'),producer,sink,(4,0x3d08df0,'15dispose_failure17')]
        else:
            prefix = [(4,0x44e0810,'15dispose_failure17'),producer,sink]
    return prefix + [(2,0x7c6275,'anon.'),(2,0x647dcd0,'anon.'),(2,SITE,'anon.'),
                     (9,0x64df6a0,'unwrap_failed'),(4,0x3f41600,'13dispose_inner17')] + (
                     [free] if tag is None else []) + [(4,0x63f0a50,'_Unwind_Resume'),
                     (9,0x64df4c0,'panic_in_cleanup')]


EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', '', 'running 22 tests', 'test tests::id87 ... ok', 'test tests::id91 ... ok', 'test tests::ida3 ... ok', 'test tests::ida8 ... ok', 'test tests::idae ... ok', 'test tests::idb6 ... ok', 'test tests::idb7 ... ok', 'test tests::idb8 ... ok', 'test tests::idb9 ... ok', 'test tests::idbb ... ok', 'test tests::idbc ... ok', 'test tests::idc3 ... ok', 'test tests::idc4 ... ok', 'test tests::idc5 ... ok', 'test tests::idcb ... ok', 'test tests::idcf ... ok', 'test tests::idd1 ... ok', 'test tests::idd2 ... ok', 'test tests::idd3 ... ok', 'test tests::iddb ... ok', 'test tests::projected ... ok', 'test tests::temporary ... ok', '', 'test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'Verified 21 dispatch slots, one fallback and 22 complete unwind tables.', '223 redirects and 171 code changes rejected.', "{'bytes': 5240, 'raw_equal_bytes': 4383, 'relocation_bytes': 892, 'non_relocation_bytes': 4348, 'equal_non_relocation_bytes': 4348, 'windows': 22, 'raw_equal_windows': 0, 'relocation_qualified_windows': 22}", '', 'running 22 tests', 'test tests::id87 ... ok', 'test tests::id91 ... ok', 'test tests::ida3 ... ok', 'test tests::ida8 ... ok', 'test tests::idae ... ok', 'test tests::idb6 ... ok', 'test tests::idb7 ... ok', 'test tests::idb8 ... ok', 'test tests::idb9 ... ok', 'test tests::idbb ... ok', 'test tests::idbc ... ok', 'test tests::idc3 ... ok', 'test tests::idc4 ... ok', 'test tests::idc5 ... ok', 'test tests::idcb ... ok', 'test tests::idcf ... ok', 'test tests::idd1 ... ok', 'test tests::idd2 ... ok', 'test tests::idd3 ... ok', 'test tests::iddb ... ok', 'test tests::projected ... ok', 'test tests::temporary ... ok', '', 'test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'Verified 21 dispatch slots, one fallback and 22 complete unwind tables.', '223 redirects and 171 code changes rejected.', "{'bytes': 5240, 'raw_equal_bytes': 4383, 'relocation_bytes': 892, 'non_relocation_bytes': 4348, 'equal_non_relocation_bytes': 4348, 'windows': 22, 'raw_equal_windows': 0, 'relocation_qualified_windows': 22}"]

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch((_packet / 'validation.txt').read_text().splitlines()):
        raise SystemExit('validation.txt exact mismatch')

def verify(im,directory):
    _exact_packet_check()
    refs = im.relative()
    context = dispatch(im,refs)
    index,symbols = owned['release']['inputs'](directory)
    secs = sections(im.blob)
    addrs = {v[0] for v in CASES.values()} | {FALLBACK}
    frames = {f['start']:f for f in eh_frame_records(im.blob,secs)[1] if f['start'] in addrs}
    rows,raw = [],bytearray()
    for tag in [*sorted(CASES),None]:
        if tag is None:
            a,pattern,method = FALLBACK,'6driver3run17','wallet fallback with owned temporary'
            controls = [48,49,55,91,101]
        else:
            a,_,word,flag,_ = CASES[tag]
            pattern = f'6driver4id{tag:x}3run17'
            method = f'wallet caller for memory tag {tag:#x}'
            if tag==0xba:
                controls = [39,45,57,63,91,149]
            else:
                wide = int(flag>=128)
                field_pos = 46 if tag==0xd1 else 35+3*wide
                require(read(im,a+19,1)==bytes([flag]) and read(im,a+field_pos,1)==bytes([word]),'offsets')
                controls = [15,19,24+3*wide,30+3*wide,field_pos,48+6*wide,55+6*wide,109+6*wide]
        n, = [name for name in index if pattern in name]
        obj,key = index[n]
        data = obj.data[key]
        end = im.exact_fde(a)[1]
        target = read(im,a,end-a)
        masks = fields(obj,key)
        metrics = compare(data,target,masks)
        require(metrics['relocation_qualified'],hex(a))
        table = unwind(im,secs,frames[a],obj,n)
        bindings = []
        for mask,operand,(kind,dest,role) in zip(masks,obj.operands(key),targets(tag),strict=True):
            pos,k,delta,(name,_,_) = operand
            require(k==kind and delta==-4 and role in name and destination(a,target,mask)==dest,'binding')
            rec = dict(offset=pos,symbol=name,destination=dest)
            if kind==2:
                rec['source_site'] = data_binding(im,symbols,name,dest,tag)
            else:
                resolved = SLOTS[dest] if kind==9 else dest
                rec['resolved'] = resolved
                if resolved != 0x63f0a50:
                    limit = im.exact_fde(resolved)[1]
                    rec['callee_sha256'] = digest(read(im,resolved,limit-resolved))
            bad = bytearray(target)
            bad[pos] ^= 1
            require(destination(a,bad,mask)!=dest,'redirect control')
            bindings.append(rec)
        for pos in controls:
            bad = bytearray(target)
            bad[pos] ^= 1
            require(not compare(data,bad,masks)['relocation_qualified'],'code control')
        rows.append(dict(start=a,end=end,method=method,tag=tag,symbol=n,dependency=None,
                         source_offset=len(raw),source_body_sha256=digest(data),target_body_sha256=digest(target),
                         comparison=metrics,relocations=masks,bindings=bindings,controls=controls,unwind=table))
        raw.extend(data)
    require(len(rows)==22 and len(raw)==5240,'coverage')
    print('Verified 21 dispatch slots, one fallback and 22 complete unwind tables.')
    print(sum(len(r['bindings']) for r in rows),'redirects and',
          sum(len(r['controls']) for r in rows),'code changes rejected.')
    print(summarize([r['comparison'] for r in rows]))
    return dict(target_sha256=SHA256,records=rows,context=context),raw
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

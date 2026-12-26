"""RE-001. Critical-message operation inside the lock at node #115 0x1544990."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
scope = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lazy-count/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read, fields, destination = (scope[k] for k in ('read','fields','destination'))
entry = scope['entry']
ROOT = 0x1544990
EDGES = [
    (9,0x64df508,'memcpy',None),
    (2,0x63fddc0,'.data.rel.ro.',None),
    (4,0x1509b70,'6driver6handle17',None),
    (9,0x64e01f8,'RawMutex9lock_slow',0x5bb59d0),
    (9,0x64e0f38,'RawMutex11unlock_slow',0x5bb5650),
    (4,0x63f0a50,'_Unwind_Resume',None),
    (9,0x64e0f38,'RawMutex11unlock_slow',0x5bb5650),
    (9,0x64df4c0,'panic_in_cleanup',0x1680cab),
]


def exceptions(im,obj,name):
    secs = sections(im.blob)
    f, = [x for x in eh_frame_records(im.blob,secs)[1] if x['start']==ROOT]
    key = '.gcc_except_table.'+name
    data = obj.data[key]
    require(not list(obj.operands(key)) and f['lsda']==0x1794a0 and
            len(data)==40 and read(im,f['lsda'],40)==data,'LSDA')
    regions = [[e['start']-ROOT,e['end']-ROOT,e['landing'] and e['landing']-ROOT,e['action']]
               for e in parse_lsda(im.blob,secs,f)]
    require(regions==[[58,67,314,0],[67,158,None,0],[158,210,314,0],[210,335,None,0],
                      [335,346,348,1]],'unwind')
    return dict(address=f['lsda'],bytes=data.hex(),regions=regions)


def caller(im,b,sec):
    # The binary and probe have different source locations.
    native = im.location(0x63fddc0, im.relative())
    require(native==('base/src/crit_msg.rs',356,19),'native location')
    (off,kind,add,(_,ro,start)), = b.operands(sec)
    zero,length,line,col = struct.unpack('<QQII',b.data[sec])
    path = b.data[ro][start+add:start+add+length].decode()
    require((off,kind,zero)==(0,1,0) and path=='critical-operation/driver.rs','local location')
    src = (HERE/'driver.rs').read_text().splitlines()[line-1]
    require(src[col-1:].startswith('handle(data,'),'local call')
    return dict(native=native,local=[path,line,col])


EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'build a', '', 'running 2 tests', 'test tests::forwarding_and_reuse ... ok', 'test tests::unlock_on_initializer_and_handler_unwind ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '354 bytes, eight bound operands, 40 raw LSDA bytes.', 'Rejected 11 instruction changes and eight redirects. Handler 166 versus 4485.', "{'bytes': 354, 'raw_equal_bytes': 322, 'relocation_bytes': 32, 'non_relocation_bytes': 322, 'equal_non_relocation_bytes': 322}", 'build b', '', 'running 2 tests', 'test tests::forwarding_and_reuse ... ok', 'test tests::unlock_on_initializer_and_handler_unwind ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '354 bytes, eight bound operands, 40 raw LSDA bytes.', 'Rejected 11 instruction changes and eight redirects. Handler 166 versus 4485.', "{'bytes': 354, 'raw_equal_bytes': 322, 'relocation_bytes': 32, 'non_relocation_bytes': 322, 'equal_non_relocation_bytes': 322}"]

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch((_packet / 'validation.txt').read_text().splitlines()):
        raise SystemExit('validation.txt exact mismatch')

def verify(im,directory):
    _exact_packet_check()
    worker = scope['worker']
    worker['context'](im)
    owner = entry['context'](im,entry['CRITICAL'])
    require(read(im,0x150b821,39).hex() ==
            '488b8424980000004889c148f7d90f80e600000048b901000000000000804839c80f85e5000000',
            'two status words')
    index,_ = worker['release']['inputs'](directory)
    name, = [n for n in index if '6driver3run17' in n]
    b,s = index[name]
    data = b.data[s]
    end = im.exact_fde(ROOT)[1]
    target = read(im,ROOT,end-ROOT)
    masks = fields(b,s)
    metrics = compare(data,target,masks)
    require(len(data)==354 and metrics['relocation_qualified'],'operation')
    imports = entry['liner']['imports'](im)
    edges = []
    for op,mask,(kind,dest,marker,resolved) in zip(b.operands(s),masks,EDGES,strict=True):
        pos,k,d,(label,sec,v) = op
        require(k==kind and d==-4 and marker in label and destination(ROOT,target,mask)==dest,
                'edge')
        link = dict(offset=pos,symbol=label,destination=dest)
        if resolved:
            require(im.relative()[dest]==resolved,'GOT')
            link['resolved'] = resolved
        elif dest==0x64df508:
            require(label==imports[dest],'copy')
        elif dest==0x63f0a50:
            require(label==entry['liner']['bucket']['plt_import'](im,dest),'resume')
        elif dest==0x63fddc0:
            link['location'] = caller(im,b,sec)
        else:
            obj,key = index[label.removeprefix('.text.')]
            body = obj.data[key]
            linked = read(im,dest,im.exact_fde(dest)[1]-dest)
            require((len(body),len(linked))==(166,4485),'opaque repeat handler')
            negative = dict(address=dest,source_hex=body.hex(),relocations=fields(obj,key),
                            target_size=len(linked),target_body_sha256=digest(linked))
        changed = bytearray(target)
        changed[pos] ^= 1
        require(destination(ROOT,changed,mask)!=dest,'redirect')
        edges.append(link)
    for pos in (32,56,73,94,98,107,182,210,238,243,319):
        changed = bytearray(target)
        changed[pos] ^= 1
        require(not compare(data,changed,masks)['relocation_qualified'],'mutation')
    record = dict(start=ROOT,end=end,symbol=name,dependency=None,
                  method='critical message lazy operation',source_offset=0,
                  source_body_sha256=digest(data),target_body_sha256=digest(target),
                  relocations=masks,bindings=edges,comparison=metrics,
                  exception_table=exceptions(im,b,name))
    print('354 bytes, eight bound operands, 40 raw LSDA bytes.')
    print('Rejected 11 instruction changes and eight redirects. Handler 166 versus 4485.')
    print({k:v for k,v in metrics.items() if k.endswith('bytes')})
    return dict(target_sha256=SHA256,owner=owner,records=[record],negative=negative),data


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

"""RE-001. Empty log state and message tracker cleanup in node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
scope = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lazy-count/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

entry = scope['entry']
read,fields,destination = (scope[k] for k in ('read','fields','destination'))
LOG,CRIT,FLAT,NESTED = 0x150c1e0,0x150c020,0x150c320,0x150c3c0
SITES = {
    0x1544b5d:'49bc0000000000000080498d47504889442410498b5f50498d4424024839c37528488dbc242001000041ff17488db42420010000bae8000000498d5f504889dfff1565a9f904488b1b',
    0x1544ba6:'498dafb00000004d8d6c24014d39afb0000000752b',
    0x1544e19:'ba88000000',
    0x150c02b:'488d358601ef044889e7e826e30300488d358f01ef04488d7c2460e8d5dd0300',
    0x150c1a8:'4889c3488d7c2460e86b0100004889e7e803020000eb11ff15fb32fd044889c34889e7e8f00100004889dfe87848ee04ff15e232fd04',
    0x154a3b7:'488d0dc21beb04',
    0x1549e77:'488d0df220eb04',
}
STORE = '48b8000000000000144048894330c743380000000048c74348000000008b44245c894350488b8424a0000000488943544d85f6'


def context(im):
    refs = im.relative()
    owners = [entry['context'](im,a) for a in [entry['LOG'],entry['CRITICAL']]]
    require([x['initializer'] for x in owners]==[LOG,CRIT],'initializers')
    for pc,h in SITES.items():
        require(read(im,pc,len(h)//2).hex()==h,hex(pc))
    require(entry['liner']['imports'](im)[0x64df508]=='memcpy','log state copy')
    require(read(im,0x43ec01,33)==b'\xc0\xc0\x17/file_mod_time_tracker/\xc0\x05.json','format')
    sources = []
    for a,cell,name,loc,line in [(0x154a360,0x63fbf80,b'crit_msg_ignore',0x63fc1b8,766),
                                 (0x1549e20,0x63fbf70,b'bug_alert_ack',0x63fc1d0,767)]:
        end = im.exact_fde(a)[1]
        require(end-a==1341 and read(im,a+0x371,51).hex()==STORE,'tracker fields')
        require(read(im,cell+8,8)==struct.pack('<Q',len(name)) and
                read(im,refs[cell],len(name))==name,'tracker name')
        require(im.location(loc,refs)==('base/src/crit_msg.rs',line,13),'tracker site')
        sources.append(dict(start=a,end=end,name=name.decode(),location=loc,
                            target_body_sha256=digest(read(im,a,end-a))))
    secs = sections(im.blob)
    frames = {f['start']:f for f in eh_frame_records(im.blob,secs)[1]
              if f['start'] in (LOG,CRIT,FLAT,NESTED)}
    require(all(not frames[a]['lsda'] for a in (LOG,FLAT,NESTED)),'local cleanup')
    f = frames[CRIT]
    regions = [[e['start']-CRIT,e['end']-CRIT,e['landing'] and e['landing']-CRIT,e['action']]
               for e in parse_lsda(im.blob,secs,f)]
    require(f['lsda']==0x17623c and regions==[[0,26,None,0],[26,43,421,0],
            [374,390,392,0],[395,413,415,1],[424,432,440,1],[432,446,None,0]],'tracker unwind')
    return dict(owners=owners,sources=sources,lsda=f['lsda'],regions=regions,
                sites={hex(pc):h for pc,h in SITES.items()},store=STORE)


EXPECTED_BUILD_SH_EXACT = ['#!/usr/bin/env bash', 'set -eu', 'out=$1', 'd=$2', 'h=$3', 'mkdir -p "$out"', 'flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16', '       -L "dependency=$d" -L "dependency=$h"', '       --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)"', '       --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)"', '       --extern "anyhow=$(echo "$h"/libanyhow-*.rlib)"', '       --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)")', 'rustc +1.95.0 --crate-name driver "${flags[@]}" --out-dir "$out" -C lto=thin \\', '    -C save-temps "$(dirname "$0")/driver.rs"', 'rustc +1.95.0 --crate-name checks "${flags[@]}" --test "$(dirname "$0")/driver.rs" -o "$out/checks"', 'LINER_FLUSH_PERIOD=5 "$out/checks" --test-threads=1']

def build_sh_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BUILD_SH_EXACT else 'build.sh'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if build_sh_exact_mismatch(open(_exact_dir / 'build.sh').read().splitlines()):
        raise AssertionError('build.sh exact mismatch')
    info = context(im)
    idx,_ = scope['worker']['release']['inputs'](directory)
    log, = [n for n in idx if '6driver8log_init17' in n]
    crit, = [n for n in idx if '6driver4init17' in n]
    obj,key = idx[crit]
    flat,nested = [label.removeprefix('.text.') for _,k,d,(label,_,_) in obj.operands(key)
                   if k==4 and d==-4 and 'drop_in_place' in label]
    require('driver..Cache$LT$alloc..string' in flat and
            'driver..Cache$LT$alloc..vec..Vec$LT$alloc..string' in nested,'ownership')
    target = read(im,CRIT,im.exact_fde(CRIT)[1]-CRIT)
    require((len(obj.data[key]),len(target))==(432,446),'review critical state')
    negative = dict(symbol=crit,start=CRIT,target_body_sha256=digest(target),target_size=len(target),
                    source_hex=obj.data[key].hex(),relocations=fields(obj,key))
    rows,raw = [],bytearray()
    for a,n,label,positions,controls in [
        (LOG,log,'log state initializer',[],[5,15,22,29]),
        (FLAT,flat,'bug_alert_ack tracker drop',[28,52,118],[49,68,103,125]),
        (NESTED,nested,'crit_msg_ignore tracker drop',[33,70,220],[59,94,132,197,235])]:
        b,s = idx[n]
        data = b.data[s]
        masks = fields(b,s)
        end = im.exact_fde(a)[1]
        linked = read(im,a,end-a)
        metrics = compare(data,linked,masks)
        require(metrics['relocation_qualified'],hex(a))
        binds = []
        for pos,mask,op in zip(positions,masks,b.operands(s),strict=True):
            require(op[:3]==(pos,9,-4) and op[3][0]=='_rjem_sdallocx' and
                    destination(a,linked,mask)==0x64df4a0 and im.relative()[0x64df4a0]==0x635de30,
                    'release')
            binds.append(dict(offset=pos,symbol=op[3][0],slot=0x64df4a0,resolved=0x635de30))
            bad = bytearray(linked)
            bad[pos] ^= 1
            require(destination(a,bad,mask)!=0x64df4a0,'redirect control')
        for pos in controls:
            bad = bytearray(linked)
            bad[pos] ^= 1
            require(not compare(data,bad,masks)['relocation_qualified'],'code control')
        rows.append(dict(start=a,end=end,method=label,symbol=n,dependency=None if a==LOG else 'rust-core',
                         source_offset=len(raw),source_body_sha256=digest(data),target_body_sha256=digest(linked),
                         comparison=metrics,relocations=masks,bindings=binds,controls=controls))
        raw.extend(data)
    print('Three bodies, 13 changed code bytes and six redirects rejected.')
    print('Critical state 432 versus 446, six target unwind regions, excluded.')
    print(summarize([r['comparison'] for r in rows]))
    return dict(target_sha256=SHA256,records=rows,context=info,negative=negative),raw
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

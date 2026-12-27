"""RE-001. The pair-result tracking scope on node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
entry = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lazy-admission/verify.py'))
owned = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-owned/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

worker = entry['worker']
read,fields,destination = (owned[k] for k in ('read','fields','destination'))
SCOPE = 0x154c0c0
ACTION = 0x1545390
SITES = {
    0x150b607: '488d4424104889442430488d4424784889442438488d052648fe044889442440488d3d3248fe04488d0d7bd7ee04488d742430ba01000000e87c0a04004883f8010f85c7000000',
    0x150b723: '4c39e20f82ef010000',
    0x1545402: 'ff1550bbf904',
    0x15456bc: '488b4424108b004c8b6c246841394424f00f85e0000000498b4424f848ffc048c7c2ffffffff480f45d0e9db000000',
    0x15457b3: '41894424f049c74424f800000000ba0100000049895424f831c9b001f0410fb04d00757b31c0',
    0x1545852: '4c89ef31f64889d3ff15d8b6f9044889da',
}


def owner(im):
    name = b'crit_msg_n_occurrences'
    refs = im.relative()
    require(refs[0x64efe48]==0x1511b10 and refs[0x64efe50]==0x465b1b and
            read(im,0x465b1b,len(name))==name and
            read(im,0x64efe58,8)==struct.pack('<Q',len(name)),'lazy name')
    require(im.fde(0x150b63f)[0]==0x150b310 and im.exact_fde(ACTION)[1]-ACTION==1377
            and refs[0x64e0f58]==0x1567ad0 and refs[0x64e0f38]==0x5bb5650,'count path')
    for pc,h in SITES.items():
        require(read(im,pc,len(h)//2).hex()==h,hex(pc))
    return dict(name=name.decode(),caller=0x150b310,operation=ACTION,
                sites={hex(pc):h for pc,h in SITES.items()})


def cleanup(im,secs,fde,b,name,lsda):
    section = '.gcc_except_table.'+name
    data = b.data[section]
    pc = fde['start']
    require(fde['lsda']==lsda and not list(b.operands(section)) and
            len(data)==52 and read(im,lsda,52)==data,'LSDA')
    regions = [[e['start']-pc,e['end']-pc,e['landing'] and e['landing']-pc,e['action']]
               for e in parse_lsda(im.blob,secs,fde)]
    require(regions==[[0,120,None,0],[120,140,474,0],[158,361,442,0],
                      [388,396,474,0],[396,477,None,0],[477,487,495,1],
                      [487,501,None,0]],'release regions')
    return dict(address=lsda,bytes=data.hex(),regions=regions)


def verify(im,directory):
    checks = worker['context'](im)
    index,symbols = worker['release']['inputs'](directory)
    secs = sections(im.blob)
    frame, = [f for f in eh_frame_records(im.blob,secs)[1] if f['start']==SCOPE]
    helpers,negative = {},{}
    a,action = SCOPE,ACTION
    info = owner(im)
    require(int(checks[hex(a)]['tls'],16)==a+102,'worker check')
    name, = [n for n in index if '14track_admitted17' in n]
    b,s = index[name]
    table = cleanup(im,secs,frame,b,name,0x17992c)
    raw = b.data[s]
    masks = fields(b,s)
    end = im.exact_fde(a)[1]
    target = read(im,a,end-a)
    metrics = compare(raw,target,masks)
    require(len(raw)==501 and metrics['relocation_qualified'],'tracking scope')
    expected = [{0x15d3a10:0x15d3400,0x1544990:action}.get(pc,pc) for pc in worker['DESTS']]
    direct = dict(worker['DIRECT'])
    direct.update({0x15d3400:'LocalKey',action:'6driver5scope28_'})
    links = []

    def body(pc,sym):
        obj,sec = index[sym]
        data = obj.data[sec]
        size = im.exact_fde(pc)[1]-pc
        linked = read(im,pc,size)
        fixups = fields(obj,sec)
        item = dict(symbol=sym,source_hex=data.hex(),target_size=size,
                    target_body_sha256=digest(linked),relocations=fixups)
        if pc==action:
            require(len(data)==92 and size==1377,'operation probe')
            require(negative.setdefault(hex(pc),item)==item,'same operation')
            return
        for field in fixups:
            if field['kind']==22:
                require(destination(pc,linked,field)==-0x1180,'held TLS')
        item['comparison'] = compare(data,linked,fixups)
        require(item['comparison']['relocation_qualified'],hex(pc))
        require(helpers.setdefault(hex(pc),item)==item,'same support')

    for f,op,dest in zip(masks,b.operands(s),expected,strict=True):
        pos,k,d,(label,sec,v) = op
        require(d==-4 and destination(a,target,f)==dest,'binding')
        link = dict(offset=pos,symbol=label,destination=dest)
        if k==22:
            _,tls,start,size = symbols[label]
            require('rayon_core8registry19WORKER_THREAD_STATE' in label and
                    (tls,start,size)==('.tbss.'+label,0,8) and dest==-0x488,'worker TLS')
        elif k==9:
            marker,resolved = worker['GOT'][dest]
            require(marker in label and im.relative()[dest]==resolved,'GOT')
            link['resolved'] = resolved
            if resolved!=0x635de30:
                body(resolved,label)
        elif dest==0x63f0a50:
            require(k==4 and label=='_Unwind_Resume'==
                    entry['liner']['bucket']['plt_import'](im,dest),'resume')
        elif dest in direct:
            require(k==(2 if dest in (0x14ce760,0x14ce960,0x14ce560) else 4)
                    and direct[dest] in label,'direct edge')
            body(dest,label.removeprefix('.text.'))
        elif dest==0x63fddb8:
            g,h,ptr,size = symbols[label]
            require(k==2 and (ptr,size)==(0,8) and len(g.data[h])==8,'accessor cell')
            (p,kind,add,(accessor,_,value)), = g.operands(h)
            require((p,kind,add,value)==(0,1,0,0) and im.relative()[dest]==0x154d330,'accessor')
            body(0x154d330,accessor)
            link['resolved'] = 0x154d330
        else:
            literal = {0x466fe2:worker['WORKER'],0x432670:worker['acquire']['LITERALS'][0x432670]}[dest]
            require(k==2 and b.data[sec][v:v+len(literal)]==literal==read(im,dest,len(literal)),'literal')
            link['literal_hex'] = literal.hex()
        changed = bytearray(target)
        changed[pos] ^= 1
        require(destination(a,changed,f)!=dest,'redirect control')
        if k==22:
            changed = bytearray(target)
            changed[pos-2] ^= 1
            try:
                compare(raw,changed,masks)
            except ValueError as error:
                require('Relaxation bytes' in str(error),'TLS control')
            else:
                raise ValueError('changed TLS opcode accepted')
        links.append(link)
    for pos in (28,93,109,396,409,422,481,495):
        changed = bytearray(target)
        changed[pos] ^= 1
        require(not compare(raw,changed,masks)['relocation_qualified'],'scope control')
    row = dict(start=a,end=end,method=info['name']+' tracking scope',dependency=None,
                     symbol=name,source_offset=0,source_body_sha256=digest(raw),
                     target_body_sha256=digest(target),comparison=metrics,relocations=masks,
                     bindings=links,exception_table=table,owner=info)
    print('501-byte tracking scope, seven exception regions, 52 raw LSDA bytes.')
    print('Rejected eight code changes, one TLS opcode change and 22 redirects.')
    print('Scope',summarize([metrics]))
    print('Rechecked',summarize([r['comparison'] for r in helpers.values()]))
    print('Operation probe 92 bytes, target 1377 bytes.')
    return dict(target_sha256=SHA256,records=[row],rechecked=helpers,negative=negative),raw

EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'build a', '', 'running 2 tests', 'test bypass_and_admission_preserve_count_after_one_call ... ok', 'test release_on_unwind_before_and_during_operation ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '501-byte tracking scope, seven exception regions, 52 raw LSDA bytes.', 'Rejected eight code changes, one TLS opcode change and 22 redirects.', "Scope {'bytes': 501, 'raw_equal_bytes': 415, 'relocation_bytes': 91, 'non_relocation_bytes': 410, 'equal_non_relocation_bytes': 410, 'windows': 1, 'raw_equal_windows': 0, 'relocation_qualified_windows': 1}", "Rechecked {'bytes': 4054, 'raw_equal_bytes': 3502, 'relocation_bytes': 578, 'non_relocation_bytes': 3476, 'equal_non_relocation_bytes': 3476, 'windows': 12, 'raw_equal_windows': 0, 'relocation_qualified_windows': 12}", 'Operation probe 92 bytes, target 1377 bytes.', 'build b', '', 'running 2 tests', 'test bypass_and_admission_preserve_count_after_one_call ... ok', 'test release_on_unwind_before_and_during_operation ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '501-byte tracking scope, seven exception regions, 52 raw LSDA bytes.', 'Rejected eight code changes, one TLS opcode change and 22 redirects.', "Scope {'bytes': 501, 'raw_equal_bytes': 415, 'relocation_bytes': 91, 'non_relocation_bytes': 410, 'equal_non_relocation_bytes': 410, 'windows': 1, 'raw_equal_windows': 0, 'relocation_qualified_windows': 1}", "Rechecked {'bytes': 4054, 'raw_equal_bytes': 3502, 'relocation_bytes': 578, 'non_relocation_bytes': 3476, 'equal_non_relocation_bytes': 3476, 'windows': 12, 'raw_equal_windows': 0, 'relocation_qualified_windows': 12}", 'Operation probe 92 bytes, target 1377 bytes.']


def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'


if __name__ == '__main__':
    if validation_exact_mismatch(open(HERE / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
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

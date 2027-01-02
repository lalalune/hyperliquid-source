"""RE-001. The two zero-result tracking scopes on node #115."""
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
CASES = {
    0x154c2c0:(entry['LOG'],'driver..Log',0x15d40f0,0x154f450,0x179960),
    0x154c4e0:(entry['CRITICAL'],'driver..Critical',0x15d46d0,0x154f890,0x179994),
}


def cleanup(im,secs,fde,b,name,lsda):
    section = '.gcc_except_table.'+name
    data = b.data[section]
    pc = fde['start']
    require(fde['lsda']==lsda and not list(b.operands(section)) and
            len(data)==52 and read(im,lsda,52)==data,'LSDA')
    regions = [[e['start']-pc,e['end']-pc,e['landing'] and e['landing']-pc,e['action']]
               for e in parse_lsda(im.blob,secs,fde)]
    require(all(v is None or v>=0 for r in regions for v in r[:3]),'region offsets')
    require(regions==[[63,88,443,0],[123,140,497,0],[158,366,462,0],
                      [395,403,497,0],[403,500,None,0],[500,510,531,1],
                      [510,537,None,0]],'release regions')
    return dict(address=lsda,bytes=data.hex(),regions=regions)


def verify(im,directory):
    checks = worker['context'](im)
    index,symbols = worker['release']['inputs'](directory)
    secs = sections(im.blob)
    frames = {f['start']:f for f in eh_frame_records(im.blob,secs)[1] if f['start'] in CASES}
    rows,code,helpers,negative = [],bytearray(),{},{}
    tracks = {n:(b,s) for n,(b,s) in index.items() if '14track_admitted17' in n}
    require(len(tracks)==2,'two specializations')
    for a,(admission,tag,acquire,drop,lsda) in CASES.items():
        info = entry['context'](im,admission)
        action = info['operation']
        require(info['scope']==a and int(checks[hex(a)]['tls'],16)==a+102,'worker check')
        name, = [n for n,(b,s) in tracks.items() if any(tag in key for _,_,_,(key,_,_) in b.operands(s))]
        b,s = tracks[name]
        table = cleanup(im,secs,frames[a],b,name,lsda)
        raw = b.data[s]
        masks = fields(b,s)
        end = im.exact_fde(a)[1]
        target = read(im,a,end-a)
        metrics = compare(raw,target,masks)
        require(len(raw)==537 and metrics['relocation_qualified'],'tracking scope')
        expected = list(worker['DESTS'][:15])
        expected[1] = acquire
        expected += [action,0x156f3b0,action,drop,0x63f0a50,0x64df4a0,0x156f3b0,drop,0x63f0a50,0x64df4c0]
        direct = dict(worker['DIRECT'])
        direct.update({acquire:'LocalKey',action:'6driver5scope28_',drop:tag})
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
                require(len(data)==5 and data[0]==0xe9,'operation probe')
                require(negative.setdefault(hex(pc),item)==item,'same operation')
                return
            for field in fixups:
                if field['kind']==22:
                    require(destination(pc,linked,field)==-0x1180,'held TLS')
            item['comparison'] = compare(data,linked,fixups)
            require(item['comparison']['relocation_qualified'],hex(pc))
            prev = helpers.setdefault(hex(pc),item)
            if prev['symbol']!=sym:
                require(pc==0x15d3300 and dict(item,symbol=prev['symbol'])==prev,
                        'two snapshot specializations must agree byte for byte')
                prev['other_symbol'] = sym
            else:
                require(prev==item,'same support')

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
        for pos in (28,93,109,398,418,423,505,518):
            changed = bytearray(target)
            changed[pos] ^= 1
            require(not compare(raw,changed,masks)['relocation_qualified'],'scope control')
        rows.append(dict(start=a,end=end,method=info['name']+' tracking scope',dependency=None,
                         symbol=name,source_offset=len(code),source_body_sha256=digest(raw),
                         target_body_sha256=digest(target),comparison=metrics,relocations=masks,
                         bindings=links,exception_table=table,owner=info))
        code.extend(raw)
    print('Two tracking scopes, 14 exception regions, 104 raw LSDA bytes.')
    print('Rejected 16 code changes, two TLS opcode changes and 50 redirects.')
    print('Scopes',summarize([r['comparison'] for r in rows]))
    print('Rechecked',summarize([r['comparison'] for r in helpers.values()]))
    print('Two local five-byte operation shims versus 2184 and 1211 bytes.')
    return dict(target_sha256=SHA256,records=rows,rechecked=helpers,negative=negative),code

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

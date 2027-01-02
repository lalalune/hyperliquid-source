"""RE-001. Verify #115's flush interval initializer and its numeric guards."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-worker/verify.py'))
cadence = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-cadence/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields = worker['read'], worker['fields']
liner = worker['release']['lock']['liner']
INIT, CELL = 0x14c4770, 0x64efce0
CALLS = {0x64e0040:(0x5c9a340,'3env4__var'),
         0x64e0048:(0x16876b0,'7FromStr8from_str'),
         0x64df830:(0x1680c10,'6option13unwrap_failed'),
         0x64df6a0:(0x1680c30,'6result13unwrap_failed')}
DATA = {0x464990:b'LINER_FLUSH_PERIOD',0x459718:struct.pack('<d',60.0),
        0x4649ca:b'called `Result::unwrap()` on an `Err` value'}
OPERANDS = [0x464990,0x64e0040,0x459718,0x64df4a0,0x459718,0x64e0048,0x64df4a0,
            0x63f8df8,0x64df830,0x4649ca,0x63f8e60,0x63f8de0,0x64df6a0,0x64df4a0,0x63f0a50]


def cleanup(im,b,name):
    sec = '.gcc_except_table.'+name
    raw = b.data[sec]
    secs = sections(im.blob)
    matches = [f for f in eh_frame_records(im.blob,secs)[1] if f['start']==INIT]
    if len(matches) != 1:
        raise ValueError('one exception table')
    fde = matches[0]
    require(fde['lsda']==0x172cd4 and not list(b.operands(sec)) and len(raw)==20
            and read(im,fde['lsda'],20)==raw,'exception table')
    rows = [[e['start']-INIT,e['end']-INIT,e['landing'] and e['landing']-INIT,e['action']]
            for e in parse_lsda(im.blob,secs,fde)]
    require(rows==[[0,100,None,0],[100,317,319,0],[317,349,None,0]],'parse and unwrap cleanup')
    return dict(address=fde['lsda'],bytes=raw.hex(),rows=rows)


def verify(im,directory):
    cadence['context'](im)
    index,symbols = worker['release']['inputs'](directory)
    cell, = [k for k in symbols if k.startswith('_ZN6driver6PERIOD17')]
    b,sec,val,size = symbols[cell]
    state = b.data[sec]
    require((val,size)==(0,16) and state==read(im,CELL,16)==struct.pack('<QII',0,3,0),'initial cell')
    (p,k,d,(key,_,v)), = b.operands(sec)
    require((p,k,d,v)==(0,1,0,0) and '6driver6period17' in key and im.relative()[CELL]==INIT,'callback')
    name = key.removeprefix('.text.')
    b,s = index[name]
    lsda = cleanup(im,b,name)
    raw = b.data[s]
    masks = fields(b,s)
    end = im.exact_fde(INIT)[1]
    linked = read(im,INIT,end-INIT)
    metrics = compare(raw,linked,masks)
    require(len(raw)==349 and metrics['relocation_qualified'],'initializer')
    helpers,negative = {},{}

    def helper(a,label,marker):
        sym = label.removeprefix('.text.').removeprefix('unlikely.')
        require(marker in sym,'callee')
        owner,sec = index[sym]
        data = owner.data[sec]
        length = im.exact_fde(a)[1]-a
        target = read(im,a,length)
        fixups = fields(owner,sec)
        item = dict(symbol=sym,source_hex=data.hex(),relocations=fixups,
                    target_size=length,target_body_sha256=digest(target))
        if a==0x5c9a340:
            require((len(data),length)==(519,489),'environment helper')
            negative[hex(a)] = item
        else:
            item['comparison'] = compare(data,target,fixups)
            require(item['comparison']['relocation_qualified'],'support')
            helpers[hex(a)] = item
        return sym

    links = []
    for (pos,kind,add,(label,sec,val)),dest in zip(b.operands(s),OPERANDS,strict=True):
        require(add==-4 and liner['destination'](linked,INIT,pos)==dest,'operand binding')
        link = dict(offset=pos,destination=dest,symbol=label)
        if dest in CALLS:
            addr,marker = CALLS[dest]
            require(kind==9 and im.relative()[dest]==addr,'slot')
            link.update(callee=addr,symbol=helper(addr,label,marker))
        elif dest==0x64df4a0:
            require(kind==9 and label=='_rjem_sdallocx' and im.relative()[dest]==0x635de30,'free')
        elif dest==0x63f0a50:
            require(kind==4 and label==liner['bucket']['plt_import'](im,dest)=='_Unwind_Resume','plt')
        else:
            require(kind==2 and val==0,'data reference')
            if dest in DATA:
                literal = DATA[dest]
                require(b.data[sec]==literal==read(im,dest,len(literal)),'literal')
                link['literal_hex'] = literal.hex()
            elif dest==0x63f8e60:
                require(b.data[sec]==read(im,dest,32)==struct.pack('<4Q',0,1,1,0),'error vtable')
                (p,k,d,(key,_,v)), = b.operands(sec)
                require((p,k,d,v)==(24,1,0,0) and im.relative()[dest+p]==0x14bb880,'Debug')
                link.update(debug=helper(0x14bb880,key,'15ParseFloatError'),method=0x14bb880)
            else:
                (p,k,d,(_,path,base)), = b.operands(sec)
                _,size,line,column = struct.unpack('<QQII',b.data[sec])
                file = b.data[path][base+d:base+d+size].decode()
                loc = im.location(dest,im.relative())
                source = HERE/'main.rs'
                expected = {0x63f8de0:74,0x63f8df8:84}[dest]
                stmt = source.read_text().splitlines()[line-1]
                require((p,k)==(0,1) and Path(file).resolve()==source and
                        loc==('base/src/liner.rs',17,expected) and
                        stmt[column-1:].startswith('unwrap()') and
                        ('parse::<f64>' in stmt)==(expected==74),'failure location')
                link.update(location=loc,source=[source.name,line,column])
        damaged = bytearray(linked)
        damaged[pos] ^= 1
        require(liner['destination'](damaged,INIT,pos)!=dest,'redirect control')
        links.append(link)
    for pos in (0x25,0x37,0x77,0x8e,0xa0,0xb2,0xc3,0xce,0xd5,0xd9,0x145):
        changed = bytearray(linked)
        changed[pos] ^= 1
        require(not compare(raw,changed,masks)['relocation_qualified'],'decision control')
    require(len(helpers)==4 and len(negative)==1,'support count')
    row = dict(start=INIT,end=end,method='stream flush interval',dependency=None,symbol=name,
               source_offset=0,source_body_sha256=digest(raw),target_body_sha256=digest(linked),
               comparison=metrics,relocations=masks,bindings=links)
    print('Period cell, two failure sites, parse error vtable, 20 identical LSDA bytes.')
    print('Rejected 11 code changes and 15 redirects.')
    print('Initializer',summarize([metrics]))
    print('Rechecked',summarize([x['comparison'] for x in helpers.values()]))
    print('Environment helper 519 versus 489.')
    return dict(target_sha256=SHA256,records=[row],rechecked=helpers,negative=negative,
                cell=dict(address=CELL,state=state.hex(),symbol=cell),exception_table=lsda),raw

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

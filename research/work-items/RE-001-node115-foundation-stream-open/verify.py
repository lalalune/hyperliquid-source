"""RE-001. Node #115 stream preparation and partial construction cleanup."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-worker/verify.py'))
cadence = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-cadence/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields = worker['read'], worker['fields']
liner = worker['release']['lock']['liner']
OPEN, SLOT = 0x14c3b30, 0x64e0020
SLOTS = {0x64e0028:(0x15020f0,'13record_writer11ensure_dirs'),
         0x64df6a0:(0x1680c30,'13unwrap_failed'),
         0x64df9f0:(0x5c87d50,'4Once4call'),
         0x64df4c0:(0x1680cab,'16panic_in_cleanup')}
TABLES = {
    0x63f8d30: (40,{24:(0x14c3f80,'40call_once'),32:(0x14c2030,'15call_once_force')}),
    0x63f8e80: (32,{0:(0x14c4a40,'drop_in_place$LT$anyhow..Error'),
                   24:(0x1457040,'Debug$u20$for$u20$anyhow..Error')}),
}
OPERANDS = [0x64e0028,0x64e0030,0x4649ca,0x63f8e80,0x63f8e28,0x64df6a0,
            0x63f8d30,0x63f8d58,0x64df9f0,0x64df4a0,0x14c48d0,0x64df4c0,
            0x63f0a50,0x64df4a0,0x63f0a50,0x64df4c0]


def cleanup(im, b, name):
    sec = '.gcc_except_table.'+name
    raw = b.data[sec]
    secs = sections(im.blob)
    fde, = [f for f in eh_frame_records(im.blob,secs)[1] if f['start']==OPEN]
    require(fde['lsda']==0x172c40 and not list(b.operands(sec)) and len(raw)==48
            and read(im,fde['lsda'],48)==raw,'exception table')
    rows = [[e['start']-OPEN,e['end']-OPEN,e['landing'] and e['landing']-OPEN,e['action']]
            for e in parse_lsda(im.blob,secs,fde)]
    require(rows==[[27,39,284,0],[155,190,289,0],[207,241,246,0],
                   [268,276,278,1],[299,301,336,1],[301,342,None,0]],'landing pads')
    return dict(address=fde['lsda'],bytes=raw.hex(),rows=rows)


def calls(im):
    require(im.relative()[SLOT]==OPEN,'constructor slot')
    text = im.named['.text']
    base = text['address']
    code = read(im,base,text['size'])
    i = -1
    edges = {}
    while (i:=code.find(b'\xff\x15',i+1))>=0 and i+6<=len(code):
        pc = base+i
        if pc+6+struct.unpack_from('<i',code,i+2)[0]==SLOT:
            edges.setdefault(im.fde(pc)[0],[]).append(pc)
    require(len(edges)==92 and sum(map(len,edges.values()))==104,'call count')
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for a,sites in edges.items():
        view = read(im,a,max(sites)+6-a)
        found = [pc for pc,n,op,arg in decoder.disasm_lite(view,a)
                 if op=='call' and n==6 and pc in sites and arg.startswith('qword ptr [rip ')]
        require(sites==found,'decoded call sites')
    return {hex(a):[hex(pc) for pc in pcs] for a,pcs in edges.items()}


EXPECTED_VALIDATION_TXT_SHA256 = '9f1b8665f81c78dff4a123d60479c84271d3a619a0c45677c08b201f5b2af8bb'

def validation_txt_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_VALIDATION_TXT_SHA256 else 'validation.txt'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt', 'rb').read()):
        raise AssertionError('validation.txt exact mismatch')
    cadence['context'](im)
    incoming = calls(im)
    index,symbols = worker['release']['inputs'](directory)
    name, = [n for n in index if '6driver4open17' in n]
    b,s = index[name]
    lsda = cleanup(im,b,name)
    raw = b.data[s]
    masks = fields(b,s)
    end = im.exact_fde(OPEN)[1]
    linked = read(im,OPEN,end-OPEN)
    metrics = compare(raw,linked,masks)
    require(len(raw)==342 and metrics['relocation_qualified'],'constructor')
    rows,code,helpers,negative = [],bytearray(raw),{},{}

    def helper(a,label,marker):
        sym = label.removeprefix('.text.').removeprefix('unlikely.')
        require(marker in sym,'callee')
        owner,sec = index[sym]
        data = owner.data[sec]
        length = im.exact_fde(a)[1]-a
        target = read(im,a,length)
        fixups = fields(owner,sec)
        item = dict(symbol=sym,relocations=fixups,target_body_sha256=digest(target))
        if a in (0x15020f0,0x14c48d0,0x14c4770):
            expected = {0x15020f0:(209,210),0x14c48d0:(494,133),0x14c4770:(44,349)}
            require((len(data),length)==expected[a],'local helper length')
            negative[hex(a)] = dict(item,target_size=length,source_hex=data.hex())
        else:
            item['comparison'] = compare(data,target,fixups)
            require(item['comparison']['relocation_qualified'],'support')
            if a==0x14c4a40:
                require(length==8 and not fixups,'error drop')
                rows.append(dict(item,start=a,end=a+length,dependency='rust-core',
                                 method='drop anyhow error',source_offset=len(code),
                                 source_body_sha256=digest(data)))
                code.extend(data)
            else:
                helpers[hex(a)] = dict(item,source_hex=data.hex())
        return sym

    def vtable(dest,sec):
        size,methods = TABLES[dest]
        header = struct.pack('<QQQ',0,8,8) + bytes(size-24)
        require(b.data[sec]==header==read(im,dest,size),'table layout')
        entries = {}
        for p,k,add,(key,_,val) in b.operands(sec):
            addr,marker = methods[p]
            require((k,add,val)==(1,0,0) and im.relative()[dest+p]==addr,'method pointer')
            entries[p] = dict(address=addr,symbol=helper(addr,key,marker))
        require(entries.keys()==methods.keys(),'table slots')
        return entries

    links = []
    for (pos,kind,add,(label,sec,val)),dest in zip(b.operands(s),OPERANDS,strict=True):
        require(add==-4 and liner['destination'](linked,OPEN,pos)==dest,'operand binding')
        link = dict(offset=pos,destination=dest,symbol=label)
        if dest in SLOTS:
            addr,marker = SLOTS[dest]
            require(kind==9 and im.relative()[dest]==addr,'slot')
            link.update(callee=addr,symbol=helper(addr,label,marker))
        elif dest==0x64e0030:
            g,section,ptr = symbols[label][:3]
            require(kind==9 and '6PERIOD' in label and ptr==0 and
                    g.data[section]==read(im,0x64efce0,16)==struct.pack('<QII',0,3,0),'cell')
            (i,k,d,(callback,_,v)), = g.operands(section)
            require((i,k,d,v)==(0,1,0,0),'initializer')
            link.update(cell=0x64efce0,initializer=helper(0x14c4770,callback,'FnOnce9call_once'))
        elif dest==0x64df4a0:
            require(kind==9 and label=='_rjem_sdallocx' and im.relative()[dest]==0x635de30,'free')
        elif dest==0x14c48d0:
            require(kind==4 and 'BufWriter' in label,'drop')
            link['symbol'] = helper(dest,label,'drop_in_place$LT$core..option..Option')
        elif dest==0x63f0a50:
            require(kind==4 and label==liner['bucket']['plt_import'](im,dest)=='_Unwind_Resume','plt')
        else:
            require(kind==2 and val==0,'data')
            if dest==0x4649ca:
                literal = b'called `Result::unwrap()` on an `Err` value'
                require(b.data[sec]==literal==read(im,dest,len(literal)),'text')
                link['literal_hex'] = literal.hex()
            elif dest in TABLES:
                link['entries'] = vtable(dest,sec)
            else:
                (p,k,d,(_,path,base)), = b.operands(sec)
                _,size,line,column = struct.unpack('<QQII',b.data[sec])
                file = b.data[path][base+d:base+d+size].decode()
                loc = im.location(dest,im.relative())
                require((p,k)==(0,1),'source record')
                if dest==0x63f8e28:
                    source = HERE/'main.rs'
                    require(loc==('base/src/liner.rs',28,38) and Path(file).resolve()==source and
                            source.read_text().splitlines()[line-1][column-1:].startswith('unwrap()'),
                            'directory failure')
                    file = source.name
                else:
                    require(loc==('library/std/src/sync/once.rs',219,20) and file.endswith(loc[0])
                            and (line,column)==loc[1:],'Once location')
                link.update(location=loc,source=[file,line,column])
        damaged = bytearray(linked)
        damaged[pos] ^= 1
        require(liner['destination'](damaged,OPEN,pos)!=dest,'redirect control')
        links.append(link)
    for pos in (0x35,0x4b,0x68,0x7d,0x81,0xfa,0x10f):
        changed = bytearray(linked)
        changed[pos] ^= 1
        require(not compare(raw,changed,masks)['relocation_qualified'],'construction control')
    require(len(helpers)==6 and len(negative)==3 and len(rows)==1,'support count')
    rows.insert(0,dict(start=OPEN,end=end,method='prepare stream',dependency=None,symbol=name,
                       source_offset=0,source_body_sha256=digest(raw),target_body_sha256=digest(linked),
                       comparison=metrics,relocations=masks,bindings=links))
    print('104 calls in 92 FDEs. Six cleanup regions, 48 identical LSDA bytes.')
    print('Rejected seven code changes and 16 redirects.')
    print('Constructor',summarize([metrics]))
    print('Error drop',summarize([rows[1]['comparison']]))
    print('Rechecked',summarize([x['comparison'] for x in helpers.values()]))
    print('Local directory, initializer and buffer lengths 209/210, 44/349 and 494/133.')
    return dict(target_sha256=SHA256,records=rows,rechecked=helpers,negative=negative,
                callers=incoming,exception_table=lsda),code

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

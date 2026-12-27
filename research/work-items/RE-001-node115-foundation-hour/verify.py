"""RE-001. Calendar hour at 0x1567ad0, including both conversion failures."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-worker/verify.py'))
calendar = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-calendar-parse/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields = worker['read'], worker['fields']
liner = worker['release']['lock']['liner']
HOUR = 0x1567ad0
SLOT = 0x64e0f58
SLOTS = {0x64df6a0:(0x1680c30,'13unwrap_failed'),
         0x64e0ac0:(0x1686ad0,'3imphNtB6_7Display3fmt'),
         0x64df4c0:(0x1680cab,'16panic_in_cleanup')}
TABLES = {
    0x63fe860: (0,1,{24:(0x155c410,'15TryFromIntError')}),
    0x63fe8e0: (8,8,{0:(0x1569d30,'drop_in_place$LT$anyhow..Error'),
                      24:(0x1457040,'Debug$u20$for$u20$anyhow..Error')}),
}
VALUES = {0x46787b:b'called `Result::unwrap()` on an `Err` value',
          0x436682:b'\x13hour out of range: \xc0\0'}
SITES = {0x63fe660:44,0x63fe678:54}
OPERANDS = [0x46787b,0x63fe860,0x63fe660,0x64df6a0,0x64e0ac0,0x436682,
            0x150d950,0x46787b,0x63fe8e0,0x63fe678,0x64df6a0,0x63f0a50,0x64df4c0]


def calls(im):
    require(im.relative()[SLOT]==HOUR,'hour slot')
    text = im.named['.text']
    base = text['address']
    code = read(im,base,text['size'])
    i = -1
    edges = {}
    while (i:=code.find(b'\xff\x15',i+1))>=0 and i+6<=len(code):
        pc = base+i
        if pc+6+struct.unpack_from('<i',code,i+2)[0]==SLOT:
            edges.setdefault(im.fde(pc)[0],[]).append(pc)
    require(len(edges)==11 and sum(map(len,edges.values()))==28,'call count')
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for a,sites in edges.items():
        view = read(im,a,max(sites)+6-a)
        found = [pc for pc,n,op,arg in decoder.disasm_lite(view,a)
                 if op=='call' and n==6 and pc in sites and arg.startswith('qword ptr [rip ')]
        require(sites==found,'decoded call sites')
    return {hex(a):[hex(pc) for pc in pcs] for a,pcs in edges.items()}


def verify(im, directory):
    calendar['target_checks'](im)
    incoming = calls(im)
    index,_ = worker['release']['inputs'](directory)
    name, = [n for n in index if '13calendar_hour17' in n]
    b,s = index[name]
    raw = b.data[s]
    masks = fields(b,s)
    end = im.exact_fde(HOUR)[1]
    linked = read(im,HOUR,end-HOUR)
    metrics = compare(raw,linked,masks)
    require(len(raw)==196 and metrics['relocation_qualified'],'hour')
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
        if a==0x155c410:
            require((len(data),length)==(291,293) and read(im,0x467658,15)==b'TryFromIntError'
                    and calendar['disp'](im,0x155c433)==0x467658,'integer failure')
            negative[hex(a)] = item
        else:
            item['comparison'] = compare(data,target,fixups)
            require(item['comparison']['relocation_qualified'],'support')
            helpers[hex(a)] = item
        return sym

    def vtable(dest,sec):
        size,align,methods = TABLES[dest]
        header = struct.pack('<QQQQ',0,size,align,0)
        require(b.data[sec]==header==read(im,dest,32),'table layout')
        entries = {}
        for p,k,add,(key,_,val) in b.operands(sec):
            addr,marker = methods[p]
            require((k,add,val)==(1,0,0) and im.relative()[dest+p]==addr,'method pointer')
            entries[p] = dict(address=addr,symbol=helper(addr,key,marker))
        require(entries.keys()==methods.keys(),'table slots')
        return entries

    links = []
    for (pos,kind,add,(label,sec,val)),dest in zip(b.operands(s),OPERANDS,strict=True):
        require(add==-4 and liner['destination'](linked,HOUR,pos)==dest,'operand binding')
        link = dict(offset=pos,destination=dest,symbol=label)
        if dest in SLOTS:
            addr,marker = SLOTS[dest]
            require(kind==9 and im.relative()[dest]==addr,'slot')
            link.update(callee=addr,symbol=helper(addr,label,marker))
        elif dest==0x150d950:
            require(kind==4,'direct error')
            link['symbol'] = helper(dest,label,'10format_err17')
        elif dest==0x63f0a50:
            require(kind==4 and label==liner['bucket']['plt_import'](im,dest)=='_Unwind_Resume','plt')
        else:
            require(kind==2,'data')
            if dest in VALUES:
                literal = VALUES[dest]
                require(b.data[sec][val:val+len(literal)]==literal==read(im,dest,len(literal)),'text')
                link['literal_hex'] = literal.hex()
            elif dest in TABLES:
                require(val==0,'vtable offset')
                link['entries'] = vtable(dest,sec)
            else:
                (p,k,d,(_,path,base)), = b.operands(sec)
                _,size,line,column = struct.unpack('<QQII',b.data[sec])
                file = b.data[path][base+d:base+d+size].decode()
                loc = im.location(dest,im.relative())
                source = HERE.parents[2]/'src/node115-base/src/time.rs'
                require((p,k,val)==(0,1,0) and loc==('base/src/time.rs',57,SITES[dest]) and
                        Path(file).resolve()==source and column==loc[2] and
                        source.read_text().splitlines()[line-1][column-1:].startswith('unwrap()'),
                        'unwrap location')
                link.update(location=loc,source=[file,line,column])
        damaged = bytearray(linked)
        damaged[pos] ^= 1
        require(liner['destination'](damaged,HOUR,pos)!=dest,'redirect control')
        links.append(link)
    for pos in (7,10,19,30,37):
        changed = bytearray(linked)
        changed[pos] ^= 1
        require(not compare(raw,changed,masks)['relocation_qualified'],'conversion control')
    require(len(helpers)==6 and len(negative)==1,'support count')
    row = dict(start=HOUR,end=end,method='calendar hour',dependency=None,symbol=name,
               source_offset=0,source_body_sha256=digest(raw),target_body_sha256=digest(linked),
               comparison=metrics,relocations=masks,bindings=links)
    print('28 calls in 11 FDEs, two vtables, two unwrap locations.')
    print('Rejected five arithmetic or offset changes and 13 redirects.')
    print('Hour',summarize([metrics]))
    print('Rechecked',summarize([x['comparison'] for x in helpers.values()]))
    print('TryFromIntError Debug 291 vs 293.')
    return dict(target_sha256=SHA256,records=[row],rechecked=helpers,negative=negative,
                callers=incoming),raw


def check_records(archived, replay):
    # Cargo's path dependencies affect the Rust type hash in the local
    # driver's symbol. Keep both labels visible and all other fields exact.
    original = json.loads(archived)['records'][0]['symbol']
    rebuilt = json.loads(replay)['records'][0]['symbol']
    pattern = r'_ZN6driver4time13calendar_hour17h[0-9a-f]{16}E'
    require(re.fullmatch(pattern, original) and re.fullmatch(pattern, rebuilt),
            'calendar hour symbol')
    require(archived.count(original) == 1 and archived.replace(original, rebuilt, 1) == replay,
            'changed records.json')
    if original != rebuilt:
        print(f'Calendar hour symbol: archived {original}, rebuilt {rebuilt}')


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


if __name__ == '__main__':
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    im = load_image()
    doc,code = verify(im,args.directory/'hour')
    existing = HERE.parent / 'RE-001-node115-calendar-hour-identity'
    registered, = json.loads((existing/'windows.json').read_bytes())['records']
    require((existing/'bodies.bin').read_bytes() == code and
            all(registered[k] == doc['records'][0][k] for k in
                ('start', 'end', 'source_body_sha256', 'target_body_sha256')) and
            registered['relocations'] == [dict(x, width=4) for x in doc['records'][0]['relocations']],
            'registered split-helper comparison')
    formatter = runpy.run_path(str(HERE/'formatter.py'))
    doc['formatter'], raw, linked = formatter['verify'](im, args.directory/'formatter')
    for filename, data in [('unlinked.bin', raw), ('linked.bin', linked)]:
        path = HERE/filename
        if args.save:
            path.write_bytes(data)
        else:
            require(path.read_bytes() == data, f'changed {filename}')
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        elif filename == 'records.json':
            check_records(path.read_text(), content)
        else:
            require(path.read_text() == content,f'changed {filename}')

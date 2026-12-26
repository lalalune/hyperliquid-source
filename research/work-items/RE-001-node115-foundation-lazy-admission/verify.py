"""RE-001. The two node #115 lazy mutex admissions and their owned inputs."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-worker/verify.py'))
order = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-order/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read,fields = worker['read'],worker['fields']
liner = worker['release']['lock']['liner']
LOG,CRITICAL = 0x14c2a40,0x14c2b50
FREE = 0x64df4a0
# Owner address, initializer, name, call, tracking scope, operation,
# OnceLock initializer, input drop, exception table, owned slots.
CASES = {
    LOG:(0x64efd00,0x150c1e0,'log_state',0x1506911,0x154c2c0,0x1544b00,
         0x15d3214,0x14c5640,0x172b34,3),
    CRITICAL:(0x64efeb8,0x150c020,'crit_msg_state',0x150b110,0x154c4e0,0x15444d0,
              0x15d32ae,0x14c56b0,0x172b50,2),
}


def context(im,a):
    owner,init,name,call,scope,action,*_ = CASES[a]
    rel = im.relative()
    require(rel[owner]==init and read(im,rel[owner+8],len(name))==name.encode() and
            read(im,owner+16,56)==struct.pack('<Q',len(name))+bytes(40)+struct.pack('<Q',3),
            'lazy prefix')

    def rip(pc,opcode):
        require(read(im,pc,len(opcode))==opcode,'call form')
        off = pc+len(opcode)
        return off+4+struct.unpack('<i',read(im,off,4))[0]

    require(rip(call,b'\xe8')==a and read(im,call+5,4)==b'\x84\xc0\x0f\x84','entry call')
    if a==LOG:
        require(rip(0x1506905,b'\x48\x8b\x3d')==0x64e0a88 and rel[0x64e0a88]==owner and
                read(im,0x150690c,5)==bytes.fromhex('488d742418'),'log owner')
    else:
        require(rip(0x150b104,b'\x48\x8d\x3d')==owner and
                read(im,0x150b10b,5)==bytes.fromhex('488d742430'),'critical owner')
    require(im.exact_fde(scope)[1]==scope+537 and
            rip(scope+398,b'\xe8')==rip(scope+418,b'\xe8')==action and
            rip(scope+408,b'\xe8')==rip(scope+505,b'\xe8')==0x156f3b0 and
            read(im,scope+423,2)==b'\x31\xc0','payload, release and normal zero')
    # Both payloads dereference the appended owner and use the word after the prefix.
    probe = {LOG:(0x1544b3d,'4c8b7f50498d4748'),CRITICAL:(0x15444e4,'4c8b6f50498d5d48')}[a]
    require(read(im,probe[0],8)==bytes.fromhex(probe[1]),'owner at +80 and mutex at +72')
    return dict(name=name,owner=owner,initializer=init,name_ptr=rel[owner+8],
                call=call,caller=im.fde(call)[0],scope=scope,operation=action)


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'build a', 'Two lazy owners, both scopes return zero. Each 28-byte exception table matches its target.', 'Rejected 18 code changes and 33 redirects.', "admission {'bytes': 515, 'raw_equal_bytes': 434, 'relocation_bytes': 92, 'non_relocation_bytes': 423, 'equal_non_relocation_bytes': 423, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", "rust-core {'bytes': 226, 'raw_equal_bytes': 196, 'relocation_bytes': 32, 'non_relocation_bytes': 194, 'equal_non_relocation_bytes': 194, 'windows': 3, 'raw_equal_windows': 0, 'relocation_qualified_windows': 3}", "Rechecked {'bytes': 749, 'raw_equal_bytes': 633, 'relocation_bytes': 126, 'non_relocation_bytes': 623, 'equal_non_relocation_bytes': 623, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", 'Scope bodies 2854 and 2824 versus 537 each.', 'build b', 'Two lazy owners, both scopes return zero. Each 28-byte exception table matches its target.', 'Rejected 18 code changes and 33 redirects.', "admission {'bytes': 515, 'raw_equal_bytes': 434, 'relocation_bytes': 92, 'non_relocation_bytes': 423, 'equal_non_relocation_bytes': 423, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", "rust-core {'bytes': 226, 'raw_equal_bytes': 196, 'relocation_bytes': 32, 'non_relocation_bytes': 194, 'equal_non_relocation_bytes': 194, 'windows': 3, 'raw_equal_windows': 0, 'relocation_qualified_windows': 3}", "Rechecked {'bytes': 749, 'raw_equal_bytes': 633, 'relocation_bytes': 126, 'non_relocation_bytes': 623, 'equal_non_relocation_bytes': 623, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", 'Scope bodies 2854 and 2824 versus 537 each.']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    order['context'](im)
    index,_ = worker['release']['inputs'](directory)
    other,_ = worker["release"]["inputs"](directory/"cleanup")
    secs = sections(im.blob)
    frames = {f['start']:f for f in eh_frame_records(im.blob,secs)[1] if f['start'] in CASES}
    code,rows,helpers,negative = bytearray(),[],{},{}
    summary = {}
    for a in CASES:
        info = context(im,a)
        summary[hex(a)] = info
        scope,once,drop,lsda,count = info['scope'],*CASES[a][-4:]
        width = im.exact_fde(a)[1]-a
        name, = [n for n,(b,s) in index.items() if '6driver3run17' in n and len(b.data[s])==width]
        b,s = index[name]
        table = '.gcc_except_table.'+name
        data = b.data[table]
        fde = frames[a]
        require(fde['lsda']==lsda and not list(b.operands(table)) and
                len(data)==28 and data==read(im,lsda,28),'LSDA')
        regions = [[e['start']-a,e['end']-a,e['landing'] and e['landing']-a,e['action']]
                   for e in parse_lsda(im.blob,secs,fde)]
        require(regions==[[38,87,width-19,0],[87,width-32,None,0],
                          [width-32,width-24,width-19,0],[width-24,width,None,0]],'input lifetime')
        info['cleanup'] = dict(address=lsda,bytes=data.hex(),regions=regions)

        def inspect(pc,sym,marker):
            require(marker in sym,'callee symbol')
            obj,sec = index[sym]
            raw = obj.data[sec]
            masks = fields(obj,sec)
            end = im.exact_fde(pc)[1]
            target = read(im,pc,end-pc)
            item = dict(symbol=sym,target_body_sha256=digest(target),relocations=masks)
            if pc==scope:
                require(len(raw)==(2854 if a==LOG else 2824),'scope width')
                negative[hex(pc)] = dict(item,target_size=end-pc,source_hex=raw.hex())
                return
            item['comparison'] = compare(raw,target,masks)
            require(item['comparison']['relocation_qualified'],hex(pc))
            if pc not in (a,drop):
                helpers[hex(pc)] = dict(item,source_hex=raw.hex())
                return
            operation = info['name']+(' input drop' if pc==drop else ' lazy admission')
            rows.append(dict(item,start=pc,end=end,source_offset=len(code),method=operation,
                             dependency='rust-core' if pc==drop else None,
                             source_body_sha256=digest(raw),bindings=[]))
            code.extend(raw)
            if pc==drop:
                require(len(masks)==count and len(raw)==21*count+6,'drop shape')
                targets = [FREE]*count
            else:
                targets = [0x64dffe0,0x15ebba0,0x448a8e,0x64df4b8]+[FREE]*count+[
                           0x63f8db0,scope,once,drop,0x63f0a50]
            links = rows[-1]['bindings']
            for (pos,k,add,(key,part,val)),dest in zip(obj.operands(sec),targets,strict=True):
                require(add==-4 and liner['destination'](target,pc,pos)==dest,'binding')
                link = dict(offset=pos,symbol=key,destination=dest)
                if dest==FREE:
                    require(k==9 and key=='_rjem_sdallocx' and im.relative()[dest]==0x635de30,'free')
                elif dest==0x448a8e:
                    literal = b'\x0clazy mutex: \xc0\x01\n\0'
                    require(k==2 and obj.data[part][val:val+len(literal)]==literal==
                            read(im,dest,len(literal)),'diagnostic')
                    link['literal_hex'] = literal.hex()
                elif dest==0x63f8db0:
                    (p,kind,d,(_,path,base)), = obj.operands(part)
                    _,length,line,col = struct.unpack('<QQII',obj.data[part])
                    file = obj.data[path][base+d:base+d+length].decode()
                    loc = im.location(dest,im.relative())
                    driver = HERE/'driver.rs'
                    require((p,kind,k,val)==(0,1,2,0) and loc==('base/src/lazy_mutex.rs',46,17)
                            and Path(file).resolve()==driver and
                            driver.read_text().splitlines()[line-1][col-1:].startswith('scope('),'site')
                    link.update(location=loc,source=[driver.name,line,col])
                elif dest==0x63f0a50:
                    require(k==4 and key==liner['bucket']['plt_import'](im,dest)=='_Unwind_Resume','plt')
                else:
                    kind,addr,marker = {
                        0x64dffe0:(9,0x154cd10,'7is_held17'),
                        0x15ebba0:(2,0x15ebba0,'Display$GT$3fmt'),
                        0x64df4b8:(9,0x5c9b900,'7__eprint'),
                        once:(4,once,'10initialize17'),
                        scope:(4,scope,'6driver5scope17'),
                        drop:(4,drop,'driver..Log' if a==LOG else 'driver..Critical'),
                    }[dest]
                    require(k==kind and (k!=9 or im.relative()[dest]==addr),'resolved call')
                    fn = key.removeprefix('.text.').removeprefix('unlikely.')
                    link.update(callee=addr,symbol=fn)
                    inspect(addr,fn,marker)
                changed = bytearray(target)
                changed[pos] ^= 1
                require(liner['destination'](changed,pc,pos)!=dest,'redirect control')
                links.append(link)
            for pos in ([10,31] if pc==drop else [18,29,33,49,79,width-54]):
                changed = bytearray(target)
                changed[pos] ^= 1
                require(not compare(raw,changed,masks)['relocation_qualified'],'code control')

        inspect(a,name,'6driver3run17')
        # Bind these glue bodies via the two cleanup calls in track. The
        # bare payload in this build also has these bytes.
        pc = 0x154f450 if a==LOG else 0x154f890
        tag = 'driver..Log' if a==LOG else 'driver..Critical'
        sym, = [n for n in other if 'drop_in_place' in n and 'LockId..worker_scope' in n and tag in n]
        obj,sec = other[sym]
        parent, = [n for n,(u,s) in other.items() if '6LockId5track17' in n and
                   any(sym in label for _,_,_,(label,_,_) in u.operands(s))]
        u,part = other[parent]
        sites = [(p,k,d) for p,k,d,(label,_,_) in u.operands(part) if sym in label]
        require(len(u.data[part])==550 and sites==[(463,4,-4),(532,4,-4)],'local cleanup calls')
        for start in (scope+449,scope+518):
            require(read(im,start,5)==b'\xe8'+struct.pack('<i',pc-start-5),'target cleanup calls')
        raw = obj.data[sec]
        end = im.exact_fde(pc)[1]
        target = read(im,pc,end-pc)
        masks = fields(obj,sec)
        metrics = compare(raw,target,masks)
        require(metrics['relocation_qualified'] and len(raw)==49+20*count,'scope cleanup')
        links = []
        for pos,k,d,(label,_,_) in obj.operands(sec):
            require((k,d,label)==(9,-4,'_rjem_sdallocx') and
                    liner['destination'](target,pc,pos)==FREE,'free on unwind')
            links.append(dict(offset=pos,symbol=label,destination=FREE))
            changed = bytearray(target)
            changed[pos] ^= 1
            require(liner['destination'](changed,pc,pos)!=FREE,'free redirect control')
        require(len(links)==count,'cleanup field count')
        changed = bytearray(target)
        changed[8] ^= 1
        require(not compare(raw,changed,masks)['relocation_qualified'],'sentinel control')
        item = dict(symbol=sym,relocations=masks,target_body_sha256=digest(target),comparison=metrics,
                    bindings=links,build='cleanup',parent=parent,local_calls=sites)
        if a==LOG:
            rows.append(dict(item,start=pc,end=end,source_offset=len(code),dependency='rust-core',
                             method='log_state tracking input drop',source_body_sha256=digest(raw)))
            code.extend(raw)
        else:
            helpers[hex(pc)] = dict(item,source_hex=raw.hex())
    require(len(rows)==5 and len(helpers)==6 and len(negative)==2,'totals')
    print('Two lazy owners, both scopes return zero. Each 28-byte exception table matches its target.')
    print('Rejected 18 code changes and 33 redirects.')
    for dep in (None,'rust-core'):
        print(dep or 'admission',summarize([r['comparison'] for r in rows if r['dependency']==dep]))
    print('Rechecked',summarize([r['comparison'] for r in helpers.values()]))
    print('Scope bodies 2854 and 2824 versus 537 each.')
    return dict(target_sha256=SHA256,records=rows,rechecked=helpers,negative=negative,
                owners=summary),code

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

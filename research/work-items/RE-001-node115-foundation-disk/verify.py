"""RE-001. Offline disk monitor comparison for Linux node #115."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-worker/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import require, summarize

cal, read, symbol = (worker[k] for k in ('cal','read','symbol'))
Build = worker['sup']['reg']['Build']
CHECK, USAGE = 0x155fae0,0x15643a0
SHIM, FORCE = 0x1568780,0x155fd20
NEW, DROP = 0x5cbbc90,0x156a4f0
METHODS = {
    CHECK: ('5sched5check17h','run periodic system check',None),
    USAGE: ('5sched7summary17h','format largest valid disk usage',None),
    SHIM: ('FnOnce40call_once','settings initialization shim','rust-core'),
    FORCE: ('Once15call_once_force28','force monitor settings','rust-std'),
    NEW: ('SystemExt$GT$18new_with_specifics','collect system snapshot','vendored-crates'),
    DROP: ('drop_in_place$LT$sysinfo..linux..system..System$GT$','release system snapshot','rust-core'),
}
GOT = {
    0x64e11a8:(NEW,'18new_with_specifics'),0x64e11b0:(USAGE,'7summary17h'),
    0x64e0b40:(0x64f0210,'config8SETTINGS'),0x64e0bc8:(0x1689590,'3impxNtB9_7Display3fmt'),
}
SLOTS = {
    0x64e11a0:CHECK,0x64f0210:0x1568b20,0x63fe2f8:SHIM,0x63fe300:FORCE,
    0x63fe268:0x1568980,0x63fe270:0x155fd80,0x64f01c0:0x1568de0,
}
LITERAL = b'\xc0\x01/\xc0\0'


def select(im,directory):
    index,exports = worker['functions'](directory)
    for b in {b for its in index.values() for b,s in its}:
        exports.update({n:(b,s,v) for n,s,v in b.symbols if n and s and not s.startswith('.text')})
    for path in sorted(directory.glob('watch.sysinfo-*.rcgu.o')):
        b = Build(path.read_bytes())
        for (n,s,v),(_,info,_,_,_,size) in zip(
                b.symbols,struct.iter_unpack('<IBBHQQ',b.data['.symtab']),strict=True):
            if n and not v and info & 15 == 2 and s.startswith('.text.') and size==len(b.data[s]):
                index.setdefault(n,[]).append((b,s))
    for path in sorted(directory.glob('watch.config.*.rcgu.o')):
        b = Build(path.read_bytes())
        exports.update({n:(b,s,v) for n,s,v in b.symbols if n and s and 'config8SETTINGS' in n})
    selected = {}
    for a,(marker,_,_) in METHODS.items():
        length = im.exact_fde(a)[1]-a
        matches = [(n,b,s) for n,items in index.items() if marker in n for b,s in items if len(b.data[s])==length]
        require(len(matches)==1,f'{a:#x} expected one function, found {len(matches)}')
        selected[a] = matches[0]
    return selected,exports


def bind(im,a,b,op,roots,exports):
    p,k,d,(n,s,v) = op
    dest = cal['disp'](im,a+p)
    if dest not in (*GOT,DROP,0x63fe2e0,0x63fe330,0x43aa84):
        return worker['bind'](im,a,b,op,roots,exports)
    require(d==-4 and (v==0 or dest==0x43aa84),f'relative operand {op}')
    label = n.removeprefix('.text.') if n==s and s.startswith('.text.') else symbol(b,n,s)
    item = dict(offset=p,destination=dest,symbol=label.split('.llvm.')[0])
    if dest in GOT:
        addr,part = GOT[dest]
        require(k==9 and im.relative()[dest]==addr and part in label and roots.setdefault(addr,label)==label,'GOT')
        item['resolved'] = addr
    elif dest==DROP:
        require(k==4 and label==roots[DROP],'system cleanup')
    elif dest==0x63fe2e0:
        require(k==2,'settings table address')
        item['slots'] = worker['pointers'](im,b,s,dest,[0,8,8,0,0],
                                           {24:(SHIM,'vtable.shim'),32:(FORCE,'call_once_force')},roots)
    elif dest==0x63fe330:
        require(k==2 and im.location(dest,im.relative())==('library/std/src/sync/once.rs',219,49),'caller')
        loc = cal['location'](im,dest,b,s,v,exports)
        require(loc['source']==loc['target'],'std caller')
        item['location'] = loc
    else:
        require(k==2 and b.data[s][v:v+len(LITERAL)]==read(im,dest,len(LITERAL))==LITERAL,'format string')
        item['literal'] = LITERAL.hex()
    return item


EXPECTED_LIB_RS_EXACT = ['pub use sysinfo::System;']

def lib_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_LIB_RS_EXACT else 'lib.rs'

EXPECTED_CARGO_TOML_EXACT = ['[workspace]', '[package]', 'name="diskprobe"', 'edition="2024"', 'version="0.1.0"', '[lib]', 'path="lib.rs"', '[dependencies]', 'sysinfo="=0.29.11"', '[profile.release]', 'overflow-checks=true', 'lto="thin"']

def cargo_toml_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_TOML_EXACT else 'Cargo.toml'


def verify(im,selected,exports):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if lib_rs_exact_mismatch(open(_exact_dir / 'lib.rs').read().splitlines()):
        raise AssertionError('lib.rs exact mismatch')
    if cargo_toml_exact_mismatch(open(_exact_dir / 'Cargo.toml').read().splitlines()):
        raise AssertionError('Cargo.toml exact mismatch')
    roots = {a:n for a,(n,_,_) in selected.items()}
    records,repeated,raw = [],[],bytearray()
    for a,(_,method,dep) in METHODS.items():
        n,b,s = selected[a]
        row,body = cal['body_record'](im,a,n,{n:(b,s)})
        require(row['comparison']['relocation_qualified'],f'function {a:#x}')
        row.update(source_offset=len(raw),method=method,dependency=dep)
        if a in (NEW,DROP):
            repeated.append(row)
        else:
            row['bindings'] = [bind(im,a,b,op,roots,exports) for op in b.operands(s)]
            require(len(row['bindings'])==len(row['relocations']),'operand count')
            records.append(row)
        raw.extend(body)
    for addr,dest in SLOTS.items():
        require(im.relative()[addr]==dest,'caller or lazy slot')
    site = 0x15b91fd
    require(0x15b91d0<=site<=im.exact_fde(0x15b91d0)[1]-6 and read(im,site,2)==b'\xff\x15'
            and cal['disp'](im,site+2)==0x64e11a0,'detached caller')
    b,s,v = exports[roots[0x64f0210]]
    require(not v and b.data[s]==read(im,0x64f0210,456)==bytes(448)+struct.pack('<Q',3),'settings storage')
    (p,k,d,(n,sec,v)), = b.operands(s)
    require((p,k,d,v)==(0,1,0,0) and 'FnOnce' in n and sec.startswith('.text.'),'fixture initializer')
    return dict(target_sha256=SHA256,records=records,rechecked=repeated,slots=SLOTS,
                caller=read(im,site,6).hex(),probe_initializer=n,node_initializer=0x1568b20),raw


def controls(im,selected,exports,data):
    changed = copy(im)
    changed.blob = bytearray(im.blob)
    changed.relative_map = im.relative().copy()
    def reject(addr,indirect=False):
        buf,i = (changed.relative_map,addr) if indirect else (changed.blob,im.offset(addr))
        buf[i] ^= 1
        try:
            candidate,_ = verify(changed,selected,exports)
            require(candidate==data,'changed evidence')
        except (ValueError,KeyError):
            pass
        else:
            raise ValueError(f'accepted {addr:#x}')
        finally:
            buf[i] ^= 1

    rows = data['records']+data['rechecked']
    offsets = [r['start']+b['offset'] for r in data['records'] for b in r['bindings']]
    for row in rows:
        reject(row['start'])
    for addr in offsets:
        reject(addr)
    slots = [*GOT,*SLOTS,0x64df4a0,0x64df4c0,0x64df9f0,0x64df6e8,0x64df830,0x64dffd0]
    for addr in slots:
        reject(addr,True)
    constants = [0x43aa86,0x15b91ff,0x63fe258,0x63fe288,0x63fe2e8,0x63fe340,0x64f01d8,0x64f03d0]
    for addr in constants:
        reject(addr)
    print(f"Rejected {len(rows)} body mutations, {len(offsets)} redirected fields, {len(slots)} slot changes, "
          f"and {len(constants)} context changes.")


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    im = load_image()
    index,exports = select(im,args.out)
    data,raw = verify(im,index,exports)
    controls(im,index,exports,data)
    for name,content in [('records.json',json.dumps(data,indent=2)+'\n'),('rebuilt.hex',raw.hex()+'\n')]:
        path = HERE/name
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text()==content,f'changed {name}')
    for dep in (False,True):
        print('Dependencies' if dep else 'Foundation',summarize(
            [r['comparison'] for r in data['records'] if bool(r['dependency'])==dep]))
    print('Rechecked',len(data['rechecked']))

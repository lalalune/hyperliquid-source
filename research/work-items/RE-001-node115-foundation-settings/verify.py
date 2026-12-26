"""RE-001. Optional monitor settings, default construction and destruction on #115."""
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
LOAD, DROP, READ, VALUE = 0x1568b20, 0x158afa0, 0x15016f0, 0x1538720
CORE, ALLOC = 'rust-core', 'rust-alloc'
NEW = {
    LOAD: ('5sched4load17h','initialize optional monitor settings',None),
    DROP: ('4core3mem4drop17h','release settings payload',CORE),
    0x1569d30: ('34drop_in_place$LT$anyhow..Error','release settings error',CORE),
    0x1542490: ('BTreeMap','release paired strings map',ALLOC),
    0x153d0d0: ('4node173Handle','release nested string lists',ALLOC),
    0x1538060: ('307drop_in_place','unwind nested settings map',CORE),
    0x1537e70: ('215drop_in_place','unwind extra settings map',CORE),
}
RECHECK = {
    0x15423c0:'nested map',0x1542210:'extra settings map',0x1541860:'host map',
    0x1541930:'optional map',0x158b940:'string list',0x155c6e0:'directory Display',
    0x155fc10:'config Once',0x1568710:'config Once shim',
    **{a:'dying_next' for a in (0x153abb0,0x153ba90,0x153af60,0x153b320,0x153cd20)},
}
DIRECT = {
    0x155c6e0:'Display',READ:'13read_optional',VALUE:'282drop_in_place',
    0x15423c0:'BTreeMap',0x1542210:'BTreeMap',0x1541860:'BTreeMap',0x1541930:'BTreeMap',
    0x158b940:'65drop_in_place',**{a:name for a,name in RECHECK.items() if name=='dying_next'},
    **{a:entry[0] for a,entry in NEW.items() if a not in (LOAD,DROP)},
}
GOT = {0x64e0918:(0x64f06c0,'13STATIC_CONFIG'),0x64df6a0:(0x1680c30,'6result13unwrap_failed')}
TEXT = {0x43058f:b'\xc0\x11/api_secrets.json\0',0x46787b:b'called `Result::unwrap()` on an `Err` value'}
SLOTS = {
    0x64f0210:LOAD,0x64f06c0:0x17785f0,0x63fe8e0:0x1569d30,0x63fe8f8:0x1457040,
    0x63fe320:0x1568710,0x63fe328:0x155fc10,0x64e0950:0x1500d20,0x64e0948:0x1500c10,
    0x64e09c0:0x5ca4940,0x64e09b8:0x5ca4d50,
}
CALLS = {
    0x150170f:0x64e0950,0x1501727:0x64e0948,0x1501737:0x64e0950,0x15018b7:0x64e09b8,
    0x15018fa:0x64e09c0,0x150198f:0x15750f0,0x1501a19:0x14ad7c0,0x15751e0:DROP,
}
BRANCHES = {
    0x1501715:'84c07446',0x150175f:'41bd02000000',0x1501943:'48c70303000000',
    0x1575141:'833b02',0x1575177:'48be0026000001000000',
}


def inputs(directory):
    index,exports = worker['functions'](directory)
    for pattern in ('watch.watch.*.rcgu.o','watch.global_constants-*.rcgu.o'):
        for path in sorted(directory.glob(pattern)):
            b = Build(path.read_bytes())
            for (n,s,v),(_,info,_,_,_,size) in zip(
                    b.symbols,struct.iter_unpack('<IBBHQQ',b.data['.symtab']),strict=True):
                if n and not v and info & 15 == 2 and s.startswith('.text.') and size==len(b.data[s]):
                    index.setdefault(n,[]).append((b,s))
                if n and s and '13STATIC_CONFIG' in n:
                    exports[n] = b,s,v
    for b in {b for its in index.values() for b,s in its}:
        exports.update({n:(b,s,v) for n,s,v in b.symbols if n and s and not s.startswith('.text')})
    return index,exports


def bind(im,a,b,op,roots,exports):
    p,k,d,(n,s,v) = op
    dest = cal['disp'](im,a+p)
    if dest not in (*GOT,*DIRECT,*TEXT,0x63fe3d8,0x63fe3f0,0x63fe308,0x63fe8e0):
        return worker['bind'](im,a,b,op,roots,exports)
    require(d==-4,'relative operand')
    label = n.removeprefix('.text.') if n==s and s.startswith('.text.') else symbol(b,n,s)
    item = dict(offset=p,destination=dest,symbol=label.split('.llvm.')[0])
    if dest in GOT:
        addr,part = GOT[dest]
        require(k==9 and im.relative()[dest]==addr and part in label and roots.setdefault(addr,label)==label,'GOT')
        item['resolved'] = addr
        if addr==0x64f06c0:
            obj,cell,pos = exports[n]
            require(not pos and obj.data[cell]==read(im,addr,88)==bytes(80)+struct.pack('<Q',3),'global config')
            item['slots'] = worker['pointers'](im,obj,cell,addr,[0]*10+[3],{0:(0x17785f0,'StaticConfig4load')},roots)
    elif dest in DIRECT:
        require(k==(2 if dest==0x155c6e0 else 4) and DIRECT[dest] in label
                and roots.setdefault(dest,label)==label,'direct method')
    else:
        require(k==2,'data address')
        if not s:
            b,s,v = exports[n]
        if dest in TEXT:
            lit = TEXT[dest]
            require(b.data[s][v:v+len(lit)]==read(im,dest,len(lit))==lit,'text')
            item['literal'] = lit.hex()
        elif dest in (0x63fe3d8,0x63fe3f0):
            loc = cal['location'](im,dest,b,s,v,exports)
            path,line,col = loc['source']
            expected,token = (5,'read_optional(') if dest==0x63fe3d8 else (31,'unwrap(')
            src = HERE.parents[2]/'src/node115-base/src/settings.rs'
            require(path=='src/settings.rs' and src.read_text().splitlines()[line-1][col-1:].startswith(token)
                    and im.location(dest,im.relative())==('base/src/api_secrets.rs',37,expected),'caller')
            item['location'] = loc
        elif dest==0x63fe308:
            require(not v,'Once table')
            item['slots'] = worker['pointers'](im,b,s,dest,[0,8,8,0,0],
                {24:(0x1568710,'vtable.shim'),32:(0x155fc10,'call_once_force')},roots)
        else:
            require(not v,'error table')
            item['slots'] = worker['pointers'](im,b,s,dest,[0,8,8,0],
                {0:(0x1569d30,'anyhow..Error'),24:(0x1457040,'Debug')},roots)
    return item


def context(im):
    for a,dest in SLOTS.items():
        require(im.relative()[a]==dest,'config or file slot')
    for site,dest in CALLS.items():
        op = b'\xff\x15' if dest in SLOTS else b'\xe8'
        parent = READ if site<0x15750f0 else 0x15750f0
        require(parent<=site<=im.exact_fde(parent)[1]-len(op)-4 and read(im,site,len(op))==op and
                cal['disp'](im,site+len(op))==dest,f'edge {site:#x}')
    for a,code in BRANCHES.items():
        require(read(im,a,len(code)//2).hex()==code,f'branch {a:#x}')
    return dict(slots=SLOTS,calls=CALLS,branches=BRANCHES)


EXPECTED_LIB_RS_EXACT = ['pub use serde_json::Value;']

def lib_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_LIB_RS_EXACT else 'lib.rs'

EXPECTED_CARGO_TOML_EXACT = ['[workspace]', '[package]', 'name = "settings-layout"', 'version = "0.1.0"', 'edition = "2024"', '[lib]', 'path = "lib.rs"', '[dependencies]', 'serde_json = { version = "=1.0.140", features = ["preserve_order"] }', 'indexmap = "=2.7.1"', '[profile.release]', 'overflow-checks = true', 'lto = "thin"']

def cargo_toml_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_TOML_EXACT else 'Cargo.toml'


def verify(im,index,exports):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if lib_rs_exact_mismatch(open(_exact_dir / 'lib.rs').read().splitlines()):
        raise AssertionError('lib.rs exact mismatch')
    if cargo_toml_exact_mismatch(open(_exact_dir / 'Cargo.toml').read().splitlines()):
        raise AssertionError('Cargo.toml exact mismatch')
    roots,records,repeated,raw = {},[],[],bytearray()
    def collect(a,n,b,s,method,dep,recheck=False):
        row,body = cal['body_record'](im,a,n,{n:(b,s)})
        require(row['comparison']['relocation_qualified'],f'function {a:#x}')
        if not recheck or a in (0x15423c0,0x1542210):
            row['bindings'] = [bind(im,a,b,op,roots,exports) for op in b.operands(s)]
            require(len(row['bindings'])==len(row['relocations']),'operand count')
        row.update(source_offset=len(raw),method=method,dependency=dep)
        (repeated if recheck else records).append(row)
        raw.extend(body)

    for a in (LOAD,DROP):
        marker,method,dep = NEW[a]
        (n,b,s), = [(n,b,s) for n,items in index.items() if marker in n for b,s in items
                    if len(b.data[s])==im.exact_fde(a)[1]-a]
        roots[a] = n
        collect(a,n,b,s,method,dep)
    for a in (0x15423c0,0x1542210,0x1542490,0x153d0d0,0x1538060,0x1537e70,0x1569d30,*RECHECK):
        if any(r['start']==a for r in records+repeated):
            continue
        n = roots[a]
        items = index[n]
        if a in (0x155c6e0,0x1569d30):
            items = [(b,s) for b,s in items if b is index[roots[LOAD]][0][0]]
        require(len(items)==1,f'build owner {a:#x}')
        b,s = items[0]
        if a in NEW:
            _,method,dep = NEW[a]
        else:
            method,dep = RECHECK[a],('rust-std' if a==0x155fc10 else CORE if n.startswith('_ZN4core') else ALLOC)
        collect(a,n,b,s,method,dep,a in RECHECK)
    gaps = []
    for a in (READ,VALUE):
        (b,s), = index[roots[a]]
        target = read(im,a,im.exact_fde(a)[1]-a)
        require(len(target)!=len(b.data[s]),'revisit candidate')
        gaps.append(dict(start=a,target_hex=target.hex(),source_hex=b.data[s].hex(),
                         operands=[[p,k,d] for p,k,d,_ in b.operands(s)]))
    return dict(target_sha256=SHA256,records=records,rechecked=repeated,
                context=context(im),unmatched=gaps),raw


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
    offsets = [r['start']+b['offset'] for r in rows for b in r.get('bindings',[])]
    for row in rows:
        reject(row['start'])
    for addr in offsets:
        reject(addr)
    slots = [*GOT,*SLOTS,0x64df4a0,0x64df4c0,0x64df9f0,0x64df6e8]
    for addr in slots:
        reject(addr,True)
    constants = [*TEXT,*BRANCHES,*CALLS,0x63fe3e8,0x63fe400,0x63fe310,0x63fe8e8,0x64f0710]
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
    index,exports = inputs(args.out)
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

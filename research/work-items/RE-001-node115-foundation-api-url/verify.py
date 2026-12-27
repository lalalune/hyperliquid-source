"""RE-001. API URL suffixes, route labels and sandbox configuration lookup on #115."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
scheduled = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-scheduled/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import require, summarize

cal, read, symbol = (scheduled[k] for k in ('cal','read','symbol'))
Build = scheduled['reg']['Build']
SUFFIX, DISPLAY, SOCKET, FORCE, SHIM = 0x154afa0,0x1551630,0x1560930,0x1543f50,0x154d160
METHODS = {
    SUFFIX: ('ApiUrl6suffix17h','construct HTTP suffix',None),
    DISPLAY: ('ApiUrl$u20$as$u20$core..fmt..Display','display API route',None),
    SOCKET: ('44_$LT$$RF$T$u20$as$u20$core..fmt..Display','display socket reference','rust-core'),
    FORCE: ('Once15call_once_force28','initialize API settings','rust-std'),
    SHIM: ('FnOnce40call_once','initialize API settings shim','rust-core'),
}
TABLES = {
    SUFFIX:(0x466d10,[0x154afd3,0x154b265,0x154b053,0x154b142,0x154b017,0x154b2a3]),
    DISPLAY:(0x466d28,[0x155165d,0x1551695,0x1551679,0x1551687,0x155166b,0x15516a3]),
}
LITERALS = {
    0x466f91:b's://api.hyperliquid.xyz/',0x457fa0:b's://api.hyperliquid-testnet.xyz/',
    0x466fb3:b'://localhost:3001/',0x466fa9:b'WebSandbox',0x451f40:b'WebSandboxPublic',
    0x4366c1:b'\x03://\xc0\x06:3001/\0',0x446bc2:b'\x03://\xc0\x01/\0',0x466f7b:b'no entry found for key',
    0x467050:b'Xyz',0x467053:b'XyzTestnet',0x46705d:b'XyzSandbox',0x455720:b'XyzSandboxPublic',
    0x467067:b'Local',0x46706c:b'Custom',
}
LOCATIONS = {
    0x63fdad0:('library/std/src/sync/once.rs',219,20),0x63fdbd8:('library/std/src/sync/once.rs',219,49),
    0x63fdd40:('base/src/api_url.rs',90,38),
}
GOT = {
    **{a:scheduled['GOT'][a] for a in (0x64df480,0x64df6e8,0x64df830,0x64df9f0)},
    0x64df498:(0x141e264,'handle_error'),
    0x64dffd0:(0x5c9d1a0,'panic_poisoned'),
    0x64e0b40:(0x64f0210,'config8SETTINGS'),0x64e1068:(0x16885f0,'8Ipv4Addr'),
    0x64df770:(0x1680bd0,'13expect_failed'),0x64e11c0:(0x1688810,'12SocketAddrV6'),
    0x64e11c8:(0x16884d0,'12SocketAddrV4'),
}
IMPORTS = {0x64df508:'memcpy',0x64dfb50:'memcmp'}


def pointers(im,b,s,dest,words,targets,roots):
    data = struct.pack('<'+'Q'*len(words),*words)
    require(b.data[s]==read(im,dest,len(data))==data,'table shape')
    links = []
    for off,k,d,(n,sc,v) in b.operands(s):
        addr,part = targets[off]
        label = n.removeprefix('.text.')
        require((k,d,v)==(1,0,0) and im.relative()[dest+off]==addr and part in label,'table slot')
        require(roots.setdefault(addr,label)==label,'table symbol')
        links.append([off,addr,label.split('.llvm.')[0]])
    require(len(links)==len(targets),'table extent')
    return links


def bind(im,a,b,op,roots):
    p,k,d,(n,s,v) = op
    dest = cal['disp'](im,a+p)
    base = dest-4-d
    label = symbol(b,n,s)
    item = dict(offset=p,destination=dest,symbol=label.split('.llvm.')[0])
    require(d==(12 if dest==0x457fb0 else -4),'relative addend')
    if k==9 and dest in IMPORTS:
        require(label==cal['imported_data_symbol'](im,dest)==IMPORTS[dest],'libc')
    elif k==9:
        addr,part = GOT[dest]
        require(im.relative()[dest]==addr and part in label and roots.setdefault(addr,label)==label,'GOT')
        item['resolved'] = addr
    elif k==2 and dest==SOCKET:
        require(label==roots[SOCKET],'socket callback')
    elif k==2 and base in LITERALS:
        lit = LITERALS[base]
        require(b.data[s][v:v+len(lit)]==read(im,base,len(lit))==lit,'text')
        item['literal'] = lit.hex()
    elif k==2 and dest in LOCATIONS:
        loc = cal['location'](im,dest,b,s,v,{})
        require(im.location(dest,im.relative())==LOCATIONS[dest],'caller location')
        require(loc['source'][0]=='src/api_url.rs' if dest==0x63fdd40 else loc['source']==loc['target'],'source file')
        item['location'] = loc
    elif k==2 and dest==0x63fdb38:
        require(v==0,'Once table base')
        item['slots'] = pointers(im,b,s,dest,[0,8,8,0,0],
                                          {24:(SHIM,'vtable.shim'),32:(FORCE,'call_once_force')},roots)
    else:
        table,arms = TABLES[a]
        require(k==2 and dest==table and not v and b.data[s]==bytes(24),'jump table')
        offsets = cal['jump_table'](im,dest,b,s,a,roots[a])
        require([dest+d for _,d in offsets['signed_offsets']]==arms,'route order')
        item['dispatch'] = offsets
    return item


SLOTS = {0x64f0210:0x1568b20,0x64e10f8:DISPLAY,0x63fdb50:SHIM,0x63fdb58:FORCE}
PACKED = bytes.fromhex('48b80600040003000200')
DATA = {
    0x155f8da:bytes.fromhex('89f9c0e104')+PACKED+bytes.fromhex('48d3e86689442438'),
    0x448b95:b'\x0a--api-url \xc0\0',0x44e4a6:b'\x04http\xc0\0',
    0x2ae800d:bytes.fromhex('410fb69ff8060000c0e304'),0x2cb380d:bytes.fromhex('410fb69df8060000c0e304'),
}
SITES = [(0x155f8d0,0x155f8fb,'488b05',0x64e10f8),(0x155f8d0,0x155f907,'488d35',0x448b95),
         (0x155f8d0,0x155f91e,'ff15',0x64df6e8)]
for parent,at in ((0x2ae7fd0,0x2ae8030),(0x2cb37d0,0x2cb3830)):
    DATA[at] = PACKED+bytes.fromhex('89d948d3e86689442470')
    SITES.extend([(parent,at+39,'e8',SUFFIX),(parent,at+52,'488d05',0x15433a0),
                  (parent,at+67,'488d35',0x44e4a6),(parent,at+96,'ff15',0x64df6e8)])


def context(im,config,roots):
    for parent,site,op,addr in SITES:
        code = bytes.fromhex(op)
        require(parent<=site<=im.exact_fde(parent)[1]-len(code)-4 and read(im,site,len(code))==code and
                cal['disp'](im,site+len(code))==addr,f'site {site:#x}')
    for a,data in DATA.items():
        require(read(im,a,len(data))==data,'selector or template')
    for a,addr in SLOTS.items():
        require(im.relative()[a]==addr,'table or global slot')
    (_,sec,off), = [r for r in config.symbols if r[0]==roots[0x64f0210]]
    require(not off and config.data[sec]==read(im,0x64f0210,456)==bytes(448)+struct.pack('<Q',3),'lazy cell')
    (p,k,d,(n,s,v)), = config.operands(sec)
    require((p,k,d,v)==(0,1,0,0) and 'FnOnce' in n and s.startswith('.text.'),'probe initializer')
    return dict(sites=SITES,slots=SLOTS,data={hex(a):data.hex() for a,data in DATA.items()},
                probe_initializer=n,node_initializer=0x1568b20)


EXPECTED_CONFIG_RS_EXACT = ['use std::{collections::BTreeMap, net::Ipv4Addr, sync::LazyLock};', '#[repr(C)]', 'pub struct Settings {', '    before: [u64; 50],', '    pub hosts: BTreeMap<String, Ipv4Addr>,', '    after: [u64; 3],', '}', 'pub static SETTINGS: LazyLock<Settings> = LazyLock::new(|| {', '    std::hint::black_box(Settings {', '        before: [0; 50],', '        hosts: BTreeMap::new(),', '        after: [0; 3],', '    })', '});']

def config_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CONFIG_RS_EXACT else 'config.rs'

EXPECTED_DRIVER_RS_EXACT = ['#![allow(dead_code)]', '#[path = "../../../src/node115-base/src/api_url.rs"]', 'mod api_url;', 'use api_url::ApiUrl;', 'use config::SETTINGS;', 'pub fn url(which: &ApiUrl) -> String {', '    which.base_url(|| &SETTINGS.hosts)', '}', 'pub fn argument(mode: u8) -> String {', '    let which = ApiUrl::from_chain_tag(mode);', '    format!("--api-url {which}")', '}', 'fn main() {', '    std::hint::black_box(<ApiUrl as std::fmt::Display>::fmt as *const ());', '    std::hint::black_box(url as *const ());', '    std::hint::black_box(argument as *const ());', '}', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;']

def driver_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DRIVER_RS_EXACT else 'driver.rs'


def verify(im,b,config):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if config_rs_exact_mismatch(open(_exact_dir / 'config.rs').read().splitlines()):
        raise AssertionError('config.rs exact mismatch')
    if driver_rs_exact_mismatch(open(_exact_dir / 'driver.rs').read().splitlines()):
        raise AssertionError('driver.rs exact mismatch')
    roots,sections = {},{}
    for a,(part,_,_) in METHODS.items():
        size = im.exact_fde(a)[1]-a
        (n,s), = [(n,s) for n,s,v in b.symbols if part in n and n in b.functions and not v and len(b.data[s])==size]
        roots[a],sections[a] = n,s
    records,raw = [],bytearray()
    for a,(_,method,dep) in METHODS.items():
        n,s = roots[a],sections[a]
        row,body = cal['body_record'](im,a,n,{n:(b,s)})
        require(row['comparison']['relocation_qualified'],f'body {a:#x}')
        edges = [bind(im,a,b,op,roots) for op in b.operands(s)]
        require(len(edges)==len(row['relocations']),'field count')
        records.append(dict(**row,method=method,dependency=dep,bindings=edges,source_offset=len(raw)))
        raw.extend(body)
    return dict(target_sha256=SHA256,records=records,context=context(im,config,roots)),raw


def controls(im,b,config,data):
    changed = copy(im)
    changed.blob = bytearray(im.blob)
    changed.relative_map = im.relative().copy()

    def reject(addr,indirect=False):
        buf,i = (changed.relative_map,addr) if indirect else (changed.blob,im.offset(addr))
        buf[i] ^= 1
        try:
            candidate,_ = verify(changed,b,config)
            require(candidate==data,'changed evidence')
        except (ValueError,KeyError):
            pass
        else:
            raise ValueError(f'accepted {addr:#x}')
        finally:
            buf[i] ^= 1

    offsets = [r['start']+link['offset'] for r in data['records'] for link in r['bindings']]
    for addr in [*METHODS,*offsets]:
        reject(addr)
    for addr in [*SLOTS,*GOT]:
        reject(addr,True)
    for _,site,op,_ in SITES:
        reject(site+len(bytes.fromhex(op)))
    constants = [*DATA,*LITERALS,0x457fb0,0x64f03d0,0x63fdb40,*(a+16 for a in LOCATIONS),
                 *(addr+i*4 for addr,arms in TABLES.values() for i in range(len(arms)))]
    for addr in constants:
        reject(addr)
    print(f"Rejected {len(METHODS)} body mutations, {len(offsets)} redirected fields, "
          f"{len(SLOTS)+len(GOT)} slot changes, {len(SITES)} site changes and {len(constants)} data changes.")


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    im = load_image()
    def build(crate):
        path, = args.out.glob(f'watch.{crate}.*.rcgu.o')
        return Build(path.read_bytes())
    b,config = build('watch'),build('config')
    placement = runpy.run_path(str(HERE / 'place.py'))
    def section(addr):
        marker = METHODS[addr][0]
        sec, = [s for n,s,v in b.symbols if marker in n and n in b.functions and
                not v and len(b.data[s]) == im.exact_fde(addr)[1] - addr]
        return sec
    display, socket = section(DISPLAY), section(SOCKET)
    inputs = placement["object_inputs"](b, display, socket)
    placed = placement["place"](im, inputs, b.data[display], b.data[socket])
    require(placed == read(im,DISPLAY,129) + read(im,SOCKET,29), "formatter placement")
    print("Display 129/129 and socket adapter 29/29 raw equal after placement")
    data,raw = verify(im,b,config)
    controls(im,b,config,data)
    for name,content in [('placement.json',json.dumps(inputs,indent=2)+'\n'),
                         ('placed.hex',placed.hex()+'\n'),('records.json',json.dumps(data,indent=2)+'\n'),('rebuilt.hex',raw.hex()+'\n')]:
        path = HERE/name
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text()==content,f'changed {name}')
    for dep in (False,True):
        print('Dependencies' if dep else 'Foundation',summarize(
            [r['comparison'] for r in data['records'] if bool(r['dependency'])==dep]))

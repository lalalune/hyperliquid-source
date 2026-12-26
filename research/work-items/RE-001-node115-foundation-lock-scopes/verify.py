"""RE-001. Inlined acquisition and worker policy inside node #115 lock scopes."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-lock-worker/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

release, acquire, read, fields = (worker[k] for k in ('release','acquire','read','fields'))
DIRECT = {
    0x2343b10: (4, 'SpecFromIter'), 0x26e2610: (4, 'lock_id..Pop'),
    0x5c842e0: (4, 'Timespec3now'), 0x26a05d0: (2, 'eager7destroy'),
    **{a: (2,'LimitedDisplay') for a in (0x25fff10,0x2600290,0x2600510,0x2600610)},
}
LITERALS = {
    **{a: acquire['LITERALS'][a] for a in (0x432670,0x444a53,0x446c22)},
    0x60204f: worker['WORKER'], 0x60206c: b'lock ordering violations', 0x602084: b'recursive lock',
}
LOCATIONS = {
    0x6443da0: (115,74,'borrow().clone()'),
    0x6443db8: (73,43,'borrow();'),
    0x6443dd0: (108,43,'borrow().clone()'),
    0x6443de8: (98,27,'borrow_mut().push('),
}


def location(im, dest, b, sec):
    if dest == 0x6443cf0:
        return release['location'](im,dest,b,sec)
    (p,k,d,(_,path,base)), = b.operands(sec)
    _, length, line, col = struct.unpack('<QQII', b.data[sec])
    file = b.data[path][base+d:base+d+length].decode()
    source = Path(file).resolve()
    require((p,k) == (0,1) and source == HERE.parents[2]/'src/node115-base/src/lock_id.rs',
            'source path')
    ln, column, token = LOCATIONS[dest]
    loc = im.location(dest,im.relative())
    require(loc == ('base/src/lock_id.rs',ln,column) and
            source.read_text().splitlines()[line-1][col-1:].startswith(token),'borrow site')
    return dict(location=loc, source=[file,line,col])


def tls(im, dest, label, symbols):
    owner, section, start, size = symbols[label]
    if 'lock_id4HELD' in label:
        require((start,size,dest) == (0,40,-0x1180) and section.startswith('.tdata.') and
                owner.data[section] == struct.pack('<5Q',0,0,8,0,0) ==
                read(im,im.named['.tdata']['address'],40), 'held stack')
    else:
        require('rayon_core8registry19WORKER_THREAD_STATE' in label and
                (section,start,size,dest) == ('.tbss.'+label,0,8,-0x488), 'worker slot')


def destination(a, raw, field):
    p = field['offset']
    disp, = struct.unpack_from('<i',raw,p)
    return disp if field['kind'] == 22 else a+p+4+disp


def operation(im, decoder, a, raw):
    # Identify the application transfers independently of the object's relocations.
    sites = {}
    for pc,size,op,arg in decoder.disasm_lite(raw,a):
        if op not in ('jmp','call') or not arg.startswith('0x'):
            continue
        dest = int(arg,16)
        if a <= dest < a+len(raw) or dest in DIRECT or dest == 0x63f0a50:
            continue
        require(size == 5, 'external transfer')
        sites[pc-a+1] = (op,dest)
    require(len(sites) == 2 and len({d for _,d in sites.values()}) == 1, 'operation pair')
    return sites


def support_body(im, a, sym, index):
    b,s = index[sym]
    raw, masks = b.data[s], fields(b,s)
    linked = read(im,a,im.exact_fde(a)[1]-a)
    row = dict(symbol=sym, source_hex=raw.hex(), target_bytes=len(linked),
               target_sha256=digest(linked), relocations=masks)
    if a == 0x2343b10:
        # Separate collector compilation, recorded in the acquisition packet.
        packet = HERE.parent/'RE-001-node115-foundation-lock-acquire'
        other, = [r for r in json.loads((packet/'records.json').read_text())['records']
                  if r['start'] == a]
        pos = other['source_offset']
        code = bytes.fromhex((packet/'rebuilt.hex').read_text())[pos:pos+len(linked)]
        require((len(raw),len(linked)) == (509,525) and digest(code) == other['source_body_sha256']
                and compare(code,linked,other['relocations'])['relocation_qualified'],'collector')
        row['separate_rebuild'] = other['source_body_sha256']
    else:
        for f in masks:
            if f['kind'] == 22:
                require(destination(a,linked,f) == -0x1180, 'helper TLS')
        row['comparison'] = compare(raw,linked,masks)
        require(row['comparison']['relocation_qualified'],f'helper {a:#x}')
    return row


def forwarding(im, index, records):
    name, = [n for n in index if 'driver7forward17' in n]
    b,sec = index[name]
    raw, masks = b.data[sec],fields(b,sec)
    a = 0x2502740
    linked = read(im,a,im.exact_fde(a)[1]-a)
    metrics = compare(raw,linked,masks)
    (p,k,d,(symbol,_,_)), = b.operands(sec)
    record, = [r for r in records if r['start'] == 0x29b30c0]
    require(metrics['relocation_qualified'] and (p,k,d) == (49,4,-4) and
            destination(a,linked,masks[0]) == record['start'] and symbol == record['symbol'],
            'forwarding wrapper')
    # EVM store passes the original location through RCX. The forwarder
    # copies its path and line into the capture and leaves RCX unchanged.
    setup = read(im,0x2a2d8dd,20)
    require(setup.hex() == '488d0d8c77a103488d942430020000e84f4eadff' and
            im.fde(0x2a2d8ec)[0] == 0x2a2cb70 and
            0x2a2d8f1+struct.unpack_from('<i',setup,16)[0] == a and
            0x2a2d8e4+struct.unpack_from('<i',setup,3)[0] == 0x6445070 and
            im.location(0x6445070,im.relative()) == ('evm_rpc/src/evm_store.rs',155,37),
            'forwarding caller')
    return dict(address=hex(a),symbol=name,source_hex=raw.hex(),target_sha256=digest(linked),
                relocations=masks,comparison=metrics,scope=record['start'],caller='0x2a2d8ec',
                setup=setup.hex())


def incoming(im, decoder, records):
    # A direct caller can establish the policy argument even when the
    # application behind the wrapper has not yet been reconstructed.
    sizes = {r['start']:r['end']-r['start'] for r in records}
    section = im.named['.text']
    start = section['address']
    text = read(im,start,section['size'])
    i = -1
    sites = {}
    while (i := text.find(b'\xe8',i+1)) >= 0 and i+5 <= len(text):
        dest = start+i+5+struct.unpack_from('<i',text,i+1)[0]
        if dest in sizes:
            sites[start+i] = dest
    require(len(sites) == 61 and set(sites.values()) == set(sizes), 'incoming coverage')
    results = []
    for pc,dest in sites.items():
        a,end = im.fde(pc)
        raw = read(im,a,end-a)
        ops = list(decoder.disasm_lite(raw,a))
        idx, = [j for j,instr in enumerate(ops) if instr == (pc,5,'call',hex(dest))]
        flag,loc = {2341:('edx','rcx'),2401:('edx','rcx'),2359:('edx','rcx'),2361:('edx','rcx'),2408:('ecx','r8'),
                    2418:('ecx','r8'),2509:('r8d','r9')}[sizes[dest]]
        if dest == 0x29b9a90:
            flag,loc = 'ecx','r8'
        seq = ops[idx-5:idx]
        clear, = [j for j,(_,_,op,arg) in enumerate(seq) if (op,arg) == ('xor',f'{flag}, {flag}')]
        if pc == 0x2502770:
            require(clear == 4 and dest == 0x29b30c0, 'forwarded flag')
            results.append(dict(caller=hex(a), call=hex(pc), scope=hex(dest), flag=flag,
                                setup=raw.hex(), forwarded_from='0x2a2d8ec',
                                location_ptr=hex(0x6445070),location=im.location(0x6445070,im.relative())))
            continue
        load, = [j for j,(_,_,op,arg) in enumerate(seq)
                 if op == 'lea' and arg.startswith(f'{loc}, [rip ')]
        for j,reg in [(clear,flag),(load,loc)]:
            for addr,size,op,arg in seq[j+1:]:
                require(op in ('lea','mov','xor','add') and arg.split(',')[0] not in (reg,reg+'d',reg.replace("e","r"),reg.removesuffix("d")),
                        'argument overwritten')
        addr,size,_,_ = seq[load]
        location_ptr = addr+size+struct.unpack_from('<i',raw,addr-a+size-4)[0]
        location = im.location(location_ptr,im.relative())
        require(location and location[1] and location[2], 'caller location')
        results.append(dict(caller=hex(a), call=hex(pc), scope=hex(dest), flag=flag,
                            setup=read(im,seq[0][0],pc+5-seq[0][0]).hex(),
                            location_ptr=hex(location_ptr),location=location))
    print(f"{len(results)} direct call sites clear the allow flag and supply a source location.")
    return results


EXPECTED_VALIDATION_TXT_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Capstone 5.0.7', 'Build a', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '58/140 inlined scopes, 16 matching support bodies.', "{'bytes': 140532, 'raw_equal_bytes': 121683, 'relocation_bytes': 19256, 'non_relocation_bytes': 121276, 'equal_non_relocation_bytes': 121276, 'windows': 58, 'raw_equal_windows': 0, 'relocation_qualified_windows': 58}", '57 distinct payload destinations.', 'Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.', '12 owned probes rejected. At 0x29b1360 the test and branch differ at 31 and 32.', 'Rejected 58 opcode changes and detected 4466 redirects, including 58 broken payload pairs.', '61 direct call sites clear the allow flag and supply a source location.', 'Build b', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '58/140 inlined scopes, 16 matching support bodies.', "{'bytes': 140532, 'raw_equal_bytes': 121683, 'relocation_bytes': 19256, 'non_relocation_bytes': 121276, 'equal_non_relocation_bytes': 121276, 'windows': 58, 'raw_equal_windows': 0, 'relocation_qualified_windows': 58}", '57 distinct payload destinations.', 'Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.', '12 owned probes rejected. At 0x29b1360 the test and branch differ at 31 and 32.', 'Rejected 58 opcode changes and detected 4466 redirects, including 58 broken payload pairs.', '61 direct call sites clear the allow flag and supply a source location.']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'

EXPECTED_DRIVER_RS_EXACT = ['#[inline(always)]', 'fn pick<T, S>(p: (T, S)) -> T {', '    p.0', '}', '#[inline(always)]', 'fn prefix<T, S>(p: (T, S, T)) -> (T, S) {', '    (p.0, p.1)', '}', 'use rate::lock_id::LockId;', '#[inline(never)]', 'fn work<T>(v: T) {', '    std::hint::black_box(v);', '    if std::thread::panicking() {', '        panic!()', '    };', '}', '#[inline(never)]', 'fn ret<T, R: Default>(v: T) -> R {', '    std::hint::black_box(v);', '    if std::thread::panicking() {', '        panic!()', '    };', '    std::hint::black_box(R::default())', '}', '#[inline(always)]', '#[track_caller]', 'pub fn scope<R>(id: &LockId, run: impl FnOnce() -> R, allowed: bool) -> R {', '    id.worker_scope(run, allowed, || {', '        rayon_core::current_thread_index().is_some()', '    })', '}', '#[inline(never)]', '#[track_caller]', 'pub fn drive(id: &LockId, x: &[u64; 2], s: String, v: &[u64; 3], a: bool) {', '    use std::hint::black_box;', '    let block = black_box((x, v, x));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, [u64; 4]>(block),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, [u64; 4]>((x, v)),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, u32>(block),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, u64>(block),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, u64>((x, v)),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, u32>((x, v)),', '        a,', '    ));', '', '    black_box(scope(id, move || ret::<_, u32>(pick((x, v))), a));', '    black_box(scope(id, move || ret::<_, (u64, f64)>(prefix(block)), a));', '    let owned = black_box((s, x, v));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, [u64; 4]>(owned),', '        a,', '    ));', '    scope(', '        id,', '        #[inline(never)]', '        move || work(block),', '        a,', '    );', '    scope(', '        id,', '        #[inline(never)]', '        move || work((x, v)),', '        a,', '    );', '}', '', '#[inline(never)]', '#[track_caller]', 'pub fn forward(id: &LockId, x: &[u64; 2], v: &[u64; 3]) -> bool {', '    let loc = std::panic::Location::caller();', '    let site = rate::lock_id::CodeLocation {', '        fln: loc.file(),', '        line: loc.line(),', '    };', '    let site = &site;', '    scope(', '        id,', '        move || {', '            work(pick((id, (x, v, site))));', '            false', '        },', '        false,', '    )', '}', 'fn dispatch(id: &LockId, x: &[u64; 2], s: String, v: &[u64; 3], allow: bool, alt: bool) {', '    if alt {', '        std::hint::black_box(forward(id, x, v));', '    } else {', '        std::hint::black_box(forward(id, x, v));', '    }', '    if alt {', '        drive(id, x, s, v, allow)', '    } else {', '        drive(id, x, s, v, allow)', '    }', '}', 'fn main() {', '    rate::retain_vec();', '    rate::retain();', '    std::hint::black_box(dispatch as *const ());', '    use std::{collections::BTreeMap, hint::black_box};', '    black_box(BTreeMap::<[u64; 1], String>::insert as *const ());', '    black_box(BTreeMap::<[u64; 1], String>::remove::<[u64; 1]> as *const ());', '    black_box(BTreeMap::<[u64; 2], String>::insert as *const ());', '    black_box(BTreeMap::<[u64; 2], String>::remove::<[u64; 2]> as *const ());', '}']

def driver_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DRIVER_RS_EXACT else 'driver.rs'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    if driver_rs_exact_mismatch(open(_exact_dir / 'driver.rs').read().splitlines()):
        raise AssertionError('driver.rs exact mismatch')
    checks = worker['context'](im)
    collector = {r['address']:r for r in acquire['callers'](im)}
    index, symbols = release['inputs'](directory)
    imports = release['lock']['liner']['imports'](im)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    tracks = {}
    for n,(b,s) in index.items():
        if 'LockId5track17' in n and len(b.data[s]) > 2000:
            tracks.setdefault(len(b.data[s]),[]).append(n)
    require(sorted(size for size,names in tracks.items() for _ in names) ==
            [2341,2355,2359,2359,2361,2401,2408,2412,2416,2418,2493,2509], 'scope variants')
    large = [int(key,16) for key in checks if im.exact_fde(int(key,16))[1]-int(key,16)>2000]
    require(len(large) == 140 and all(hex(a) in collector for a in large), 'large scopes')
    records, code, support, negative, candidates = [], bytearray(), {}, {}, {}

    def helper(dest,label):
        sym = label.removeprefix('.text.')
        if hex(dest) not in support:
            support[hex(dest)] = support_body(im,dest,sym,index)
        if dest == 0x2343b10:
            prior = support[hex(dest)]
            if prior["symbol"] != sym:
                owner, part = index[sym]
                base, old = index[prior["symbol"]]
                require(owner.data[part] == base.data[old] and list(owner.operands(part)) == list(base.operands(old)), "collector alias")
                prior.setdefault("aliases",{})[sym] = digest(owner.data[part])
                return
        require(support[hex(dest)]['symbol'] == sym, f'inconsistent helper {dest:#x} {sym}')

    for a in sorted(large):
        end = im.exact_fde(a)[1]
        candidates[hex(a)] = dict(size=end-a, matched=False, collector=collector[hex(a)]['call'])
        if end-a not in tracks:
            continue
        target = read(im,a,end-a)
        matches = []
        for name in sorted(tracks[end-a]):
            b,sec = index[name]
            raw, masks = b.data[sec], fields(b,sec)
            try:
                metrics = compare(raw,target,masks)
            except ValueError as exc:
                require('Relaxation bytes' in str(exc), 'unexpected comparison failure')
                continue
            if metrics['relocation_qualified']:
                matches.append((name,b,sec,raw,masks,metrics))
            elif end-a == 2493:
                offsets = metrics['non_relocation_difference_offsets']
                negative[hex(a)] = dict(symbol=name, offsets=offsets, source_hex=raw.hex(),
                                        target_sha256=digest(target), relocations=masks)
        if not matches:
            continue
        (name,b,sec,raw,masks,metrics), = matches
        candidates[hex(a)]['matched'] = True
        sites = operation(im,decoder,a,target)
        links, payload = [], {}
        for field, (p,k,d,(label,section,ptr)) in zip(masks,b.operands(sec),strict=True):
            dest = destination(a,target,field)
            require(d == -4,'addend')
            link = dict(offset=p,symbol=label,destination=dest)
            if p in sites:
                op, addr = sites[p]
                marker = {0x29b9a90:'driver3ret',0x29cc120:'driver3ret',
                          0x29b30c0:'driver4work',0x29c15b0:'driver4work'}.get(a,'driver5drive')
                require(k == 4 and dest == addr and marker in label, 'operation')
                owner, slot = index[label]
                body = read(im,dest,im.exact_fde(dest)[1]-dest)
                payload.setdefault('symbol',label)
                require(payload['symbol'] == label, 'payload symbol')
                payload.update(address=hex(dest), target_sha256=digest(body), size=len(body),
                               probe_hex=owner.data[slot].hex())
                link['transfer'] = op
            elif k == 22:
                tls(im,dest,label,symbols)
            elif k == 9:
                if label in ('memcpy','bcmp'):
                    require(imports[dest] == label,'import')
                else:
                    marker,resolved = worker['GOT'][dest]
                    require(marker in label and im.relative()[dest] == resolved, 'GOT')
                    link['resolved'] = resolved
                    if resolved not in (0x5ca0d20,0x6355830,0x635de30):
                        helper(resolved,label)
            elif dest == 0x63f0a50:
                require(k == 4 and label == '_Unwind_Resume' ==
                        release['lock']['liner']['bucket']['plt_import'](im,dest), 'unwind')
            elif dest in DIRECT:
                kind,marker = DIRECT[dest]
                require(k == kind and marker in label, 'direct edge')
                helper(dest,label)
            else:
                require(k == 2, 'data')
                owner, s, start = (b,section,ptr) if section else symbols[label][:3]
                if dest in LITERALS:
                    literal = LITERALS[dest]
                    require(owner.data[s][start:start+len(literal)] == literal ==
                            read(im,dest,len(literal)), 'literal')
                    link['literal_hex'] = literal.hex()
                else:
                    require(start == 0, 'location offset')
                    link.update(location(im,dest,owner,s))
            links.append(link)
        require(sum('transfer' in l for l in links) == 2 and
                Counter(l['destination'] for l in links if l['destination']<0)
                == {-0x1180:7,-0x488:1},'payload and TLS')
        records.append(dict(start=a,end=end,method='lock scope with inlined acquisition',
                            dependency=None,symbol=name,source_offset=len(code),
                            source_body_sha256=digest(raw),target_body_sha256=digest(target),
                            comparison=metrics,relocations=masks,bindings=links,payload=payload))
        code.extend(raw)
    counts = Counter(r['end']-r['start'] for r in records)
    require(counts == {2341:2,2359:6,2361:3,2401:1,2408:29,2418:3,2509:14},'scope matches')
    require(len(negative) == 12 and all(r['offsets'] == [31,32] for r in negative.values()),'owned probe')
    print(f'{len(records)}/{len(large)} inlined scopes, {len(support)-1} matching support bodies.')
    print(summarize([r['comparison'] for r in records]))
    print(f"{len(set(r['payload']['address'] for r in records))} distinct payload destinations.")
    print('Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.')
    print('12 owned probes rejected. At 0x29b1360 the test and branch differ at 31 and 32.')
    controls(im,records,code,decoder)
    return dict(target_sha256=SHA256, records=records, supporting=support,
                forwarding=forwarding(im,index,records), incoming=incoming(im,decoder,records),
                candidates=candidates, negative=negative),code


def controls(im,records,code,decoder):
    redirects = 0
    for r in records:
        a, length = r['start'],r['end']-r['start']
        src = code[r['source_offset']:r['source_offset']+length]
        target = bytearray(read(im,a,length))
        masks = r['relocations']
        target[0] ^= 1
        require(not compare(src,target,masks)['relocation_qualified'],'scope opcode')
        target[0] ^= 1
        for mask,link in zip(masks,r['bindings'],strict=True):
            p = mask['offset']
            target[p] ^= 1
            require(destination(a,target,mask) != link['destination'],'redirect')
            redirects += 1
            target[p] ^= 1
        first = next(l for l in r['bindings'] if 'transfer' in l)
        target[first['offset']] ^= 1
        require(compare(src,target,masks)['relocation_qualified'],'payload mask')
        try:
            operation(im,decoder,a,target)
        except ValueError as e:
            require(str(e) == 'operation pair','payload control')
        else:
            raise ValueError('accepted payload redirect')
    print(f'Rejected {len(records)} opcode changes and detected {redirects} redirects, '
          f'including {len(records)} broken payload pairs.')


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

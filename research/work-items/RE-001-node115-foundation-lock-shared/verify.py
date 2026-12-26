"""RE-001. Node #115 last-owner cleanup across a tracked lock operation."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
owned = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-owned/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

scope, snapshot, release, worker, acquire = (owned[k] for k in ('scope','snapshot','release','worker','acquire'))
read, fields, destination = (owned[k] for k in ('read','fields','destination'))
location, collector_body, check_source = (owned[k] for k in ('location','collector_body','check_source'))
# Entry address -> capture field offset, slow-path GOT slot.
SHARED = {
    0x29db050:(8,0x64e5f88), 0x29dd5e0:(8,0x64e5f80),
    0x4f22400:(8,0x64e5f80), 0x4f12d00:(8,0x64e4cb8),
    0x4f14910:(8,0x64e4cb8), 0x4f25d60:(16,0x64e4cb8),
}
SLOW = {0x64e5f88:0x2ee4040,0x64e5f80:0x5a8baa0,0x64e4cb8:0x5a8e7c0}
STORES = {0x2502370:(0x29dd5e0,0x2af76af,0x6448190),
          0x5ab1c00:(0x4f22400,0x4dff610,0x649cd28)}
SITES = {0x2a6a9b5:(0x29db050,0x64463a0),0x4fafd20:(0x4f25d60,0x649f9f0),
         0x5a7e05f:(0x4f12d00,0x64b8f88),0x5a7f603:(0x4f14910,0x64b9050)}
NEW_DROPS = {
    0x2ee7540:('Front','rust-core'),0x2ee86e0:('Middle','rust-core'),
    0x2ee8050:('Back','rust-core'),0x2ee16e0:('VecDeque','rust-alloc'),
    0x2edff50:('VecDeque','rust-core'),0x2f08b80:('IntoIter','rust-core'),
    0x5a8baa0:('drop_slow','rust-alloc'),0x2ee3f20:('Vec$LT$rate..Back','rust-core'),
}
RECHECK = {0x5a8e7c0:'drop_slow',0x2f0c9d0:'BTreeMap',0x2f0cfc0:'BTreeMap',
           0x2f0cd20:'BTreeMap',0x2f099c0:'dying_next'}
GOT = {0x64df480:('_rjem_malloc',0x6355830),0x64df490:('handle_alloc_error',0x141e251),
       0x64df4a0:('_rjem_sdallocx',0x635de30),0x64df4c0:('panic_in_cleanup',0x1680cab)}


def incoming(im, decoder):
    targets = {pc:a for pc,(a,_) in SITES.items()}
    for addr,(lock,outer,_) in STORES.items():
        targets[addr+127] = lock
        targets[outer] = addr
    section = im.named['.text']
    start = section['address']
    text = read(im,start,section['size'])
    found = {}
    i = -1
    while (i := text.find(b'\xe8',i+1)) >= 0 and i+5<=len(text):
        dest = start+i+5+struct.unpack_from('<i',text,i+1)[0]
        if dest in SHARED or dest in STORES:
            found[start+i] = dest
    require(found==targets, 'incoming call coverage')
    rows = []
    for pc,dest in found.items():
        a,end = im.fde(pc)
        ops = list(decoder.disasm_lite(read(im,a,pc+5-a),a))
        require(ops[-1] == (pc,5,'call',hex(dest)), 'incoming call')
        if a in STORES:
            require(ops[-3][2:]==('xor','edx, edx') and ops[-2][2:]==('mov','rcx, rbx')
                    and ops[6][2:]==('mov','rbx, rdx'),'forwarded caller')
            ptr = STORES[a][2]
        else:
            if dest in STORES:
                ptr = STORES[dest][2]
                reg = 'rdx'
            else:
                ptr = SITES[pc][1]
                reg = 'rcx'
                require(ops[-2][2:]==('xor','edx, edx'),'worker exemption')
            (addr,sz,_,_), = [op for op in ops[-5:-1] if op[2]=='lea' and op[3].startswith(reg+', [rip ')]
            require(addr+sz+struct.unpack('<i',read(im,addr+sz-4,4))[0]==ptr,'location reference')
        loc = im.location(ptr,im.relative())
        if a in STORES or dest in STORES:
            require(loc==('node/src/consensus/execution_state.rs',153,30),'store site')
        rows.append(dict(caller=hex(a),call=hex(pc),destination=hex(dest),location=loc,
                         setup=read(im,ops[-6][0],pc+5-ops[-6][0]).hex()))
    return rows


def cleanup(decoder,a,target):
    field,slot = SHARED[a]
    ops = list(decoder.disasm_lite(target,a))
    reg = {0x29db050:'r13',0x29dd5e0:'r13',0x4f22400:'rbx'}.get(a,'rbp')
    first = ops[-9][0]-a
    require(ops[-9][2:] == ('mov',f'rax, qword ptr [{reg} + {field if field<10 else hex(field)}]') and
            ops[-8][2:] == ('lock dec','qword ptr [rax]') and ops[-7][2:]==('jne',hex(ops[-3][0])) and
            ops[-6][2:] == ('add',f'{reg}, {field if field<10 else hex(field)}') and
            ops[-5][2:]==('mov','rdi, '+reg) and ops[-4][2]=='call' and
            ops[-4][0]+6+struct.unpack_from('<i',target,ops[-4][0]+2-a)[0]==slot and
            ops[-2][2:]==('call','0x63f0a50'),'strong count cleanup')
    return dict(offset=first,field=field,slot=hex(slot),tail=target[first:].hex())


def build_rows(im, directory, sliced, code, pending):
    source = check_source(directory, sliced)
    require((directory/'driver.rs').read_bytes()==(HERE/'driver.rs').read_bytes() and
            (directory/'lib.rs').read_text().endswith((HERE/'layouts.rs').read_text()), 'probe source')
    direct = snapshot['DIRECT'] if sliced else scope['DIRECT']
    literals = snapshot['LITERALS'] if sliced else scope['LITERALS']
    index, symbols = release['inputs'](directory)
    imports = release['lock']['liner']['imports'](im)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    tracks = {}
    for n,(b,s) in index.items():
        if 'LockId5track17' in n and len(b.data[s]) > 2000:
            tracks.setdefault(len(b.data[s]),[]).append(n)
    records, support = [], {}

    def helper(dest,label):
        sym = label.removeprefix('.text.')
        if hex(dest) not in support:
            support[hex(dest)] = (collector_body if dest == 0x5b6f7f0 else scope['support_body'])(im,dest,sym,index)
        if dest in (0x2343b10,0x5b6f7f0):
            prior = support[hex(dest)]
            if prior["symbol"] != sym:
                owner, part = index[sym]
                base, old = index[prior["symbol"]]
                require(owner.data[part] == base.data[old] and list(owner.operands(part)) == list(base.operands(old)), "collector alias")
                prior.setdefault("aliases",{})[sym] = digest(owner.data[part])
                return
        require(support[hex(dest)]['symbol'] == sym, f'inconsistent helper {dest:#x} {sym}')

    for a in pending:
        end = im.exact_fde(a)[1]
        if end-a not in tracks or a not in SHARED or sliced != (a >= 0x4000000):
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
        if not matches:
            continue
        (name,b,sec,raw,masks,metrics), = matches
        sites = scope['operation'](im,decoder,a,target)
        links, payload = [], {}
        for field, (p,k,d,(label,section,ptr)) in zip(masks,b.operands(sec),strict=True):
            dest = destination(a,target,field)
            require(d == -4,'addend')
            link = dict(offset=p,symbol=label,destination=dest)
            if p in sites:
                op, addr = sites[p]
                marker = 'driver7replace' if SHARED[a][1]==0x64e5f80 else 'driver5drive'
                require(k == 4 and dest == addr and marker in label, 'operation')
                owner, slot = index[label]
                body = read(im,dest,im.exact_fde(dest)[1]-dest)
                payload.setdefault('symbol',label)
                require(payload['symbol'] == label, 'payload symbol')
                payload.update(address=hex(dest), target_sha256=digest(body), size=len(body),
                               probe_hex=owner.data[slot].hex())
                link['transfer'] = op
            elif k == 22:
                scope['tls'](im,dest,label,symbols)
            elif k == 9:
                if dest in SLOW:
                    require('Arc' in label and 'drop_slow' in label and dest==SHARED[a][1]
                            and im.relative()[dest]==SLOW[dest],'Arc slow path')
                    link['resolved'] = SLOW[dest]
                elif label in ('memcpy','bcmp'):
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
            elif dest in direct:
                kind,marker = direct[dest]
                require(k == kind and marker in label, 'direct edge')
                helper(dest,label)
            else:
                require(k == 2, 'data')
                owner, s, start = (b,section,ptr) if section else symbols[label][:3]
                if dest in literals:
                    literal = literals[dest]
                    require(owner.data[s][start:start+len(literal)] == literal ==
                            read(im,dest,len(literal)), 'literal')
                    link['literal_hex'] = literal.hex()
                else:
                    require(start == 0, 'location offset')
                    link.update(location(im,dest,owner,s,source))
            links.append(link)
        require(sum('transfer' in l for l in links) == 2 and
                Counter(l['destination'] for l in links if l['destination']<0)
                == {-0x1180:7,-0x488:1},'payload and TLS')
        records.append(dict(start=a,end=end,method='lock scope with shared capture',
                            snapshot=directory.name,
                            dependency=None,symbol=name,source_offset=len(code),
                            source_body_sha256=digest(raw),target_body_sha256=digest(target),
                            comparison=metrics,relocations=masks,bindings=links,payload=payload,
                            cleanup=cleanup(decoder,a,target)))
        code.extend(raw)

    return records, support, index


def exact(im, index, addr, marker, method, dependency, code=None, symbol=None):
    end = im.exact_fde(addr)[1]
    target = read(im,addr,end-addr)
    candidates = []
    for name,(b,s) in sorted(index.items()):
        if symbol is not None and name != symbol:
            continue
        if marker not in name or len(b.data[s])!=len(target):
            continue
        if addr in (0x2ee86e0,0x2edff50) and not any('BTreeMap' in t and 'Drop' in t
                                                      for _,_,_,(t,_,_) in b.operands(s)):
            continue
        raw = b.data[s]
        masks = fields(b,s)
        metrics = compare(raw,target,masks)
        if metrics['relocation_qualified']:
            candidates.append((name,b,s,raw,masks,metrics))
    require(len(candidates)==1,f'{addr:#x} {len(candidates)} candidates')
    name,b,s,raw,masks,metrics = candidates[0]
    links = []
    for f, (pos,k,d,(label,_,_)) in zip(masks,b.operands(s),strict=True):
        require(d==-4,'addend')
        dest = destination(addr,target,f)
        link = dict(offset=pos,symbol=label,destination=dest)
        if dest in GOT:
            token,value = GOT[dest]
            require(k==9 and token in label and im.relative()[dest]==value,'allocator or panic')
            link['resolved'] = value
        elif dest == 0x63f0a50:
            require(k==4 and label=='_Unwind_Resume'==
                    release['lock']['liner']['bucket']['plt_import'](im,dest),'unwind')
        elif dest == 0x64e5f80:
            require(k==9 and im.relative()[dest]==SLOW[dest] and 'drop_slow' in label,'store drop')
            link['resolved'] = SLOW[dest]
        elif dest in SHARED:
            require(k==4 and STORES[addr][0]==dest and 'LockId5track17' in label,'lock call')
        elif dest in NEW_DROPS or dest in RECHECK:
            require(k==4 and (RECHECK.get(dest) or NEW_DROPS[dest][0]) in label, 'drop edge')
        elif dest in (0x64616f0,0x6461720):
            require(k==2 and 'anon.' in label,'tree panic site')
            link['location'] = im.location(dest,im.relative())
        elif dest==0x64df830:
            require(k==9 and 'unwrap_failed' in label,'tree panic')
            link['resolved'] = im.relative()[dest]
        else:
            raise ValueError(f'unbound {dest:#x} {label}')
        links.append(link)
    row = dict(start=addr,end=end,method=method,dependency=dependency,symbol=name,
               source_body_sha256=digest(raw),target_body_sha256=digest(target),
               comparison=metrics,relocations=masks,bindings=links)
    if code is None:
        row['probe_hex'] = raw.hex()
    else:
        row['source_offset'] = len(code)
        code.extend(raw)
    return row


EXPECTED_SHARED_EXACT = ['#![forbid(unsafe_code)]', 'use rate::lock_id::LockId;', 'use std::panic::catch_unwind;', 'use std::sync::Arc;', '', '#[test]', 'fn allocation_probes() {', '    assert_eq!(size_of::<rate::Compact>(), 32);', '    assert_eq!(size_of::<rate::Large>(), 80);', '    assert_eq!(size_of::<rate::Front>(), 160);', '    assert_eq!(size_of::<rate::Middle>(), 112);', '    assert_eq!(size_of::<rate::Back>(), 80);', '    assert_eq!(size_of::<[u8; 5]>(), 5);', '}', '', '#[test]', 'fn shared_capture_unwind() {', '    for tracked in [false, true] {', '        for extra in [false, true] {', '            let mut id = LockId::new("shared".into());', '            id.deadlock_detection = tracked;', '            let shared = Arc::new((vec![[1u8; 5]; 7], 42u64));', '            let weak = Arc::downgrade(&shared);', '            let retained = extra.then(|| shared.clone());', '            let result = catch_unwind(|| {', '                id.worker_scope(', '                    move || {', '                        drop(shared);', '                        panic!("operation")', '                    },', '                    false,', '                    || panic!("query"),', '                )', '            });', '            let expected = if tracked { "query" } else { "operation" };', '            assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&expected));', '            assert_eq!(weak.strong_count(), usize::from(extra));', '            assert!(LockId::held_locks().is_empty());', '            drop(retained);', '            assert!(weak.upgrade().is_none());', '        }', '    }', '}']

def shared_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_SHARED_EXACT else 'shared.rs'

EXPECTED_VALIDATION_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', "Six shared scopes {'bytes': 14626, 'raw_equal_bytes': 12753, 'relocation_bytes': 1968, 'non_relocation_bytes': 12658, 'equal_non_relocation_bytes': 12658, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", 'Rejected 6 opcode changes and detected 456 redirects, including 6 broken payload pairs.', 'Eight caller sites, including both paths through execution_state.rs:153:30.', 'Rejected six mutations to the atomic release.', 'Rechecked two 221-byte callers outside the lock subtotal.', "Additional dependency bodies {'bytes': 1126, 'raw_equal_bytes': 976, 'relocation_bytes': 172, 'non_relocation_bytes': 954, 'equal_non_relocation_bytes': 954, 'windows': 8, 'raw_equal_windows': 0, 'relocation_qualified_windows': 8}", 'Rejected support and caller opcode changes and detected all operand redirects.', 'Five repeated dependencies. Large Arc cleanup still differs at 553 vs 473 bytes.', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', "Six shared scopes {'bytes': 14626, 'raw_equal_bytes': 12753, 'relocation_bytes': 1968, 'non_relocation_bytes': 12658, 'equal_non_relocation_bytes': 12658, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", 'Rejected 6 opcode changes and detected 456 redirects, including 6 broken payload pairs.', 'Eight caller sites, including both paths through execution_state.rs:153:30.', 'Rejected six mutations to the atomic release.', 'Rechecked two 221-byte callers outside the lock subtotal.', "Additional dependency bodies {'bytes': 1126, 'raw_equal_bytes': 976, 'relocation_bytes': 172, 'non_relocation_bytes': 954, 'equal_non_relocation_bytes': 954, 'windows': 8, 'raw_equal_windows': 0, 'relocation_qualified_windows': 8}", 'Rejected support and caller opcode changes and detected all operand redirects.', 'Five repeated dependencies. Large Arc cleanup still differs at 553 vs 473 bytes.', '', 'running 2 tests', 'test allocation_probes ... ok', 'test shared_capture_unwind ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 2 tests', 'test allocation_probes ... ok', 'test shared_capture_unwind ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'Offline build b', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', "Six shared scopes {'bytes': 14626, 'raw_equal_bytes': 12753, 'relocation_bytes': 1968, 'non_relocation_bytes': 12658, 'equal_non_relocation_bytes': 12658, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", 'Rejected 6 opcode changes and detected 456 redirects, including 6 broken payload pairs.', 'Eight caller sites, including both paths through execution_state.rs:153:30.', 'Rejected six mutations to the atomic release.', 'Rechecked two 221-byte callers outside the lock subtotal.', "Additional dependency bodies {'bytes': 1126, 'raw_equal_bytes': 976, 'relocation_bytes': 172, 'non_relocation_bytes': 954, 'equal_non_relocation_bytes': 954, 'windows': 8, 'raw_equal_windows': 0, 'relocation_qualified_windows': 8}", 'Rejected support and caller opcode changes and detected all operand redirects.', 'Five repeated dependencies. Large Arc cleanup still differs at 553 vs 473 bytes.', '', 'running 2 tests', 'test allocation_probes ... ok', 'test shared_capture_unwind ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 2 tests', 'test allocation_probes ... ok', 'test shared_capture_unwind ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if shared_exact_mismatch(open(_exact_dir / 'shared.rs').read().splitlines()):
        raise AssertionError('shared.rs exact mismatch')
    if validation_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    checks = worker['context'](im)
    collector = {r['address']:r for r in acquire['callers'](im)}
    prior = set()
    for sub in ('scopes','snapshot','results','owned'):
        packet = HERE.parent/('RE-001-node115-foundation-lock-'+sub)/'records.json'
        prior.update(r['start'] for r in json.loads(packet.read_text())['records'])
    large = {int(key,16) for key in checks if im.exact_fde(int(key,16))[1]-int(key,16)>2000}
    pending = sorted(large-prior)
    require(all(hex(a) in collector for a in large) and len(large)==140 and len(pending)==25 and set(SHARED)<=set(pending),'scope inventory')
    code = bytearray()
    vector, first, vi = build_rows(im,directory/'vector',False,code,pending)
    sliced, second, si = build_rows(im,directory/'slice',True,code,pending)
    records = vector+sliced
    byaddr = {r['start']:r for r in records}
    require(set(byaddr)==set(SHARED),'shared coverage')
    print('Six shared scopes',summarize([r['comparison'] for r in records]))
    scope['controls'](im,records,code,decoder)
    incoming_calls = incoming(im,decoder)
    print('Eight caller sites, including both paths through execution_state.rs:153:30.')
    slow = {}
    for a,r in byaddr.items():
        slot = SHARED[a][1]
        link, = [x for x in r['bindings'] if x['destination']==slot]
        require(slow.setdefault(SLOW[slot],link['symbol'])==link['symbol'],'consistent drop')
        raw = bytearray(read(im,a,r['end']-a))
        raw[r['cleanup']['offset']+4] ^= 1
        try:
            cleanup(decoder,a,raw)
        except ValueError:
            pass
        else:
            raise ValueError('accepted changed strong release')
    print('Rejected six mutations to the atomic release.')
    stores = []
    for a,(dest,_,_) in STORES.items():
        row = exact(im,vi if a<0x4000000 else si,a,'driver5store17','shared store caller',None)
        require(row['bindings'][1]['symbol']==byaddr[dest]['symbol'] and
                row['bindings'][2]['symbol']==slow[0x5a8baa0], 'caller edges')
        stores.append(row)
    print('Rechecked two 221-byte callers outside the lock subtotal.')
    tree = exact(im,vi,0x2f0cd20,'BTreeMap','shared capture supporting drop',None)
    named = {l['destination']:l['symbol'].removeprefix('.text.') for l in tree['bindings']}
    for addr,(marker,dep) in NEW_DROPS.items():
        records.append(exact(im,vi,addr,marker,'shared capture drop '+marker,dep,code,named.get(addr)))
    rechecked = [exact(im,vi,a,m,'shared capture supporting drop',None,symbol=named.get(a)) for a,m in RECHECK.items()]
    all_rows = {r['start']:r for r in records+rechecked}
    for a in (0x5a8baa0,0x5a8e7c0):
        require(slow[a]==all_rows[a]['symbol'],'slow path symbol')
    for r in records[6:]+rechecked:
        for edge in r['bindings']:
            if edge['destination'] in all_rows:
                dst = all_rows[edge['destination']]
                require(dst['symbol']==edge['symbol'].removeprefix('.text.'),f"drop graph {r['start']:#x} -> {dst['start']:#x} {dst['symbol'][-43:]} {edge['symbol'][-43:]}")
    print('Additional dependency bodies',summarize([r['comparison'] for r in records[6:]]))
    b,s = vi[slow[0x2ee4040]]
    negative = dict(symbol=slow[0x2ee4040],source_hex=b.data[s].hex(),relocations=fields(b,s),
                    target_sha256=digest(read(im,0x2ee4040,473)))
    require(im.exact_fde(0x2ee4040)[1]-0x2ee4040==473 and len(b.data[s])==553,
            'large drop negative')
    edges = {}
    for a,size,calls in [
            (0x2ee4040,473,[0x2ee7540,0x2eea9c0,0x2ee8050,0x2ee8050,0x2ee7540,0x2ee3fe0,0x2ee3f20,0x63f0a50]),
            (0x2eea9c0,180,[0x2f0cfc0,0x2f0cfc0,0x2f0cfc0,0x2ee86e0,0x63f0a50]),
            (0x2ee3fe0,86,[0x2eea9c0,0x63f0a50])]:
        raw = read(im,a,size)
        direct = [int(arg,16) for _,_,op,arg in decoder.disasm_lite(raw,a)
                  if op=='call' and arg.startswith('0x')]
        require(im.exact_fde(a)[1]==a+size and direct==calls,'large cleanup references')
        edges[hex(a)] = dict(size=size,target_sha256=digest(raw),calls=direct)
    negative['supporting_edges'] = edges
    for r in records[6:]+stores:
        a = r['start']
        target = bytearray(read(im,a,r['end']-a))
        raw = bytes.fromhex(r['probe_hex']) if 'probe_hex' in r else code[r['source_offset']:r['source_offset']+len(target)]
        target[0] ^= 1
        require(not compare(raw,target,r['relocations'])['relocation_qualified'], 'support opcode')
        target[0] ^= 1
        for mask,link in zip(r['relocations'],r['bindings'],strict=True):
            target[mask['offset']] ^= 1
            require(destination(a,target,mask)!=link['destination'],'support redirect')
            target[mask['offset']] ^= 1
    print('Rejected support and caller opcode changes and detected all operand redirects.')
    print('Five repeated dependencies. Large Arc cleanup still differs at 553 vs 473 bytes.')
    return dict(target_sha256=SHA256,records=records,rechecked=rechecked,callers=stores,
                incoming=incoming_calls,supporting=dict(vector=first,slice=second),
                negative=negative,remaining=[hex(a) for a in pending if a not in SHARED]),code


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

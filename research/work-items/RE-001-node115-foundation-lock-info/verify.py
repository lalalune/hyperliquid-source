"""RE-001. Node #115 info-server buffer and vector captures."""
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

scope, release, worker, acquire = (owned[k] for k in ('scope','release','worker','acquire'))
read, fields, destination = (owned[k] for k in ('read','fields','destination'))
location, check_source = owned['location'], owned['check_source']

SITES = {
    0x29d2110:(0x29799d0,0x2979a44,0x6442de0,82,16,0x2a41780),
    0x29d5ae0:(0x2969340,0x2969610,0x6441b20,604,47,0x2a5c2e0),
}
# The operation-pair decoder must not count the out-of-line row drop.
scope['DIRECT'][0x23297e0] = (4,'alloc..vec..Vec')


def incoming(im, decoder):
    section = im.named['.text']
    start = section['address']
    text = read(im,start,section['size'])
    found = {}
    i = -1
    while (i:=text.find(b'\xe8',i+1))>=0 and i+5<=len(text):
        dest = start+i+5+struct.unpack_from('<i',text,i+1)[0]
        if dest in SITES:
            found[start+i] = dest
    require(found=={v[1]:a for a,v in SITES.items()},'incoming coverage')
    rows = []
    for dest,(a,pc,ptr,line,col,_) in SITES.items():
        require(im.fde(pc)[0]==a,'caller FDE')
        ops = list(decoder.disasm_lite(read(im,a,pc+5-a),a))
        addr,sz,op,arg = ops[-4]
        require(op=='lea' and arg.startswith('rcx, [rip ') and
                addr+sz+struct.unpack('<i',read(im,addr+sz-4,4))[0]==ptr and
                ops[-2][2:]==('xor','edx, edx') and ops[-1][2:]==('call',hex(dest)),
                'caller setup')
        loc = im.location(ptr,im.relative())
        require(loc==('info_server/src/abci_state_info_handler.rs',line,col),'caller location')
        if line==82:
            require(ops[-3][2:]==('lea','rsi, [rsp + 0x20]') and
                    ops[-5][2:]==('mov','qword ptr [rsp + 0x68], rax'),'80-byte capture')
        else:
            require(ops[-3][2:]==('mov','rsi, rsp') and
                    ops[-5][2:]==('mov','qword ptr [rsp + 0x20], r13'),'40-byte capture')
        rows.append(dict(caller=hex(a),call=hex(pc),location=loc,scope=hex(dest),
                         setup=read(im,ops[-15][0],pc+5-ops[-15][0]).hex()))
    return rows


def cleanup(decoder, a, raw):
    ops = list(decoder.disasm_lite(raw,a))
    if a==0x29d2110:
        ins = [(op,arg) for _,_,op,arg in ops]
        i = ins.index(('mov','rsi, qword ptr [r13 + 0x18]'))
        require(('movabs','rbp, 0x7fffffffffffffff') in ins and
                ins[i+1:i+3]==[('add','rbp, 3'),('cmp','rsi, rbp')] and
                ins[i+3]==('jl',hex(ops[i+9][0])) and ins[i+4]==('test','rsi, rsi')
                and ins[i+5]==('je',hex(ops[i+9][0])) and
                ins[i+6]==('mov','rdi, qword ptr [r13 + 0x20]') and
                ins[i+9:i+11]==[('mov','rsi, qword ptr [r13]'),('test','rsi, rsi')]
                and ins[i+14]==('mov','rdi, qword ptr [r13 + 8]'),'buffer sentinels')
        return [ops[i+1][0]-a+3,ops[i+6][0]-a+3]
    stride = [pc-a+size-1 for pc,size,op,arg in ops if (op,arg)==('imul','rsi, rax, 0x78')]
    require(len(stride)==2 and all(raw[i]==120 for i in stride) and
            any(op=='call' and arg=='0x23297e0' and ops[j-1][2:]==('mov','rdi, r13')
                for j,(_,_,op,arg) in enumerate(ops)),'row stride')
    return stride


EXPECTED_DRIVER_RS_EXACT = ['#![forbid(unsafe_code)]', '#![allow(dead_code)]', '#[inline(always)]', 'fn pick<T, S>(p: (T, S)) -> T {', '    p.0', '}', '#[inline(always)]', 'fn prefix<T, S>(p: (T, S, T)) -> (T, S) {', '    (p.0, p.1)', '}', 'use rate::lock_id::LockId;', '#[inline(never)]', 'fn work<T>(v: T) {', '    std::hint::black_box(v);', '    if std::thread::panicking() {', '        panic!()', '    };', '}', '#[inline(never)]', 'fn ret<T, R: Default>(v: T) -> R {', '    std::hint::black_box(v);', '    if std::thread::panicking() {', '        panic!()', '    };', '    std::hint::black_box(R::default())', '}', '#[inline(always)]', '#[track_caller]', 'pub fn scope<R>(id: &LockId, run: impl FnOnce() -> R, allowed: bool) -> R {', '    id.worker_scope(run, allowed, || {', '        rayon_core::current_thread_index().is_some()', '    })', '}', '#[inline(never)]', '#[track_caller]', 'pub fn drive(id: &LockId, x: &[u64; 2], s: String, v: &[u64; 3], a: bool) {', '    use std::hint::black_box;', '    let block = black_box((x, v, x));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, [u64; 4]>(block),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, [u64; 4]>((x, v)),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, u32>(block),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, u64>(block),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, u64>((x, v)),', '        a,', '    ));', '    black_box(scope(', '        id,', '        #[inline(never)]', '        move || ret::<_, u32>((x, v)),', '        a,', '    ));', '', '    black_box(scope(id, move || ret::<_, u32>(pick((x, v))), a));', '    black_box(scope(id, move || ret::<_, (u64, f64)>(prefix(block)), a));', '', '    let captured = black_box((None::<Option<String>>, s, [0u64; 2], x, v));', '    scope(', '        id,', '        #[inline(never)]', '        move || work(captured),', '        a,', '    );', '    let captured = black_box((Vec::<Row>::new(), x, v));', '    scope(', '        id,', '        #[inline(never)]', '        move || work(captured),', '        a,', '    );', '    scope(', '        id,', '        #[inline(never)]', '        move || work(block),', '        a,', '    );', '    scope(', '        id,', '        #[inline(never)]', '        move || work((x, v)),', '        a,', '    );', '}', '', '#[inline(never)]', '#[track_caller]', 'pub fn forward(id: &LockId, x: &[u64; 2], v: &[u64; 3]) -> bool {', '    let loc = std::panic::Location::caller();', '    let site = rate::lock_id::CodeLocation {', '        fln: loc.file(),', '        line: loc.line(),', '    };', '    let site = &site;', '    scope(', '        id,', '        move || {', '            work(pick((id, (x, v, site))));', '            false', '        },', '        false,', '    )', '}', 'fn dispatch(id: &LockId, x: &[u64; 2], s: String, v: &[u64; 3], allow: bool, alt: bool) {', '    if alt {', '        std::hint::black_box(forward(id, x, v));', '    } else {', '        std::hint::black_box(forward(id, x, v));', '    }', '    if alt {', '        drive(id, x, s, v, allow)', '    } else {', '        drive(id, x, s, v, allow)', '    }', '}', 'fn main() {', '    assert_eq!(std::mem::size_of::<Row>(), 120);', '    rate::retain_vec();', '    rate::retain();', '    std::hint::black_box(dispatch as *const ());', '    use std::{collections::BTreeMap, hint::black_box};', '    black_box(BTreeMap::<[u64; 1], String>::insert as *const ());', '    black_box(BTreeMap::<[u64; 1], String>::remove::<[u64; 1]> as *const ());', '    black_box(BTreeMap::<[u64; 2], String>::insert as *const ());', '    black_box(BTreeMap::<[u64; 2], String>::remove::<[u64; 2]> as *const ());', '}', '', '#[repr(u32)]', 'enum Side {', '    A,', '    B,', '    More(std::collections::BTreeSet<[u8; 20]>),', '}', 'struct Row {', '    name: String,', '    side: Side,', '    tail: [u64; 8],', '}', '#[test]', 'fn ownership_layouts() {', '    type Capture = (', '        Option<Option<String>>,', '        String,', '        [u64; 2],', "        &'static [u64; 2],", "        &'static [u64; 3],", '    );', '    assert_eq!(size_of::<Capture>(), 80);', '    assert_eq!(std::mem::offset_of!(Capture, 1), 0);', '    assert_eq!(std::mem::offset_of!(Capture, 0), 24);', '    assert_eq!(size_of::<Row>(), 120);', '    assert_eq!(size_of::<(Vec<Row>, &[u64; 2], &[u64; 3])>(), 40);', '}', '', '#[test]', 'fn nested_buffer_and_vector_unwind() {', '    use std::panic::catch_unwind;', '    let mut id = LockId::new(String::from("info"));', '    id.deadlock_detection = true;', '    for field in [', '        None,', '        Some(None),', '        Some(Some(String::new())),', '        Some(Some(String::from("value"))),', '    ] {', '        for text in [String::new(), String::from("owned")] {', '            let owned = (field.clone(), text, [0u64; 2], &[1u64; 2], &[2u64; 3]);', '            let rows = vec![', '                Row {', '                    name: String::new(),', '                    side: Side::A,', '                    tail: [0; 8],', '                },', '                Row {', '                    name: String::from("b"),', '                    side: Side::B,', '                    tail: [0; 8],', '                },', '                Row {', '                    name: String::from("tree"),', '                    side: Side::More([[1; 20]].into()),', '                    tail: [0; 8],', '                },', '            ];', '            let outcome = catch_unwind(|| {', '                id.worker_scope(move || drop((owned, rows)), false, || panic!("query"))', '            });', '            assert_eq!(outcome.unwrap_err().downcast_ref::<&str>(), Some(&"query"));', '            assert!(LockId::held_locks().is_empty());', '        }', '    }', '}']

def driver_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DRIVER_RS_EXACT else 'driver.rs'

EXPECTED_VALIDATION_TXT_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', 'Rejected 2 opcode changes and detected 159 redirects, including 2 broken payload pairs.', 'Rejected changed sentinel adjustment, pointer offset and both stride changes.', "{'bytes': 4987, 'raw_equal_bytes': 4320, 'relocation_bytes': 684, 'non_relocation_bytes': 4303, 'equal_non_relocation_bytes': 4303, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", 'Vector row cleanup 132 versus 308 target bytes.', '16 matching support bodies. Separate collector rebuild verified.', '', 'running 2 tests', 'test nested_buffer_and_vector_unwind ... ok', 'test ownership_layouts ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '', 'running 8 tests', 'test limited_display::tests::byte_budget_applies_across_writes_and_marks_exact_exhaustion ... ok', 'test limited_display::tests::propagates_output_and_suffix_write_errors ... ok', 'test lock_id::tests::release_forgets_both_directions_but_keeps_unrelated_pairs ... ok', 'test lock_id::tests::release_reports_missing_and_wrong_rows_after_removing_them ... ok', 'test occurrences::counter_tests::an_expired_maximum_resets_before_checked_addition ... ok', 'test occurrences::counter_tests::one_counter_across_threads_reports_each_power_once ... ok', 'test occurrences::counter_tests::sites_are_independent_and_the_first_event_anchors_the_hour ... ok', 'test occurrences::counter_tests::unexpired_maximum_cannot_wrap - should panic ... ok', '', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'Recursive worker unwind restored the outer stack and final release emptied it.', '[error] recursive lock @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', '[error] unexpected rayon thread index @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', 'Offline build b', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', 'Rejected 2 opcode changes and detected 159 redirects, including 2 broken payload pairs.', 'Rejected changed sentinel adjustment, pointer offset and both stride changes.', "{'bytes': 4987, 'raw_equal_bytes': 4320, 'relocation_bytes': 684, 'non_relocation_bytes': 4303, 'equal_non_relocation_bytes': 4303, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", 'Vector row cleanup 132 versus 308 target bytes.', '16 matching support bodies. Separate collector rebuild verified.', '', 'running 2 tests', 'test nested_buffer_and_vector_unwind ... ok', 'test ownership_layouts ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '', 'running 8 tests', 'test limited_display::tests::byte_budget_applies_across_writes_and_marks_exact_exhaustion ... ok', 'test limited_display::tests::propagates_output_and_suffix_write_errors ... ok', 'test lock_id::tests::release_forgets_both_directions_but_keeps_unrelated_pairs ... ok', 'test lock_id::tests::release_reports_missing_and_wrong_rows_after_removing_them ... ok', 'test occurrences::counter_tests::an_expired_maximum_resets_before_checked_addition ... ok', 'test occurrences::counter_tests::one_counter_across_threads_reports_each_power_once ... ok', 'test occurrences::counter_tests::sites_are_independent_and_the_first_event_anchors_the_hour ... ok', 'test occurrences::counter_tests::unexpired_maximum_cannot_wrap - should panic ... ok', '', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', 'Recursive worker unwind restored the outer stack and final release emptied it.', '[error] recursive lock @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', '[error] unexpected rayon thread index @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if driver_rs_exact_mismatch(open(_exact_dir / 'driver.rs').read().splitlines()):
        raise AssertionError('driver.rs exact mismatch')
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    source = check_source(directory,False)
    direct, literals = scope['DIRECT'],scope['LITERALS']
    checks = worker['context'](im)
    collector = {r['address']:r for r in acquire['callers'](im)}
    large = {int(key,16) for key in checks if im.exact_fde(int(key,16))[1]-int(key,16)>2000}
    shared = HERE.parent/'RE-001-node115-foundation-lock-shared/records.json'
    pending = {int(x,16) for x in json.loads(shared.read_text())['remaining']}
    require(len(large)==140 and set(SITES)<=pending<=large and len(pending)==19 and
            all(hex(a) in collector for a in pending),'open scopes')
    code = bytearray()
    negative = {}
    index, symbols = release['inputs'](directory)
    imports = release['lock']['liner']['imports'](im)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    tracks = {}
    for n,(b,s) in index.items():
        if 'LockId5track17' in n and len(b.data[s]) > 2000:
            tracks.setdefault(len(b.data[s]),[]).append(n)
    records, support = [], {}

    def collector_probe(sym):
        dest = 0x2343b10
        b,sec = index[sym]
        raw = b.data[sec]
        linked = read(im,dest,im.exact_fde(dest)[1]-dest)
        packet = HERE.parent/'RE-001-node115-foundation-lock-acquire'
        other, = [r for r in json.loads((packet/'records.json').read_text())['records']
                  if r['start']==dest]
        start = other['source_offset']
        separate = bytes.fromhex((packet/'rebuilt.hex').read_text())[start:start+len(linked)]
        require((len(raw),len(linked))==(693,525) and digest(separate)==other['source_body_sha256']
                and compare(separate,linked,other['relocations'])['relocation_qualified'],
                'separate collector rebuild')
        return dict(symbol=sym,source_hex=raw.hex(),relocations=fields(b,sec),
                    target_bytes=len(linked),target_sha256=digest(linked),
                    separate_rebuild=digest(separate))

    def helper(dest,label):
        sym = label.removeprefix('.text.')
        if hex(dest) not in support:
            support[hex(dest)] = (collector_probe(sym) if dest==0x2343b10 else
                                  scope['support_body'](im,dest,sym,index))
        if dest == 0x2343b10:
            prior = support[hex(dest)]
            if prior["symbol"] != sym:
                owner, part = index[sym]
                base, old = index[prior["symbol"]]
                require(owner.data[part] == base.data[old] and list(owner.operands(part)) == list(base.operands(old)), "collector alias")
                prior.setdefault("aliases",{})[sym] = digest(owner.data[part])
                return
        require(support[hex(dest)]['symbol'] == sym, f'inconsistent helper {dest:#x} {sym}')

    for a in sorted(SITES):
        end = im.exact_fde(a)[1]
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
                marker = 'driver5drive'
                require(k == 4 and dest == addr == SITES[a][-1] and marker in label, 'operation')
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
            elif dest == 0x23297e0:
                require(k==4 and 'alloc..vec..Vec' in label and '4drop' in label and a==0x29d5ae0,
                        'vector drop')
                owner,slot = index[label]
                linked = read(im,dest,im.exact_fde(dest)[1]-dest)
                require(len(linked)==308 and len(owner.data[slot])!=308,'row drop negative')
                negative.update(address=hex(dest),symbol=label,target_sha256=digest(linked),
                                target_bytes=len(linked),source_hex=owner.data[slot].hex(),
                                relocations=fields(owner,slot))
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
        records.append(dict(start=a,end=end,method='info-server lock capture',
                            dependency=None,symbol=name,source_offset=len(code),
                            source_body_sha256=digest(raw),target_body_sha256=digest(target),
                            comparison=metrics,relocations=masks,bindings=links,payload=payload,
                            controls=cleanup(decoder,a,target)))
        code.extend(raw)

    require(len(records)==2 and negative,'info-server scope coverage')
    scope['controls'](im,records,code,decoder)
    for r in records:
        a = r['start']
        raw = bytearray(read(im,a,r['end']-a))
        src = code[r['source_offset']:r['source_offset']+len(raw)]
        for pos in r['controls']:
            raw[pos] ^= 1
            require(not compare(src,raw,r['relocations'])['relocation_qualified'],'cleanup bytes')
            try:
                cleanup(decoder,a,raw)
            except ValueError:
                pass
            else:
                raise ValueError('accepted cleanup mutation')
            raw[pos] ^= 1
    print('Rejected changed sentinel adjustment, pointer offset and both stride changes.')
    print(summarize([r['comparison'] for r in records]))
    print('Vector row cleanup',len(negative['source_hex'])//2,'versus 308 target bytes.')
    print(len(support)-1,'matching support bodies. Separate collector rebuild verified.')
    return dict(target_sha256=SHA256,records=records,supporting=support,incoming=incoming(im,decoder),
                negative=negative,remaining=[hex(a) for a in sorted(pending-set(SITES))]),code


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

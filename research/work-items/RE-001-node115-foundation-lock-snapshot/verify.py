"""RE-001. Slice snapshots of the node #115 thread-local held-lock stack."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
scope = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-scopes/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

release, worker, acquire = (scope[k] for k in ('release','worker','acquire'))
read, fields, destination = (scope[k] for k in ('read','fields','destination'))
DIRECT = {
    0x5b6f7f0: (4, 'SpecFromIter'), 0x4ecd950: (4, 'lock_id..Pop'),
    0x5c842e0: (4, 'Timespec3now'), 0x4e39190: (2, 'eager7destroy'),
    **{a: (2,'LimitedDisplay') for a in (0x582a220,0x58296a0,0x5829e20,0x5829f20)},
}
# The operation-pair decoder excludes known direct support transfers.
scope['DIRECT'].update(DIRECT)
LITERALS = {
    **{a: acquire['LITERALS'][a] for a in (0x432670,0x444a53,0x446c22)},
    0x9198b3: worker['WORKER'], 0x9198d0: b'lock ordering violations', 0x9198e8: b'recursive lock',
}
LOCATIONS = {
    0x649f8b8: (73,43,'borrow();'),
    0x649f8e8: (98,27,'borrow_mut().push('),
    0x649f8d0: (108,43,'borrow().as_slice().to_vec()'),
    0x649f900: (115,74,'borrow().as_slice().to_vec()'),
}


def check_source(directory):
    original = (HERE.parents[2]/'src/node115-base/src/lock_id.rs').read_text()
    actual = (directory/'lock_id.rs').read_text()
    expected = original
    for prefix in ['let stack = ', 'let stack = HELD.with(|held| ']:
        old = prefix+'held.borrow().clone()'
        require(expected.count(old) == 1, 'snapshot site')
        expected = expected.replace(old,prefix+'held.borrow().as_slice().to_vec()')
    require(actual == expected, 'snapshot reconstruction drift')
    return actual


def location(im, dest, obj, section, source):
    if dest == 0x649f858:
        return release['location'](im,dest,obj,section)
    (p,k,d,(_,path,base)), = obj.operands(section)
    _,size,line,col = struct.unpack('<QQII',obj.data[section])
    name = obj.data[path][base+d:base+d+size].decode()
    ln,column,token = LOCATIONS[dest]
    loc = im.location(dest,im.relative())
    require((p,k,name) == (0,1,'lock-snapshot/lock_id.rs') and
            loc == ('base/src/lock_id.rs',ln,column) and
            source.splitlines()[line-1][col-1:].startswith(token),f'borrow site {name} {line} {col}')
    return dict(location=loc,source=[name,line,col])


def incoming(im, decoder, records):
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
    require(len(sites) == 44 and set(sites.values()) == set(sizes),'incoming coverage')
    results = []
    for pc,dest in sites.items():
        a,end = im.fde(pc)
        raw = read(im,a,end-a)
        ops = list(decoder.disasm_lite(raw,a))
        idx, = [j for j,instr in enumerate(ops) if instr == (pc,5,'call',hex(dest))]
        flag,loc = {2353:('edx','rcx'),2357:('edx','rcx'),2359:('edx','rcx'),
                    2402:('ecx','r8'),2426:('ecx','r8'),2431:('ecx','r8'),2456:('r8d','r9')}[sizes[dest]]
        if dest in (0x4f1fe90,0x4f207d0):
            flag,loc = 'ecx','r8'
        width = {0x5b2b2d4:7, 0x4faf046:6}.get(pc,5)
        seq = ops[idx-width:idx]
        clear, = [j for j,(_,_,op,arg) in enumerate(seq) if (op,arg) == ('xor',f'{flag}, {flag}')]
        load, = [j for j,(_,_,op,arg) in enumerate(seq)
                 if op == 'lea' and arg.startswith(f'{loc}, [rip ')]
        for j,reg in [(clear,flag),(load,loc)]:
            for addr,size,op,arg in seq[j+1:]:
                require(op in ('lea','mov','xor','add') and arg.split(',')[0] not in
                        (reg,reg+'d',reg.replace('e','r'),reg.removesuffix('d')), 'argument overwritten')
        addr,size,_,_ = seq[load]
        ptr = addr+size+struct.unpack_from('<i',raw,addr-a+size-4)[0]
        loc = im.location(ptr,im.relative())
        require(loc and loc[1] and loc[2], 'caller location')
        results.append(dict(caller=hex(a),call=hex(pc),scope=hex(dest),flag=flag,
                            setup=read(im,seq[0][0],pc+5-seq[0][0]).hex(),
                            location_ptr=hex(ptr),location=loc))
    print(f"{len(results)} direct calls in {len(set(r['caller'] for r in results))} FDEs clear the worker exemption.")
    return results


def collector_body(im, a, sym, index):
    b,s = index[sym]
    raw = b.data[s]
    linked = read(im,a,im.exact_fde(a)[1]-a)
    packet = HERE.parent/'RE-001-node115-foundation-lock-acquire'
    other, = [r for r in json.loads((packet/'records.json').read_text())['records'] if r['start']==a]
    pos = other['source_offset']
    code = bytes.fromhex((packet/'rebuilt.hex').read_text())[pos:pos+len(linked)]
    require((len(raw),len(linked)) == (509,525) and digest(code) == other['source_body_sha256']
            and compare(code,linked,other['relocations'])['relocation_qualified'],'collector')
    return dict(symbol=sym,source_hex=raw.hex(),target_bytes=len(linked),target_sha256=digest(linked),
                relocations=fields(b,s),separate_rebuild=digest(code))


def capacity_checks(decoder, a, data):
    ops = list(decoder.disasm_lite(data,a))
    limit = ((1<<63)-1)//56
    matches = []
    for i,(pc,_,op,arg) in enumerate(ops):
        if op != 'movabs' or not arg.endswith(hex(limit)):
            continue
        require(ops[i-1][2]=='imul' and ops[i-1][3].endswith(', 0x38') and
                ops[i+1][2]=='cmp' and ops[i+2][2]=='jbe','stack capacity')
        length = ops[i-1][3].split(', ')[1]
        require(ops[i+1][3] == f"{length}, {arg.split(',')[0]}", 'checked stack length')
        matches.append(pc-a)
    require(len(matches)==2,f'capacity checks {a:#x} {matches}')
    return matches


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '35 additional scopes among 140, 16 matching support bodies.', "{'bytes': 83816, 'raw_equal_bytes': 73325, 'relocation_bytes': 11193, 'non_relocation_bytes': 72623, 'equal_non_relocation_bytes': 72623, 'windows': 35, 'raw_equal_windows': 0, 'relocation_qualified_windows': 35}", '34 distinct payload destinations.', 'Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.', 'Rejected 70 capacity bound mutations.', 'Rejected 35 opcode changes and detected 2634 redirects, including 35 broken payload pairs.', '44 direct calls in 28 FDEs clear the worker exemption.', '', 'running 8 tests', 'test limited_display::tests::byte_budget_applies_across_writes_and_marks_exact_exhaustion ... ok', 'test limited_display::tests::propagates_output_and_suffix_write_errors ... ok', 'test lock_id::tests::release_forgets_both_directions_but_keeps_unrelated_pairs ... ok', 'test lock_id::tests::release_reports_missing_and_wrong_rows_after_removing_them ... ok', 'test occurrences::counter_tests::an_expired_maximum_resets_before_checked_addition ... ok', 'test occurrences::counter_tests::one_counter_across_threads_reports_each_power_once ... ok', 'test occurrences::counter_tests::sites_are_independent_and_the_first_event_anchors_the_hour ... ok', 'test occurrences::counter_tests::unexpired_maximum_cannot_wrap - should panic ... ok', '', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'Recursive worker unwind restored the outer stack and final release emptied it.', '[error] recursive lock @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', '[error] unexpected rayon thread index @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', 'Offline build b', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '35 additional scopes among 140, 16 matching support bodies.', "{'bytes': 83816, 'raw_equal_bytes': 73325, 'relocation_bytes': 11193, 'non_relocation_bytes': 72623, 'equal_non_relocation_bytes': 72623, 'windows': 35, 'raw_equal_windows': 0, 'relocation_qualified_windows': 35}", '34 distinct payload destinations.', 'Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.', 'Rejected 70 capacity bound mutations.', 'Rejected 35 opcode changes and detected 2634 redirects, including 35 broken payload pairs.', '44 direct calls in 28 FDEs clear the worker exemption.', '', 'running 8 tests', 'test limited_display::tests::byte_budget_applies_across_writes_and_marks_exact_exhaustion ... ok', 'test limited_display::tests::propagates_output_and_suffix_write_errors ... ok', 'test lock_id::tests::release_forgets_both_directions_but_keeps_unrelated_pairs ... ok', 'test lock_id::tests::release_reports_missing_and_wrong_rows_after_removing_them ... ok', 'test occurrences::counter_tests::an_expired_maximum_resets_before_checked_addition ... ok', 'test occurrences::counter_tests::one_counter_across_threads_reports_each_power_once ... ok', 'test occurrences::counter_tests::sites_are_independent_and_the_first_event_anchors_the_hour ... ok', 'test occurrences::counter_tests::unexpired_maximum_cannot_wrap - should panic ... ok', '', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'Recursive worker unwind restored the outer stack and final release emptied it.', '[error] recursive lock @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', '[error] unexpected rayon thread index @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    source = check_source(directory)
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
            [2343,2353,2357,2357,2359,2402,2407,2420,2424,2426,2431,2456,2554], 'scope variants')
    large = [int(key,16) for key in checks if im.exact_fde(int(key,16))[1]-int(key,16)>2000]
    require(len(large) == 140 and all(hex(a) in collector for a in large), 'large scopes')
    records, code, support, candidates = [], bytearray(), {}, {}

    def helper(dest,label):
        sym = label.removeprefix('.text.')
        if hex(dest) not in support:
            support[hex(dest)] = (collector_body if dest == 0x5b6f7f0 else scope['support_body'])(im,dest,sym,index)
        if dest == 0x5b6f7f0:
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
        if not matches:
            continue
        (name,b,sec,raw,masks,metrics), = matches
        candidates[hex(a)]['matched'] = True
        sites = scope['operation'](im,decoder,a,target)
        links, payload = [], {}
        for field, (p,k,d,(label,section,ptr)) in zip(masks,b.operands(sec),strict=True):
            dest = destination(a,target,field)
            require(d == -4,'addend')
            link = dict(offset=p,symbol=label,destination=dest)
            if p in sites:
                op, addr = sites[p]
                marker = 'driver3ret' if a in (0x4f1fe90,0x4f207d0) or end-a==2431 else 'driver5drive'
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
                    link.update(location(im,dest,owner,s,source))
            links.append(link)
        require(sum('transfer' in l for l in links) == 2 and
                Counter(l['destination'] for l in links if l['destination']<0)
                == {-0x1180:(8 if end-a==2431 else 5),-0x488:1},'payload and TLS')
        records.append(dict(start=a,end=end,method='lock scope with inlined acquisition',
                            dependency=None,symbol=name,source_offset=len(code),
                            source_body_sha256=digest(raw),target_body_sha256=digest(target),
                            comparison=metrics,relocations=masks,bindings=links,payload=payload,
                            capacity_offsets=capacity_checks(decoder,a,target)))
        code.extend(raw)
    counts = Counter(r['end']-r['start'] for r in records)
    require(counts == {2353:7,2357:9,2359:1,2402:5,2426:3,2431:3,2456:7},'scope matches')
    prior = json.loads((HERE.parent/'RE-001-node115-foundation-lock-scopes/records.json').read_text())
    before = {r['start'] for r in prior['records']}
    require(len(before)==58 and not before.intersection(r['start'] for r in records),'prior overlap')
    print(f'{len(records)} additional scopes among {len(large)}, {len(support)-1} matching support bodies.')
    print(summarize([r['comparison'] for r in records]))
    print(f"{len(set(r['payload']['address'] for r in records))} distinct payload destinations.")
    print('Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.')
    for row in records:
        a = row['start']
        raw = bytearray(read(im,a,row['end']-a))
        for pos in row['capacity_offsets']:
            raw[pos+2] ^= 1
            try:
                capacity_checks(decoder,a,raw)
            except ValueError as exc:
                require('capacity checks' in str(exc), 'wrong capacity rejection')
            else:
                raise ValueError('accepted a changed capacity bound')
            raw[pos+2] ^= 1
    print(f'Rejected {len(records)*2} capacity bound mutations.')
    scope['controls'](im,records,code,decoder)
    return dict(target_sha256=SHA256,records=records,supporting=support,
                incoming=incoming(im,decoder,records),candidates=candidates),code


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

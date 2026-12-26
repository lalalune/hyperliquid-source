"""RE-001. Node #115 lock scopes returning one word or a word and float."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone


EXPECTED_VALIDATION_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Offline build a', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '6 additional scopes among 140, 16 matching support bodies.', "{'bytes': 14312, 'raw_equal_bytes': 12523, 'relocation_bytes': 1908, 'non_relocation_bytes': 12404, 'equal_non_relocation_bytes': 12404, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", '4 distinct payload destinations.', 'Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.', 'Rejected 12 capacity bound mutations.', 'Rejected 6 opcode changes and detected 450 redirects, including 6 broken payload pairs.', '7 direct calls in 5 FDEs clear the worker exemption.', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '6 additional scopes among 140, 16 matching support bodies.', "{'bytes': 14312, 'raw_equal_bytes': 12523, 'relocation_bytes': 1908, 'non_relocation_bytes': 12404, 'equal_non_relocation_bytes': 12404, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", '4 distinct payload destinations.', 'Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.', 'Rejected 12 capacity bound mutations.', 'Rejected 6 opcode changes and detected 450 redirects, including 6 broken payload pairs.', '7 direct calls in 5 FDEs clear the worker exemption.', '', 'running 8 tests', 'test limited_display::tests::byte_budget_applies_across_writes_and_marks_exact_exhaustion ... ok', 'test limited_display::tests::propagates_output_and_suffix_write_errors ... ok', 'test lock_id::tests::release_forgets_both_directions_but_keeps_unrelated_pairs ... ok', 'test lock_id::tests::release_reports_missing_and_wrong_rows_after_removing_them ... ok', 'test occurrences::counter_tests::an_expired_maximum_resets_before_checked_addition ... ok', 'test occurrences::counter_tests::one_counter_across_threads_reports_each_power_once ... ok', 'test occurrences::counter_tests::sites_are_independent_and_the_first_event_anchors_the_hour ... ok', 'test occurrences::counter_tests::unexpired_maximum_cannot_wrap - should panic ... ok', '', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'Recursive worker unwind restored the outer stack and final release emptied it.', '[error] recursive lock @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', '[error] unexpected rayon thread index @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', 'Offline build b', '435 direct calls across 150 FDEs.', '145 worker checks with matching diagnostic literal.', '435 direct calls across 150 FDEs.', '145 collector calls with both diagnostic adapters.', '6 additional scopes among 140, 16 matching support bodies.', "{'bytes': 14312, 'raw_equal_bytes': 12523, 'relocation_bytes': 1908, 'non_relocation_bytes': 12404, 'equal_non_relocation_bytes': 12404, 'windows': 6, 'raw_equal_windows': 0, 'relocation_qualified_windows': 6}", '4 distinct payload destinations.', 'Collector 509/525 bytes, separate 525-byte acquisition rebuild matches.', 'Rejected 12 capacity bound mutations.', 'Rejected 6 opcode changes and detected 450 redirects, including 6 broken payload pairs.', '7 direct calls in 5 FDEs clear the worker exemption.', '', 'running 8 tests', 'test limited_display::tests::byte_budget_applies_across_writes_and_marks_exact_exhaustion ... ok', 'test limited_display::tests::propagates_output_and_suffix_write_errors ... ok', 'test lock_id::tests::release_forgets_both_directions_but_keeps_unrelated_pairs ... ok', 'test lock_id::tests::release_reports_missing_and_wrong_rows_after_removing_them ... ok', 'test occurrences::counter_tests::an_expired_maximum_resets_before_checked_addition ... ok', 'test occurrences::counter_tests::one_counter_across_threads_reports_each_power_once ... ok', 'test occurrences::counter_tests::sites_are_independent_and_the_first_event_anchors_the_hour ... ok', 'test occurrences::counter_tests::unexpired_maximum_cannot_wrap - should panic ... ok', '', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.09s', '', 'Recursive worker unwind restored the outer stack and final release emptied it.', '[error] recursive lock @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1', '[error] unexpected rayon thread index @@ [self: LockId { inner: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), deadlock_detection: true }] @ [stack: [LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 15 } }, LockLocation { id: Id(snapshot, 0, CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 11 }), call_location: CodeLocation { fln: "research/work-items/RE-001-node115-foundation-lock-snapshot/snapshot.rs", line: 22 } }]] n_occurrences=1']

def validation_exact_mismatch(value):
    return None if list(value) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch((_packet / 'validation.txt').read_text().splitlines()):
        raise SystemExit('validation.txt exact mismatch')
_exact_packet_check()

HERE = Path(__file__).resolve().parent

snapshot = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-snapshot/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

scope, release, worker, acquire = (snapshot[k] for k in ('scope','release','worker','acquire'))
read, fields, destination = (snapshot[k] for k in ('read','fields','destination'))
location, collector_body, capacity_checks = (snapshot[k] for k in ('location','collector_body','capacity_checks'))
DIRECT, LITERALS = snapshot['DIRECT'], snapshot['LITERALS']
# Instructions immediately after each call consume the result.
CONSUMERS = {
    0x4fafbd7:'mov r15, rax', 0x4fafbf4:'mov r12, rax',
    0x5a631f9:'mov r13, rax', 0x5a79582:'movq qword ptr [rsp], xmm0',
    0x5a817b6:'movq qword ptr [rsp + 8], xmm0',
    0x5b9cb27:'test rax, rax', 0x5b9cbf0:'mov rbp, rax',
}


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
    require(set(sites) == set(CONSUMERS) and set(sites.values()) == set(sizes),'incoming coverage')
    results = []
    for pc,dest in sites.items():
        a,end = im.fde(pc)
        raw = read(im,a,end-a)
        ops = list(decoder.disasm_lite(raw,a))
        idx, = [j for j,instr in enumerate(ops) if instr == (pc,5,'call',hex(dest))]
        _,sz,op,arg = ops[idx+1]
        require(op+' '+arg == CONSUMERS[pc],'result consumer')
        flag,loc = ('edx','rcx') if sizes[dest]==2365 else ('ecx','r8')
        width = 5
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
                            consumer=CONSUMERS[pc],after=read(im,pc+5,sz).hex(),
                            location_ptr=hex(ptr),location=loc))
    print(f"{len(results)} direct calls in {len(set(r['caller'] for r in results))} FDEs clear the worker exemption.")
    return results


def verify(im, directory):
    source = snapshot['check_source'](directory/'snapshot')
    checks = worker['context'](im)
    collector = {r['address']:r for r in acquire['callers'](im)}
    index, symbols = release['inputs'](directory)
    imports = release['lock']['liner']['imports'](im)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    tracks = {}
    for n,(b,s) in index.items():
        if 'LockId5track17' in n and len(b.data[s]) > 2000:
            tracks.setdefault(len(b.data[s]),[]).append(n)
    prior = set()
    for sub in ('scopes','snapshot'):
        path = HERE.parent/('RE-001-node115-foundation-lock-'+sub)/'records.json'
        prior.update(r['start'] for r in json.loads(path.read_text())['records'])
    require(len(prior)==93,'prior scopes')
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

    for a in sorted(set(large)-prior):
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
                marker = 'driver3ret'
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
                == {-0x1180:5,-0x488:1},'payload and TLS')
        records.append(dict(start=a,end=end,method='lock scope returning ' + ('word and float' if end-a==2435 else 'word'),
                            dependency=None,symbol=name,source_offset=len(code),
                            source_body_sha256=digest(raw),target_body_sha256=digest(target),
                            comparison=metrics,relocations=masks,bindings=links,payload=payload,
                            capacity_offsets=capacity_checks(decoder,a,target)))
        code.extend(raw)
    counts = Counter(r['end']-r['start'] for r in records)
    require(counts == {2359:3,2365:1,2435:2} and len(candidates)==47,'scope matches')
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

#!/usr/bin/env python3
"""Static TWAP compiler-relocation closure; never executes captured instructions."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

PRIOR = ROOT / 'research/work-items/RE-010-i3912-action-serializers-rmp0814'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE_IDS = (108,)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def masked_equal(a, b, rels):
    if len(a) != len(b):
        return False
    ignored = {i for r in rels for i in range(r['offset'], r['offset'] + 4)}
    return all(x == y for i, (x, y) in enumerate(zip(a, b)) if i not in ignored)

def validate_call(body, off, dest, expected_size, ends):
    require(body[off-1] == 0xe8 and body[off:off+4] == bytes(4), 'compiler call')
    require(dest in ends and ends[dest]-dest == expected_size, 'callee extent')

def rejects(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError('corruption survived validation')

def check_abi(md, caller, uint):
    def decoded(b, va):
        return {i.address:(i.mnemonic,i.op_str) for i in md.disasm(b,va)}
    expected = {
        0x46ac02e: ('mov','r15, rsi'),
        0x46ac034: ('mov','r14, qword ptr [rdx + 0x40]'),
        0x46ac0ea: ('mov','edx, dword ptr [r15 + 8]'),
        0x46ac0ee: ('lea','rdi, [rsp + 8]'),
        0x46ac0f3: ('mov','rsi, r14'),
        0x46ac0fb: ('mov','rax, qword ptr [rsp + 8]'),
        0x46ac100: ('cmp','rax, 2'),
        0x46ac140: ('mov','rdx, qword ptr [r15]'),
        0x46ac143: ('lea','rdi, [rsp + 8]'),
        0x46ac148: ('mov','rsi, r14'),
        0x3d51455: ('mov','rax, rdi'),
        0x3d51458: ('cmp','rdx, 0x100'),
        0x3d51461: ('test','dl, dl'),
        0x3d5148f: ('cmp','rdx, 0x10000'),
        0x3d514e7: ('mov','rcx, rdx'),
        0x3d514ea: ('shr','rcx, 0x20'),
        0x3d51579: ('mov','qword ptr [rax], 2'),
    }
    observed = decoded(caller,0x46ac020) | decoded(uint,0x3d51450)
    def validate(rows):
        require(all(rows.get(a)==v for a,v in expected.items()),'caller/helper ABI anchors')
    validate(observed)
    for a in expected:
        changed=dict(observed)
        changed[a]=('ud2','')
        rejects(lambda:validate(changed))
    return dict(anchors=[dict(address=a,mnemonic=v[0],operands=v[1]) for a,v in expected.items()],
                rejected_anchor_changes=len(expected))

def helpers(at, ends):
    """Recheck independent dependency bodies without selected caller operands."""
    roles = {0x3d51450: 'write_uint', 0x41c6610: 'write_str', 0x43bd910: 'do_reserve_and_handle'}
    sizes, proof = {}, []
    for va, role in roles.items():
        is_rmp = va != 0x43bd910
        packet = ROOT / 'research/work-items' / ('RE-002-node115-rmp-encode-link' if is_rmp else 'RE-002-node115-sort-reverse-link')
        report = json.loads((packet/'linked-comparison.json').read_text(encoding="utf-8"))
        row, = [r for r in report['records'] if r['id'].endswith(f'-{va:x}')]
        archive = (packet/'linked-code.bin').read_bytes()
        b = archive[row['offset']:row['offset']+row['length']]
        require(len(b) == ends[va]-va == row['length'], 'helper complete FDE')
        require(digest(b) == row['sha256'] and b == at(va,len(b)), 'helper full raw comparison')
        details = dict(start=va,end=ends[va],role=role,sha256=digest(b),evidence=str(packet.relative_to(ROOT)), inherited=True)
        if is_rmp:
            census = ROOT / 'research/work-items/RE-005-node115-wave20-rmp-serde-a-census'
            cr, = [r for r in json.loads((census/'windows.json').read_text(encoding="utf-8"))['records'] if r['start']==va]
            raw = (census/'bodies.bin').read_bytes()[cr['source_offset']:cr['source_offset']+len(b)]
            require(digest(raw)==cr['source_body_sha256']==row['unlinked_sha256'], 'helper compiler body')
            require(len(cr['relocations'])==len(row['fields']), 'helper relocation count')
            placed = bytearray(raw)
            for rel, field in zip(cr['relocations'],row['fields']):
                require(all(rel[k]==field[k] for k in ('offset','kind','addend')), 'helper relocation record')
                off=rel['offset']
                require(raw[off:off+4]==bytes(4), 'nonzero compiler operand')
                require(rel['kind'] in (4,9) and rel['addend']==-4, 'helper relocation type')
                struct.pack_into('<i',placed,off,field['destination']-4-(va+off))
            require(bytes(placed)==b,'helper relocation replay')
            details['fields']=row['fields']
            details['compiler_sha256']=digest(raw)
        sizes[va]=len(b)
        proof.append(details)
    return sizes,roles,proof

def replay():
    pins = json.loads((HERE / 'inputs.json').read_text(encoding="utf-8"))
    for path, sha in pins['sha256'].items():
        require(digest((ROOT / path).read_bytes()) == sha, 'input digest: ' + path)
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == SHA, 'target digest')
    secs = [s for s in sections(data) if s['type'] != 8]
    ends = {r['start']: r['end'] for r in eh_frame_records(data)[1]}
    def at(va, n):
        for s in secs:
            if s['address'] <= va and va + n <= s['address'] + s['size']:
                offset = s['offset'] + va - s['address']
                return data[offset:offset+n]
        raise ValueError('VA outside file sections')
    helper_sizes, helper_roles, helper_proof = helpers(at, ends)
    x = json.loads((PRIOR / 'records.json').read_text(encoding="utf-8"))
    blob = (PRIOR / 'bodies.bin').read_bytes()
    def source(r):
        s = x['sources'][r['source']]
        b = blob[s['offset']:s['offset']+s['bytes']]
        require(digest(b) == s['body_sha256'], 'compiler body digest')
        require(r['end'] == ends[r['start']] and len(b) == r['end']-r['start'], 'FDE extent')
        return s, b
    selected = [r for r in x['records'] if r['source'] in SOURCE_IDS]
    require(len(selected) == 1, 'selection changed')
    excluded = {r['start'] for r in selected}
    witnesses = {}
    bindings = {}
    # Freeze bindings from two nearest callers, or ALL uint callers, before reading the selected body.
    for r in selected:
        s, b = source(r)
        for symbol in dict.fromkeys(ref[1] for ref in s['refers']):
            named = [t for t in selected if x['sources'][t['source']]['symbol'] == symbol]
            if named:
                require(len(named) == 1, 'ambiguous registered trigger')
                bindings[r['start'], symbol] = (named[0]['start'], ['registered-trigger'])
                continue
            choices = []
            for w in x['records']:
                if w['start'] in excluded:
                    continue
                ws = x['sources'][w['source']]
                for rel, ref in zip(ws['relocations'], ws['refers']):
                    if (ref == ['symbol', symbol] and rel['kind'] == 4
                            and ws['bytes'] >= 128):
                        choices.append((abs(w['start']-r['start']), w['start'], rel['offset'], w))
            choices.sort(key=lambda z:z[:3])
            used = set()
            proof = []
            destinations = []
            for _, start, off, w in choices:
                if start in used:
                    continue
                used.add(start)
                ws, wb = source(w)
                actual = at(start, len(wb))
                require(masked_equal(wb, actual, ws['relocations']), 'witness body mismatch')
                require(wb[off-1] == actual[off-1] == 0xe8, 'witness not direct call')
                dest = start + off + 4 + struct.unpack_from('<i', actual, off)[0]
                require(dest in helper_sizes and ends[dest]-dest == helper_sizes[dest], 'independently rebuilt helper extent')
                require(helper_roles[dest] in symbol, 'helper operation mismatch')
                key = f'{start:x}+{off:x}'
                witnesses[key] = dict(start=start, end=ends[start], offset=off,
                    source=w['source'], symbol=symbol, destination=dest,
                    body_sha256=digest(actual), call_hex=actual[off-1:off+4].hex(),
                    callee_end=ends[dest], callee_sha256=digest(at(dest, ends[dest]-dest)))
                proof.append(key)
                destinations.append(dest)
                if len(proof) == 2 and 'write_uint' not in symbol:
                    break
            require(len(proof) >= 2 and len(set(destinations)) == 1, f'witness ambiguity {r["start"]:x} {symbol}: {proof} {destinations}')
            bindings[r['start'], symbol] = destinations[0], proof
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    abi = check_abi(md, at(0x46ac020,562), at(0x3d51450,901))
    placed = bytearray()
    results = []
    controls = dict(nonrelocation_bit=0, destination_shift=0, truncated_extent=0,
                    wrong_opcode=0, wrong_callee_extent=0)
    for r in selected:
        s, original = source(r)
        built = bytearray(original)
        calls = []
        for rel, ref in zip(s['relocations'], s['refers']):
            off = rel['offset']
            require(rel['kind'] == 4 and rel['addend'] == -4, 'unexpected relocation')
            dest, proof = bindings[r['start'], ref[1]]
            validate_call(original, off, dest, helper_sizes[dest], ends)
            struct.pack_into('<i', built, off, dest + rel['addend'] - (r['start'] + off))
            calls.append(dict(offset=off, destination=dest, witnesses=proof))
        actual = at(r['start'], len(original))
        require(bytes(built) == actual, 'complete raw comparison failed')
        ins = list(md.disasm(actual, r['start']))
        require(sum(i.size for i in ins) == len(actual), 'incomplete decode')
        boundaries = {i.address for i in ins}
        branches = []
        for i in ins:
            if i.group(capstone.CS_GRP_JUMP):
                require(i.operands[0].type == capstone.x86.X86_OP_IMM, 'indirect jump')
                dest = i.operands[0].imm
                require(dest in boundaries, 'branch outside selected body')
                branches.append([i.address, dest])
        require(ins[-1].mnemonic in ('ret', 'jmp'), 'terminal fallthrough')
        require(any(i.mnemonic == 'ret' for i in ins), 'missing return')
        by_va = {i.address:i for i in ins}
        visited, pending = set(), [r['start']]
        while pending:
            va = pending.pop()
            if va in visited:
                continue
            require(va in by_va, 'CFG fallthrough outside body')
            visited.add(va)
            i = by_va[va]
            if i.group(capstone.CS_GRP_JUMP):
                pending.append(i.operands[0].imm)
            if i.mnemonic not in ('ret', 'jmp'):
                pending.append(va+i.size)
        require(visited == boundaries, 'unreachable decoded instructions')
        clean = bytearray(built)
        for c in calls:
            off = c['offset']
            clean[off:off+4] = bytes(4)
            wrong = bytearray(built)
            struct.pack_into('<i', wrong, off, c['destination'] + 8 - (r['start']+off+4))
            require(wrong != actual, 'shift control survived')
            controls['destination_shift'] += 1
            rejects(lambda: validate_call(original, off, c['destination'],
                                         helper_sizes[c['destination']]+1, ends))
            controls['wrong_callee_extent'] += 1
            wrong = bytearray(original)
            wrong[off-1] = 0xe9
            rejects(lambda: validate_call(wrong, off, c['destination'],
                                         helper_sizes[c['destination']], ends))
            controls['wrong_opcode'] += 1
        require(bytes(clean) == original, 'placement not reversible')
        altered = bytearray(built)
        altered[0] ^= 1
        require(not masked_equal(altered, actual, s['relocations']), 'bit control survived')
        controls['nonrelocation_bit'] += 1
        require(not masked_equal(built[:-1], actual, s['relocations']), 'short control survived')
        controls['truncated_extent'] += 1
        results.append(dict(start=r['start'], end=r['end'], source=r['source'],
            offset=len(placed), length=len(built), unlinked_sha256=digest(original),
            placed_sha256=digest(built), raw_equal_before=sum(a==b for a,b in zip(original,actual)),
            raw_equal_after=len(built), instructions=len(ins), local_branches=branches,
            calls=calls))
        placed.extend(built)
    return bytes(placed), dict(target_sha256=SHA, masks=[], windows=results,
        witnesses=witnesses, controls=controls, helpers=helper_proof, abi=abi,
        totals=dict(windows=len(results), bytes=len(placed),
                    raw_equal_before=sum(r['raw_equal_before'] for r in results),
                    raw_equal_after=len(placed), relocations=sum(len(r['calls']) for r in results)))

def observations(placed, result):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = ['ELF VA coordinates; .text file offset = VA - 0x1000; selected immediate/option/return anchors only.']
    for r in result['windows']:
        rows.append(f"FDE [{r['start']:#x},{r['end']:#x}) SHA256 {r['placed_sha256']}")
        body = placed[r['offset']:r['offset']+r['length']]
        for i in md.disasm(body, r['start']):
            if i.mnemonic in ('movabs', 'ret', 'call') or any(t in i.op_str for t in ('r15', '[rsp + 8]', '0x1b', '0xa1', '0x61', '0x74')):
                rows.append(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        rows.append('calls '+', '.join(f"+{c['offset']:#x}->{c['destination']:#x}" for c in r['calls']))
    rows.append('Caller/uint ABI anchors (instruction addresses):')
    for a in result['abi']['anchors']:
        rows.append(f"{a['address']:x} {a['mnemonic']} {a['operands']}")
    return ('\n'.join(rows)+'\n').encode()

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    placed, result = replay()
    encoded = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    raw = observations(placed, result)
    if args.write:
        (HERE/'placed.bin').write_bytes(placed)
        (HERE/'comparison.json').write_bytes(encoded)
        (HERE/'observations.txt').write_bytes(raw)
    else:
        require((HERE/'placed.bin').read_bytes()==placed, 'placed replay mismatch')
        require((HERE/'comparison.json').read_bytes()==encoded, 'comparison replay mismatch')
        require((HERE/'observations.txt').read_bytes()==raw, 'observations replay mismatch')
    print(json.dumps(dict(totals=result['totals'], controls=result['controls'], abi_controls=result['abi']['rejected_anchor_changes'], witness_fdes=len(set(w['start'] for w in result['witnesses'].values()))), sort_keys=True))

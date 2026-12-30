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
SOURCE_IDS = (40, 41, 43, 65, 66)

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
    x = json.loads((PRIOR / 'records.json').read_text(encoding="utf-8"))
    blob = (PRIOR / 'bodies.bin').read_bytes()
    def source(r):
        s = x['sources'][r['source']]
        b = blob[s['offset']:s['offset']+s['bytes']]
        require(digest(b) == s['body_sha256'], 'compiler body digest')
        require(r['end'] == ends[r['start']] and len(b) == r['end']-r['start'], 'FDE extent')
        return s, b
    selected = [r for r in x['records'] if r['source'] in SOURCE_IDS]
    require(len(selected) == 6, 'selection changed')
    excluded = {r['start'] for r in selected}
    witnesses = {}
    bindings = {}
    # Freeze all symbol destinations from other FDEs before reading selected bodies.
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
                            and rel['offset'] in dict(ws['callee_sig'])):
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
                sig = dict(ws['callee_sig'])
                require(ends[dest]-dest == sig[off], 'witness callee FDE size')
                key = f'{start:x}+{off:x}'
                witnesses[key] = dict(start=start, end=ends[start], offset=off,
                    source=w['source'], symbol=symbol, destination=dest,
                    body_sha256=digest(actual), call_hex=actual[off-1:off+4].hex(),
                    callee_end=ends[dest], callee_sha256=digest(at(dest, ends[dest]-dest)))
                proof.append(key)
                destinations.append(dest)
                if len(proof) == 2:
                    break
            require(len(proof) == 2 and len(set(destinations)) == 1, f'witness ambiguity {r["start"]:x} {symbol}: {proof} {destinations}')
            bindings[r['start'], symbol] = destinations[0], proof
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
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
            validate_call(original, off, dest, dict(s['callee_sig'])[off], ends)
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
                                         dict(s['callee_sig'])[off]+1, ends))
            controls['wrong_callee_extent'] += 1
            wrong = bytearray(original)
            wrong[off-1] = 0xe9
            rejects(lambda: validate_call(wrong, off, c['destination'],
                                         dict(s['callee_sig'])[off], ends))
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
        witnesses=witnesses, controls=controls,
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
            if i.mnemonic in ('movabs', 'ret') or (i.mnemonic == 'cmp' and ('0x1b' in i.op_str or 'rax' in i.op_str)):
                rows.append(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        rows.append('calls '+', '.join(f"+{c['offset']:#x}->{c['destination']:#x}" for c in r['calls']))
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
    print(json.dumps(dict(totals=result['totals'], controls=result['controls']), sort_keys=True))

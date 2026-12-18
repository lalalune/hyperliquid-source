"""Recompare the serialization inventory, including shared bodies and operand sites."""
from collections import Counter, defaultdict
import csv
import json
import struct

from replay import HERE, ROOT, WI, h, sha, check, LOW
from vaults_registry_i3925 import load


def main():
    image = (ROOT/h.TARGET).read_bytes()
    check(sha(image) == h.SHA, 'target digest')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](image)
    inv = WI/'RE-005-node115-serialization-codec-closure/inventory.tsv'
    with inv.open() as f:
        owned = [(int(r['start'], 16), int(r['end'], 16))
                 for r in csv.DictReader(f, delimiter='\t') if r['owner'] == 'serialization']
    check(len(owned) == len(set(owned)) == 192, 'denominator')
    reg = load()
    entries = [w for w in reg['windows'] if w['target'] == 'node115']
    by_start = {w['start']: w for w in entries}
    windows = [w for w in entries if w['component'] == 'serialization' and not w.get('dependency')]
    check(len(windows) in (191, 192), 'registry count')

    def read(path):
        data = (ROOT/path).read_bytes()
        check(sha(data) == reg['evidence_sha256'][path], 'unpinned '+path)
        return data

    def body(w):
        s = w['source']
        data = read(s['path'])
        if s['encoding'] == 'hex':
            data = bytes.fromhex(data.decode())
        else:
            check(s['encoding'] == 'binary', 'encoding')
        off = s.get('offset', 0)
        n = w['end']-w['start']
        b = data[off:off+n]
        check(len(b) == n == s.get('length', n) and sha(b) == s['body_sha256'], 'source')
        rels = []
        if ref := w.get('relocations'):
            rels = json.loads(read(ref['path']))
            for key in ref['pointer']:
                rels = rels[key]
            if isinstance(rels, dict):
                rels = [rels]
        return b, rels

    # Include the new candidate locally before registration, then require the same body.
    row = json.loads((HERE/'records.json').read_text())['rows'][0]
    candidate = (HERE/'bodies.bin').read_bytes()[:row['size']]
    check(sha(candidate) == row['sha256'], 'candidate')
    if LOW not in by_start:
        windows.append(dict(start=LOW, end=LOW+len(candidate), target_body_sha256=row['target_sha256']))
    check(sorted(owned) == sorted((w['start'], w['end']) for w in windows), 'ownership')
    observed = {a for a, _ in owned}
    incoming = []
    groups = defaultdict(list)
    metrics, kinds, destinations = Counter(), Counter(), Counter()
    previous, edges = Counter(), Counter()
    patterns = defaultdict(list)
    for w in sorted(windows, key=lambda w: w['start']):
        a, n = w['start'], w['end']-w['start']
        check(t.table[a] == t.fdes[a]['fde'] and t.fdes[a]['range'] == n, 'FDE')
        z = t.body(a, n)
        check(sha(z) == w['target_body_sha256'], 'target body')
        b, rels = body(w) if 'source' in w else (candidate, row['relocations'])
        if a == LOW:
            check((b, rels) == (candidate, row['relocations']), 'registered candidate drift')
        result = h.compare(b, z, rels)
        check(result['relocation_qualified'], 'fixed bytes '+hex(a))
        for key in ('bytes', 'raw_equal_bytes', 'non_relocation_bytes', 'raw_equal'):
            metrics[key] += result[key]
        operands = {}
        for pc, i in h.decode(z).items():
            # Capstone 5.0.7 reports disp_size=2 on 66 0f c6 /r.
            # Check the RIP ModRM, full disp32 and trailing control byte.
            if i.mnemonic == 'shufpd' and 'rip' in i.op_str:
                check(i.size == 9 and bytes(i.bytes[:3]) == b'\x66\x0f\xc6'
                      and i.bytes[3] & 0xc7 == 5 and i.bytes[8] == 2
                      and i.disp == struct.unpack_from('<i', i.bytes, 4)[0], 'shufpd')
                operands[pc+4] = (pc+i.size, 'rip')
            elif i.disp_size == 4 and 'rip' in i.op_str:
                operands[pc+i.disp_offset] = (pc+i.size, 'rip')
            elif i.imm_size == 4 and (i.mnemonic.startswith('j') or i.mnemonic == 'call'):
                operands[pc+i.imm_offset] = (pc+i.size, 'branch')
        # Keep the original instruction map for placed fields. Only the registry
        # list below affects the reported raw and non-relocation comparisons.
        all_operands = operands.copy()
        refs = []
        for r in sorted(rels, key=lambda r: r['offset']):
            off = r['offset']
            kind = r.get('type', r.get('kind'))
            check(r.get('width', r.get('size')) == 4 and kind in (2, 4, 9), 'field')
            check(off in operands, f'operand {a:#x}+{off}')
            end, form = operands.pop(off)
            check(end == off-r['addend'], 'next PC')
            dest = a+end+struct.unpack_from('<i', z, off)[0]
            refs.append((off, dest))
            kinds[kind, form] += 1
            if dest == LOW:
                check(form == 'branch' and z[off-1] == 0xe8, 'header call')
                incoming.append((a, a+off-1))
            if dest in t.fdes:
                check(t.fdes[dest]['fde'] == t.table[dest], 'reference FDE')
                destinations['owned' if dest in observed else 'external FDE'] += 1
                if dest not in observed:
                    local = by_start.get(dest)
                    if not local or local['end'] != dest+t.fdes[dest]['range']:
                        print('external FDE gap', hex(a), off, hex(dest), t.fdes[dest]['range'])
            elif form == 'branch':
                check(dest == 0x63f0a50, 'unexpected PLT')
                destinations['_Unwind_Resume'] += 1
            else:
                destinations['other rip'] += 1
        groups[sha(b)].append((a, sha(z), tuple(refs)))

        unplaced = {off for off, _ in refs}
        placed = set()
        prior = w.get('prior_candidate')
        if not rels and prior and prior.get('relocations'):
            # Some historical registry rows store only source + relocations.
            check(prior.get('start', a) == a and prior.get('end', a+n) == a+n, 'prior range')
            before, old = body(dict(prior, start=a, end=a+n))
            alt = h.compare(before, z, old)
            check(alt['relocation_qualified'] and b == z, 'prior comparison')
            for r in old:
                off = r['offset']
                check(off in operands and off not in placed and r.get('width', r.get('size')) == 4
                      and before[off:off+4] == bytes(4), 'prior field')
                end, form = operands[off]
                check(end == off-r['addend'] and (r.get('type', r.get('kind')), form)
                      in ((4, 'branch'), (2, 'rip'), (9, 'rip')), 'prior operand')
                placed.add(off)
            fixed = [i for i in range(n) if all(i-j not in placed for j in range(4))]
            check(len(fixed) == alt['non_relocation_bytes'] and len(fixed) >= 2, 'prior mask')
            for i in (fixed[0], fixed[-1]):
                bad = before[:i]+bytes([before[i]^1])+before[i+1:]
                check(not h.compare(bad, z, old)['relocation_qualified'], 'prior fixed control')
            previous.update(windows=1, controls=2, fields=len(old), raw=alt['raw_equal_bytes'],
                            fixed=alt['non_relocation_bytes'], size=n)
            print('prior', hex(a), len(old), alt['raw_equal_bytes'], n)

        # Group only. Never use this projection as a comparison mask.
        key = bytearray(b)
        targets = []
        for off, (end, form) in sorted(all_operands.items()):
            dest = a+end+struct.unpack_from('<i', z, off)[0]
            if a <= dest < a+n:
                check(off not in placed | unplaced, 'internal relocation')
                continue
            if off not in unplaced:
                check(z[off:off+4] == b[off:off+4], 'changed placed displacement')
                if form == 'branch':
                    check(dest in t.fdes or dest == 0x63f0a50, 'unknown branch')
            status = 'masked' if off in unplaced else 'prior' if off in placed else 'fixed'
            edges[status, form] += 1
            targets.append((off, form, dest))
            key[off:off+4] = bytes(4)
        patterns[sha(key), tuple((off, form) for off, form, _ in targets)].append((a, targets))
    h.bundle['bindings'](t)
    check(incoming == [(0x282daa0, 0x282db3f), (0x2831880, 0x283192b), (0x2b6aea0, 0x2b6b16a)], 'header callers')
    print('incoming', [(hex(a), hex(site)) for a, site in incoming])
    print('extents', len(windows), 'distinct source digests', len(groups))
    print('metrics', dict(metrics))
    print('fields', sum(kinds.values()), sorted(kinds.items()))
    print('destinations', sorted(destinations.items()))
    print('prior comparisons', dict(previous))
    print('external operands', sorted(edges.items()))
    print('distinct patterns', len(patterns), 'shared', sum(len(v) > 1 for v in patterns.values()))
    check(sum(edges.values()) == 1637 and len(patterns) == 151, 'operand census')
    for rows in patterns.values():
        if len(rows) < 2:
            continue
        print('pattern', *(hex(a) for a, _ in rows))
        for col in zip(*(ts for _, ts in rows), strict=True):
            if len({d for _, _, d in col}) > 1:
                print(' differing', *col[0][:2], *(hex(d) for _, _, d in col))
    for rows in groups.values():
        if len(rows) > 1:
            print('shared', *(hex(r[0]) for r in rows), 'target digests', len({r[1] for r in rows}),
                  'distinct field lists', len({r[2] for r in rows}))


if __name__ == '__main__':
    main()

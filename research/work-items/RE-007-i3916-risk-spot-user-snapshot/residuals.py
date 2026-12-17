"""Reconcile the frozen RE-001 bracket leads with the current registry, by exact FDE."""
from collections import Counter
import csv
import json
from verify import HERE, ROOT, SHA, START, END, check, sha, eh_frame_records


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(sha(data) == SHA, 'node digest')
    fdes = {(f['start'], f['end']) for f in eh_frame_records(data)[1]}
    ledger = HERE.parent / 'RE-001-node115-fde-residual-ledger/residual.tsv'
    with ledger.open() as stream:
        leads = [(int(r['start_va'], 16), int(r['end_va'], 16))
                 for r in csv.DictReader(stream, delimiter='\t')
                 if r['same_neighbour_attribution_inference'] == 'first-party:risk'
                 and int(r['start_va'], 16) >= 0x3800000]
    check(len(leads) == len(set(leads)) == 78 and set(leads) <= fdes, 'bracket extents')
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    windows = []
    for shard in [None, *index['shards']]:
        registry = index if shard is None else json.loads((ROOT / shard).read_text())
        windows.extend((w['start'], w['end'], w) for w in registry.get('windows', [])
                       if w['target'] == 'node115' and w['end'] > 0x3800000)
    counts, sizes = Counter(), Counter()
    print('start\tend\tbytes\tstatus\twindow')
    for start, end in sorted(leads):
        overlaps = [w for a, b, w in windows if a < end and b > start]
        status, name = 'unregistered', '-'
        if overlaps:
            w, = overlaps
            name = w['id']
            if (start, end) != (w['start'], w['end']):
                status = 'partial'
            elif w.get('comparison_mode') == 'extent-mismatch':
                status = 'extent-mismatch'
            else:
                status = w.get('dependency') or w['component']
        if (start, end) == (START, END):
            check(name == 'node115-risk-spot-user-snapshot-3bf5fc0' and status == 'risk',
                  'snapshot registration')
        counts[status] += 1
        sizes[status] += end-start
        print(hex(start), hex(end), end-start, status, name, sep='\t')
    print('counts', dict(counts))
    print('bytes', dict(sizes))


if __name__ == '__main__':
    main()

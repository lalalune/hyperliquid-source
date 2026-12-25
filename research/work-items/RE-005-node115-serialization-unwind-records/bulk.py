"""Compare results.tsv with the bulk RE-002-node115-unwind-comparison results for the same codecs. Run from the repository root."""
import csv
D='research/work-items/RE-002-node115-unwind-comparison/results.tsv'
bulk=dict((int(l.split('\t')[0],16),l.split('\t')[1]) for l in open(D).read().splitlines()[1:])
rows=list(csv.DictReader(open('research/work-items/RE-005-node115-serialization-unwind-records/results.tsv'),delimiter='\t'))
both=[(r['start'],bulk[int(r['start'],16)],r['result']) for r in rows if int(r['start'],16) in bulk]
print('codecs with a bulk RE-002 result: %d, same result: %d' % (len(both), sum(b==m for _,b,m in both)))
for s,b,m in both:
    if b!=m: print('  differs', s, 'bulk', b, 'here', m)
new=[r for r in rows if int(r['start'],16) not in bulk]
c=dict()
for r in new: c[r['result']]=c.get(r['result'],0)+1
print('codecs without a bulk result: %d:' % len(new), ' '.join('%s=%d' % kv for kv in sorted(c.items())))
eq=[r for r in rows if r['result']=='equal']
print('equal: %d codecs, %d B of code' % (len(eq), sum(int(r['bytes']) for r in eq)))
for k in ('padding','call-site-ranges','no-candidate'):
    print(k+':', ' '.join(r['start'] for r in rows if r['result']==k))

"""Rule (h) audit of the RE-001-node115-foundation-fde-twins foundation and dependency sets (read only).

For every record in windows.json / windows-dependency.json this recomputes, from node 115 bytes, the
destination of each PC-relative relocation field in the twin and in its canonical window, and reports the
twins that resolve at least one field to another destination. For those it also reports whether the
registry entry's current source is raw-equal to the target (for example after the zero-peeking relocation
placement of RE-001-i3906-foundation-relocations-wave3) and which other packets cite the window id.
It changes nothing in the registry. Run from the repository root:

    python3 research/work-items/RE-001-node115-foundation-fde-twins/rule_h_audit.py
"""
import hashlib, json, re, struct, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

PACKET = Path(__file__).resolve().parent
B = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
if not (hashlib.sha256(B).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
PC_RELATIVE = (2, 4, 9, 41, 42)
ID_RE = re.compile(r'node115-fde-(?:dep)?twin-[0-9a-f]+')


def dest(va, r):
    p = va + r['offset']
    v, = struct.unpack('<i', B[p - 0x1000:p - 0x1000 + 4])
    return p + v - r['addend']


def total(xs):
    return [len(xs), sum(x['bytes'] for x in xs)]


reg = dict((w['id'], w) for w in load_registry(ROOT)['windows'] if w['target'] == 'node115')
out = dict(schema_version=1, captured_binary_executed=False, sets=dict())
for name in ('windows.json', 'windows-dependency.json'):
    recs = json.loads((PACKET / name).read_text())['records']
    rows = []
    for r in recs:
        rel = [x for x in r['relocations'] if x.get('kind', x.get('type')) in PC_RELATIVE]
        differing = sum(dest(r['start'], x) != dest(r['canonical_start'], x) for x in rel)
        w = reg.get(r['id'])
        rows.append(dict(id=r['id'], bytes=r['end'] - r['start'], differing_fields=differing, registered=w is not None,
                         source_raw_equal=bool(w) and w['source']['body_sha256'] == w['target_body_sha256'],
                         source_path=w['source']['path'] if w else None, cited_by=[]))
    ids = set(x['id'] for x in rows if x['differing_fields'] and x['registered'])
    files = subprocess.run(['grep', '-rlE', '--include=*.py', '--include=*.json', '--include=*.md',
                            '--exclude-dir=RE-001-node115-foundation-fde-twins', '--exclude-dir=byte-windows', '--exclude-dir=catalogue',
                            ID_RE.pattern, 'research', 'tests', 'tools'], cwd=ROOT, capture_output=True, text=True).stdout.split()
    cited = dict()
    for f in sorted(files):
        for i in ids & set(ID_RE.findall((ROOT / f).read_text())):
            cited.setdefault(i, []).append(f)
    for x in rows:
        x['cited_by'] = cited.get(x['id'], [])
    reg_rows = [x for x in rows if x['registered']]
    bad = [x for x in reg_rows if x['differing_fields']]
    open_ = [x for x in bad if not x['source_raw_equal']]
    summary = dict()
    summary['records'] = len(rows)
    summary['registered [windows, bytes]'] = total(reg_rows)
    summary['registered, every field same destination'] = total([x for x in reg_rows if not x['differing_fields']])
    summary['registered, some field resolves elsewhere'] = total(bad)
    summary['  of which source now raw-equal to target'] = total([x for x in bad if x['source_raw_equal']])
    summary['  of which source not raw-equal (rule (h) open)'] = total(open_)
    summary['    of which cited by id outside this packet'] = total([x for x in open_ if x['cited_by']])
    summary['citing files of the open set'] = len(set(f for x in open_ for f in x['cited_by']))
    orphans = sorted(r['id'] for r in recs if r['canonical'] not in reg and r['id'] in reg)
    summary['registered, canonical window no longer registered'] = [len(orphans), sum(r['end'] - r['start'] for r in recs if r['id'] in orphans)]
    keep = ('id', 'bytes', 'differing_fields', 'source_path', 'cited_by')
    out['sets'][name] = dict(summary=summary, canonical_not_registered=orphans, rule_h_open=[dict((k, x[k]) for k in keep) for x in open_])
    print(name)
    for k, v in summary.items():
        print('  %-50s %s' % (k, v))
(PACKET / 'rule-h-audit.json').write_text(json.dumps(out, indent=1) + '\n')

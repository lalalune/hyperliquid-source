# SPDX-License-Identifier: MIT
"""Audit #115 copy candidates against complete FDEs and their compiled twins."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-exact-copy-registration'))
import search as s

if not __debug__:
    raise RuntimeError('Run with assertions enabled')
SITE = json.loads((HERE / 'twins.json').read_bytes())
REL = HERE.relative_to(s.ROOT)
if not (SITE['target_sha256'] == s.SHA):
    raise AssertionError()
if not (sys.argv[1:] in ([], ['--emit'])):
    raise AssertionError()
im, src = s.Image(), s.Sources()
cmp = s.Compare(im)


def checked(site, twin):
    """Both frames must decode completely to an identical shape."""
    a, b = twin['start'], site['start']
    n = site['end'] - b
    if not (im.frames[b] == site['end'] and im.frames[a] == twin['end'] == a + n):
        raise AssertionError()
    left, refs, done = im.refs(a)
    right, copies, complete = im.refs(b)
    if not (done and complete and left == right and len(left) == n):
        raise AssertionError()
    if not ([r[:2] for r in refs] == [r[:2] for r in copies]):
        raise AssertionError()
    if not (s.sha(im.read(a, n)) == twin['target_body_sha256']):
        raise AssertionError()
    source = src.body(twin)
    fields = s.fields(im, a, src.relocations(twin))
    return source, fields, refs, copies


def reject(site):
    name, = site['twins']
    twin = SITE['twins'][name]
    body, fields, _, _ = checked(site, twin)
    metrics, why = s.qualifies(body, im, twin['start'], fields)
    if not (metrics is None and site['reasons'] == ['registered twin: ' + why]):
        raise AssertionError()
    taken = {i for f in fields for i in range(f['offset'], f['offset'] + 4)}
    target = im.read(twin['start'], len(body))
    mismatch = [i for i, v in enumerate(body) if i not in taken and v != target[i]]
    if not (mismatch):
        raise AssertionError()
    print(f"reject {site['start']:#x} {name} fixed differences {len(mismatch)} first +{mismatch[0]:#x}")
    return dict(**site, fixed_differences=mismatch)


def rebuild(site, linker, offset, idx):
    twin = SITE['twins'][site['twin']]
    a, b = twin['start'], site['start']
    raw, fields, left, right = checked(site, twin)
    if not (s.qualifies(raw, im, a, fields)[0]):
        raise AssertionError()
    n = len(raw)
    target = im.read(b, n)
    diff = s.differences(im, cmp, a, b)
    if not (diff and diff == site['differences'] and cmp.same(a, b)):
        raise AssertionError()
    if not (len(fields) == len(left)):
        raise AssertionError()
    placed, refs = [], []
    for field, (o, kind, x, size), (_, _, y, _) in zip(fields, left, right, strict=True):
        if not (field['offset'] == o and field['addend'] == -4):
            raise AssertionError()
        if not (field['kind'] in (2, 4, 9) and field.get('width', 4) == 4):
            raise AssertionError()
        if not ('relaxation' not in field and 0 <= o <= n - 4):
            raise AssertionError()
        refs.append([o, kind, x, y])
        if x == y:
            placed.append((o, x))
        elif a <= x < a + n and x - a == y - b:
            placed.append((o, b + (x - a)))
    if not (not {o for o, _ in placed}.intersection(o for o, _, _ in diff)):
        raise AssertionError()
    linked = subprocess.check_output([linker, str(b), *(f'{o}={x}' for o, x in placed)], input=raw)
    metrics = s.compare(linked, target, fields)
    if not (metrics['relocation_qualified'] and len(linked) == n):
        raise AssertionError()
    # A changed opcode cannot be hidden in the displacement mask.
    changed = bytes([linked[0] ^ 1]) + linked[1:]
    if not (not s.compare(changed, target, fields)['relocation_qualified']):
        raise AssertionError()
    for o, x in placed:
        if not (b + o + 4 + int.from_bytes(linked[o:o+4], 'little', signed=True) == x):
            raise AssertionError()
    unplaced = set(f['offset'] for f in fields) - {o for o, _ in placed}
    for o in unplaced:
        if not (linked[o:o+4] == raw[o:o+4]):
            raise AssertionError()
    record = dict(start=b, end=b+n, origin=twin['id'], twin=twin['id'], twin_start=a, twin_label=twin['label'],
                  source_offset=offset, source_body_sha256=s.sha(linked), prior_body_sha256=s.sha(raw),
                  relocations=fields, referents=refs, placed=[o for o, _ in placed],
                  differing_fields=diff, target_body_sha256=s.sha(target), **metrics)
    # The six functions in this cohort are all dependency comparisons.
    if not (twin['dependency'] in ('rust-core', 'vendored-crates')):
        raise AssertionError()
    if not (b not in s.OWN_NAMED and b not in s.REVIEWED):
        raise AssertionError()
    record.update(owner_rule='dependency', owner_evidence='Shared code. Component is the research allocation.')
    label = s.label(record, 'differing')
    path = str(REL / 'records.json')
    row = dict(id=f'node115-copy-followup-{b:x}', target='node115', start=b, end=b+n,
               label=label, boundary_basis='Two complete node #115 FDEs with identical decoded operand layout',
               target_body_sha256=record['target_body_sha256'], source_kind='Compiled twin with shared PC-relative fields placed',
               source=dict(path=str(REL / 'linked.bin'), offset=offset, length=n, encoding='binary',
                           body_sha256=record['source_body_sha256']),
               evidence=path, relocations=dict(path=path, pointer=['records', idx, 'relocations']),
               **{k: twin[k] for k in ('component', 'dependency', 'dependency_identity') if k in twin})
    print(f"copy {b:#x} twin {a:#x} raw {metrics['raw_equal_bytes']}/{n} placed {len(placed)} "
          f"of {len(fields)} differing {len(diff)} opcode mutation rejected")
    return linked, record, row


def main():
    print('RE-001 #11355', s.SHA, 'depth', s.DEPTH)
    records, windows, out = [], [], bytearray()
    with tempfile.TemporaryDirectory(dir=s.ROOT / 'work') as tmp:
        linker = Path(tmp) / 'link'
        cmd = ['rustc', '+1.95.0', '--edition=2021', HERE / 'link.rs', '-o', linker]
        subprocess.run(cmd + ['--test'], check=True)
        subprocess.run([linker], stdout=subprocess.PIPE, check=True)
        subprocess.run(cmd, check=True)
        for site in SITE['candidates']:
            body, rec, window = rebuild(site, linker, len(out), len(records))
            records.append(rec)
            windows.append(window)
            out.extend(body)
    rejected = [reject(site) for site in SITE['rejected']]
    if not (len(windows) == 5 and len(out) == 2522 and len(rejected) == 10):
        raise AssertionError()
    print('totals', len(out), 'raw', sum(r['raw_equal_bytes'] for r in records),
          'qualified', sum(r['relocation_qualified'] for r in records))
    payloads = {'linked.bin': bytes(out), 'records.json': dict(target_sha256=s.SHA, records=records,
                                                              rejected=rejected),
                'candidates.json': dict(schema_version=1, windows=windows)}
    for filename, data in payloads.items():
        raw = data if isinstance(data, bytes) else (json.dumps(data, indent=2)+'\n').encode()
        if sys.argv[1:]:
            (HERE / filename).write_bytes(raw)
        if not ((HERE / filename).read_bytes() == raw):
            raise AssertionError(filename)


if __name__ == '__main__':
    main()

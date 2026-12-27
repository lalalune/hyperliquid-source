#!/usr/bin/env python3
"""Does the compiled content behind the counted windows hold what node #115 holds at the address each data operand reaches?

  node_runtime_operands.py --write    registry and packets -> operands.tsv.xz, operands.json (stored contents), reuse.tsv, operands-counts.json
  node_runtime_operands.py --check    judge every stored content against #115 again, then the corruption controls

The method and every script are those of RE-001-node115-five-operand-audit, imported unchanged; only the list of windows is replaced by inventory.tsv.
Nothing is compiled here: a content that no packet recorded is `not recorded in the evidence`, which is open and not a pass. New code, MIT.
"""
import collections, json, lzma, sys  # noqa: E401
from pathlib import Path

import node_runtime_inventory as I

HERE, ROOT = I.HERE, I.ROOT
sys.path[:0] = [str(I.ITEMS / 'RE-001-node115-five-operand-audit')]
import origin  # noqa: E402

ME = I.ME
origin.COMP = (ME,)
origin.owned = lambda: {int(r['start'], 16): ME for r in I.read('inventory.tsv') if I.counted(r)}


def rows():
    """The counted windows, and the whole registry reduced to what the reuse test needs."""
    mine, wanted, slim = origin.owned(), [], []
    for w in origin.bp.load_registry(origin.lib.ROOT)['windows']:
        if w['target'] != 'node115':
            continue
        slim.append({**{k: w[k] for k in origin.KEEP if k in w}, 'oldest': origin.origin(w)[2]})
        if w['start'] in mine and w.get('comparison_mode') != 'extent-mismatch':
            wanted.append({**w, 'component': ME, 'scope': 'registered' if I.owner_of(w) == ME else 'inventory'})
    return wanted, slim


origin.rows = rows
import audit  # noqa: E402
import reuse  # noqa: E402

COLUMNS = 'window field class compiled node basis origin'.split()


def write():
    saved = []
    once = lambda: saved[0] if saved else saved.append(rows()) or saved[0]  # noqa: E731
    audit.rows = reuse.rows = origin.rows = once
    folder = ROOT / 'work/node-runtime-binary-inventory/audit'
    folder.mkdir(parents=True, exist_ok=True)
    audit.collect(pack=folder)
    (HERE / 'operands-evidence.json.xz').write_bytes((folder / 'evidence.json.xz').read_bytes())
    lines = [line.split('\t') for line in lzma.decompress((folder / 'findings.tsv.xz').read_bytes()).decode().splitlines()[1:]]
    out = [[c[0], c[1], c[4], c[2], c[3], c[6], c[8]] for c in lines]
    (HERE / 'operands.tsv').write_text(I.text(COLUMNS, out))
    (HERE / 'reuse.tsv').write_text((folder / 'reuse.tsv').read_text())
    counts = json.loads((folder / 'counts.json').read_text())
    (HERE / 'operands-counts.json').write_text(json.dumps(counts, indent=1) + '\n')


def judged():
    """[(window, field, class now, class stored, content, address)] from the stored contents and #115 alone"""
    nd = audit.N.Node(audit.E.Image())
    doc = json.loads(lzma.decompress((HERE / 'operands-evidence.json.xz').read_bytes()))
    if doc['target_sha256'] != I.facts.SHA:
        raise SystemExit('operands: another node')
    out = []
    for w in doc['windows']:
        ops = list(audit.data_operands(nd, w))
        if [o[0] for o in ops] != [f[0] for f in w['fields']]:
            raise SystemExit('operands: %#x: the list of data operands is not complete' % w['start'])
        for (off, va, tail, _), (_, i, basis, cls, note) in zip(ops, w['fields']):
            d = doc['contents'][i]
            now = audit.again(nd, d, note, va, tail, w['start'])[0] if cls != audit.N.OPEN else cls
            out.append((w['start'], off, now, cls, d, va))
    return nd, doc, out


def check():
    nd, doc, out = judged()
    bad = [r for r in out if r[2] != r[3]]
    if bad:
        raise SystemExit('operands: %d stored classes do not hold, first %#x+%d' % (len(bad), *bad[0][:2]))
    listed = I.read('operands.tsv')
    if [(int(r['window'], 16), int(r['field']), r['class']) for r in listed] != [r[:2] + (r[3],) for r in out]:
        raise SystemExit('operands: operands.tsv is stale')
    kinds = collections.Counter(r[3] for r in out)
    print('ok    %d windows, %d data operands judged again: %s' % (len(doc['windows']), len(out), json.dumps(dict(sorted(kinds.items())))))
    refused = 0
    for start, _, cls, _, d, va in out:
        if cls == audit.N.EQUAL and d and d[0] == 'bytes' and len(d[1]) >= 8:
            if nd.judge(['bytes', '%02x' % (int(d[1][:2], 16) ^ 1) + d[1][2:]], va, start)[0] == audit.N.EQUAL:
                raise SystemExit('operands: control accepted at %#x' % start)
            refused += 1
    if not refused:
        raise SystemExit('operands: no control ran')
    print('ok    control: %d contents with one changed byte are refused' % refused)
    reuse.check(HERE / 'reuse.tsv')


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        check()
    else:
        raise SystemExit(__doc__)

"""Check that the PendingWithdrawals, ActionTracker, EpochVote and Decibps readers listed in settled.tsv are reached
only from staking own-type readers, and that every PendingWithdrawals reader is registered under staking.

graph.tsv: each E row gives the exact set of direct callers of a function; each R row names a root that loads the
struct text and that RE-001 owners.tsv proves as component:staking own-type. Every upward path from a settled
function must stay inside E rows and end at R rows.

For each row of readers.tsv: the reader loads the PendingWithdrawals struct text; its direct callers are exactly
the CStaking map visitor (which loads the pending_withdrawals field name) and one SeqAccess thunk, whose only
direct caller loads the CStaking struct text; the registry shows the reader under staking. Negative controls
must be rejected. The binary is read as data and never run.
"""
import csv, gzip, hashlib, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-008-i3928-staking-residual-ownership-115'), str(ROOT / 'tests')]
import byte_progress  # noqa: E402
from image115 import Image  # noqa: E402
from replaced_rows import owner_moved  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PW = 'text:struct PendingWithdrawals with 2 elements'
CS = 'text:struct CStaking with 26 elements'
FIELD = 'field:pending_withdrawals'


def check(img, users, r):
    a, v, t, c = (int(r[k], 16) for k in ('reader', 'visitor', 'thunk', 'thunk_caller'))
    return (PW in img.tokens(a) and img.fde[a] == int(r['reader_end'], 16) - a
            and users.get(a, set()) == set([v, t]) and FIELD in img.tokens(v)
            and users.get(t, set()) == set([c]) and CS in img.tokens(c))


def graph_ok(img, users, E, R, owners, start):
    """Roots reached from start, or None when a path leaves the graph or an edge or root does not hold."""
    seen, todo, roots = set(), [start], set()
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        if f in R and f != start:
            o = owners.get(f, ())
            if R[f] not in img.tokens(f) or o[4:7] != ('proved', 'component:staking', 'own-type'):
                return None
            roots.add(f)
        elif f in E:
            if users.get(f, set()) != E[f] or not E[f]:
                return None
            todo += sorted(E[f])
        else:
            return None
    return roots


def load_graph():
    E, R = dict(), dict()
    for r in csv.DictReader((HERE / 'graph.tsv').open(), delimiter=chr(9)):
        if r['kind'] not in ('E', 'R') or None in r or None in r.values():
            raise ValueError('malformed graph row: %r' % (r,))
        if not re.fullmatch(r'0x[0-9a-f]+', r['function']):
            raise ValueError('malformed graph function: %r' % (r['function'],))
        function = int(r['function'], 16)
        if function in E or function in R:
            raise ValueError('duplicate graph row: %s' % r['function'])
        if r['kind'] == 'E':
            callers = r['callers'].split(',')
            if not callers or len(set(callers)) != len(callers) or not all(
                    re.fullmatch(r'0x[0-9a-f]+', x) for x in callers):
                raise ValueError('malformed graph callers: %r' % (r['callers'],))
            E[function] = set(int(x, 16) for x in callers)
        else:
            R[function] = r['size_or_token']
    return E, R


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit('target digest differs')
    img = Image(data)
    rows = list(csv.DictReader((HERE / 'readers.tsv').open(), delimiter='\t'))
    users = img.callers(set(int(r[k], 16) for r in rows for k in ('reader', 'thunk')))
    reg = dict((w['start'], w) for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115')
    total = 0
    for r in rows:
        if not check(img, users, r):
            raise SystemExit('caller evidence missing for ' + r['reader'])
        w = reg[int(r['reader'], 16)]
        then = {**w, 'dependency': r['dependency'] or None}  # a recorded owner move may have dropped the tag since
        if w['component'] != 'staking' or w['end'] != int(r['reader_end'], 16) or not (
                w.get('dependency', '') == r['dependency'] or owner_moved(then, w)):
            raise SystemExit('registry does not show staking for ' + r['reader'])
        total += w['end'] - w['start']
        print('%s %-11s visitor %s thunk %s <- %s  %s %s' % (r['reader'], r['format'], r['visitor'], r['thunk'], r['thunk_caller'], w['id'], r['dependency'] or '-'))
    print('%d readers, %d B, all reached only from CStaking readers' % (len(rows), total))
    bad = dict(rows[0])
    bad['visitor'] = rows[1]['visitor']
    swap = dict(rows[0])
    swap['reader'] = rows[0]['visitor']
    thunk = dict(rows[0])
    thunk['thunk_caller'] = rows[0]['visitor']
    if check(img, users, bad) or check(img, users, swap) or check(img, users, thunk):
        raise SystemExit('negative control accepted')
    print('negative controls rejected: foreign visitor, non-reader start, foreign thunk caller')
    E, R = load_graph()
    users = img.callers(set(E))
    owners = dict()
    for line in gzip.open(ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz', 'rt'):
        c = tuple(line.rstrip(chr(10)).split(chr(9)))
        if c[0].startswith('0x') and int(c[0], 16) in R:
            owners[int(c[0], 16)] = c
    settled = list(csv.DictReader((HERE / 'settled.tsv').open(), delimiter=chr(9)))
    for r in settled:
        va = int(r['start'], 16)
        roots = graph_ok(img, users, E, R, owners, va)
        want = set(int(x, 16) for x in r['roots'].split(','))
        if roots != want or (r['token'] and r['token'] not in img.tokens(va)):
            raise SystemExit('caller graph does not settle ' + r['start'])
        print('%s %-22s roots %s' % (r['start'], r['type'], r['roots']))
    print('%d functions settled by %d edges and %d staking own-type roots' % (len(settled), len(E), len(R)))
    first = int(settled[0]['start'], 16)
    up = sorted(E[first])[0]
    cut = dict((k, v) for k, v in E.items() if k != up)
    gone = sorted(graph_ok(img, users, E, R, owners, first))[0]
    noroot = dict((k, v) for k, v in R.items() if k != gone)
    extra = dict(E)
    extra[first] = E[first] | set([0x182ac30])
    if (graph_ok(img, users, cut, R, owners, first) is not None or graph_ok(img, users, E, noroot, owners, first) is not None
            or graph_ok(img, users, extra, R, owners, first) is not None):
        raise SystemExit('negative graph control accepted')
    print('negative graph controls rejected: missing edge, missing root, foreign caller added')
    if not reg[0x2fc8920]['label'].startswith('ActionTracker ') or 'text:struct ActionTracker with 4 elements' not in img.tokens(0x2fc8920):
        raise SystemExit('0x2fc8920 label does not name ActionTracker')
    print('0x2fc8920 label names ActionTracker, the struct text it loads')
    for va in sorted(E):
        w = reg.get(va)
        where = 'unregistered' if w is None else w['component'] + (' dep:' + w['dependency'] if w.get('dependency') else '')
        if w is None or w['component'] != 'staking':
            print('graph node %#x %5d B %s' % (va, img.fde[va], where if w is None else where + ' ' + w['id']))
    return rows


if __name__ == '__main__':
    sys.exit(0 if main() else 1)

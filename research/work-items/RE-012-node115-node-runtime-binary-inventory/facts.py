"""Facts about every function of node #115, taken from the binary with scan.py and features.py of RE-001-node115-staking-binary-inventory (reused unchanged).

The first run builds them (about 1.5 GB of memory) and keeps the small part that this packet needs in work/node-runtime-binary-inventory/facts.pkl;
later runs load that file. The key of the file is the digest of the target and of the two scripts. New code, MIT.
"""
import bisect, collections, hashlib, pickle, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
ITEMS = ROOT / 'research/work-items'
STAKING = ITEMS / 'RE-001-node115-staking-binary-inventory'
CACHE = ROOT / 'work/node-runtime-binary-inventory/facts.pkl'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.dont_write_bytecode = True
sys.path.append(str(STAKING))  # after the folder of this packet


def key():
    with TARGET.open('rb') as f:
        got = hashlib.file_digest(f, 'sha256').hexdigest()
    if got != SHA:
        raise SystemExit('the target is not node #115')
    return [got] + [hashlib.sha256((STAKING / n).read_bytes()).hexdigest() for n in ('scan.py', 'features.py')]


def build():
    import features
    b = features.Binary()
    flat = lambda m: {k: tuple(sorted(v)) for k, v in m.items() if v}  # noqa: E731
    keep = lambda m: {k: v for k, v in m.items() if v}  # noqa: E731
    return {'rows': [(r.start, r.end, r.lsda, r.twin, r.indirect) for r in b.rows], 'callees': flat(b.callees), 'takes': flat(b.takes), 'slot_users': flat(b.slot_users),
            'types': keep(b.types), 'locations': keep(b.locations), 'names': keep(b.names)}


class Facts:
    def __init__(self, fresh=False):
        want, got = key(), None
        if CACHE.is_file() and not fresh:
            with CACHE.open('rb') as f:
                got = pickle.load(f)
        if not got or got['key'] != want:
            got = {'key': want} | build()
            CACHE.parent.mkdir(parents=True, exist_ok=True)
            with CACHE.open('wb') as f:
                pickle.dump(got, f, 5)
        import scan
        self.image = scan.Image()
        rows = got['rows']
        self.starts = [r[0] for r in rows]
        self.end = {r[0]: r[1] for r in rows}
        self.size = {r[0]: r[1] - r[0] for r in rows}
        self.lsda = {r[0]: r[2] for r in rows}
        self.twin = {r[0]: (r[1] - r[0], r[3]) for r in rows}
        self.row = {r[0]: collections.namedtuple('Row', 'indirect')(r[4]) for r in rows}
        self.callees, self.takes = got['callees'], got['takes']
        self.types, self.names, self.locations = got['types'], got['names'], got['locations']
        self.users = collections.defaultdict(set)
        for m in (self.callees, self.takes):
            for a, to in m.items():
                for x in to:
                    if x != a:
                        self.users[x].add(a)
        for f, us in got['slot_users'].items():
            self.users[f] |= set(us) - {f}
        self.same = collections.defaultdict(list)
        for a, t in self.twin.items():
            self.same[t].append(a)

    def containing(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 and va < self.end[self.starts[i]] else None

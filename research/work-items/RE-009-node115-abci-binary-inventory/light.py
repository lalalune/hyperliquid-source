"""The call graph and the names of node #115 as a small sqlite file, so that the inventory scripts run in a few hundred megabytes. New code, MIT.

index()     builds work/node115-light-index/<digest>.db once from features.Binary (needs about 750 MB); after that only the file is read
Light       has the part of the interface of features.Binary that inventory.py and measure.py use
windows()   the registry of code windows, one shard at a time; state() compares one window with the binary by tools/byte_progress.compare
"""
import collections, hashlib, json, os, re, sqlite3, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.path[:0] = [str(HERE), str(ROOT / 'tools')]
import scan  # noqa: E402

FIRST = re.compile(r'(?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/')


def index():
    key = hashlib.sha256(scan.SHA.encode() + (HERE / 'scan.py').read_bytes() + (HERE / 'features.py').read_bytes()).hexdigest()[:16]
    path = ROOT / 'work/node115-light-index' / (key + '.db')
    if not path.is_file():
        import features
        b = features.Binary()
        path.parent.mkdir(exist_ok=True)
        tmp = path.with_suffix('.%d.tmp' % os.getpid())
        c = sqlite3.connect(tmp)
        c.execute('create table f(a integer primary key, e int, twin text, ty text, loc text, nm text, tx text, ind int)')
        c.executemany('insert into f values(?,?,?,?,?,?,?,?)', (
            (r.start, r.end, r.twin, '|'.join(b.types[r.start]), '|'.join('%s:%d' % x[:2] for x in b.locations[r.start]), '|'.join(b.names[r.start]),
             '|'.join(b.texts[r.start])[:600], r.indirect) for r in b.rows))
        c.execute('create table g(u int, t int, k text)')
        for kind, part in (('c', b.callers), ('a', b.taken), ('s', b.slot_users)):
            c.executemany('insert into g values(?,?,?)', ((u, t, kind) for t, us in part.items() for u in us))
        for i in ('g1 on g(t)', 'g2 on g(u)', 'f1 on f(twin)'):
            c.execute('create index ' + i)
        c.commit()
        c.close()
        tmp.replace(path)
    return path


class Light:
    def __init__(self):
        self.db = sqlite3.connect('file:%s?mode=ro' % index(), uri=True)
        self.image = scan.Image()
        self.rows = [tuple(r) for r in self.db.execute('select a, e, ind from f order by a')]
        self.starts = [r[0] for r in self.rows]
        self.end = {r[0]: r[1] for r in self.rows}
        self.size = {r[0]: r[1] - r[0] for r in self.rows}
        self.indirect = {r[0]: r[2] for r in self.rows}

    def containing(self, va):
        import bisect
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 and va < self.rows[i][1] else None

    def users(self, a, kinds='cas'):
        """Functions that call it, take its address, or refer to the data object that holds a pointer to it."""
        return {u for u, k in self.db.execute('select u, k from g where t=?', (a,)) if k in kinds} - {a}

    def uses(self, a, kinds='ca'):
        return {t for t, k in self.db.execute('select t, k from g where u=?', (a,)) if k in kinds} - {a}

    def field(self, a, name):
        t = self.db.execute('select %s from f where a=?' % name, (a,)).fetchone()[0]
        return t.split('|') if t else []

    def types(self, a):
        return {t.split('::')[0] for t in self.field(a, 'ty')}

    def names(self, a):
        return self.field(a, 'nm')

    def texts(self, a):
        return self.field(a, 'tx')

    def locations(self, a):
        """(file, line)"""
        return [(x.rsplit(':', 1)[0], int(x.rsplit(':', 1)[1])) for x in self.field(a, 'loc')]

    def first_party(self, a):
        return [x for x in self.locations(a) if FIRST.match(x[0])]

    def twins(self, a):
        """Functions with the same bytes outside call, jump and rip-relative fields."""
        t = self.db.execute('select twin from f where a=?', (a,)).fetchone()[0]
        return {x for x, in self.db.execute('select a from f where twin=?', (t,))}


def windows():
    """Every registered code window of node #115."""
    top = json.loads((ROOT / 'research/byte-windows.json').read_text())
    shards = [s if isinstance(s, str) else s['path'] for s in top['shards']]
    yield from (w for w in top['windows'] if w.get('target') == 'node115')
    del top
    for s in shards:
        yield from (w for w in json.loads((ROOT / s).read_text()).get('windows', ()) if w.get('target') == 'node115')


class States:
    """Compare one window as the catalogue does. The digests of bodies and records are checked, not whether the registry pins the files."""
    def __init__(self, image):
        self.image, self.files, self.docs = image, {}, collections.OrderedDict()

    def bytes(self, path):
        if path not in self.files:
            self.files[path] = (ROOT / path).read_bytes()
        return self.files[path]

    def record(self, path, pointer):
        if path not in self.docs:
            self.docs[path] = json.loads((ROOT / path).read_text())
            while len(self.docs) > 4:
                self.docs.popitem(last=False)
        at = self.docs[path]
        for p in pointer:
            at = at[p]
        return at

    def body(self, w):
        s, n = w['source'], w['end'] - w['start']
        data = self.bytes(s['path'])
        if s.get('encoding') == 'hex':
            data = bytes.fromhex(data.decode('ascii'))
        at = s.get('offset', 0)
        data = data[at:at + s.get('length', n)]
        assert hashlib.sha256(data).hexdigest() == s['body_sha256'], w['id']
        return data

    def relocations(self, w):
        r = w.get('relocations')
        found = self.record(r['path'], r['pointer']) if r else []
        return [found] if isinstance(found, dict) else found

    def of(self, w):
        if w.get('comparison_mode') == 'extent-mismatch':
            return 'unmatched'
        import byte_progress
        target = self.image.read('.text', w['start'], w['end'] - w['start'])
        assert hashlib.sha256(target).hexdigest() == w['target_body_sha256'], w['id']
        c = byte_progress.compare(self.body(w), target, self.relocations(w))
        return 'raw-equal' if c['raw_equal'] else 'relocation-qualified' if c['relocation_qualified'] else 'unmatched'

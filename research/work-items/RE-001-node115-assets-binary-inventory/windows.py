"""The byte-window and data-window registries of this checkout, read one shard at a time, and the compare state of single windows.

tools/byte_progress.py loads the evidence of all windows at once and stops at the first file that another session is editing. Here the owner of every window is
kept and only the windows that are asked for are compared, with the same function (byte_progress.compare). Each evidence file must have the digest that the
registry pins; if the file in the checkout is being edited, the committed one is used. New code, MIT.
"""
import collections, hashlib, json, re, subprocess, sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'AGENTS.md').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
number = lambda x: int(x, 0) if isinstance(x, str) else x  # noqa: E731


def committed(paths):
    """The contents of these files in HEAD, read with one git process."""
    with subprocess.Popen(['git', 'cat-file', '--batch'], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as git:
        for p in paths:
            git.stdin.write(('HEAD:%s\n' % p).encode())
            git.stdin.flush()
            size = int(git.stdout.readline().split()[2])
            yield git.stdout.read(size + 1)[:-1]
        git.stdin.close()


def shards(index):
    """The index and its shards. While another session changes the checkout, the index can name a shard that is not there yet: then the registry of HEAD is read."""
    paths = lambda top: [s if isinstance(s, str) else s['path'] for s in top['shards']]  # noqa: E731
    top = json.loads((ROOT / index).read_text())
    if all((ROOT / p).is_file() for p in paths(top)):
        yield top
        for p in paths(top):
            yield json.loads((ROOT / p).read_text())
        return
    print('%s names a missing shard; the registry of HEAD is used' % index, file=sys.stderr)
    top = json.loads(next(committed([index])))
    yield top
    for raw in committed(paths(top)):
        yield json.loads(raw)


def differs(w):
    return w.get('comparison_mode') == 'extent-mismatch' or 'unmatched' in (w.get('label') or '').lower()


class Registry:
    def __init__(self):
        self.pins, self.rows, self.files = {}, {}, collections.OrderedDict()
        keep = ('id', 'component', 'dependency', 'start', 'end', 'source', 'relocations', 'comparison_mode', 'label')
        for d in shards('research/byte-windows.json'):
            self.pins |= d.get('evidence_sha256') or {}
            for w in d.get('windows') or ():
                if w['target'] == 'node115':
                    if w['start'] in self.rows and differs(self.rows[w['start']]) <= differs(w):
                        continue  # two rows for one start: a matching one counts, else the first
                    self.rows[w['start']] = {k: w[k] for k in keep if k in w} | {'label': re.sub(r'\s+', ' ', w.get('label') or '')[:150]}

    def owner(self, a):
        w = self.rows.get(a)
        return '' if w is None else w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')

    def owners(self):
        return {a: (self.owner(a), w['label']) for a, w in self.rows.items()}

    def file(self, path):
        if path not in self.files:
            want, p = self.pins[path], ROOT / path
            raw = p.read_bytes() if p.is_file() else b''
            if hashlib.sha256(raw).hexdigest() != want:
                raw = subprocess.run(['git', 'cat-file', 'blob', 'HEAD:' + path], cwd=ROOT, capture_output=True, check=True).stdout
                if hashlib.sha256(raw).hexdigest() != want:
                    raise SystemExit('%s: neither the file nor the committed one has the pinned digest' % path)
            self.files[path] = [raw, None]
            while len(self.files) > 40:
                self.files.popitem(last=False)
        self.files.move_to_end(path)
        return self.files[path]

    def state(self, a, body):
        """none, raw-equal, relocation-qualified or unmatched, for the bytes `body` of the target at `a`"""
        import byte_progress
        w = self.rows.get(a)
        if w is None:
            return 'none'
        if differs(w) or w['end'] - a != len(body):
            return 'unmatched'
        raw = self.file(w['source']['path'])[0]
        if w['source']['encoding'] == 'hex':
            raw = bytes.fromhex(raw.decode())
        at = w['source'].get('offset', 0)
        source = raw[at:at + w['source'].get('length', len(body))]
        if hashlib.sha256(source).hexdigest() != w['source']['body_sha256']:
            raise SystemExit('%s: source body digest' % w['id'])
        fields = []
        if ref := w.get('relocations'):
            got = self.file(ref['path'])
            if got[1] is None:
                got[1] = json.loads(got[0])
            fields = got[1]
            for k in ref['pointer']:
                fields = fields[k]
            fields = [fields] if isinstance(fields, dict) else fields
        r = byte_progress.compare(source, body, fields)
        return 'raw-equal' if r['raw_equal'] else 'relocation-qualified' if r['relocation_qualified'] else 'unmatched'


def data_windows(parts):
    """(address, size, id, component) of every registered data window of node #115 in these sections"""
    out = []
    for d in shards('research/data-windows.json'):
        for k in ('windows', 'data_windows'):
            out += [(number(w['address']), number(w['size']), w['id'], w['component']) for w in d.get(k) or ()
                    if w.get('target') == 'node115' and 'address' in w and w.get('section') in parts]
    return sorted(out)

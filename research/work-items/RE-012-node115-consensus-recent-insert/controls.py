"""Negative controls: one-line source changes, same build, then the same verifier.

Usage (from the repository root): controls.py NEW_DIRECTORY
Each control copies the packet, applies one edit, builds with build.sh and reports
the size of each Recent::insert and whether it still lands on node #115.
"""
import glob, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import extract
from link import Linker, load, place
from target import Target

PUT = """    #[track_caller]
    pub fn insert(&mut self, k: K, v: V) {
        if self.put(k.clone(), v) {
            self.keys.push_back(k);
            self.trim();
        } else {
            self.trim();
        }
    }"""
DIRECT = """    #[track_caller]
    pub fn insert(&mut self, k: K, v: V) {
        match self.map.entry(k.clone()) {
            Entry::Occupied(e) => {
                *e.into_mut() = v;
                self.trim();
            }
            Entry::Vacant(e) => {
                e.insert(v);
                self.keys.push_back(k);
                self.trim();
            }
        }
    }"""
EDITS = {
    'entry-match-in-insert': ('src/common.rs', PUT, DIRECT),
    'inline-hint-on-insert_entry': ('src/l1_map.rs', '    pub fn insert_entry(', '    #[inline]\n    pub fn insert_entry('),
    'no-upstream-grow': ('src/bin/hashes.rs', '    black_box(up::push as fn(&mut VecDeque<u64>, u64));\n', ''),
}


def patch(name):
    path, old, new = EDITS[name]
    s = open(path).read()
    assert s.count(old) == 1, (name, path)
    open(path, 'w').write(s.replace(old, new))
    if name == 'no-upstream-grow':
        p = 'src/bin/small.rs'
        s = open(p).read()
        open(p, 'w').write(s.replace(old, new))


def main(out):
    os.mkdir(out)
    T = Target()
    for name in EDITS:
        d = os.path.join(out, name)
        env = dict(os.environ, PATCH='%s %s patch %s' % (sys.executable, os.path.join(HERE, 'controls.py'), name))
        subprocess.run(['sh', os.path.join(HERE, 'build.sh'), d], env=env, check=True, stdout=subprocess.DEVNULL)
        for b in ('hashes', 'small'):
            a = int(open(os.path.join(HERE, b, 'addresses.txt')).read().split()[0], 16)
            sizes = subprocess.run(['nm', '-S', os.path.join(d, 'target/release', b)], capture_output=True,
                                   text=True, check=True).stdout.split('\n')
            size = sorted(int(l.split()[1], 16) for l in sizes if '6Recent' in l and '6insert' in l)
            o = os.path.join(d, 'x-' + b)
            os.mkdir(o)
            extract.main(os.path.join(d, 'target/release/deps', b + '-*.rcgu.o'), o, [a])
            N, blob = load(o)
            placed = place(Linker(T, N, blob), [a])
            ok = any(g for _, g, _ in placed.get(a, []))
            print('control %s: %s Recent::insert size %s, target %d B at %#x, lands: %s'
                  % (name, b, size, T.fde[a] - a, a, ok))


if __name__ == '__main__':
    if sys.argv[1] == 'patch':
        patch(sys.argv[2])
    else:
        main(sys.argv[1])

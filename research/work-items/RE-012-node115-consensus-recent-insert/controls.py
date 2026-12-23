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

FRESH = """        let fresh = match self.map.entry(k.clone()) {
            Entry::Occupied(e) => {
                *e.into_mut() = v;
                false
            }
            Entry::Vacant(e) => {
                e.insert(v);
                true
            }
        };
        if fresh {"""
HELPER = """        if self.put(k.clone(), v) {"""
PUT = """    fn put(&mut self, k: K, v: V) -> bool {
        match self.map.entry(k) {
            Entry::Occupied(e) => {
                *e.into_mut() = v;
                false
            }
            Entry::Vacant(e) => {
                e.insert(v);
                true
            }
        }
    }

    fn trim(&mut self) {"""
UPSTREAM_PUSH = """use std::collections::VecDeque;

pub fn push(q: &mut VecDeque<u64>, k: u64) {
    q.push_back(k)
}

pub fn push2(q: &mut VecDeque<([u8; 20], u64)>, k: ([u8; 20], u64)) {
    q.push_back(k)
}

"""
BINS = ('hashes', 'small', 'addrs')
EDITS = {
    'put-helper': [('src/common.rs', FRESH, HELPER), ('src/common.rs', '    fn trim(&mut self) {', PUT)],
    'remove-without-block': [('src/common.rs', 'self.map.remove(&{ k });', 'self.map.remove(&k);')],
    'inline-hint-on-insert_entry': [('up/src/l1_map.rs', '    pub fn insert_entry(', '    #[inline]\n    pub fn insert_entry(')],
    'no-upstream-push': [('up/src/lib.rs', UPSTREAM_PUSH, '')],
}


def patch(name):
    for path, old, new in EDITS[name]:
        s = open(path).read()
        assert s.count(old) == 1, (name, path)
        open(path, 'w').write(s.replace(old, new))


def main(out):
    os.mkdir(out)
    T = Target()
    for name in EDITS:
        d = os.path.join(out, name)
        env = dict(os.environ, PATCH='%s %s patch %s' % (sys.executable, os.path.join(HERE, 'controls.py'), name))
        subprocess.run(['sh', os.path.join(HERE, 'build.sh'), d], env=env, check=True, stdout=subprocess.DEVNULL)
        for b in BINS:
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

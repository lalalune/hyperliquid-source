"""Join the existing native-size entry implementation at both post-push calls."""
import subprocess
import sys
from pathlib import Path

p = Path(__file__).parent
w = Path(sys.argv[1])
subprocess.run([sys.executable, p.parent/'start-heap/build.py', *sys.argv[1:]], check=True)
tree = (p.parents[1]/'RE-006-node115-twap-finish-source/entry-rust/tree.rs').read_text(encoding="utf-8")
tree = tree[:tree.index('#[repr')] + 'use super::Order;\n' + tree[tree.index('use std::collections::btree_map'):]
tree = tree.replace('pub fn insert(', '#[inline(never)]\npub fn insert(')
tree = tree.replace('k: u64, v: Order) -> Option<Order> {',
                    'k: u64, v: &Order) -> Option<Order> {\n    let v = *v;')
(w/'tree.rs').write_text(tree, encoding="utf-8")
src = w/'joined.rs'
s = src.read_text(encoding="utf-8")
s = s.replace('pub params: [u64; 5]', 'pub params: Params')
s = s.replace('pub struct Order {', '#[derive(Clone, Copy)]\npub struct Order {')
s = s.replace('pub Queue, pub [usize; 5]', 'pub Queue, pub Users')
s = s.replace('*mut usize', '*mut tree::Orders')
s = s.replace('insert(&mut *map, id, &order);', 'tree::insert(&mut *map, id, &order);')
i = s.index('            #[link_name = "boundary_insert"]')
s = s[:i] + s[s.index('        }', i):]
i = s.index('    #[inline(never)]\n    pub(super) unsafe fn insert')
s = s[:i] + s[s.index('\n}', i):]
src.write_text(s + '\nmod tree;\n' + (p/'params.rs').read_text(encoding="utf-8"), encoding="utf-8")

cases = w/'cases.rs'
t = cases.read_text(encoding="utf-8")
t = t[:t.index('unsafe fn lookup')] + (p/'storage.rs').read_text(encoding="utf-8") + t[t.index('#[test]\nfn joined_start'):]

t = t.replace('Tracker(Queue::new(), [0; 5])','empty_tracker()')
t = t.replace('tracker.1[0]', 'stored(&tracker.1, 10).unwrap().params.0[1] as usize')
t = t.replace('            tracker.1,','            stored(&tracker.1, 10).map(|o| o.params.0),')
t = t.replace('[pair, total, duration.to_bits(), price, 0x050403]',
              'Params([pair, total, duration.to_bits(), price], [3,4], true, [0;5])')
t = t.replace('flags: [3, 4, 5]', 'flags: [3, 4, 1]')
cases.write_text(t + (p/'threshold.rs').read_text(encoding="utf-8"), encoding="utf-8")

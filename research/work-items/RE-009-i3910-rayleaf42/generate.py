"""Build on the existing MIT list/map traversals and instantiate relevant layouts."""
from pathlib import Path
import re
import sys

items = Path('research/work-items')
target = items/'RE-009-node115-abci-root-thunk-visitors'
sys.path.insert(0, str(target))
import rows

d = Path(sys.argv[1])
# Keep original bodies as a control. Add a separate, real private method
# instantiation and a corresponding public forwarding caller in the other run.
for kind, code in [('maps', (rows.MAPS/'maps.rs').read_text()), ('lists', rows.lists())]:
    if kind == 'maps':
        code, changed = re.subn(r'^maps! \{\n.*?^\}', '''maps! {
    reserve: Leaf<[u64; 1], 0>, Leaf<[u64; 9], 1>;
    shorter: Leaf<[u64; 1], 0>, Leaf<[u64; 8], 1>;
    wider: Leaf<[u64; 2], 0>, Leaf<[u64; 9], 1>;
}''', code, flags=re.M | re.S)
        assert changed == 1
        inner = '''
#[inline(never)]
fn dispatch<K: Visit, V: Visit>(m: &Map<K, V>, out: &mut Node) -> u8 {
    m.visit(out)
}
'''
        call, forwarding = 'm.visit(out)', 'dispatch(m, out)'
    else:
        inner = '''
#[inline(never)]
fn dispatch<T: Root>(x: &T, out: &mut Node) -> Status {
    x.root(out)
}
'''
        call, forwarding = 'x.root(out)', 'dispatch(x, out)'
    assert code.count(call) == 1
    (d/(kind+'.rs')).write_text(code)
    pair = code.replace(call, forwarding)+inner
    (d/(kind+'_pair.rs')).write_text(pair)
    if kind == 'lists':
        keep = 'std::hint::black_box([$($name as *const ()),+]);'
        forced = 'std::hint::black_box([$(dispatch::<$t> as *const ()),+]);'
        assert pair.count(keep) == 1
        (d/'lists_forced.rs').write_text(pair.replace(keep, keep+'\n            '+forced))

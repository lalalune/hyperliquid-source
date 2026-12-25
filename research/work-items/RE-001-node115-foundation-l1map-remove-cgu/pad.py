#!/usr/bin/env python3
"""Write src/l1_map_padded.rs: the L1Map source of RE-001-node115-foundation-l1map-remove-nested plus filler.

The filler is 40 non-generic functions of 120 statements each in the l1_map module, kept alive by a #[used]
static. They make the l1_map codegen unit large, so that with codegen-units = 3 rustc merges the small
alloc::collections units (btree::map with btree::map::entry, vec_deque) with each other instead of with
l1_map. That is the layout node #115 shows: L1Map::remove calls BTreeMap::remove, binary_search_by and wrap_copy.
The filler is a build device only; it models the size of the real crate, not its code.
"""
from pathlib import Path
import random

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/'RE-001-node115-foundation-l1map-remove-nested/src/l1_map.rs'


def padded():
    rng = random.Random(1)
    out = [BASE.read_text(), '\n']
    for f in range(40):
        out.append(f'pub fn pad{f}(x: &mut [u64; 64]) {{\n')
        for _ in range(120):
            a, b, c = rng.randrange(64), rng.randrange(64), rng.randrange(1, 63)
            out.append(f'    x[{a}] = x[{a}].wrapping_mul({rng.randrange(3, 1 << 40)}).rotate_left({c}) ^ x[{b}];\n')
        out.append('}\n')
    out.append('#[used]\npub static PADS: [fn(&mut [u64; 64]); 40] = [%s];\n' % ','.join(f'pad{i}' for i in range(40)))
    return ''.join(out)


if __name__ == '__main__':
    (HERE/'src/l1_map_padded.rs').write_text(padded())

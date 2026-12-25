#!/usr/bin/env bash
# Feed the actual policy to the existing batch-24 timeout model.
set -eu
qc="$PWD/research/work-items/RE-008-node115-consensus-identity-batch-13/source"
src=research/work-items/RE-008-node115-consensus-identity-batch-24/source
mkdir "$1"
python3 -B - "$src" "$(dirname "$0")" "$1" <<'PY'
from pathlib import Path
import sys

src, p, dest = map(Path, sys.argv[1:])
rules = (src/'rules.rs').read_text()
weights = (p/'weights.rs').read_text()
# Share the generic map between the stakes and certificate crates.
a, b = rules.index('/// Insertion'), rules.index('#[derive(Clone, Copy)]')
weights = weights[:weights.index('pub enum Map')] + rules[a:b] + weights[weights.index('#[repr(C)]'):]
weights = weights.replace('weights: Map', 'weights: L1Map<Key, u64>')
weights = weights.replace('Map::Tree', 'L1Map::Large').replace('Map::Ring', 'L1Map::Small')
rules = rules[:a] + 'pub use weights::{L1Map, Stakes};\n' + rules[b:]
rules = rules[:rules.index('    /// Whether')] + rules[rules.index('    #[inline(never)]\n    pub fn stakes'):]
rules = rules.replace('&L1Map<Address, u64>', '&Stakes')
rules = rules.replace('pub _c: [u64; 94],', 'pub _c: [u64; 4], pub min: f64, pub rest: [u64; 89],')

node = (src/'node.rs').read_text().replace('signers(stakes,', 'signers(&stakes.weights,')
node = node.replace('validators.quorum(stakes,', 'policy::quorum(validators, stakes,')
node = node.replace('self, stakes, a, s', 'self, &stakes.weights, a, s')
q = (p/'node.rs').read_text()
policy = q[:q.index('#[repr(C)]')] + 'use rules::Validators as Config;\n'
policy += q[q.index('const _:'):q.index('fn main')].replace('#[no_mangle]', '#[inline(never)]\n#[no_mangle]')
for name, text in [('weights', weights), ('node', node), ('policy', policy), ('rules', rules),
                   ('sink', (src/'sink.rs').read_text())]:
    (dest/(name+'.rs')).write_text(text)
PY
cd "$1"
mkdir out
args=(rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Csave-temps -L out --out-dir=out)
"${args[@]}" -Ccodegen-units=1 --crate-type=rlib sink.rs
"${args[@]}" -Ccodegen-units=1 --crate-type=rlib weights.rs
args+=(--extern=weights=out/libweights.rlib)
"${args[@]}" -Ccodegen-units=1 --crate-type=rlib rules.rs
args+=(--extern=rules=out/librules.rlib)
"${args[@]}" -Ccodegen-units=3 --crate-type=rlib policy.rs
"${args[@]}" -Ccodegen-units=16 --extern=sink=out/libsink.rlib --extern=policy=out/libpolicy.rlib \
    -Clink-arg=-Wl,--unresolved-symbols=ignore-all node.rs

# Reuse the very same rlibs with the batch-13 QC caller in a second link.
python3 -B - "$qc" <<'PY'
from pathlib import Path
import sys
src = Path(sys.argv[1])
s = (src/'consensus_types.rs').read_text().replace('use std::cell::UnsafeCell;\n', '')
s = s[:s.index('/// Only the hardfork')] + 'pub use rules::Validators as Context;\n' + s[s.index('/// The fields signed'):]
s = s.replace('pub type Stakes = L1Map<Address, u64>;', 'pub use weights::Stakes;')
s = s[:s.index('    fn has_quorum')] + s[s.index('    fn verify_signature'):]
s = s.replace('unsafe { has_quorum(ctx, stakes, &signers) }', 'policy::quorum(ctx, stakes, &signers)')
Path('consensus_types.rs').write_text(s)
Path('hardfork.rs').write_bytes((src/'hardfork.rs').read_bytes())
PY
"${args[@]}" -Ccodegen-units=1 --crate-type=rlib hardfork.rs
"${args[@]}" -Ccodegen-units=1 --extern=hardfork=out/libhardfork.rlib --extern=policy=out/libpolicy.rlib \
    --crate-type=cdylib consensus_types.rs

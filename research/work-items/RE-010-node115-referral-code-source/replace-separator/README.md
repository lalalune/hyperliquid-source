# RE-010 #3924 internal referral-code replacement

Action-dispatch, Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5869894ee5d5e4654c34d5ac456dabc394854825. Independent Rust in
src/node115-referral-code/index/insert/threshold/replace.rs.

## Evidence

offline.log selects the internal path in FDE 35b8dd0..35b90b6
(ELF VA hex, file offset VA minus 4096). The incoming caller, leaf
compaction, post-removal count check and reinsertion are verified again
by replace-leaf. At 35b8def the left edge has the separator's index.
Remaining levels use the node length at +1ee as the child slot.
35b8ed5 decrements the final length for 35a2640. After removal the
ascent at 35b8f40 follows parent pointers and skips rightmost children.
35b8f79..35b8fba stores the complete predecessor string and owner.
Without underflow the first qualifying ancestor is the original hit.
Rust uses validated parent depth and stages both writes before the
insertion walk. No assumptions about padding as a height discriminator.

## Offline reproduction

From root, Python 3.12.3, readelf 2.42, Capstone and rustc versions in
offline.log. Inherits replace-leaf and modify-trees builders and the
volume-deque rustc --edition=2021 -O runner. Cargo.lock unchanged.
For before.log run the second command with --baseline using the base
revision's Rust sources. Current live source hash in replace-leaf
refreshed after its unchanged log replay.

~~~sh
r=research/work-items/RE-010-node115-referral-code-source
python3 $r/replace-separator/replay.py | diff - $r/replace-separator/offline.log
python3 $r/replace-leaf/replay.py | diff - $r/replace-leaf/offline.log
sha256sum -c $r/replace-separator/MANIFEST.sha256
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Comparison and limits

Before, all 248 internal requests deferred. After, 196 supported cases
matched every live row, child, parent, slot, string and quota across
120, 144 and 297-row pairs. The Python oracle picks the previous global
rank and applies target-based split pivots. 12 accepted cases descended
two levels and 57 split. All 248 foreign requests rejected unchanged.
15 instruction mutations detected. The 52 five-key predecessor cases
still defer atomically. Assumes disjoint consistent trees. No captured
execution, compiled match, normalization, registration or gate.
Next trace 35a2749 sibling choice and 35a27a9 and 35a2be3 for merge versus rotation,
including where the successor lands after repair.

# RE-010 #3924 · RegisterReferrer tree values and the admission threshold

Component action-dispatch, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base efa17624efa02717c4605f907e2a748731bd963f. Independent MIT Rust.
Previously register_snapshot returned UnsupportedTree for the sentinel.
It now reads leaf and internal values and reaches the existing action writer.

## Evidence

ELF VAs (.text file offset VA minus 4096). Parent verify.py checks the
core FDE [0x3c193d0,0x3c1a24b) and iterator [0x37c6220,0x37c6448).
offline.log includes the entire iterator and selected caller bytes.
See sibling volume-deque/offline.log for contiguous caller context.

* Negating +0xa0 overflows only for 1 << 63. The fallthrough loads +0xa8
  as root and +0xb0 as height. A null root skips the count load and
  leaves RDI zero. Otherwise +0xb8 supplies the count at stack +0x60,
  iterator +0x40. The call at 0x3c19573 passes stack +0x20.
* The iterator decrements remaining count, descends +0x278 to the leftmost
  leaf and tests the index against the u16 at +0x272. Exhaustion climbs
  +0x210 using child index +0x270, including multiple levels. On ascent
  it prepares the next cursor via +0x280 + 8*i then left edges. RAX points
  at key +0x218 + 8*i. RDX points at value +48*i **in the selected node**,
  including the parent when climbing. Eleven value slots fit before +0x210.
* The non-null return reaches 0x3c195d0 and adds the first value word.
  A fixture with 499999 and 500000 in separate children rejects with
  0xa9 when the parent contributes zero. Changing just the parent to one
  inserts both mappings and yields tag 14. Leaf-only summation would reject.

## Reproduce

From repo root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e)
on Linux x86-64. The pinned sibling replay provides the FDE check,
disassembler and rustc --edition=2021 -O probe harness. Only independent
Rust executes. Cargo uses the existing lockfile and test profile.

```sh
p=research/work-items/RE-010-node115-referral-code-source
python3 "$p/volume-tree/replay.py" | diff - "$p/volume-tree/offline.log"
python3 "$p/volume-deque/replay.py" | diff - "$p/volume-deque/offline.log"
cargo test --offline --locked --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c "$p/volume-tree/MANIFEST.sha256"
```

## Results and limitations

28/28 synthetic balanced trees, heights 0 through 3, branching 6 through
12, 66,220 entries. A separate iterative parent-link cursor using decoded
operands agrees with recursive Rust totals. All 23 instruction perturbations
rejected. All eight tests passed (tests.log, checkout prefix removed).
The 1,938 deque comparisons still match. Snapshot consistency checks on
parent links, depth and counts are local defenses. The Rust sums subtrees
with unsigned saturation, which preserves the final total but does not
model diagnostic calls or panic paths. No captured runtime, byte identity,
masks or gate requested. The iterator is already a dependency comparison
(node115-w20-sysroot-mono-37c6220). Next trace occupied-code ownership
through the physical index to the registration rejection.

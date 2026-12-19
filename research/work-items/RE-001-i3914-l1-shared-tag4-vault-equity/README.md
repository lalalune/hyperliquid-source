# RE-001 #3914: sweep valuation tag 4 executed end to end on #115 bytes (vault follower equities)

- Component ID: l1-shared (agent-sweep owner selection; issue #3914 "Agent owner selection `0x2a8ccc0` ... the
  callee `0x2c32960` is still opaque"). Follows `RE-001-i3914-l1-shared-ownership-dispatch-tags`, which left the
  tag-4 collector `0x23659e0` and its per-element closure as a hook.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `a0cbc8f894` plus this lane's open spot-sum commit.
- Claim status: observation for the executed chain, slots, layouts and results; the names `Vault`,
  `follower_equity_projection`, BTreeMap/VecDeque are inferences carried from the vaults packets. No gate change, no
  window registered.
- Scope included: tag 4 of the dispatcher `0x2c32960` with the collector `0x23659e0` (974 B), the B-tree iterator
  `0x2390bf0` (543 B), the RawVec grow `0x231e050` (142 B), the closure `0x44ab020` (1,147 B) and the VecDeque
  search `0x45578e0` (492 B) all interpreted from the target bytes. Excluded: the vault amount lookup `0x44a9430`
  (hook returning fixture amounts), `memcmp`, the allocator, `finish_grow` `0x231dc90`, the diagnostic and panic
  slots (hooks with checked arguments); byte identity of any of these bodies; the collector's other caller
  `0x2b80e80`.

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-tag4-vault-equity/verify.py     # compare with offline.log
(cd src/l1-shared && cargo +1.95.0 test --offline --locked --test sweep_tag4_vaults_115)
bash research/work-items/RE-001-i3914-l1-shared-tag4-vault-equity/rust_mutants.sh
(cd research/work-items/RE-001-i3914-l1-shared-tag4-vault-equity && sha256sum -c MANIFEST.sha256)
```

verify.py reads the ELF only (about 20 s). It checks the six exact FDEs and their body digests, eight
R_X86_64_RELATIVE slots, that `0x44ab020` is named by exactly one RELATIVE slot (`0x64e5070`), the collector's two
`call rel32` callers and four Location records; then it builds the vault collection in emulator memory, runs the
dispatcher with tag 4 over 682 vectors, compares each result with an independent Python model, runs 8 one-byte
mutation controls and checks that records.json and the vector file have not drifted (`--write` regenerates them).

## Evidence

**The closure is the vault follower projection.** In `0x23659e0` the per-element call is `call *%rbp` with RBP
loaded from slot `0x64e5070` (`0x2365baa`; the first element calls the slot directly at `0x2365a9b`). The slot is
R_X86_64_RELATIVE with addend `0x44ab020`, the only slot naming that function. `0x44ab020` is the matched vaults
window `Vault::follower_equity_projection` (RE-007-node115-vaults-identity-batch-4, behaviour in
RE-001-node115-vaults-behavior-followers). Arguments per element: RDI = the element's value, RSI = a stack copy of
the 20-byte swept key (`*(iter+0x48)`), RDX = a stack copy of the 24-byte capture triple (`*(iter+0x50)`), which the
dispatcher fills with (clearinghouse 0, context+0x80, context+0x670). The amount hook confirms that triple is what
`0x44ab020` passes on to `0x44a9430` as its context.

**Collection at context `+0xa18`.** Ring form: elements of `0xd0` bytes, a 20-byte key at `+0` and the vault at
`+0x18` (`leaq 0x18(%rax)` at `0x2365a35` and `0x2365c32`); the dispatcher's iterator gives two slices (front, then
back after the wrap; `0x2365c00..0x2365c20` swaps them). B-tree form (`+0xa18 == 2^63`): `0x2390bf0` decrements the
remaining count at iterator `+0x40`, descends through edges at node `+0x8d0`, ascends through parent `+0x0` and
parent index `+0x8cc`, compares with the length `u16` at `+0x8ce`, and returns key `node+0x7f0+20*i` and value
`node+8+0xb8*i`. So the vault value is `0xb8` bytes and the node is (parent, 11 values, 11 keys, idx, len, edges).
Vaults are visited in key order (B-tree) or ring order (VecDeque); the vectors with shuffled ring order confirm the
ring is not re-sorted.

**Collector output.** One `u64` per vault (zero for a vault the user does not follow). The first allocation is
`8 * max(4, n)` bytes for `n` vaults (size hint `+1`; ring hint from the slice lengths with the `0x4ec4ec4ec4ec4ec5`
divide-by-`0xd0`, B-tree hint from `+0x40`). With these exact hints the grow path (`0x2365bc0`, `0x231e050`) is never
taken on target-shaped inputs; the hint mutant below reaches it. An empty collection returns `(0, 8, 0)` and the
dispatcher frees nothing; otherwise the dispatcher frees exactly the collector's block.

**End-to-end result.** For `n >= 1` clearinghouses: `tag4 = Σ` over vaults in collection order of
`p = follower_equity_projection(vault, user)`, where `p > u64::MAX/100` is added as is and otherwise
`max(0, clamp(p * rate0))`; the sum saturates at `u64::MAX` (Location `l1/src/qtys/mod.rs:833:1`) and a total
`>= 2^63` panics (`qtys/mod.rs:847:1`). With zero clearinghouses the dispatcher panics
(`dex_registry/clearinghouses.rs:11:29`) before the collector runs and no amount is looked up. Per vault the
amount lookups are the vault address then, for mode 2, its children in key order, and only for followers; every
row checks that order. Child-sum overflows in `0x44ab020` report through the same diagnostic slot with Location
`0x648b9c0` and are counted separately.

Vectors: 682 (1,738 of 2,768 vault elements followed by the user). Outcomes: ring 439 ok / 38 panic, B-tree 172 ok /
29 panic, empty 2 ok / 2 panic. Ring forms cover capacity slack, random head positions and wrapped back slices;
B-tree forms cover heights 0, 1 and 2 (up to 26 vaults); vault follower maps use both forms; edge shares (NaN, ±Inf,
`2^63` boundary, negative) against edge amounts, bypass-sized projections, u64 saturation and child overflow.

Executed (base vectors): collector 172/220 instructions, `0x2390bf0` 90/128, `0x44ab020` 185/276, `0x231e050` 0/41.
Not executed: the grow and reallocation-failure blocks and `0x2365cab..0x2365d18` (the re-hint after a full Vec,
reached only after a wrong hint), the null-first-element exit `0x2365a3e`, the 8-way unrolled B-tree descents
(height >= 8), the iterator's unwrap panic, and inside `0x44ab020` the follower B-tree and child-set descents of
height > 0 (covered directly by the vaults packet, 263/276).

## Implementation and comparison

No new library code: the composition is a test. `src/l1-shared/tests/sweep_tag4_vaults_115.rs` (MIT, independent)
replays all 682 rows of `src/l1-shared/tests/sweep_tag4_vaults_vectors.tsv`: for each vault it calls
`vaults::followers::follower_equity_projection` and feeds the values to `l1_shared::sweep_valuation::tag4`, then
compares result, tag-4 diagnostic count and projection overflow count. `vaults` is added as a path
dev-dependency of `l1-shared` (no crates.io package; Cargo.lock gains only path crates). `rust_mutants.sh` applies six
one-rule mutants (three in `tag4`, three in the projection); all six fail the test.

Target-side controls (records.json `mutation_controls`), each changes results, lookups or allocation sizes:
ring/first-element value offset `+0x18` (476 and 208 vectors), ring stride `0xd0` (208), minimum capacity 4 (508),
size-hint shift (144, via the grow path), B-tree value stride `0xb8` (105) and base `+8` (200), and `mulsd` in the
projection (319).

## Results and limitations

- The tag-4 helper chain of `0x2c32960` is no longer opaque: its per-element closure is
  `Vault::follower_equity_projection`, and tag 4 equals the sum above, executed on #115 bytes and reproduced by
  the composed Rust models on all 682 rows. Across the five valuation tags the remaining hooks are the
  amount body `0x3beb980` (tag 0, and behind the vault amount lookup `0x44a9430`), whose contract is reconstructed
  separately in `vaults-base-conversion-115`, the pricing helpers `0x3bf61d0` and
  `0x434f790`, and the tag-3 net helper; none of them is executed in this packet.
- No byte identity is claimed for any body here; no window, gate or credit change.
- Next question: behaviour vectors for the owner-selection loop `0x2a8ccc0` with the callback `0x24e5f90` calling
  the real dispatcher (which owners are kept for which tag results).

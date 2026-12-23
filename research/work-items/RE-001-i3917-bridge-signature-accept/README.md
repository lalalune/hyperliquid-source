# RE-001 #3917 · signature vote accept wrapper (0x3f0e460, relocation-qualified)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

One newly registered window (first `bridge`, now `l1-shared`: see Owner), 0x3f0e460..0x3f0e668, 520 bytes. It is relocation-qualified, not raw-equal:
488 bytes are equal outside 8 operand fields, and each operand is bound to its #115 destination. `verify.py` rejects
each of the 520 single-byte flips and each omitted operand. Commands and output: `offline.log`.

## Source
`probe/` is the probe of `RE-010-node115-signature-tracker-pair-add` (its `add` is the registered 0x368eeb0) with
two changes: a module `wrap` holding
```rust
#[inline(never)]
pub fn accept(t: &mut AddressPairTracker, s: Signers<Address, Address>, q: &Weights, r: &&BTreeSet<Address>) -> bool {
    match add(t, s, q, r) {
        Some(_votes) => true,
        None => false,
    }
}
```
and `codegen-units = 64`. rustc 1.95.0, opt-level 3, overflow checks, ThinLTO.

## Observations (target)
- The only direct call of 0x368eeb0 is at 0x3f0e48e. The arguments are forwarded unchanged (`out, t, signers, weights,
  set`). The only caller of 0x3f0e460 is 0x3691520 (call at 0x3691f51), the same function that builds the
  `l1_vote_tracker` state (0x3f0e380, RE-001-i3917-bridge-vote-tracker-new).
- The returned `Option<Votes>` (None niche `0x8000000000000001` in the first word) is moved into a second stack
  slot (four `movups`), and both `L1Map<Address, ()>` fields are dropped inline: the small arm frees `cap * 20` bytes
  through `sdallocx`, and the large arm drains `btree::IntoIter::dying_next` (0x39094e0). The landing pad drops the
  second map with 0x3f1c650. The result is `tag != None`.

## Negative results (offline.log)
Each variant starts from the RE-010 probe. Instruction counts are target / probe / equal after masking displacements.
- `t.add(..).is_some()` in the existing wrapper (codegen-units 16): the tracker add is inlined, 114 / 640 / 28.
- The same with `#[inline(never)]` on `Tracker::add`: the `Votes` drop is called out of line, 114 / 21 / 13.
- `.is_some()` in a wrapper in its own module: 114 / 22 / 11 at codegen-units 16 and 114 / 106 / 77 at 64.
- `match` with a `Some(_votes)` binding in that module, calling `Tracker::add` directly: 114 / 22 / 11 at 16; at 64,
  114 / 115 / 111, with an extra `&()` argument (`mov ecx,1`) to the callee.
- This packet (the `match` wrapper over RE-010's `#[inline(never)]` `add`): 114 / 114 / 114 at codegen-units 64.

## Inferences and unknowns
The names (`accept`, `wrap`), the tracker type parameters and the weight types are those of the RE-010 probe.
Only the layout and the bound destinations are evidence. The owner is `bridge` per the function-owner inventory. The
callee is `l1-shared` (`l1/src/raw_signature_tracker.rs`).

## Owner (bridge-lead, 2026-12-23)

- Observed: the only direct caller is 0x3691520..0x36920b4 (unregistered; owners.tsv lead foundation, inlined-location). It
  passes the text `l1_vote_tracker` (0x79d37c, length 15) to 0x3f0e380, moves the 0x48-byte result into a larger map row
  (0x3f1a030 insert, 0x3f1a7c0 lookup) and passes that row (r12) as the tracker to 0x3f0e460 at 0x3691f51. 0x3f0e460 calls
  0x368eeb0, the registered l1-shared two-kind raw signature tracker add (`raw_signature_tracker.rs:231`).
- Observed: the object 0x3f0e380 builds has `String` at +0x0 and an L1Map at +0x18, the layout the registered l1-shared
  RawSignatureTracker serializers read (`name`, `i`). No bridge function calls either window, and neither loads a bridge string.
- Inference: both functions belong to the l1 RawSignatureTracker type (`l1/src/raw_signature_tracker.rs`, owner l1-shared in
  type-owners.tsv), not to Bridge2. The component in `verify.py` and the registry row is therefore `l1-shared` (was `bridge`);
  the window id is kept. The old owner and label are in ../RE-001-node115-function-owners/moved-windows.tsv, and
  ../RE-001-node115-function-owners/bridge_moves.py checks the caller, string and callee facts above.
- Unknown: whether the two f64 fields at +0x38/+0x40 are serialized; the type name of the outer row.

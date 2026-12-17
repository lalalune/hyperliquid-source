# RE-006 #3915 orderbook part 16 — zero-key impact fills

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Scope is
`src/node115-orderbook/src/impact_walk.rs` and its regression test
`tests/impact_zero_key.rs`. The public level adapter and matching.rs
Book::impact_px share the order-size walk. The probe links the actual
orderbook and node115-assets crates from the locked offline Cargo build.
It tests the adapter, without going through order admission or slab insertion.

## Evidence

- Change types: non-ui
- Test results: Linux x86_64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0.
  Both new tests failed with the base implementation. All 54 crate tests
  passed after the fix. The tested changes are in the commit adding this packet.
- Proof of change: For levels (price 0, size 3) then (10, 4) and target 29,
  the base returned None. The target and corrected Rust return 4, since
  floor(20 / (3 + 2)) = 4. At target 40 they return 5. A maximal first
  size followed by one filled unit now reports unsigned addition overflow.
- Runtime logs: [base failure](base.log), [crate test summary](tests.log),
  [offline disassembly and comparison](proof.log).

## Observations and interpretation

The verifier authenticates the ELF, reads .eh_frame, decodes all bytes in
three FDEs, checks walk jump destinations against instruction starts and
checks both caller sites at 0x44d91ec and 0x44d9201. Addresses are ELF VAs.
At 0x46a64f3..0x46a64fc the signed key becomes its magnitude. The test
at 0x46a65c3 examines r13 (accumulated size), not rdi (price). A zero
product with positive target falls through the unsigned JAE at 0x46a65fb.
The add at 0x46a6609 includes this size before the iterator advances.
At partial fill, 0x46a677b adds the prior size to the quotient and carry
branches to the report path at 0x46a6827. Register meanings are inferred
from data flow and synthetic input variation.

The static Python evaluator from RE-014-book-impact-walk-115 decodes the
walk and tree helper with synthetic memory and stubbed report, log and
panic slots. No captured program runs. For each of 216 inputs the verifier
compares Rust with a wrapped deque and a B-tree leaf, one arena entry per
level. Native return zero maps to None. Each layout yields 29 nonzero
prices and 18 overflow reports at Location 0x64935c8. Rust exposes the
report kind and count only. Reversing JAE to JB in evaluator memory
at 0x46a65fc changes the target-29 result from 4 to a divide fault.

Both zero-target controls fault at div edi with a nonempty zero-price
first level. Rust retains None via checked division. These controls are
excluded from the 432 matches. Whether writers admit zero keys remains
unproved. Next trace the level writers before inferring live reachability.
No compiler identity, normalization masks, registerable byte windows,
caller equivalence, full layout, relocation closure or gate credit claimed.

## Replay from repository root

```sh
make doctor
make verify
p=research/work-items/RE-006-node115-part-orderbook-16-proof
export CARGO_TARGET_DIR="$PWD/work/part16-target"
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-orderbook/Cargo.toml --test impact_zero_key
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
python3 "$p/verify.py" > work/part16-replay
cmp "$p/proof.log" work/part16-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the negative baseline, run the focused Cargo command with the new
test file and the base revision of impact_walk.rs. The base log retains
the failure tail. The probe uses an isolated temporary build under work/.

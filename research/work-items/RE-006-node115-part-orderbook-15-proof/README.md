# RE-006 #3915 — spot TWAP scheduled quantity

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada` plus this change.
Independent MIT Rust. No new dependencies. No gate or window requested.

## Question and change

Can the perpetual planner size a spot slice at the same limit price?
The existing RE-006-twap-slice-115 research distinguished the markets in
Python. The registered orderbook crate src/node115-twap-quantity exposed
only perpetual sizing. Neither spot entry appeared in byte-coverage windows
at the base. The seed catalogue has no inferred addresses.

The initial direct lib.rs and README edits failed make verify because
RE-006-node115-twap-quantity-source pins both. Those files were restored.
spot.rs provides plan_spot as a separately compiled module linked to the
existing library via its public plan API. Cargo integration tests import
the module by path. The pinned crate root does not re-export it.

Both planners reject target below filled or zero remaining. For a positive
remainder the two minima are positive and decimal trimming cannot reduce a
positive integer to zero. Below or at the spot cutoff the wrapper returns
the entire remainder. Above it, plan necessarily took its large path.
For a fixed index, let F clamp to remaining and apply any decimal trim.
F is monotone even at powers of ten because the new decade starts on an
exact step. Thus F(max(x,y)) = max(F(x),F(y)). Raising the perpetual
minimum to the larger spot minimum after applying F to both terms preserves
the native result, including cases where the minimum overrides the cap.

tests/spot.rs covers both sides of
the strict cutoff, equality, a product of 2^64, minimum division, terminal
trim bypass, filled guards and a same-input market comparison. Existing
tests/contract.rs retains the perpetual contract and 12,000 reference cases.
Cargo.lock contains only the std-based crate.

## Static observations and interpretation

All addresses are linked VAs. verify.py authenticates the ELF, reads actual
.eh_frame ranges through the project parser, decodes the full three ranges
and checks direct jump destinations against instruction starts. This checks
branch boundaries without claiming every path is reachable. offline.log
includes raw disassembly, hashes, helper references and the object comparison.

* Both spot FDEs (0x5a31640 and 0x5a32be0) have 666 instructions. Of 2,937
  bytes, 102 differ. All changing instructions resolve to 47 RIP displacements
  with equal destinations and four direct calls. The two lookup calls and
  tick call agree. Advance changes from 0x5a13f70 to 0x5a14c30. The mid
  slot resolves to 0x3c11290. The jitter and floor calls resolve via ELF
  RELATIVE records to 0x63f0210 and 0x63effe0.
* In the first copy the due subtraction branches on borrow to advance.
  At 0x5a31e58 unsigned multiplication preserves overflow via SETO.
  SETA tests the low word strictly above 3,000,000,000. OR selects the
  large path when either holds. Otherwise execution joins the zero test
  at 0x5a3211a with remaining quantity intact. Perpetual 0x5a30ea4
  instead compares against 30,000,001 with SETAE.
* Through 0x5a31e9a, prices up to 1,200,000,000 divide that numerator
  using EDI. Larger prices supply quotient zero and nonzero remainder.
  CMP with one and SBB of minus one increment exactly for a nonzero
  remainder. The perpetual numerator is 12,000,000. Conditional moves
  bound due by the cap, raise to the minimum and clamp to remaining.
  Index at or beyond count skips decimal division. Nonzero size reaches
  the store at output +8. These labels follow RE-006-twap-slice-115
  and RE-006-node115-twap-quantity-source.

## Comparison and limits

compare.rs links the actual optimized crate. The verifier regenerates only
case inputs using cases_for and unix_millis. Price and expected size come
directly from the digest-pinned prior cases.tsv, sampled every third case
from the earlier offline instruction comparison with stubbed services.
All 372 and 343 recorded spot orders agree. Substituting plan changes 97
sizes. Replacing the first expected size 29,999,999 by zero must fail the
Rust comparison independently of ELF and fixture hashes. No captured code
runs or is emulated here. The corpus excludes non-orders. The new Rust
guard tests exercise those decisions separately.

Two rustc builds give identical objects. offline.log includes all 376
plan_spot bytes and all five section relocations. No masks or patches.
The product checks have 4 equal positions across the first 24 bytes
(native length 28). Rust compares the full product to 3,000,000,001
by propagating borrow into the high word. Native code combines two flags.
The GOT call resolves by symbol to the compiled plan, which references
floor and fma. Other relocations cover panic data and helpers for integer
logarithm and division. No helper placement, constant pool, unwind or machine identity claimed.
The earlier selected fused jitter and returning diagnostic assumptions apply.
Calendar conversion, price construction, native layout, submission and
advance remain separate. Next question is whether the computed slice can
be handed to the spot order writer with the same field layout.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0 on Linux AMD64.
The verifier uses rustc --edition=2024 -O --crate-type=lib --emit=obj,link
and builds its comparison driver in temporary work storage. Only the
independently built driver and Rust tests execute. Shared suite and hosted
checks are left to integration.

```sh
make doctor
make verify
p=research/work-items/RE-006-node115-part-orderbook-15-proof
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$PWD/work/q15/target
m=src/node115-twap-quantity/Cargo.toml
cargo +1.95.0 fmt --manifest-path $m -- --check
rustfmt +1.95.0 --edition 2024 --check $p/compare.rs
cargo +1.95.0 clippy --locked --offline --manifest-path $m --all-targets -- -D warnings
cargo +1.95.0 test --locked --offline --manifest-path $m -- --test-threads=1
cargo +1.95.0 test --locked --offline --manifest-path $m --release -- --test-threads=1
python3 $p/verify.py >work/q15/replay
cmp work/q15/replay $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

Both profiles passed all seven tests. Formatting and Clippy passed.

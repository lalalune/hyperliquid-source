# RE-010 #3919 exchange 09 compact funding rates

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested parent 03277004f0a6849323ff9bb44abe6c78e3a66f72 with this packet and the two Rust files staged for the same commit.

## Evidence

Change types: non-ui

Proof of change: The new compact_rates.rs implements the compact lookup
that lib.rs projects to a BTreeMap. search_rate returns the logical hit or
insertion point. lookup_rate reads the matched double before zero filtering.
The test adapts hits to the real settle_compact tree input. The module builds
standalone and in tests. It is not exported by lib.rs. An initial attempt to
wire it directly into settlement failed make verify because RE-006 pins
lib.rs (8251579f87c303d04659014d5c90ab5a98348f752d13f047f1a0f3f427ef119a).
That edit was reverted. Integration needs a coordinated packet update.
No external crates or new dependencies. The
crate uses core and alloc, including Rust 1.95 VecDeque (MIT OR Apache-2.0).
tests/contract.rs checks the existing 7,000 reference rows and boundaries,
tests/compact.rs checks position order and partial writes. New tests/rates.rs
checks 166 searches including empty, every split of lengths 1 through 5,
unsigned hits and misses on either side. Twenty position/rate split pairs
each exercise both timestamp modes. A miss at 20001 must not borrow the
rate for 1 despite their shared oracle index. Negative zero skips index
5808. The live final key faults at length 1615 without time and settles at
1616 with time, giving payments -4, 16, -8 and cross balance 104 from 100.

Runtime logs: comparison.log contains static disassembly and both raw search
bodies. tests.log contains offline Rust results. No target execution.

Test results: Eight tests in each profile, format and Clippy pass. Replay
from the repository root with Python 3.11+, Capstone 5.0.7 and pyelftools 0.32.

```sh
p=research/work-items/RE-010-node115-part-exchange-09-proof
s=src/node115-funding-settlement-user
make doctor
make verify
python3 "$p/verify.py" > work/ex9-replay.log
cmp "$p/comparison.log" work/ex9-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --check --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --release
cargo +1.95.0 clippy -j2 --offline --locked --all-targets --manifest-path "$s/Cargo.toml" -- -D warnings
```

## Observations and interpretation

The verifier decodes three PC-relative FDEs directly from .eh_frame, checks
instruction boundaries and local direct jumps. The serial mapper calls
0x4205370 at 0x391419a. Following the non-tree branches at 0x420551f and
0x42059aa reaches calls at 0x42055bd and 0x4205cf2. Both test AL bit zero
combined with RDX >= length before adding the head and conditionally
subtracting capacity. The shift by four and +8 load fit a 16-byte key/rate
row. The timed load is at 0x4205603 and untimed at 0x4205d21.
We infer ordered unsigned asset lookup from the comparisons and the
compiled search. Valid sorted unique logical rates are a premise.
The original RE-006-node115-funding-user-source packet covers the payment
arithmetic. No compiler identity claim for the 2,670-byte settlement body.

rustc +1.95.0 --edition=2021 --crate-type=lib --crate-name=node115_funding_settlement_user
-Copt-level=3 --emit=obj compiles compact_rates.rs. One GOTPCREL call
from lookup_rate references the separately emitted search_rate. The search
has no relocations. Its 291 bytes differ at 58 offsets including tail versus
289 target bytes. Paired CFG traversal follows both conditional successors,
allows different direct branch encodings, alignment NOP widths and the
target jump at 0x4551e63 to a shared return sequence duplicated in Rust.
All other reachable nonbranch instructions require raw equality. No data or
register masks. Both target mutations bypass the file digest and reach this
comparison. Changing JBE to JB at the split and unsigned CMOVA to signed
CMOVG in first-slice search both fail.

The 95 pairs include shared tails. They are not a byte count. The callee
already belongs to node115-foundation-map-search-4551d60. No additional
registration, full ABI, allocation, panic, outer collection or gate claim.

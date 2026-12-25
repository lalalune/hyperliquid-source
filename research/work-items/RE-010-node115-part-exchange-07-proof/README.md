# RE-010 #3919 exchange funding collection on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base d0a4de5db029a7251ec979bad9e68344ea847f73.
Question for part-exchange-07: which rows reach the per-key rate function,
and which outputs survive missing values and repeated keys?

## Observations

All ranges use linked ELF VAs with exclusive ends. static.log retains bytes
and Intel disassembly for both reachable slices. The verifier parses actual
.eh_frame entries, follows direct branches from each slice entry with calls
assumed to return, and checks instruction boundaries and all exits.

* In 0x54a9f44..0x54aa129 the length offsets are +0x4640 and +0x1340.
  In 0x54b6978..0x54b6b69 they are +0x3ad0 and +0x7d0. Equality skips
  the indirect call through 0x64e4ea8. Otherwise both lengths reload
  and unsigned cmovb selects the smaller. Zero skips both loops.
* At 0x54a9fdc and 0x54b6a1c the same outer index scales by 0x510
  for R15 and by 512 for the second row, whose +0x18 becomes R12.
  RBP takes the first row's +0x10 count. R13 starts at zero and tests
  equality before any key arithmetic. MUL of 10000 by [R15+0x50] and
  ADD of R13 branch separately on overflow. The successful sum goes to RSI.
* Calls at 0x54aa05c and 0x54b6a9c use RDI=R12 and slot 0x64e7898
  relocated to 0x44d8590. RAX=1 retains XMM0. Other results get +0
  and keys above 9999 skip the tree. Equality in the +0x4c8 tree skips
  append. Misses store RBX at [RAX+8*R14] and increment length.
  All normal paths increment R13 and pass the saved value and key
  to 0x4dcf640 at 0x54aa031 or 0x54b6a71, ignoring the return.

## Inference and implementation

The two row types are modeled as AssetGroup and FundingState. Before this
change lib.rs implemented rate only, tested by contract.rs and its vectors.
collect_rates now calls that implementation over paired slices. The crate
uses core and alloc with no external dependencies. A set models membership,
a vector keeps missing keys in encounter order and a map keeps the last
write. These interpretations build on RE-006-node115-funding-rate-source
and RE-014-node115-funding-rate-{callers,map-update,map-insert} at the base.
The new outer loop explains why mismatched lengths can truncate traversal
and why an empty group with an overflowing identifier skips multiplication.

## Evidence

Change types: non-ui

Test results: tests.log records six integration tests per profile including
two new tests in tests/collection.rs. static.log records 204 reachable
instructions and six local rejections (cmovb condition, key scale and
cutoff in each slice, without using the digest to reject mutations).
Replay from repository root on Linux AMD64 with Python and Capstone versions
in static.log and Rust versions in tests.log.

```sh
set -e
p=research/work-items/RE-010-node115-part-exchange-07-proof
c=src/node115-funding-rate
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$PWD/work/ex07-target
make doctor
make verify
python3 "$p/verify.py" >work/ex07-run
cmp work/ex07-run "$p/static.log"
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --release
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: compare the branch predicates above with the tests for
unequal prefixes, duplicate appends, excluded keys, NaN presence, replacement
at key 10000 and counts 1616 versus 1617 for group floor(u64::MAX/10000).
These are synthetic boundary inputs, with no claim that all arise live.

## Limits

Static semantic comparison only. No captured execution, byte identity,
normalization, native ABI, allocator, diagnostic effects or settlement claim.
Assume stable rows when the mismatch call returns and successful allocation.
Result errors distinguish branch exits without modeling unwinding. The next
step is to trace consumption of the two buffers after each normal exit.
No gate or registered byte credit requested.

An initial edit to lib.rs failed make verify because the existing RE-006
source packet pins that file. Restored it byte-for-byte. The independent
collection.rs module is compiled via the integration test's path attribute
against the real library. It is available for caller inclusion and is not
exported by the pinned library. No existing manifest was changed.

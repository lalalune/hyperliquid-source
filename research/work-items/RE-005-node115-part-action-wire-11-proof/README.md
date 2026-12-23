# RE-005 #3912 | Address and choice/weight pair on node #115

Linux x86-64, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source on fe3cb2e3e6458ea72f1e93535bfaa52a2fd1c5cd plus this change.
Change types: non-ui

## Proof of change

The single no_std library unit in src/node115-vote-choice-weight has no external
dependencies. Its encode function and contract/adversarial tests previously
stopped at the inner record. The new address_pair.rs module and tests/address_pair.rs
compose the enclosing writer on successful writes, including the shortest
50-byte and longest 77-byte outputs. The caller provides scratch space. No
native allocation, partial-write or failure ABI is assumed.

An initial lib.rs addition failed make verify because the original source
packet pins its digest and Cargo.toml. Both remain unchanged. The independent
module calls the crate by name and is included by path in the integration
test and verifier. It is not exported by the pinned library. Public integration
requires a coordinated source-manifest update.

## Observations

Linked ELF VAs. A direct call search for 0x241cb90 led to 0x228ddc8 in
[0x228dc90,0x228dedf). The catalogue already compares this tuple body to a
serde dependency at 588/591 bytes. The contribution is the concrete element
binding and wire behavior. There is no new compiler identity or registration
claim. See [inner writer evidence](../RE-005-node115-vote-choice-weight-source/README.md).

* 0x228dc9e saves incoming RDX in RBP for the second element and moves RSI
  to RDX for 0x22962a0. RCX+0x1c controls the outer path. With space available
  and byte unequal to 2, 0x228dccc writes 92 and uses the signed minimum
  qword as state. Equality sets state zero and defers the header.
* State starts at rsp+0x28, buffered length at +0x38 is zero and count at
  +0x48 is two. NEG at 0x22962c4 overflows only for signed minimum. The
  immediate path jumps to 0x2296374. The deferred path calls 0x25e7c10 with
  count two (marker 90 OR two via 0x25eab50), skips the empty byte loop,
  stores signed minimum and restores RDX. Thus 0x228dd29 skips a second
  flush on either successful path. The finalizer 0x22999e0 takes JO at
  0x2299a04 to return signed minimum plus four without appending data.
* 0x2296398 resolves via RELATIVE at 0x64e4d08 to 0x2eabb50. Capacity 42,
  input length 20 and R8D zero preserve the first high nibble even for zero.
  The little-endian word 7830 gives ASCII 0x. Both RIP references lead to
  lowercase digits at 0x455d40. Two initial bytes then indices 2 through 19
  yield 40 digits in source order. RAX/RDX pass pointer/length into the
  string writer 0x25e8bf0. Length 42 lies in [32,256), selecting d9 2a
  before the memcpy through 0x64df508.
* 0x228ddc2 restores the second source as RSI. 0x241cb90 reads the separate
  mode at descriptor +0x1b, choice at source +8 and weight at +0 for
  0x25e9f10. The outer array therefore persists for an inner map.

Address is an inferred label for the 20-byte value. Its owner, enclosing
action and valid raw modes remain open. No signing or captured code execution.
No equivalence claim for sibling callers, error paths, native layout or ELF.

## Test results and runtime logs

From repository root with the FDE index present, run the following. The
[offline log](offline.log) includes complete linear decode counts, selected
instructions, relocation checks and five in-memory corruptions tested after
the digest check. The verifier parses actual .eh_frame entries, checks local
direct jump boundaries and compares independently compiled Rust against
target-derived prefix bytes and digit table plus the existing synthetic
7,680 inner fixtures. Each address position cycles over all byte values.
This is a static model comparison. [Rust results](tests.log) cover ten tests
in each profile. Integration suite and gates are outside this worker.

```sh
set -e
p=research/work-items/RE-005-node115-part-action-wire-11-proof
c=src/node115-vote-choice-weight
make doctor
make verify
python3 "$p/verify.py" >work/aw11-replay
cmp "$p/offline.log" work/aw11-replay
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
for flag in '' --release; do
  cargo +1.95.0 test -j2 --offline --locked --manifest-path "$c/Cargo.toml" --target-dir work/aw11 $flag -q
done
cargo +1.95.0 clippy -j2 --offline --locked --manifest-path "$c/Cargo.toml" --target-dir work/aw11 --all-targets -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

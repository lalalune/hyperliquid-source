# RE-010 · Validator submissions and vote dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static offline study.
Which of the validator wrappers can be reproduced across their entire
FDEs, and which keys, decimal operations and timestamps govern the
stream and reference oracle submissions? The Rust changes are in
`src/action-dispatch/src/{accounts,selection,outcome,reference_oracle,lib}.rs`
and `src/action-dispatch/tests/handler_admission.rs`. All additions are MIT.

## Four complete outer wrappers

`handlers.patch` adapts the [account wrapper](../RE-010-node115-account-wrappers/README.md)
experiment. It uses a SipHash13 projection, the existing IndexMap build,
BTreeSet membership and typed opaque callees. `boundary.rs` preserves
separate compilation of the external calls. The probes emit relocatable
objects. No captured code or linked probe is executed.

| Arm | Central branch | Full FDE | Raw equal | rel32 fields | Non-relocation bytes equal |
| --- | --- | --- | ---: | ---: | ---: |
| 20 VoteGlobal | 0x2bdad87 | 0x2c1da50..0x2c1df29 | 1185/1241 | 15 | 1181/1181 |
| 22 ValidatorL1Stream | 0x2bdaefd | 0x2c1df30..0x2c1e43a | 1226/1290 | 17 | 1222/1222 |
| 30 SignValidatorSetUpdate | 0x2bdae95 | 0x2c1edc0..0x2c1f366 | 1382/1446 | 17 | 1378/1378 |
| 46 VoteEthFinalizedValidatorSetUpdate | 0x2bdb094 | 0x2c07c10..0x2c08128 | 1238/1304 | 17 | 1236/1236 |

* Arm 20 passes the unadvanced action pointer. 0x2936420 dispatches
  on its first word, with a 240-byte copy on the plain-data branch.
  This clone remains a boundary, including nested allocation. The
  wrapper calls 0x2bf00f0 with the original user and the owned value.
  Success word 0x1a2 yields tag 10 and a byte at +1.
* Arm 22 passes the pointer and length at tag +0x10 and +0x18.
  0x2c1e23b skips allocation on zero length. Otherwise the wrapper
  allocates and copies before the call to 0x2befe20. The comparison
  uses owned bytes with an explicit empty case.
* Both validator set paths first copy the caller. 0x246add0 recursively
  clones 48-byte entries. The empty set bypasses cloning. Both wrappers
  copy the epoch at payload +0x18 and pass exchange +0xba0 and +0x3f08.
  Arm 30 also reads mode +0xb9a and copies 72 signature bytes starting
  at payload +0x20. The two RELATIVE slots 0x64e6d50 and 0x64e6dd0 lead
  to 0x44d69f0 and 0x44d7f10. Profile order, inner authentication, tracker
  semantics and helper identity are outside the wrapper comparison.

Two independent builds agree on the emitted bodies and relocations.
Only four bytes at each ELF relocation are excluded. The verifier checks
the instruction class, relocation kind, symbol, addend, target and local
slot binding where present. The four entry mutations fail comparison.
The 66 displacement mutations survive the mask and fail destination
checks. `records.json` also retains the raw objects' function bytes and
relocations for three unequal extents. In target/rebuilt order those
are status (1496/1481), reference oracle (1337/1336) and SubAccountModify
(1362/1359). No partial credit is taken. The positive windows total
5,281 bytes. This establishes neither raw equality nor module identity.

## Validator stream

After common admission, the check in 0x2befe20 uses the original
address against exchange +0xd98. In the tree path through 0x35bd700,
the equality branch at 0x35bd788 produces a zero tag. In the deque
path 0x4557ad0 returns zero on equality at 0x4557ca4. Absence yields
0x95 before the length check. This is distinct from arm 23, whose
0x2c146f7 reads the set at +0xdb8 and returns 0x2c on a miss.

The handler copies the exchange clock at +0x60, caps the rate at 100
bytes (0x158), then calls the decimal parser at 0x43099f0 and converts
through 0x5c44b40. Failures give 0xb0 and 0xaf. The same call pair
is used in outcome settlements. 0x3c122f0 rejects nonfinite and
negative values before comparing the double with 1.0 at 0x4592b0.
The error is 0x155. Negative zero passes. The destination is exchange
+0x37f0 +0x10. Existing rows take the overwrite path at 0x3c12784.
The 24-byte value contains the rate and three clock words. Tree and
deque insertions at 0x3c126b7 and 0x3c12741 have the same logical key
and value. The Rust projection uses one ordered map. It preserves
the exchange clock and replaces both fields on a second submission.

## Reference oracle

0x2c05178 calls 0x2bf1e90 with a local copy of the original signer and
a payload pointer eight bytes past the tag. The following offsets
are from the tag. A +0xdb8 miss returns 0x2c. The first clearinghouse
must exist. A native missing row at 0x2bf29b9 is an invariant failure.
The safe view reports a missing reference. 0x366f170 checks the prior
timestamp in the map at clearinghouse +0x160 +0x20. A miss passes.
0x459530 supplies 2.5 seconds. 0x15ed960 splits this into seconds and
nanoseconds, 0x162a9a0 handles the time carry, and 0x16290d0 applies
the date change. Failure clamps to the final date and time at 0x4679d0.
A deadline strictly later than the current clock gives 0x7c.

* Scalar headers +0x48 and +0x60 use 1 << 63 for absence. Present
  values have a 100-byte bound and are parsed before the map lengths
  are checked. 0x421e9d0 receives mode 2, precision 6. Half-even
  rounding is allowed. Zero and scaler errors both return 0xad.
  The stores of 0 and 0x100 before the calls to 0x2dbdb20 distinguish
  the two scalar keys.
* Both map lengths, +0x20 then +0x40, are limited to 10,000. 0x2c506f0
  normalizes the maps at +8 and +0x28 through 0x4528e00. For each
  ordered row the 100-byte key check precedes 0x421a8b0. The first
  matching name in the 32-byte market array selects the market index
  plus 10,000 times clearinghouse +0x50. A missing key gives 0x68.
  Only then is the price checked against 100 bytes and parsed. The
  value passed to 0x3ce4400 remains decimal.
* The continuation receives both logical maps, the scalar values,
  original caller, input lengths and timestamp. 0x2c509b0 performs
  further price processing. The exchange mutation and resulting
  24-byte payload for reply tag 12 remain open. On success the
  tracker at 0x366f430 ends with 0x3ce3ee0 at 0x366f8cd, recording
  the time for the next admission. The call at 0x2bf26ef then
  deducts 2 + 2 × floor((first + second) / 20) from an existing
  caller counter, saturating at zero. The verifier checks the
  multiply/shift formula over the entire range 0 through 20,000.
  `ReferenceContext::finish` models those last two effects and must
  only be used after successful price application.

Host rows concatenate ordered key/value headers from the two maps,
48 bytes per pair. Referents use main buffer size plus row offset.
Invalid row shapes, duplicate or unordered source keys, bad references
and missing clock state are host errors. Error strings, all native
payloads and arbitrary decimal equivalence are still open. The
membership and market projections must come from a coherent snapshot.

## Offline evidence

`paths.py` checks 46 complete FDE digests, 2,132 independently
mutated instructions, seven router cells, 17 RELATIVE slots and three
constants. No masks apply to this check. The additional callees are
outside the denominator for the four wrapper comparisons.

Rust 1.95.0 passed 138 dispatch tests per profile, strict Clippy,
eight l1-shared tests, 66 wire tests, 58 exchange tests and ten serial
local integration tests of the rebuilt node. Logs redact local checkout
and home prefixes. The first locked build detected a concurrent dependency
change. An intermediate run saw three signer mismatches as the shared
vote hash and recovery fixtures changed. Both now use BLAKE3. The
[hash verifier](../RE-012-node115-gossip-vote-hash/vote.py) also passed
independently. The first exchange test build saw the new halt signature
before its two test callers were updated. The failed logs are retained.

## Reproduction

Use Python 3.14.10, Capstone 5.0.7, patch and Rust 1.95.0 with cached
dependencies. The comparison requires both dependency builds.

```sh
e=research/work-items/RE-010-node115-validator-dispatch
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 -B "$e/paths.py"
python3 -B research/work-items/RE-012-node115-gossip-vote-hash/vote.py
for crate in action-dispatch l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path "src/$crate/Cargo.toml"
done
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

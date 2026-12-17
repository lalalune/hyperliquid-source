# RE-010 · Central governance proposals and votes

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`, component
`action-dispatch`. The input was read statically from
`artifacts/node/115/hl-node`. Addresses below are linked VAs.
The implementation is in `src/action-dispatch/src/{selection,accounts,governance}.rs`
and the tests are in `tests/handler_admission.rs` in that crate. The existing
MIT event-context crate is now a path dependency of the dispatcher.

## Observations

The signed relative cells for 49 and 50 at 0x609f00 select 0x2bdaba0
and 0x2bda8fb. Both pass action +8 and the original caller. The wrappers
at 0x2c1f910 and 0x2c19100 perform both admission calls with the final
flag clear. Both reject exchange byte +0xb9a equal to three with 0x91.
This connects the central entries to the downstream staking operations.
The direct switch and the timed clone have their own entry points.

* The proposal wrapper calls 0x2484830. If the first exchange word is
  one it calls 0x421dc00 with mode, qwords +0x28 and +8, and zero.
  Otherwise the 32-byte result is zero. This is a new caller of the
  [event identifier](../RE-005-node115-event-context-id/README.md).
  A missing native token returns 0x10a. Slot 0x64e5bc8 calls 0x3c47b60
  before copying either input string. The wrapper checks byte lengths
  above 100 and 1,000 for 0x158. It passes the snapshot qword at +0x30,
  the identifier, original caller, category byte, clock and mode through
  slot 0x64e5bd0 to 0x3c348b0. On 0x1a2 the response is tag 0x0b with
  the identifier at +1, observed at 0x2484bdb..0x2484bed.
* At 0x3c47daf the first supply subtraction floors at zero. The selected
  native token satisfies the key and presence checks at 0x3c47f3f.
  At 0x3c482d4 slot 0x64e7098 calls 0x3c3ae00. Its first three words
  correspond to the delegation sum, liquid less pending floored at zero,
  and pending. Only those three words are checked-added to the spot
  component. Accumulation also rejects overflow with 0xc3. The excluded
  sum and the enabled staking deduction reduce the base, each floored at
  zero. Token 1 checks the separate +0x20 field for overflow when adding
  40,000,000,000,000. The +0x30 field has no such increment.
* At 0x3c3491e..0x3c3494f title and description require 1..50 and
  1..1,000 bytes. Next come the 1,000,000,000 delegation floor,
  duplicate ID and per-proposer limit of three. 0x37bfea0 compares
  twenty bytes at proposal +0x64 and increments the matching count.
  Errors span 0x10f..0x113. The two duration tables select 120 or
  300 seconds in modes 1 and 2 and 86,400 or 518,400 in mode 0.
  The date failure path uses the last calendar instant at 0x4679d0.
  0x3c34df5..0x3c34e82 converts the unsigned base to binary64, multiplies
  by the indexed 0.05 or 0.10 at 0x457660, then truncates to u64.
  0x3c34f1f and 0x3c34f2c store the result and category in the new record.
* The vote wrapper copies the original 20-byte caller at 0x2c193df.
  Its payload +0x20..+0x40 and +0x49 become action +0x28..+0x48 and
  +0x51. The choice is loaded as one byte. Exchange +0xd88 and +0x60
  supply the staking state and time. The call through 0x64e5bc0 reaches
  [0x3c33f10](../RE-010-node115-governance-vote-source/README.md).
  Missing proposal, strictly late time, duplicate voter and zero weight
  return 0x114, 0x117, 0x115 and 0x116 in that order. Slot 0x64e7980
  resolves to 0x4221a90, whose checked sum at 0x434f410 maps overflow
  to zero. 0x4221ca0 keeps the later of each delegation lock and the
  proposal end. An active marker quadruples weight below 2^62. Expired
  markers clear. The wrapper maps 0x1a2 to 0x0e and errors to 0x0f.

## Scope and checks

The Rust model shares staking rows with delegation and withdrawal. It uses
ordered CE days, seconds and nanoseconds for valid non-leap-second dates.
The proposal category is constrained to indices 0 and 1 of the observed
fraction table. Invalid window, absent supply and malformed detached
references are model errors. The host supplies event words and the spot
iterator's selected address/balance rows. The model does not derive these
rows from native collections, reproduce allocation, logging or unwind,
infer quorum processing, or encode error objects beyond the observed tags.

The static verifier checks 13 whole FDE extents and hashes, 342 selected
instructions with individual mutations, two switch cells, five dynamic
relocations and eleven constant ranges. The earlier event-context and
vote-core verifiers were also replayed. The behavior tests create a
proposal and vote on its returned identifier. They include a known
RE-005 vector, a zero ID, duplicate-before-limit ordering, byte-length
boundaries, binary64 rounding at u64::MAX, overflow precedence, calendar
saturation, distinct alias and caller, lock extension and expiration.

`handlers.patch` extends the account-wrapper Rust projection, with the
downstream ABI isolated in `boundary.rs`. Two independent probe builds
produced a 1,304-byte vote wrapper for a 1,290-byte target. The prior-key
branch direction, mode rejection store and success branch differ.
`records.json` and `rebuilt.hex` retain the comparison and unlinked
compiler bytes. No mask, new byte credit or gate change is claimed.

## Reproduction

Use Python 3.14.10, Capstone 5.0.7, patch and Rust 1.95.0. From the repo root
run the following commands with the cached locked dependencies.

```sh
e=research/work-items/RE-010-node115-governance-handlers
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
export PYTHONDONTWRITEBYTECODE=1
python3 research/work-items/RE-010-node115-governance-vote-source/verify.py
python3 research/work-items/RE-005-node115-event-context-id/verify_target.py --outdir "$d/context-replay"
python3 "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
for crate in node115-staking node115-event-context-id exchange; do
  cargo test --offline --locked --manifest-path "src/$crate/Cargo.toml"
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

Logs preserve 63 debug and 63 release dispatch tests, strict Clippy,
44 staking tests, ten identifier tests, 37 exchange tests and ten serial
rebuilt-node tests. The 397-test Python run caught two registry count
changes during concurrent edits. The isolated rerun of both census
checks passed, including the two other first-party tests. Local checkout
prefixes are removed. No node artifact, chain, keys or public network
were used for execution.

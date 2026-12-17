# RE-010 · Outcome deployer registration and deactivation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Static offline
analysis of arm 88 and subsequent use in arms 90 and 61. Scope covers
`src/action-dispatch/src/{selection,accounts,outcome,outcome/venue}.rs`
and `src/action-dispatch/tests/outcome_handlers.rs`.

## Observations

* 0x2bda915 routes through 0x2c108a0 to 0x2668210 with the original
  caller. A signed-minimum first payload word selects deactivation.
  Otherwise a 100-byte outer limit precedes 0x446ab10. The four entries
  at 0x5f270c handle the result. Byte lengths outside 2..4 fail first.
  0x43cd5b0 tests substrings nyse, cme, hl, hyp, hkex, lse, krx, sgx,
  cboe, ice, usd, eth, btc and sol before the lowercase ASCII check.
* 0x2c5f370 checks the sends flag (0x108). A nonzero caller needs
  class below 2, class 4 with +0x7b8 or another class with +0x7b9
  (0x180). Pause yields 0x193 with byte 7. Disabled deployment, a
  zero key, previous registration, exhausted slots and name collisions
  have distinct 0x191 strings. The lookup at 0x420d5f0 includes
  inactive rows. The count at +0x230 must be below +0x270. The check
  at 0x446a8e0 covers spot, DEX names, venue names and the 0x38-stride
  names at +0x2c0.
* 0x2c59480 checks the staking link (0x118) and saturating total
  volume across the caller and their children (0x119 when above
  2,000,000,000). 0x294ceb0 increments category 3 for the new
  registration. The chain table at 0x602d1c selects four rates.
  Multiplication overflow yields 0xc5. Addition saturates. 0x3c3bf50
  compares liquid plus delegated less pending against that requirement
  (0x11a on shortage). The withdrawal path reads the same category,
  with 0x2c58dcd using 0x420e470 to test the active bit. 0x420d7f0
  installs a new row with name, activation clock and active bit set.
* 0x2c5f650 checks sends and pause, then 0x420de90 distinguishes
  missing and inactive rows. The deadline is 0xf14280 seconds after
  activation. Equality still fails. The scan through 0x3ddbac0 and
  0x3ebdf70 checks 160-byte live rows for a nonzero +0x78 and a
  matching +0x79 key. Success clears only the active flag.

## Replay and limits

Python 3.14 with Capstone 5.0.7 reads the digest-pinned ELF, checks
the FDEs, complete decoding, selected sites, slots, constants and
switch entries against records.json. Each selected instruction has a
changed-last-byte control. Rust checks used rustc 1.95.0 offline.

```sh
e=research/work-items/RE-010-node115-venue-handler
python3 -B "$e/verify.py"
(cd "$e" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
for c in node115-staking l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
```

Logs replace the checkout prefix with `<repo>`. Earlier attempts retain
a missing chain binding when sharing the stake calculation, a fixture
that expected operation 0 to succeed for a named venue, an independent
address-prefix test failure and a Clippy boolean simplification. The
shared helper now returns the chain too. The fixture checks rejection
for operation 0 and success for operation 9. After the concurrent
address-prefix correction, 148 dispatch tests passed in both profiles,
46 staking, 8 shared, 66 wire, 62 exchange and 10 rebuilt-node
integration tests passed, along with strict Clippy.

The other three stake counts and +0x2c0 names are supplied as logical
inputs. The precise purpose of that name collection and stale payloads
under invalid owner discriminants remain open. No captured program ran.
This packet adds no byte match or milestone credit.

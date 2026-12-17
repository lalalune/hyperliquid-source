# RE-010 · Sub-account handlers 6, 31 and 32

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Static offline
analysis of which identity, time, index and quantity control each write.
Changes live in `src/action-dispatch/src/{sub_accounts,selection,accounts,checks,transfers,lib}.rs`,
`tests/handler_admission.rs` in that crate, its manifest and the three
affected Cargo locks. The existing `vaults::sub_account` helpers supply
the cap, validation and label replacement on their established paths.

## Observations

| Arm | Table target | Wrapper | Next call |
|---|---|---|---|
| 6 | 0x2bdae2c | 0x2c182b0 | 0x285c7e0 |
| 31 | 0x2bdad1f | 0x2c03970 | 0x64e6a58 → 0x366b0d0 |
| 32 | 0x2bdaeaf | 0x2c057b0 | 0x23994a0 → 0x2c007e0 |

* The handlers pass the original 20 bytes after both shared checks.
  0x366aca0 uses the +0x3c58 child count and the clock at +0x60.
  The packed date is converted to CE days, reduced by 719163 and scaled
  to milliseconds. Nanoseconds truncate, and nonpositive results select
  zero. 0x44e8140 constructs four 40-byte ABI tokens tagged 6, 0, 4, 4.
  The string at 0x450960 is `createSubAccount`. The owner precedes the
  count in the token array even though it follows the count in memory.
  The last token holds the time. The [ABI word analysis](../RE-005-node115-bridge-request-abi-layout/README.md)
  uses the same slot and token kinds. Keccak absorbs 192 bytes with rate
  136 and suffix 1. The movements at 0x366aee9 retain bytes 0 through 19.
* A hit in +0x968 returns 0xe7 before the volume read. The RAX lane from
  0x2a8ae60 is accumulated across the original and each ordered child
  with saturation. Below 10,000,000, 0xec carries the double divided by
  100. At 0x366a688 the permitted count is 10 plus the lesser of 70 and
  floor(volume / 10,000,000,000). Reaching that count returns 0xe5.
  A second 0xe7 check uses the +0x3ca0 index before the length checks.
  0x366aa79 inserts the reverse lookup, and 0x366aaf7..0x366ab27 appends
  the 64-byte row including its child, original owner and clock.
* 0x3c18260 returns zero settings for the two repeated-byte keys ff
  and fe. Other callers read an override or four default doubles,
  zero and a factor of 1. The comparisons starting at 0x285cc57 include
  eight more doubles when both optional groups are present. Unordered
  doubles compare unequal. A difference writes the owner's settings at
  +0x888. The +0x968 and +0x3f0 entries are initialized before the
  address is returned with tag 7. The precise meanings of the doubles
  remain open.
* 0x366b0d0 checks for the signed-minimum niche in the first word.
  Absence still requires membership under the original owner. A present
  name passes the 100-byte limit and the 1..16 UTF-8 byte guard first.
  0x366b350 calls 0x141cc40 on both sides including the existing row.
  ASCII block constants and the scalar capital-sigma branch support
  lowercase comparison. Duplicate 0xe6 precedes missing 0xeb. The key
  scan advances by 64 and changes only the matching string.
* 0x23994a0 checks both class bytes before the amount. 0x2c007e0
  rejects amounts at or above 0x0ccccccccccccccc and then zero.
  Payload byte +0x1c selects the direction. Both branches check the
  child's indexed owner. Error 0xe9 preserves ordered endpoints. The
  DEX 0 quantity gate 0x446bdd0 yields 0x34 on shortage. Debit
  0x447db40 and credit 0x4472ea0 precede the temporary release. Table
  entry 14 at 0x7bf998 reaches 0x3fbb3a4. Both 0x2a8a8e0 calls clear
  ECX, so both signed accumulators use the same delta divided toward
  zero by 10,000 with saturating addition.

## Replay and boundaries

Run from the repository root with Python 3.14, Capstone 5.0.7, libnettle
and rustc 1.95.0. The digest-bound verifier reads the original ELF,
checks exact FDEs, requires complete Capstone decoding and compares
`records.json`. Each selected instruction has a changed-last-byte
control. The address generator uses the withdrawal packet's independent
libnettle Keccak implementation and big-endian word writer.

```sh
e=research/work-items/RE-010-node115-sub-account-handlers
python3 -B "$e/verify.py"
python3 -B "$e/vectors.py"
(cd "$e" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
for c in vaults l1-shared action-wire exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
```

Logs preserve warnings and replace the checkout prefix with `<repo>`.
142 dispatch tests passed in both profiles, with 12 vault, 8 shared,
66 wire, 60 exchange and 10 rebuilt-node integration tests. The new
cases check 13 ABI and digest fixtures, clock boundaries, both collision
positions, category and quantity failures, renaming, registration,
two-way updates and overflow controls. No captured program ran.

Initial child vectors and the borrowed owner index represent the same
snapshot. New owner rows are kept in the mutable state so later dispatch
lookups see them. Settings and signed counters project logical fields
only. Hash table storage, tree allocation, ancillary DEX indexes, panic
paths, diagnostics and the discarded event context remain outside this
comparison. No new full-function byte match or milestone is claimed.

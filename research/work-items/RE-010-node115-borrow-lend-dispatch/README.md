# RE-010 · Borrow/lend dispatch, limits and operation result

Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Independent MIT code.
Only static interpretation and offline Rust tests. No captured node ran.

## Bounded question

Which checks, state writes and error bytes surround the position calculation
and application on arms 56 and 74? The implementation is in
src/action-dispatch/src/selection.rs, accounts.rs, vault.rs and
account_preparation.rs plus account_preparation/borrow_lend.rs. Tests are in
src/action-dispatch/tests/handler_admission/borrow_lend.rs.

## Observations

* Cells 56 and 74 at 0x609f00 select calls at 0x2bda9f5 and 0x2bdb0f2.
  Both admission checks see the resolved key. Both continuations receive
  the original address. 0x2c0bd52 checks the token against +0xb8 before
  testing the option. Present system amounts reject values above
  0x0ccccccccccccccb and then zero. 0x2c74a70 checks the same bound
  on token before examining the optional string. Capacity 1 << 63 skips
  the string. Otherwise the maximum length is 100 and the call through
  0x64e7b78 goes to 0x3c4a730 with rejection of zero preceding scaling.
* Common entry 0x2c74e40 rejects class four with +0x7b8 clear (0x189).
  0x3f180ad initializes the user window at row +0x20. The two calls
  through 0x64e5130 update the user and global windows with periods and
  maxima from +0x758 and +0x748. A user failure skips the global window.
  Both failures set 0xf1 and reason 9. An absent +0x6c8 token sets reason
  zero. Each earlier write survives both this and later failures.
* For +0xa18 hits the four relative cells at 0x60af30 route operations
  0 and 2 to error 0x15. Operations 1 and 3 require token zero and a
  nonzero byte at vault +0xb7. The same test holds for both storage
  layouts. Class three with +0x7b9 clear visits 0x239e390. Upon success
  0x2a88af0 prepares the spot token and 0x2a882a0 restores it even after
  a rejected inner action. See RE-010-node115-account-preparation for
  those helpers. A stable class four cannot reach their wrapped path.
* 0x2c3e8b0 increments the shared +0x58 depth. 0x2c3ed86 decrements
  the live value on each normal exit. Both steps saturate, so an initial
  all-ones depth becomes MAX-1. A present zero short-circuits the inner
  body. Ordinary entry checks reject zero earlier. The first vault dword
  equal to one sets the calculation flag. 0x269b140 computes available
  spot quantity as saturating total minus hold for operations 1 and 2.
  0x451d1c0 reads exchange +0x7ba through +0x7bd relative to +0x670.
  The switch at 0x7d36f8 distinguishes causes 5, 6 and 10 from the
  continuation value 13. The supply gate reads the reserve +0x48 word.
* 0x2761cd0 propagates tag 3 with its reason byte and bypasses the
  extra balance check on tag 2. For tags 0 and 1 with byte +0x110
  set, 0x3bf4fa0 checks hold plus amount at +0x108 against total,
  including unsigned overflow. Failure sets cause 12. Tag 2 and a
  surviving zero result map to 0xf2. 0x2a892f0 receives the original
  user, token, operation, full plan and final flag 1. Only byte 0x11
  succeeds. Other statuses collapse to 0xf1 with cause 12.

## Interpretation and limits

The operation names use action_wire::user::BorrowLendOperation in numeric
order. Flag names identify observed effects. The state represents keyed
tables in logical order and projects the keyed window separately from the
position fields. Supply the global window from the live exchange snapshot.
The default empty window uses the same date as the user initializer.
Invalid metadata, out-of-range kinds and zero periods stop safely in Rust.

Admission::handle converts both forms into HandlerArgs::SystemBole.
Admission::resume_bole uses the account Book and two typed boundaries.
The calculation at 0x2bb68e0, position lookup at 0x369a210 and application
inside 0x2a892f0 still need independent reconstruction. The Rust tests
supply the plan and application status. They establish wrapper effects
and error mapping only. The interpreter supplies alias and account lookup,
admission responses, insertion, decimal parsing and scaling, preparation
and restoration endpoints, logging, and those position boundaries. Decimal
vectors use integral text at scale zero. Separate Rust tests exercise
fractional inputs and corrupt references. This packet establishes no
compiled identity, native allocation behavior, panic behavior or milestone.

## Replay

Python 3.14, Capstone 5.0.7 and rustc 1.95.0. records.json binds 26 full
FDE decodes and their observed instruction counts, the switches, imports,
slots and controls. The two storage layouts agree on 2,223 synthetic
cases (4,446 paths, 3,568,835 interpreted instructions). Changing each of
29 immediate operands independently changes an observed output. The
Rust comparison reads the saved cases directly. replay.log and
validation.log contain the replay and offline test output excerpts.

```sh
e=research/work-items/RE-010-node115-borrow-lend-dispatch
python3 -B "$e/verify.py"
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission borrow_lend
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
for c in node115-modify-window-admission vaults clearinghouse exchange; do
  cargo test --offline --locked --manifest-path src/$c/Cargo.toml
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

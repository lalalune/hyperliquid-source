# RE-010 · Sub-account spot transfer, signer conversion and builder fees

Component `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [switch calls](../RE-010-node115-dispatch-switches/arms.tsv) lead to
these FDE starts. Addresses below are linked virtual addresses.

| Index | Action | Central | Direct | Timed |
|---|---|---|---|---|
| 33 | SubAccountSpotTransfer | 0x2c186f0 | 0x285e5c0 | 0x534aef0 |
| 53 | ConvertToMultiSigUser | 0x2c08f00 | 0x239ac10 | 0x58c2ba0 |
| 54 | ApproveBuilderFee | 0x2c0b030 | 0x2398cc0 | 0x58c1410 |
| 70 | SystemApproveBuilderFee | 0x2c13070 | 0x239daa0 | 0x534b540 |

## Observed control flow

All four central wrappers check the prior key set against original and
effective keys, then call 0x2c202b0 and 0x2c206b0 with empty auxiliary
keys. Payload offsets below exclude the eight-byte action tag.

* Arm 33 checks exchange +0x42ac (0x108) and both account classes
  (0x185). The original caller comes first, followed by the account at
  payload +0x30. Class 4 requires +0x7b8. Classes below 3 pass, while
  3 and those above 4 require +0x7b9. At 0x2c032e1 the direction byte
  at +0x44 orders the two keys. A nonzero value selects the original
  as sender. The lookup key at 0x2c033a0 remains the sub-account.
  The table at exchange +0x3ca0 must map that key to the original
  caller. Absence or mismatch yields 0xe9 with sender at error +2 and
  recipient at +0x16. There is no equality shortcut.
* At 0x2c034bb and 0x2c034d0 the token and amount byte counts are
  each checked against 101 (0x158). These checks precede token lookup
  (0x107). The next call uses the same
  [spot conversion](../RE-010-node115-transfer-handlers/README.md)
  as SpotSend. Mode 1 at 0x2c00539 selects tolerant conversion. The
  request reaching 0x2bfd360 has kind 3 and the time option is absent.
  The timed wrapper has separate summary calls and extra calls through
  0x64df9f0. Its nested helpers at 0x54f34a0 and 0x54ec710 pair with
  0x2c032c0 and 0x2c00460, down to each changed call destination.
* Arm 53 checks length against 1001 (0x158), calls 0x1d73960 and
  converts parse failure to 0xc2 at 0x2c09305. The inner visitor at
  0x22a9d50 recognizes the four bytes of `null`. The other path names
  `MultiSigSigners` and loads four field names via the RELA entries
  at 0x643b280. The timed decoder 0x5258e50 and visitor 0x4d42480 use
  the same names at 0x64a3498. The verifier checks both tables and
  compares the complete paired functions, accounting for each distinct
  call or data address.
* At 0x1ee0958 the struct visitor selects an array or object. The
  comparisons at 0x1ee0a64, 0x1ee0a74 and 0x1ee0b40 select `au`,
  `authorizedUsers` and `authorized_users` as one field. The other is
  `threshold`. Missing or repeated known fields are errors. Unknown
  values pass through 0x1d75560. The two forms both reach 0x1d77620
  for an unsigned integer and 0x1e33050 for the set. At 0x1e331d5
  the destination is zeroed, then 0x1e3e180 parses a 20-byte key
  via 0x26fa2a0 and slot 0x64e0bd0. This is the
  [fixed-width key decoder](../RE-004-node115-nonce-key-decode/README.md).
  It counts bytes after JSON unescaping, allows one lowercase 0x prefix
  and skips TAB, LF, CR and SPACE inside the fixed width. At 0x1e332de
  comparison uses all 20 bytes. Equal entries bypass insertion.
  The exchange function 0x2c77bb0 receives the option, three set words
  and the threshold at +0x20. Threshold policy is outside this wrapper.
* Arm 54 guards the fee string at 101 bytes. Slot 0x64e50c8 resolves
  to 0x421e240. The parsed value and builder at +0x40 go to 0x2c69040.
  Arm 70 takes the raw qword at +0 and builder at +8. A value at least
  0x0ccc_cccc_cccc_cccc yields 0x154 carrying the value. Both timed
  wrappers instead call 0x55f43a0. These observations validate the
  argument layout used by the existing accounts implementation.

## Reconstruction and bounds

In `src/action-dispatch`, `src/transfers.rs` now supplies an ordered
sub-account transfer or `InvalidSubAccountTransfer { from, to }`.
`src/multisig_signers.rs` parses the inner string before forwarding
`ConvertToMultiSigUser(Option<MultiSigSigners>)` from `src/selection.rs`.
The crate reuses the nonce decoder and locked Serde dependencies.
Missing backing storage and invalid UTF-8 are adapter errors. Native
Rust strings are assumed valid. The JSON error retains the native code,
without reconstructing the boxed diagnostic. BTreeSet models ordering
and uniqueness. Allocation and tree layout remain unverified.

The separately compiled Rust comparison harness uses the prior locked
admission harness for map dependencies. Its `rates.rs` preserves the
external fee parser call. The helper bodies for parsing, summary lookup
and exchange updates are opaque. The reader, boxed error, payload and
result types model the observed calling convention. A direct build using
the current serde_json reader produced a different frame. Production
decoding is tested for behavior separately. The comparison does not
establish a source version, exact struct definitions or linked identity.

Ten complete functions cover 6,783 bytes. Of those, 6,523 are identical
before relocation handling. All 6,503 bytes outside 70 verified four-byte
operands match. Only object PC32, PLT32 and GOTPCREL fields with addend
−4 are permitted. No branch, immediate or padding is masked. Direct
arm 33 has 283 rebuilt bytes versus 280 native. The verifier follows
both outcomes of every branch, pairing all 81 instructions despite the
different layout. This result receives no byte credit. Timed arm 33
has a 506-byte FDE and is static evidence only. Downstream state,
diagnostics, imports, relocated data and whole-ELF identity remain open.

## Evidence

Change types: non-ui

Test results: Two offline harness builds, five Python tests, 80 release
tests and Clippy passed on Linux x86-64, working tree based on
`043140db1f03cf49f10d462436a5f385ad28abb3`. Seven existing warnings
came from vendored secp256k1. Repository-wide checks have separate
failures outside this packet. No captured binary was executed.

Proof of change: [443 instruction sites](sites.tsv), [full comparisons](records.json)
and [unlinked bytes](rebuilt.hex). The Python tests mutate all 73
linked operands, direct versus timed symbols, guard values and transfer
branches. Rust tests in `tests/handler_admission.rs`, `tests/transfers.rs`
and `tests/multisig_signers.rs` cover the two previous bypasses, both
directions, check precedence, numeric limits, field aliases, duplicate
keys and malformed input.

Runtime logs: [Offline tests, including the failing controls](validation.txt).
Reproduce from the repository root with the dependencies cached.

```sh
p=research/work-items/RE-010-node115-signer-and-transfer-handlers
python3 "$p/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_signer_and_transfer_handlers_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

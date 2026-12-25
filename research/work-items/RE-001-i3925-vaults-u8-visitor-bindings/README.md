# RE-001 #3925 | Vault ownership basis and byte visitors

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `92c54d4161155051268ad28687bb69978f4f56c2`. Scope includes six byte-sequence visitors and
`src/node115-abci/src/state/state_vaults.rs`.

## Newtype identity

At the base, VaultOwnership.basis and both generated field paths used
UsdcNtl. That hypothesis selects the wrong call for all three Ownership
byte visitors. Their parent MessagePack readers name Ntl. The direct
callees in the byte visitors format "tuple struct Ntl". The two fields in
each ParentVaultState retain "tuple struct UsdcNtl". This agrees with the
outer readers in RE-010-i3925-vaults-ntl-json and the MessagePack
comparisons in RE-010-i3925-vaults-rmp-pairs.

VaultOwnership now exposes a distinct Ntl(u64). Existing integer, array
and rejection rules come from read_ntl. The wire representation stays the
same. Code constructing the public field must use Ntl. GuardError still
models the error category and offending value, without formatter text.
The bin visitor accepts a numeric first byte as a fraction and refuses a
second byte as a newtype. Tests cover lengths 0 and 1, all 256 second
bytes at lengths 2 and 3, plus u64::MAX and the endpoint in map and array
form. Follower fixtures cover accepted records and rejected inputs.

## Static replay

Run from the repository root with Python 3.12, pyelftools 0.33 and
Capstone 5.0.7. No captured code is executed.

```sh
p=research/work-items/RE-001-i3925-vaults-u8-visitor-bindings
python3 -O -B "$p/verify.py" >work/vault-byte.log
cmp "$p/offline.log" work/vault-byte.log
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --locked --offline -j2 --target-dir work/obj
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --locked --offline -j2 --target-dir work/obj --test checkpoint_compression -- --ignored
```

The inputs are the pinned rustc 1.95.0 serde_core 1.0.229 unplaced
bodies and relocation lists from RE-005-node115-wave20-serde-core-census.
Zero the six complete .text FDE extents together before deriving any
placement. Their catalogued anchor names and addresses are supplied.
Use three bands by increasing address, choosing one copy of each named
sibling in each band. Each field is an existing zero four-byte compiler
slot with addend -4. Decode the original instruction and insert S - P - 4.
The final comparison uses no masks.

* d is the nearest matching fat pointer to each of two disjoint sibling
  descriptors. Require agreement of Hip3DeployerFee and MmFees for
  Ownership, ValidatorHardPolicy and TotalWithdrawal for ParentVaultState.
  Each text has five candidates.
* Four siblings agree on v (Expected table), l (invalid_length),
  p (value.rs line 1096 column 17) and g (indirect call slot). Check the
  table header, method body, format string and relative relocations.
* a is a byte rejection helper selected by the outer reader's newtype
  literal and length. Require three disjoint call sites across two other
  FDEs for each type per band. Check the byte load, stack result slot,
  type-error format, shared formatting sink, zero-sized visitor vtable,
  and exact formatter literal and length.

The initial UsdcNtl hypothesis left offsets 124 and 125 different in
each Ownership body. Inspecting those failed calls led to the Ntl
hypothesis. The revised replay derives both alternatives from other
frames with all six target spans unavailable. This is a retrospective
cross-check. The initial comparison is retained with its body digest.
The original link fields account for 220 differing bytes in 1,401.
All 57 placements together leave zero differences. A separate +8 shift
of each reference fails comparison. offline.log contains each placement,
before and after offsets, hashes and negative results.

These comparisons do not establish a unique linker rule, independent
helper-body identity, ownership of the rest of the reader, or a complete
component. The original masks and prior registrations remain available.
No duplicate window or gate credit.

## Evidence

Change types: non-ui

Test results: macOS arm64, Rust 1.95.0, 314 tests passed and one ignored
in the package run. The explicit synthetic host LZ4 test passed separately.
See cargo.log for the command, per-suite result lines and focused cases.

Proof of change: the wrong-type control reproduces the base field mismatch.
All six corrected predictions match the Linux x86-64 target.

Runtime logs: offline.log and cargo.log in this packet. Static ELF reads
and native tests of the independent Rust implementation only.

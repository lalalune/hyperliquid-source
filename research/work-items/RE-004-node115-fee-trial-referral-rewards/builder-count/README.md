# RE-004 #3913 fee registry pre-write count

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 62093a1469a6071d0364ec3e142564d6344d6568. This supersedes the
parent packet's ten-entry interpretation and the RE-004 fees closure role
label. Historical records remain intact. RE-010-node115-builder-approval-source
already models the raw writer. The separate decimal registry used directly
by src/hl-node/src/engine.rs::approve_builder_fee diverged.

## Evidence

Change types: non-ui
Test results: 73 passed per profile with rustc 1.95.0, existing Cargo.lock.
Proof of change: before.log shows the updated integration test against base
lifecycle.rs rejecting entry eleven. after.log records both corrected runs.
Runtime logs: offline only, see trace.txt and checks.log. make doctor reported
analysis ready, make verify passed, make catalogue-check reported unrelated
README.md drift. No shared catalogue changes.

ELF VAs in trace.txt include readelf FDE extents and the RELATIVE writer
binding from 0x55f4480. After user entry resolution at 0x3c1a5e5, the saved
r8 word selects zero removal before count. Nonzero loads row+0x98, sets
cx=0x13c and branches unsigned above 10 directly to the status store at
0x3c1ad86. Equality falls through. No builder equality exception precedes it.
Compact lookup at 0x4553fd0 uses 20-byte comparisons. On hit the wrapped
32-byte slot gets only its +24 fee replaced at 0x3c1ab7b. On miss the
16+4 key and fee go to 0x4549b40, whose increment at 0x4549c02 addresses
map+24 (row+0x98). Zero miss returns 0x1a2, hit decrements count at
0x3c1abb4 after removal. Tree removal branches separately to 0x3901f10.

## Reproduce

From root, GNU binutils 2.42, Linux x86-64. For before.log use the new
integration test in a checkout of the base with the integration filter
`--test integration fee_trial_referral_claim_and_builder_cap_match_node115`.
The fixed cases distinguish JA from JAE, reject replacement as well as
insertion without mutating the registry, and isolate last-byte differences
in both keys across delete, absent delete and refill.

```sh
p=research/work-items/RE-004-node115-fee-trial-referral-rewards/builder-count
bash "$p/trace.sh" | diff -u "$p/trace.txt" -
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml
cargo test --offline --locked --release --manifest-path src/node115-fees/Cargo.toml
make verify catalogue-check
```

## Limits

The flat map cannot distinguish an empty user row from an absent one.
Valid decimal rates only. No mapping from raw words to floats, physical map
ABI, outer balance gate, runtime, compiled comparison or new registration
claimed. Engine test loops over the exported maximum, now eleven. Its
hardcoded message mentioning the eleventh rejection needs owner follow-up.
Next check the signed summary gate before writer invocation.

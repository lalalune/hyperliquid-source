# RE-012 #3927 · Node #115 replica creation results

Linux x86-64 node-runtime, worker part-node-runtime-09, base
`2f595b75da23335a110a9ba310425353710f28f2`. Static input
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The [trace](trace.txt) checks actual .eh_frame bounds, linear instruction
decoding and immediate branch boundaries in eight selected FDEs. At
0x507ad0a the res adapter tail-jumps to 0x59227c0 (end 0x5922998).
Tag 15 selects the other field writer. On the successful branch the ok
descriptor precedes the response field, which reaches 0x4d8e0a0 through
0x5086930. Its signed table at 0x914de4 takes tags 2 and 7 to
0x4d8e3a5 and 0x4d8e4a0. The type writer reads pointer and length at
descriptor +16/+24. Relative relocations resolve the distinct strings
createVault and createSubAccount. Both arms increment the result pointer
once and pass it to 0x506d150. The common return checks for error before
closing the object.

0x506d212 supplies 20 bytes to 0x4e1c250 with 42 bytes of scratch.
The quoted writer clears the trim flag and calls 0x2eabb50 through
slot 0x64e4d08. Its prefix and lowercase table agree with the
[existing hex analysis](../RE-017-node115-replica-response-source/README.md).
The verifier mutates the authenticated image in memory below the digest
check, redirecting tag 2 to tag 7 and separately shrinking 20 to 19.
Both fail for their specific semantic reason.

## Reconstruction and limits

The [dispatch](../RE-017-node115-replica-success-dispatch/README.md) and
[RE-010 emulated results](../RE-010-node115-order-cancel-replies/json-vectors.tsv)
predate this change. The new work implements two missing successful outputs
in src/node115-replica-response-json/src/entry.rs and checks the complete
entries in tests/creation.rs. The 20-byte payload is modeled as an address.
The same all-zero input checks label separation and preservation of leading
zeros. The other cases use the archived mixed-byte and final-byte-one results.

This std-only crate uses lib.rs for fixed hex and Full row callbacks and
record.rs for the outer record with caller-provided clock and action data.
Those units are unchanged. info-api and node115-raw-response-translation
use the text writer. Downstream exhaustive matches may need the new variants.
Six of fifteen successful tags now have typed output. No raw-tag parser,
action execution, allocation ABI, complete CFG or compiler identity is claimed.
0x59227c0 is a semantic lead only. No registration or gate change requested.

## Evidence

Change types: non-ui

Test results: [offline.txt](offline.txt) records Linux x86-64 Rust 1.95.0
checks on the base plus these edits. With only creation.rs added to the base,
the creation test fails to compile with E0599 for both missing variants.
The original emulated.rs is pinned by RE-010. An initial edit failed its
manifest check and was restored before testing the separate file.

Proof of change: Both new entry cases agree with the archived outputs.
Ten integration tests pass per profile. Only project Rust ran.

Runtime logs: [Static replay](trace.txt) and [offline tests](offline.txt).
Run from the repository root with Capstone 5.0.7.

```sh
p=research/work-items/RE-012-node115-part-node-runtime-09-proof
d=src/node115-replica-response-json
make doctor
make verify
python3 -B "$p/verify.py" >work/replay09
cmp work/replay09 "$p/trace.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --manifest-path "$d/Cargo.toml" -- --check
cargo +1.95.0 clippy -j2 --locked --offline --all-targets --manifest-path "$d/Cargo.toml" -- -D warnings
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$d/Cargo.toml" --release
```

For the negative build, extract the base crate and vector into work/base09tree
with git archive, copy tests/creation.rs into its tests directory and run
`cargo +1.95.0 test -j2 --offline --locked --manifest-path work/base09tree/src/node115-replica-response-json/Cargo.toml --test creation`.

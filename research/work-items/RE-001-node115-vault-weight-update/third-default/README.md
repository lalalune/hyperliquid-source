# RE-010 #3925 vault third-store default

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 97f2d3c2e8434a4bb08020f3f75ba14512ed4723.

## Evidence

Change types: non-ui

Proof of change: RE-004-bole-user-reply-115 observed the static writes.
The weight crate previously required an external third store. Its new
ThirdValue::default constructs the empty ring with three opaque trailing
fields. The last four padding bytes are unwritten. Layout is compiler
specific. The field widths model writes, with no economic interpretation.

Runtime logs: offline.log records the amount call at ELF VA 0x44a95da via
0x64e6498 to 0x369a210, fallback selection at 0x369a35e and the relative
relocation at 0x64fb8b0 to the initializer. File state at +56 is 3.
This identifies the stored function pointer independently of once dispatch.

Test results: propose vaults registration for complete FDE
[0x3714110,0x3714141), 49/49 exact bytes twice, no masks, relocations
in the generated function, calls or external data references. Body SHA-256
4eecc2cc07ca00e5c0a282a907ba2d27a5fd9d532b30d3f787dd17d91300458f.
Raw object function hex follows each reverse False label in offline.log.
A store-first C layout has 32 differing bytes. All 49 low-bit mutations
are detected. Nine tests and 1,152 prior sequence cases pass per profile.

## Reproduce

From repository root with versions and source hashes in tests.log, default
linker and unchanged lock. Replay uses rustc --edition=2021 -O --crate-type=lib
--emit=obj on lib.rs and compares the entire dedicated symbol section.

```sh
p=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
python3 -B $p/third-default/replay.py
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
PYTHONPATH=tools python3 -B $p/amount-sequence/replay.py
sha256sum -c $p/third-default/MANIFEST.sha256
```

Static analysis and independent Rust only. No gate requested. Once dispatch,
concurrency and the complete lookup remain open. Next compare address
selection and eager fallback access for ring and tree hits and misses.

# RE-007 #3916 · Place six #115 margin tier writers from their table peers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested checkout `572e03b117fd1e41787b7f2e5fb08e672868310d` plus this packet only.
Worker part-risk-60. Static offline evidence for risk.

## Evidence

Change types: non-ui

Test results: Python verifier passed on Linux AMD64 with Rust 1.95.0, Capstone
5.0.7 and pyelftools 0.32. Three Rust release tests passed. `make doctor` passed.
`make verify` failed independently on the digest of
`src/node115-agent-erase-state/nonce.rs`. Before the checkout refreshed from
`f7af0efa5b74dcab057d07570eaa72276c5af13e`, verification had stopped on
`../../../tools/node115_lu_bintableinit_caller_6sites.py`. Neither path was changed.

Proof of change: Six existing [wave 2](../RE-007-i3916-risk-margin-table-serde-wave2/)
rows previously excluded 264 relocation bytes. The [lower binding check](../RE-007-i3916-risk-tier-bindings/)
left those operands unplaced. This packet predicts all 66 fields and accounts
for all 227 unequal bytes. Coordinator candidates for placement upgrades only,
with zero new windows or gate changes.

Runtime logs: [offline.log](offline.log) contains object hex, real ELF RELAs,
peer xrefs, helper hashes, original target hex and comparisons. [tests.log](tests.log)
contains the release result and independent verification failure.

| Table peer | Tier FDE | Writer | Raw equal | Equal after placement |
|---|---|---|---:|---:|
| 0x274e5a0 | 0x274f5c0..0x274f71a | FallibleWriter | 302 | 346 |
| 0x274e900 | 0x274f300..0x274f5b2 | Vec | 646 | 690 |
| 0x38b5d80 | 0x38b6bc0..0x38b6d1a | FallibleWriter | 310 | 346 |
| 0x38b60e0 | 0x38b66d0..0x38b6982 | Vec | 656 | 690 |
| 0x4d713c0 | 0x4d72350..0x4d724aa | FallibleWriter | 311 | 346 |
| 0x4d71b30 | 0x4d724b0..0x4d72762 | Vec | 656 | 690 |
| Total | | | 2881 | 3108 |

## Replay from repository root

```sh
p=research/work-items/RE-007-node115-part-risk-60-proof
make doctor
make verify  # independent failure above
python3 -B "$p/verify.py" >work/r60-replay.log
cmp "$p/offline.log" work/r60-replay.log
CARGO_TARGET_DIR=$PWD/work/r60/clean RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps" cargo +1.95.0 test -j2 --offline --locked --release --lib --manifest-path src/node115-risk-margin-table-serde/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier runs the locked release probe build with two jobs and a no-op
linker for post-ThinLTO objects. The library derives serde for the wire row
(two Cell u64 fields and NonZeroU8), implements map iteration and converts
between table and wire rows. The binary instantiates both MessagePack
writers and JSON with the Linux jemallocator. The crate pins serde 1.0.229,
rmp 0.8.14, rmp-serde 1.3.0, serde_json 1.0.154 and tikv-jemallocator 0.6.0.
Only the tier MessagePack instantiations receive placement credit here.

## Observations and inference

The verifier parses .eh_frame, checks full instruction consumption and local
direct jump boundaries, and authenticates both unlinked functions and all
six target FDEs against wave 2. It selects bindings before comparing any tier
body. The peer pairing is an inference from the neighboring table copies.
A table peer supplies its own direct call destinations. The verifier matches
complete callee hashes to the [rmp](../RE-002-node115-rmp-encode-link/)
and [alloc](../RE-002-node115-sort-reverse-link/) linked records for 17 of
18 helper bindings. These are role witnesses, with no assumption of a single
rmp version across the target.

The exception is the middle FallibleWriter integer call at 0x38b5fbc.
[Point](../RE-006-node115-orderbook-hyperliquidity-points/) at 0x38bce40
shares both length calls and the string helper, then calls 0x3d517e0 after
each field name. The 626-byte helper compares rdx with 256 and 65536
and stores markers cc through cf. This supports unsigned encoding and
independently selects the address. Its full source identity remains open.

The table peers load margin_tiers at 0x5f6d7e, 0x7a05b1 and 0x9169da.
Following that key, skip MarginTierSerde only where present, then require
the three complete object strings in order. This distinguishes identical
literal runs elsewhere. The Vec writer refers only to maintenance_deduction.
Each pair uses 18 PLT32 calls and four PC32 data references. Compare the
signed field to S + A - P with A = -4 and local direct binding for PLT32.
All intervening bytes compare literally. No target operands enter the
prediction, no executable is patched and no final mask remains.

Each FDE rejects a changed opcode, 11 changed displacements, truncation,
a foreign copy of the same literal and a different unsigned writer.
Three further controls exchange same-size map and array helpers.
The checks cover 93 rejected inputs.

## Limits

An exploratory build of the Vec tier collect_seq gave 1116 bytes against
844 at 0x224a250. A scratch-only no-inline trial on SerializeSeq::end gave
924. Neither is used as proof. The Vec table peers supply xrefs only.
Their earlier [CFG mismatch](../RE-007-risk-margin-vec-writer/), unwind
equivalence, transitive dependencies, JSON, conversion paths and original
whole-program link remain outside this result. No captured program ran.

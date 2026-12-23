# RE-005 #3912 action-wire 05 — named numeric identifier dispatch

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf. The packet and implementation
are in the same commit. No external reference source.

## Evidence

Change types: non-ui

Proof of change: Before this change src/node115-action-enum-variant-matchers/src/lib.rs
accepted names and packed result words. The separate node115-msgpack-number-identifier
model required choosing an anonymous Copy. ActionVariantSet::decode_number now
selects that existing Rust dependency from the same set used for from_bytes.
The manifest and lock add only this local MIT crate. Existing adversarial_115.rs
covers names, aliases, invalid text and packing. Two new unit tests connect
the numeric branch to those names and check errors and consumption.

### Observed static edges

| Set label | Decoder | GOT slot | Dispatcher | Unsigned visitor | Table | Entries |
|---|---|---|---|---|---|---|
| Perp | 195c140 | 64e2ef0 | 3408270 | 444fd10 | 7cd198 | 16 |
| Short114 | 1bfca70 | 64e4998 | 3408ab0 | 4690720 | 7d565c | 114 |
| Tag18 | 1c2d2c0 | 64e4b20 | 3486dd0 | 4683380 | 7d452c | 18 |

Addresses are hexadecimal VAs. offline.log records 15 extents checked against
the signed PC-relative start and range in .eh_frame using the FDE TSV as a
locator. Capstone decodes each entire range linearly. Each decoder has two
direct calls to the byte matcher, one to the string matcher and a RIP-relative
call at +0xa2 through an R_X86_64_RELATIVE slot. Each dispatcher calls the
unsigned visitor at two sites. The unsigned ja exits above N-1. On fallthrough
the signed dword at table + 4*i selects a block relative to the table base.
All 148 blocks store (i << 8) | 9 and return. The verifier compares each
name's index to both immediate stores identified by RE-010-enum-variant-matchers-115/names.tsv
(298 references, some shared). In particular setDeployerFees and setFeeScale
share 0x2ba5840 and word 0x0909. Index 16 fails despite 17 Perp spellings.
Each in-memory control redirects index 9 to a valid index 10 block. The same
comparison rejects all three without relying on a digest failure.

### Inference and limits

The common decoder binds the three name pools to N3, N4 and N5 respectively.
These are model labels. This joins two existing RE-010 results, including
RE-010-action-msgpack-number-identifier-115, with fresh static checks.
The verifier uses prior name-to-store attribution and the existing normalized
marker contract. It does not rederive string paths, execute the ELF, prove
every decoder path reachable, or reconstruct formatting, signing or an entire
wire stream. Alias serialization remains unknown. No byte identity, masks,
new registerable windows or gate changes. Next trace a serializer for tag 9.

Test results: 9 matcher and 7 dependency tests pass on x86_64 Linux with
rustc 1.95.0. rust.log contains stdout. The 149 rows exercise five unsigned
forms each, plus separate first-invalid, wide, signed and truncated cases.
Run from repository root with the indexed artifact.

```sh
p=research/work-items/RE-005-node115-part-action-wire-05-proof
s=src/node115-action-enum-variant-matchers
python3 "$p/verify.py" > work/aw05-replay.log
diff -u "$p/offline.log" work/aw05-replay.log
export CARGO_TARGET_DIR=$PWD/work/aw05-target
for crate in "$s" src/node115-msgpack-number-identifier; do
  cargo +1.95.0 test --offline --locked -j2 --manifest-path "$crate/Cargo.toml" -- --test-threads=1
done
rustfmt +1.95.0 --edition 2021 --check "$s/src/lib.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. make verify passed artifact and import checks then failed
before edits in verify_packets.py. Boat's interrupted upstream update left
RE-010-i3912-action-traits-clone-debug/harness/action_traits_crate/src/deploy.rs
empty locally. On origin/main ee38fbde8dec62a8a014d28f7267553dfddc16a7 its SHA-256
matches the manifest (ea34c329fb30f3828fbe2ea0df416ab10b91344915d9381e30ac46b1ee4022f8).
The two crates and names input were unchanged upstream at that comparison.
Initial compilation needed test imports, now fixed. cargo +1.95.0 fmt
--manifest-path src/node115-action-enum-variant-matchers/Cargo.toml -- --check
flags existing wrapping in tests/adversarial_115.rs. The edited unit passes.
Full suite and sync deferred to integration.

### Integration through the action-wire crate

RE-005 #3912, base `ff4c2be6165a1fe20b0302e4d527e6c555825c46`.
The matcher dependency introduced by `1cce530c75f` was absent from
`src/action-wire/Cargo.lock`. Cargo refused the locked signer tests
before compilation. Resolving the existing path dependencies offline
added one local package and its edge from the enum matcher. No dependency
versions or manifests changed.

The [integration log](integration.log) records the failure, resolution,
locked tests and Clippy. A new run of `verify.py` checked all 15 FDEs,
148 numeric entries and 298 name references against the same node #115.
The output matches `offline.log` after the version header, including
all three rejected table mutations. These checks do not determine which
Perp alias is serialized.

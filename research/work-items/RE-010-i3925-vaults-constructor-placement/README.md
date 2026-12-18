# RE-010 #3925 | Vault creation and cleanup calls

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. Reference 3de8d09e1d plus the sibling
RE-010-i3925-vaults-drop-placement packet. Can the constructor's fourteen
displacements be recovered with its target body entirely withheld?

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 (59807616e). Reuse the two locked release builds from
[drop placement](../RE-010-i3925-vaults-drop-placement/README.md)
or run from repository root with those dependencies cached.

```sh
set -e
d=research/work-items/RE-001-i3925-vaults-deposit-output-drop
p=research/work-items/RE-010-i3925-vaults-constructor-placement
for packet in "$p" "$d" research/work-items/RE-010-i3925-vaults-drop-placement; do
  (cd "$packet" && sha256sum -c MANIFEST.sha256)
done
export RUSTFLAGS="-C save-temps" CARGO_BUILD_JOBS=4
for i in 1 2; do
  export CARGO_TARGET_DIR=$PWD/work/v13/b$i
  cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$d/harness/Cargo.toml"
done
python3 "$p/check.py" work/v13/b1 work/v13/b2
```

ThinLTO, opt-level 3, overflow checks, 256 codegen units for l1.
Initial capture used `--write`. Paths can affect the local executable
digest. Replay compares the linked images to each other and checks
the reproducible bodies and records. No binary execution.

## Observations

* One complete FDE [0x44ae320, 0x44ae805), one masked hit in .text.
  Both builds reproduce the 1,253-byte RE-007-node115-vaults-identity-batch-2
  object and relocation fields even with the expanded DepositOutput enum.
  The unplaced object has 1,200 equal bytes, 1,197 outside relocation fields.
  After placement all 1,253 bytes agree without masks.
* Each prediction is repeated after replacing the complete target caller
  with zeros. The lockup pair (20.0, 86400.0) occurs once in .rodata.
  Four occurrences of binary64 0.1 survive a content check. The distinct
  fee-scaling function 0x44896f0..0x448a362 loads one of them at
  0x44897df, selecting 0x4593e0. See RE-004-node115-fill-fee-scaling.
* Each rebuilt destructor has five masked hits. The nearest complete
  hits to this constructor give 0x44e0b60 for both Vault drops and
  0x44e1250 for the deposit result. The next .text FDE is 0x44ae810
  through 0x44af2e1 exclusive. Exactly one RELATIVE slot points there.
  GLOB_DAT names memcpy at 0x64df508. The follower collector supplies
  sdallocx, unwind and panic bindings as in the sibling packet.
* records.json binds the object fields, inferred roles, alternative
  destinations, placed digest, target FDE and exception bytes. Each
  signed displacement is destination + addend - field VA. offline.log
  lists all fields. The eleven incorrect alternatives, fourteen individual
  placement perturbations, one-byte shifts, truncation and single-bit
  corruption at each position fail raw equality.
* The linked CIE and FDE agree after moving the indirect personality
  reference, CIE backlink, initial location and LSDA pointer. The 33-byte
  LSDA agrees including its terminating filter. Metadata addresses are
  observed. There are no vtable relocations in this body.

## Inference and limits

Locality of cleanup functions, adjacency of the deposit core and sharing
the commission constant with the fee path are layout hypotheses validated
for this caller. The deposit function in the harness is a signature stub.
No identity is claimed for its body, dynamic providers, exception behavior
or helper integration. This is a comparison only. The earlier constructor
entry is inline in the root registry, outside the vaults shard. It remains
unchanged and no new window, physical bytes or gate is requested.

Next compare the 2,769-byte deposit core starting at 0x44ae810, especially
its error return before the constructor selects the Vault drop path.

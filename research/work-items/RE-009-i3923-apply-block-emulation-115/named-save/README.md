# RE-009 #3923 ABCI named save and inner return

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a37b6668ebe2a2a0aa8883a0d26d0005ddebd19d. Independent MIT Rust
in src/node115-abci/src/apply_block_115.rs with existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: the named frame encoder and publisher previously had
no apply writer for the inner save. ApplyBlockEngine115::write_named_snapshot
captures height, requests the auxiliary result first, encodes the named
frame, submits its active bytes with the periodic filename and returns
that same allocation alongside the auxiliary result and captured height.

ELF VAs, full FDE hashes, instructions and raw mismatches in target.log.
The two snapshot publishers reach 0x4e35e90 and 0x4e363c0 via 0x4e49960
and 0x4e45a30. Both workers read height from state +0x28, pass it in
RDX with state +0x1108 or +0x1c78 in RSI to slot 0x64e61d0 and spill it
to stack +0x48 directly after the 24-byte output at +0x30. The writer
takes the periodic slice from the third capture. Its result at +0x50
precedes the 32 bytes from +0x30 in the final record. Byte labels decoded
from both return paths reject redirecting the +40 store to +24.

At 0x4e4b010 and 0x4e4b480 the named encoders get the initially empty
vector and options 00 04 00 01 00. The success tag is 0x8000000000000004.
Slot 0x64e09e8 gets pointer, length and periodic slice. A nonzero return
branches away. The normal return preserves capacity, pointer and length.
The two RELATIVE addends resolve to 0x38c2e00 and 0x15024a0 respectively.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
rustc 1.95.0 (59807616e). From repository root:

    d=research/work-items/RE-009-i3923-apply-block-emulation-115/named-save
    bash "$d/replay.sh"
    cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test named_checkpoint --test snapshot_publication --test apply_block_emulation_115
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Implementation and comparison

Runtime logs and test results in checks.log. The sibling shallow-tree-split
reader authenticates the target. The existing RE-009-node115-abci-closure
named-checkpoint/index-values.rmp oracle has SHA-256
d1b8fbb3837106a82a4d53456deea4667678f59dc6fd30c33e83288a038d6357.
Six heights including zero and u64::MAX, all 74 child failure positions
and sink failure at each height. Rust propagates errors as Result. Native
unwind, clocks, reporting, TLS scheduling, child codecs, auxiliary storage
ownership and filesystem effects remain outside this comparison.

## Results and limitations

Target-to-target raw agreement 622/686 worker bytes and 1048/1134
writer bytes, no normalization. No independent compiled match, registry
or gate request. Static inspection and synthetic offline callbacks only.
Next connect the primary vector to the linked history writer.

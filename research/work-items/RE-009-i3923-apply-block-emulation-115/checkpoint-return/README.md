# RE-009 #3923 ABCI checkpoint return

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 222005b74705fb0168d685e548a49d5494a5edfb. Independent MIT Rust
in src/node115-abci/src/apply_block_115.rs. No dependency or lock changes.

## Evidence

Change types: non-ui

Proof of change: the two apply paths previously exposed only a 128-byte
array at result +0x78. ApplyBlockReturn115::checkpoint now interprets
it, and PostApplyCheckpoint115::write supplies the reverse operation
for the post-apply hook. See target.log for ELF VA FDE hashes and bytes.
Calls at 0x5a05fc9 and 0x5a077e1 select the two bodies. Both take the
output pointer in RDI (saved in RBX), height from state +0x28 in R15.
The early replay path writes only the high-bit niche. The normal path
initializes that niche at stack +0xa8 and overwrites it on checkpoint.

## Implementation and comparison

Track distinct labels for each byte of the serializer result at RSP
(0..55), height (56..63), linked result at +0x180 (64..95) and state
digest at +0x130 (96..127). Decode actual operands in the saving,
assembly and return moves. Both final copy sites per selector give
the same mapping including the qword spanning the end of the descriptors
and the height within one 16-byte copy. No mask. Labels assume normal
helper returns and preservation of saved locals across intervening calls.
For helper roles see the engine selector and sibling history packets.
The opaque bytes have no ownership semantics in this adapter.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, GNU
readelf 2.42, Capstone as in target.log and rustc 1.95.0 (59807616e).
The replay uses the sibling shallow-tree-split ELF reader.

    p=research/work-items/RE-009-i3923-apply-block-emulation-115/checkpoint-return
    bash "$p/replay.sh"
    cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Results and limitations

Runtime logs and test results in checks.log. Compare all four byte
mappings at seven heights and 256 byte patterns, swapping digest bytes
as a negative control. Reject a colliding descriptor without writes.
Absent encoding preserves the caller's unspecified tail. Only replay
is known to leave that tail untouched in the native selector.
Static only. No captured execution, machine-code match, unwind closure,
allocator model, registry or gate request. Next connect publication to
the two map descriptors before constructing the checkpoint result.

The retained differential log used the test build directly while Cargo
was linking the rest of the crate. Equivalent to replay.sh with the
following library argument (s=src/node115-abci):

    --extern node115_abci="$(ls -t "$s"/target/debug/deps/libnode115_abci-*.rlib | head -1)"

The source digest in checks.log identifies this experiment only.

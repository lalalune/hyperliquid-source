# RE-005 #3907 · Where does Msg tag 2 end?

Serialization fork, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a9d4dd29048563c73e84539fa8c589f4761f2a2b.

## Reproduce

From repository root with the logged tools run

    d=research/work-items/RE-005-node115-part-serialization-29-proof/msg-header-arm
    bash "$d/run.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Static ELF analysis and local Rust only. Replays sibling msg-dispatch
comparisons on both optimized objects. Reports agree. Source hashes
are snapshots. Runtime logs: offline.txt with checkout prefix removed.

## Evidence

Change types: non-ui

Proof of change: src/node115-bincode-container-codec/src/lib.rs previously
stopped at the Msg tag. decode_msg_step now consumes tag 2 through return.
Pending is a reconstruction boundary for the six remaining payloads.

The table at ELF VA 0x604ba4 selects 0x2b6b104 inside the caller FDE
[0x2b6aea0,0x2b6bae9). Both calls restore the saved reader from r14.
0x2b6b10c calls 0x2cd7830 (see parent-rows). Result word 1 bypasses
the header. Otherwise 0x2b6b16a calls 0x2cdc130 (see header-return).
Its 2^63 sentinel takes the same error path via 0x2b6b19f. Success
at 0x2b6b68b packs the header and joins 0x2b6b8d7. Address bytes land
at +0x178 and the two limb groups and trailing byte at +0x130..+0x170
inclusive. No subsequent reader access. Field roles remain inferred.

## Comparison and limits

Test results: 43/43 debug and release. tests/msg_header_arm.rs covers
all seven selectors, both parent returns, 74 truncations with exact
deficits and remaining slices, charge failures and an invalid final tag.
The direct and timeout fixtures charge 213 and 230 respectively.
Shared checks on the preceding checkout reported a perp_trade_limits.rs
digest mismatch and stale research/catalogue/components.json.

All normal branches from tag 2 to RET visit 199 distinct target
instructions across three paths. Six altered call or branch displacements
rejected. The compiled step has 105 instructions visited and five paths
including prefix failure and pending. Its relocations select the same
reader roles in order plus memcpy on success. No byte comparison of
the partial caller, masks, ABI, unwind, linked identity, registration
or gate claimed. The msg-dispatch error helper mismatch remains.
Next trace the payload after the same tail at 0x2b6b0cf for tag 4.

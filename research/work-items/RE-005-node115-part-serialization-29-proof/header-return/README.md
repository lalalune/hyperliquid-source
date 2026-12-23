# RE-005 #3907 · Which parent consumes the final option?

Serialization fork, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b576f9a1e3068c4e1e0e29eddca5e600cf313a9f. Change types: non-ui.
Independent Rust in src/node115-bincode-container-codec/src/lib.rs and
tests/header_return.rs. Runtime logs: offline.txt (checkout prefix removed).

## Reproduce

From the repository root at this change with logged tools run

    d=research/work-items/RE-005-node115-part-serialization-29-proof/header-return
    bash "$d/run.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Static analysis and local Rust only. The script compares two optimized
reports using the ELF access and dump routines from optional-qc.

## Evidence and implementation

Proof of change: decode_through_parent stops at the timeout vector.
decode_header_2cdc130 now continues to the wire boundary on both arms.
The log retains the full ELF VA FDE [0x2cdc130,0x2cdc7d1) and three direct
calls decoded on instruction boundaries from their enclosing FDE starts
at 0x282daa0, 0x2831880 and 0x2b6aea0. No exhaustive caller claim.

The direct success edge 0x2cdc299 to 0x2cdc41d jumps from 0x2cdc457 to
0x2cdc64e, bypassing the option. Timeout success at 0x2cdc39e enters
0x2cdc45c, passes the saved reader in r12 and calls 0x232b370. Its
2^63+2 error takes the cleanup call at 0x2cdc55c before common error
packing at 0x2cdc3ca. Success copies 104 bytes to output +0xa8..+0x110
(exclusive end) and jumps to the epilogue. Cleanup role is inferred.
See optional-qc and parent-timeout-map for the two nested wire layouts.

## Results and limitations

Test results: 37/37 in each locked profile. All 256 direct suffix bytes
remain intact. Empty timeout rows still require a tag. With one timed
and one optional row, charge peaks at 410 before settling at 399.
Limit 409 stops after the noncanonical length at wire offset 137.

Four displacement controls rejected. The static walk enumerates normal
branches to RET from each parent call, counting both sides of cleanup
tests. The object factors parent dispatch into a separate function.
Its four paths include two without the option and two with it, one
dropping the parent on failure. Counts describe syntactic paths only.
22 same-offset raw bytes across 510 compiled and 1697 target, no masks.
Layout, timestamp representation, linked calls, relocations, indirect
cleanup, unwind and whole ELF remain open. No registration or gate.
Next trace the success continuation at 0x2b6b68b in the third caller.

# RE-008 #3928 · Signer-weight sort allocation and cleanup

Staking on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and Rust base e9b8f002e6707d3883326de4a19cf44f1c11fb75.
Static comparison of the parent MIT owner projection and Rust 1.95.0
sysroot. No production changes or target execution.

## Reproduce

From the repository root with GNU binutils and Python 3.12, assertions on.
The log includes tool versions, source digests and both raw bodies per pair.
The script disables linking of the comparison object.

    make fde-index
    p=research/work-items/RE-008-staking-signer-rows-3dbfff0/signer-sort-allocation
    bash "$p/replay.sh" >work/allocation.log
    cmp "$p/offline.log" work/allocation.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test snapshot_jailing --test signer_weights_115

## Evidence and comparison

The sibling signer-sort-dispatch build produced a 295-byte wrapper for
276 target bytes. Keep the same Rust files, specify eight bridge codegen
units and use the default ThinLTO import limit downstream. Four bridge
units produced a 276-byte wrapper but a 1699-byte drift body. Eight keep
all three complete sections together. Two fresh builds agree.

| ELF VA range, exclusive end | Raw equal | Placed equal | Fields |
| --- | ---: | ---: | ---: |
| 0x3bcb9a0..0x3bcbb02 | 326 | 354/354 | 8 |
| 0x36f4e20..0x36f4f34 | 245 | 276/276 | 8 |
| 0x3e8e7a0..0x3e8ee33 | 1639 | 1683/1683 | 11 |

Follow owners to the map constructor, then its sort symbol to distinguish
the second monomorphization used for tree construction. At 0x3bcbabf
slot 0x64e92c8 points to the wrapper. The wrapper selects stack storage
through 128 rows, then heap storage at 129. The size calculation at
0x36f4e33..0x36f4e56 takes max(ceil(n/2), min(n,250000)).
0x36f4e9f uses malloc slot 0x64df480. Both size and null failures call
handle_error through 0x64df498. Drift runs at 0x36f4ec7. Heap cleanup
uses sdallocx slot 0x64df4a0 on return and unwind. The latter has two
resume calls, distinguished by the 129-row branch at 0x36f4f09.

The checker verifies FDE ranges, RELATIVE bindings and the resume PLT.
Use S-4-P for emitted PLT32/GOTPCREL fields with slot VAs for GOT.
No masks. Each section rejects a changed entry, a changed byte preceding
the final relocation and a displaced first referent. Four focused tests
passed. Addresses are target-derived. No independent placement prediction.

## Remaining gaps

Connect the existing node115-coll-w12-36f4e20 dependency to this signer
path without counting it twice. No gate requested. The allocator bodies,
unwind tables, rest of the tree path and whole-image identity remain
outside this comparison. Next verify the cleanup landing pad through
the wrapper's LSDA and compare the compiler frame instructions.

# RE-007 #3920 · Paired account checks in two DEX scans

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main c1b791b53 plus the batch 2 and 3 registry changes.
All coordinates below are ELF virtual addresses.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) includes the four previously covered index lookups in the existing logic check, both new builds, six corruption controls and the crate tests.
- Proof of change: [Comparison](records.json) measures both 384-byte functions, 0x2c774c0 and 0x560f890. [Source](scan.rs) uses the integrated scan loop with projected layouts and call boundaries.
- Runtime logs: [Static comparison and Rust tests](offline.log). No node execution.

From the repository root run

```sh
make fde-index
python3 -B research/work-items/RE-007-node115-dex-registry-logic-byte-matches/verify.py --self-test
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-1/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
objdump -d -Mintel --start-address=0x2c774c0 --stop-address=0x2c77640 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x560f890 --stop-address=0x560fa10 artifacts/node/115/hl-node
```

## Observations

In the first copy, 0x2c774dc compares lengths and on mismatch passes
5 and Location 0x648b978 to slot 0x64e4ea8. If it returns the loop uses
the shorter length. At 0x2c77548 the first lookup takes the +0x60 field
of a 0x510-byte row and a copied 20-byte key. A missing result selects
0x64fda80 after the initialization check. A nonzero word at +0x20
short-circuits, otherwise 0x2c7758e checks +0x188 of the parallel 0x200-byte
row. Once exhausted, a third lookup and the final +0x20 test decide the
result. The second copy uses two distinct lookup destinations. Both sets
of twelve destinations, including the shared LazyLock references, are
checked independently of masking.

The explicit loop guard and back edge in the crate retain the observed
branch shape. A single while-let loop produced 397 bytes locally. Only
the matching builds contribute bodies.bin. All 672 bytes outside 24
four-byte object PC32, PLT32 and GOTPCREL relocations agree. 686 of 768
raw bytes agree. Of the two windows zero are raw-equal and both are
relocation-qualified. The verifier checks repeat builds and rejects
shifted ends, changed opcodes and changed displacements.

## Limitations

The helper maps, interior mutability, empty state, reporter implementation
and Rust names are projections. The shape and ordering of the calls are
measured. The concrete state types, diagnostic behavior, helper code, data
placement, vtables and integrated ELF remain open.

Across the eight requested FDEs coverage is six including
0x4201750, 0x42017d0, 0x2753a70 and 0x446b3f0 already registered via
the Wave 5 consolidation. The 139-byte 0x2753a70 performs Exchange
asset division. The two 514-byte collectors at 0x2cf9fd0 and 0x2cfa1e0
are unmatched. Next reproduce the iterator handoff to 0x2375e90 and
0x237eb90 and the subsequent sort and deduplication. No gate change.

## Independent replay

The concurrent [user-state scan packet](../RE-007-node115-dex-registry-user-state-scan/)
landed first in c2990f4fa. Its two window IDs are retained. The integrated
crate loop and the separate iterator implementation produce identical
768-byte compiler outputs, including object relocation placeholders.
Run the two verifiers and compare their outputs with the commands in
the offline log. The crate replay checks each decoded reference and
contributes zero additional registered windows. The two implementations
also show that the machine code alone does not determine the original
source iterator or borrow types.

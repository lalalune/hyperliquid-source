# RE-009 #3910 · Partial map cleanup during checkpoint directory cloning

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3ec973d625a1aced38545d4d46000651ed099323. Static ELF VAs.
Can a concrete BTreeSet<String> clone account for both failure calls
in each recursive subtree and the actual destructor bodies?

## Evidence

| Scanner call | Recursive clone | Partial map drop | Outer set drop | Iterator | Raw clone + map |
|---|---|---|---|---|---|
| 0x25d4004 | 0x245ff70 | 0x2472d50 | 0x2472d50 | 0x24495b0 | 1079 + 186 |
| 0x59ffb14 | 0x5223620 | 0x51b6100 | 0x524ebc0 | 0x51ded00 | 1077 + 184 |
| 0x4468fa4 | 0x391def0 | 0x392f780 | 0x392f780 | 0x3909c40 | 1081 + 186 |

[Prior finite placement](../../RE-002-node115-btree-clone-link/README.md)
left destructor identity open. Compare the [outer drops](../set-unwind/README.md).
The middle clone calls 0x51b6100 at +0x47b and +0x4a2. Replacing either
destination with the scanner's outer drop fails. Both implementations
reach the same iterator twice. The other two scans share their actual
map and set destinations. This supports the concrete key and zero-sized
value layout without identifying unique application types.

## Reproduce

From repository root with Rust 1.95.0, Python 3.12, binutils 2.42 and
the cached dependencies of the existing home-error-cleanup Cargo.lock

```sh
bash research/work-items/RE-009-node115-checkpoint-scan-calls/clone-cleanup/build.sh
```

## Implementation and comparison

Change types: non-ui
Test results: Two links agree on clone, map drop, set drop and iterator
sections and linker records. The probe forces emission only. No captured
program ran. The initial clone-only probe emitted a 949-byte map cleanup.
Retaining iterator next and set destruction makes the 196-byte helper
available. The earlier iterator body discrepancy remains open.
Proof of change: 3237/3615 clone and 556/588 map bytes equal before
placement. All 4203 agree after binding 34 and 3 four-byte fields per
pair, without masks. All 4203 single-bit controls fail equality.
The five source Locations per clone include map.rs 269:63 and node.rs
694:9, 698:9, 670:9 and 240:77. Full paths and both assertion messages
agree. Clone LSDA matches for all 92 bytes including the null type entry.
The source FDE adds four trailing zero CFI padding bytes. Drop CFI matches.
Runtime logs: [Static replay](offline.log) includes complete code, frame
records, imports, data and helper slots. Rust library sections retain
the [copyright](../../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../../RE-002-node115-std-census/rust-LICENSE-MIT).

## Limits

Existing dependency windows only. No new registration or gate requested.
Target helper slots are fixed inputs. Their internals, dynamic bindings,
CIE identity and complete scanner identity remain open. Next trace the
scanner LSDA to distinguish clone failures from post-clone cleanup.

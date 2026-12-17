# RE-010 · #3919 · Perpetual resting quantities by side

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `8e5c836fd428db0278924fae5cbf56552a7730f4`. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [upper audit](../RE-010-i3919-exchange-upper-closure/ranges.json)
left 0x4483860..0x448391d bracketed. The [closing-size reconstruction](../RE-004-i3908-b4-order-and-position-values/harness/l1/src/closing.rs)
left the callee behind slot 0x64e8ba0 unimplemented. [resting.rs](resting.rs)
reconstructs that FDE. One new exchange comparison, 189 bytes, 171 raw equal,
169/169 equal outside five four-byte RELA fields. No placed operands.

### Caller and allocation

At 0x2ef3f79 the caller passes R12 and the side to
[exchange trade limits](../RE-010-node115-exchange-perp-trade-limits/README.md)
via 0x64e5b20 → 0x447fe90. At 0x2ef3f85 it adds 0xa8 to R12, copies
the 20-byte user, reloads the asset, passes the same side and calls
0x4483860 via 0x64e8ba0 at 0x2ef3faa. The path at 0x2ef3fed subtracts
RDX from absolute position size. The trade-limit routine itself takes
the +0xa8 field at 0x4480107 and calls the same account lookup at
0x4480139. These two uses of the same exchange reserve state support
allocating the side projection to exchange. The already registered caller
belongs to assets. Its bytes and the three vendored callees earn no credit
here. Original module ownership and the economic meaning of RAX remain open.

### Observations and assumptions

The outer lookup uses a 20-byte key. Missing user, empty inner map and
absent asset return (0,0). A singleton compares the full key at +0x40.
Multirow lookup uses seeds at +0x38/+0x40 and checks the resulting index
against the count at +0x10. The selected row has stride 72. At 0x44838ee
and 0x44838f3 the two loads use offsets 8 + 8×side and 24 + 8×side.
These coincide with the side and budget words in the
[quantity update](../RE-004-node115-quantity-notification/README.md).

The bid/ask names follow the caller model. Only sides 0 and 1 are in
scope. NonZeroU64 is a layout hypothesis that puts the value before
the key. The function never reads that field. No native nonzero invariant
or right to cast arbitrary bytes to Row is inferred. Extra map consumers
keep hashing, probing and account lookup out of line. They carry no
reconstruction claim.

| Object offset | Kind | Verified target |
|---|---|---|
| 0x12 | PLT32 | IndexMap::get FDE 0x47171f0 |
| 0x54 | PLT32 | u64-width hash FDE 0x47172c0 |
| 0x65 | PLT32 | IndexMapCore::get_index_of FDE 0x3ed2d10 |
| 0xb0 | PC32 | Location 0x6493b30, indexmap/src/map.rs 762:26 |
| 0xb9 | GOTPCREL | .got 0x64df620 → panic_bounds_check 0x1680cbf |

The build remaps the local vendored IndexMap 2.10.0 directory to the
capture's vendor prefix so the complete Location filename, line and
column match. The verifier follows the object's pointer relocation and
the ELF RELATIVE record independently. It also checks the fixed bytes of
all three called object sections against the exact FDEs. Those secondary
checks do not certify the helpers' internal relocations or crate versions.

Test results: Both offline tests pass, including users differing only at
byte 19 and assets differing above bit 31. Two fresh release builds agree.
All 189 single-byte changes and 16 further corruptions fail. The global
overlap check produced no output before and after registration. Identity
remains open. A follow-up is the neighboring 650-byte bracket at 0x4483920.

Runtime logs: [offline.log](offline.log) records the static checks.
[bindings.json](bindings.json) and [rebuilt.hex](rebuilt.hex) preserve
target and unmodified object bytes. No captured code ran.

```sh
p=research/work-items/RE-010-i3919-exchange-resting-side
python3 "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/rest-tests
python3 tools/byte_window_overlaps.py
```

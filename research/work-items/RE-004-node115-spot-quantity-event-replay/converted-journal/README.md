# RE-004 #3908 — Converted spot journal before quantity removal

Component assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `3625d893bb85081ffb771197eaf0ebedee535765`.

## Reproduce

From the repository root with work/ available, run

```sh
d=research/work-items/RE-004-node115-spot-quantity-event-replay/converted-journal
bash "$d/run.sh" > work/converted-recheck.log
cmp "$d/offline.log" work/converted-recheck.log
cargo test --offline --locked --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
```

See offline.log for the input and generated case hashes, tool versions,
raw comparison results and GNU objdump -Mintel -dw listing. The script
builds only independent Rust with rustc --edition=2024 -O. Python imports
the parent event replay and the sibling spot-twap-view-units interpreter.
Both perform their static checks against the same authenticated ELF.
No captured code runs.

## Evidence

Within event FDE [0x2d301b0,0x2d3082e) in ELF VAs, follow the converted
path from 0x2d30465. Feed the 120-byte return of the view interpreter
to the event interpreter at the call at 0x2d30479. The copy through
slot 0x64df508 at 0x2d3058a has size 0x2c8. The length store at
0x2d30593 precedes the direct call to 0x2d2d020 at 0x2d305ab.
The branch at 0x2d305b8 checks its result after that store.
See the parent packet for the event call map and formatting stubs.

## Implementation and comparison

Previously the converted continuation exposed removal but omitted the
converted record. In src/node115-spot-scalar-conversions/src/indexed.rs,
SideTwoAccounts::journal_conversion now joins indexed pair resolution,
the existing scalar and context conversion, append and two-store removal.
ConvertedEntry retains the supplied status separately from the asset.
This models successful formatting, stable lookups and successful allocation.

The deterministic seed is 3908. Compare 14 edge cases for pair 7,
tokens 3 and 4, size precision 2 and quote precision 8. Include
tag 200 and general formatting, grown and spare capacity paths.
Compare [0,16) plus [16,24) for present price, [56,57), [64,127)
and [152,192) byte for byte. Require 0xa5 elsewhere in the Rust
destination. Native pointers, string descriptors, inactive bytes and
padding are excluded from the native comparison. Asset and supplied
status are checked separately in Rust.

## Results and limitations

Each fixture exercises a short pair table before successful conversion.
Check two appends and a subsequent miss with the same key in both
stores. This sequence is an integration check of reconstructed removal
priority. The native event interpreter stubs removal and supplies one
record per fixture. The 14/14 fixtures passed both comparisons. The negative replay changes key byte 152 and must
fail at that offset. No native function identity, two-build comparison,
allocator, formatting, relocation or unwind closure claimed. No gate
or registry change requested. Next trace status construction into
the converted record for the tag-200 path.

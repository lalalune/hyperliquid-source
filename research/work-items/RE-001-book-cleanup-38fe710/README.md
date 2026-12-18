# RE-001 #3906 · Two book record cleanup paths

Foundation allocation, rust-core dependency. Does the third field have its
own absence check, and can one build explain both choices of map helpers?
Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 2de79fe31a. No gate requested.

## Reproduce

From the checkout root on Linux x86-64, with fresh build names, run

```sh
p=research/work-items/RE-001-book-cleanup-38fe710
bash "$p/build.sh" first
bash "$p/build.sh" second
rustc +1.95.0 -Vv
c++filt --version | head -1
python3 -c 'import elftools,sys; print(sys.version.split()[0], elftools.__version__)'
sha256sum src/node115-base/src/l1_map.rs research/work-items/RE-001-node115-l1map-sampler/jem.rs
python3 -B "$p/census.py" work/first work/second
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.sh uses direct rustc, three codegen units and ThinLTO with the
repository allocator declarations. The linker is true. No executable runs.
offline.log records versions, inputs and comparisons. The comparator reuses
the ELF readers from RE-001-map-evm-state-378eb40. Add --write to retain the
raw object sections and census. On an unregistered base use
`python3 -B "$p/register.py"` then `make catalogue`.

## Evidence

ELF VAs, full half-open FDEs. Each caller uses rsp+0x70 both on the normal
path and while unwinding. census.json records the caller bytes, complete
target bodies, object symbols and offsets in bodies.bin and every operand.

| FDE | Caller | Calls | Raw equal | Outside fields |
| --- | --- | --- | ---: | ---: |
| 0x38fe710..0x38fe7ac | 0x38cef40 | 0x38cf0e7 and 0x38cf39b | 121/156 | 120/120 |
| 0x38fe7b0..0x38fe84c | 0x38cfd70 | 0x38cff17 and 0x38d01cb | 121/156 | 120/120 |

Both first pass +0x60 to 0x392f8e0 and free storage at +0 when capacity
is nonzero, scaling by eight. At +0x40 the sentinel 0x8000000000000001
skips a map. Both paths then pass +0x20 to another map destructor, by
tail jump normally and call on unwind. The first body uses 0x38ef560 and
0x38ef150, the second 0x38ef6f0 and 0x38ef2b0. Their imul instructions
give paired ring/tree widths of 224/216 and 208/200 respectively.

## Implementation and controls

The pending and trigger layout hypotheses follow these widths and the
BookUserState and UserStateSerde leads in RE-008-node115-vendored-p02-decoders.
state.rs models cleanup only. The 120-byte record, eight-byte set keys,
ring representation, enum payloads and scalar types are layout inferences.
The two marker types leave market identity unresolved. Changing the
optional map to a required map preserves record size and yields 135 bytes
in both cases, missing the guarded cleanup.

Both clean builds emitted two distinct STT_FUNC symbols with independent
map relocations. Their unplaced bytes coincide. Each root has nine four-byte
PLT32 or GOTPCREL fields with addend -4, all checked against the target,
including GOT bindings and the resume import. Exchanging the map destinations
passes a masked comparison but fails the operand check. One flipped bit at
every byte, a shifted window and both length errors also fail. Both 36-byte
LSDAs agree exactly. FDE checks compare the range, augmentation and CFI
apart from placement fields and four extra trailing DW_CFA_nop bytes in
the second object FDE (56 versus 52 bytes). Both FDEs are in census.json.

## Limits

Two relocation-qualified roots, zero raw-identical, zero unmatched in this
selected pair. No helper or twin reuse credit. The set helper has 14 differences
outside relocations over 730 bytes. The two pending helpers compile to 506
versus 388 bytes, the two trigger helpers to 447 versus 349. Their lengths
and hashes are retained. Allocator, panic and resume implementations, helper
unwinding, linked placement and whole-ELF identity remain open. No virtual
dispatch observed in either root. Next compare the ring and tree drop
inlining separately against 0x38ef560 and 0x38ef150.

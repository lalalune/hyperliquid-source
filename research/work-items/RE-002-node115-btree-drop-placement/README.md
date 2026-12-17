# RE-002 · Finite BTreeMap and IntoIter destructor placements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the newly located iterator calls reproduce the 292 original
collection destructors? All **41,495 bytes** agree after finite
placement, up from 40,036 unlinked bytes. Target equality selects
every winning address. There are no independent caller predictions.

| Call destination | Caller FDEs | Equal before | Equal after |
|---|---:|---:|---:|
| IntoIter::dying_next | 238 | 34,977 | 36,311 |
| IntoIter destructor candidate | 54 | 5,059 | 5,184 |

## Inputs and reconstruction

[Replay](rebuild.py) checks the original [collections census](../RE-002-node115-collections-monomorph-census/)
from `1be086991fa0c2cfed7c72961074473ba3140f56` against saved
Rust 1.95.0 release ThinLTO objects. The first selection failed
because the common module prefix covers 280 BTreeMap destructors and
12 IntoIter destructors. The replay checks both concrete symbol
families explicitly. It requires the recorded symbol, whole source
section hash, original field offsets, kinds, addends and exact FDE
extent. The outputs keep the original pre-Wave-20 IDs.

The [enum replay](../RE-002-node115-wave20-enum-link/) supplies the
checks for 206 independently linked and 40 relocation-qualified
dying_next helper FDEs. Replaying another three finite helpers from
the [mono report](../RE-002-node115-wave20-mono-link/) gives 249
direct candidates. Of the 238 calls, 205 select an independently
linked helper, 31 a relocation-qualified one and two a finite one.
Repeated references to one compiler symbol share a single address.

A separate group calls an IntoIter destructor, whose compiler
implementation invokes dying_next twice. Excluding all measured
FDEs, screen .text FDEs between 100 and 4,096 bytes and check their
instruction boundaries via the [objdump replay](../RE-002-node115-driftsort-main-placement/).
The first direct call must be within 32 bytes of entry. It and one
more direct call must reach the same verified iterator address. These
constraints leave 233 candidates. Any code satisfying that pattern
can be a candidate. It is insufficient to establish a concrete Rust
destructor specialization or the source type of an application.

## Negative results and controls

The first 1 MiB locality hypothesis misses 12 callers. Their trial
counts and digest of the sorted local candidates remain in the
[comparison](finite-comparison.json). Searching the full two sets
uses 71,844 trials. Each candidate starts from zeroed compiler
operands, computes each binding plus −4 minus the field VA, and
requires unmasked full equality. There are 355 PLT32 and 63 GOTPCREL
fields. The [allocator replay](../RE-002-node115-vecdeque-growth-link/)
verifies the sdallocx slot separately. Choosing another valid address
breaks every match, changing 1,320 positions in total.

Only one selected direct callee has the probe's exact unlinked
compiler hash. The other 237 have different helper implementations.
For 54 nested placements, the 42 selected helper bodies have verified
call patterns and unknown concrete implementations. They receive
no credit. The [caller archive](finite-code.bin) covers only the
measured FDEs. Original layouts, the complete Rust call graph and
whole-node equivalence remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-btree-drop-placement
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_collections_monomorph_census_115 -v
python3 -B -m unittest discover -s tests -p test_wave20_sysroot_mono_115.py -v
make verify catalogue-check
```

Use `--deps` for an existing locked collections build's
x86_64-unknown-linux-gnu/release/deps. Two saved Rust builds and GCC
16.2.1 and 13.3.0 for the native wrapper replayed identically.
No captured program was run. The Rust sections retain the
[copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

# RE-001 #3906 · JSON EVM user tuple and the ambiguous key

Foundation / vendored serde_json. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ab001cbd19. Which of the two hex-keyed tuple seeds agrees
with both the sequence caller and the map value path?

## Observations

The .eh_frame FDE spans [0x3f4f0b0, 0x3f4f4cb). ELF VAs are shown.
The wrapper at 0x3c75790 calls 0x3773a20 at 0x3c75881. This visitor
calls the seed at 0x3773ac6 and collector 0x3cbf7f0 at 0x3773b9a.
The seed reads the key via 0x3fd1e90 and the value via 0x3fdede0.
In the map visitor 0x3758b60, calls at 0x3758c82 and 0x3758d98
reach 0x3f4a880 and the same collector. The map helper calls 0x3fdede0
at 0x3f4a90d.

The probe augments the MIT [EVM row model](../RE-001-node115-foundation-json-evm-user-rows)
with the auxiliary Event reader from [the book pairs](../RE-001-node115-foundation-json-book-pairs).
Without that consumer both seeds compile to 1005 bytes. With it both
are identical for 1051 bytes. Even the two key-specific Expected
formatters qualify against 0x38db600, referenced from 0x647bf90+24.
Both reach "a tuple of size 2" at 0x7a0390. The type alone cannot
be recovered from these bytes.

The User caller qualifies at 475/504 raw and binds the User seed
at operand +0xa7. The CValidator caller has 506 bytes and the operand
at +0xa8. This favors User within these two models. The 179-byte map
helper qualifies at 164 raw. Its operand +0x8e references exactly the
same compiled EvmUserState visitor as the seed's operand +0x27e.
That reader now qualifies at 2307/2527 raw with the same aggregate
default. This result does not distinguish individual field defaults.
The caller, value reader, map helper and 117-byte Result cleanup
already have registrations. Only the seed earns one window.

## Comparison and gaps

Two independent builds agree on all 16 inspected codegen units.
One complete STT_FUNC, 948/1051 raw, 939/939 outside 28 four-byte
PC32, PLT32 and GOTPCREL fields, all addends -4. No raw-equal claim.
[census.json](census.json) retains the bindings and exception table.
[offline.log](offline.log) records controls and helper comparisons.
Replay checks both key models, all displacement mutations, a one-byte
shift, opcode corruption, CFI and LSDA. It excludes CIE personality,
FDE CIE reference, initial address and LSDA address from raw unwind
comparison and checks the personality slot separately.

peek_error misses at 207/102 compiled/target bytes. The read.rs
location differs at 597 versus 570, column 9. Absolute paths,
source-level type identity, downstream helper closure, linked image
and component identity remain open.

## Reproduce

Run from the repository root with new output paths, x86-64 Linux,
rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions, pyelftools,
Capstone 5 and GNU c++filt. The prior packet supplies the locked offline
dependencies. Both builds use ThinLTO, 16 units, overflow checks and
v0 symbols. Only the object files and ELF are inspected.

```bash
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-json-evm-user-pair
bash "$base/build.sh" work/evm30
bash "$base/build.sh" work/evmrepeat30
bash "$p/build.sh" work/ep30a work/evm30
bash "$p/build.sh" work/ep30b work/evmrepeat30
bash "$p/build.sh" work/ep30c work/evm30 control
python3 -B "$p/rebuild.py" work/ep30{a,b,c} >work/repeat-evm30.log
cmp "$p/offline.log" work/repeat-evm30.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

For a fresh capture supply --write to rebuild.py before running
census.py --register and make catalogue.

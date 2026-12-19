# RE-009 #3910 · Why does an archive block reject a binary payload?

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base f8b2d5e869. Static comparison of one complete function.
Only reconstructed Rust tests run. No gate request.

## Evidence

All coordinates are ELF virtual addresses. The [archive reader](../RE-009-node115-archive-block-reader/)
0x1968f20..0x196beff checks the length against remaining input at
0x196954b. On the path with dl zero it stores begin, end and zero
at 0x1969568..0x1969584. The direct call at 0x196958f reaches
0x183e710..0x183eecf, FDE 0x1087f08. This is the binary payload
specialization of the five-field visitor. The ordinary MessagePack
array has its own path in the parent.

* Empty input to the visitor reaches 0x17fbb40 with index zero
  and the diagnostic at 0x641ef90. A short read of the declared
  byte count fails earlier at 0x19695d5.
* Otherwise 0x183e783 zero-extends one byte. At 0x183e79d the
  EvmBlock deserializer 0x22ebab0 takes that unsigned value.
  Its sole straight-line return calls the error constructor
  0x18be120 and writes tag 2 at 0x22ebb33. The branch at 0x183e7c8
  therefore falls through to propagate the error. The caller's
  initial count of zero excludes overflow here.
* The remaining generated field visits and cleanup are present
  even though that first error prevents this caller from reaching
  them. Calls at 0x183e877, 0x183e8f8, 0x183ea77 and 0x183eb42
  correspond to receipts, system transactions, read-precompile
  calls and the optional address. Missing-field diagnostics use
  indices 0, 1 and 4. The 288-byte system entries are dropped via
  0x2327e80. The 40-byte receipt loop calls 0x2310540 both normally
  and on unwind. The header release at 0x183ed8f uses slot +32.
  The register calls at 0x183ebd5 and 0x183ec31 use the memcpy GOT
  load at 0x183ebc6.

Inference from the call and the compiled visitor type is that bin8,
bin16 and bin32 expose unsigned byte elements. A binary wrapper around
an otherwise valid array cannot supply the first enum. The [envelope
test](../../../src/node115-db/archive-block/tests/binary_payload.rs)
checks the three markers, all 256 leading bytes with and without four
successors, empty and truncated payloads, and a valid array before
and after wrapping. It uses scalar fixtures for later fields.

## Implementation and comparison

[build.sh](build.sh) uses the locked MIT [RE-008 harness](../RE-008-alt-state-type-decoders/harness/evm/).
The original 1,988-byte negative in [census.json](census.json)
inlines system iteration and calls vector cleanup for receipts.
[Item](item.rs) preserves the element representation and Deserialize
behavior while keeping element destruction out of line. This models
the observed call boundaries. It makes no claim about source wrappers.
Keeping the probe driver in a separate crate gave a 1,997-byte trial
with an indirect receipt call. Building them together gives a direct
call and the target unwind register allocation.

Two clean builds give identical [unplaced text](bodies.bin) and
records. One of one complete bodies is relocation-qualified, zero
raw-equal. 1,812/1,983 bytes match raw and all 1,795 outside 20 PLT32,
16 GOTPCREL and 11 PC32 fields match. Each is four bytes with addend
−4. The registry retains the original object bytes. The separate
S + A − P check uses observed destinations and verifies repeated
symbol bindings, the dynamic slots and resume PLT. The FDE search
finds just this start under the mask. Boundary shifts, truncation,
one bit flip per byte, every destination shifted by one, and swapping
the two 114-byte vector visitors fail.

The CIE at 0x103d604 uses personality slot 0x64efa28. CFI and the 148
LSDA bytes at 0x1a4b38 match. The arity record, Expected vtable
0x641ce90 and serde_core overflow Location 0x642e2b8 match including
the referents of their single relocated slots. Path remapping uses
the observed target prefix for value.rs line 1096 column 17.

Of 15 distinct direct Rust callees, 12 agree outside their own
relocation fields. The tree destructor 0x247ce10 is 418 versus 96
bytes, block body 0x188f050 is 366 versus 446 and map 0x1896930 is
224 versus 297. No callee is counted again. Callee relocation and
unwind closure, runtime header vtable selection, nested conversions
and whole-ELF layout remain open. Next compare the three destructor
specializations with the archive reader build in one compilation.
This covers the last proved missing row in the [pinned inventory](../RE-009-i3910-storage-inventory-owners/).
Its candidate set omits other possible owners.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
59807616e, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7 and pyelftools
0.33. Both builds use release optimization, ThinLTO, 16 codegen
units and overflow checks. The linker is disabled for the probes.
[offline.log](offline.log) records the comparison and controls.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-bin
for i in a b; do
    bash "$p/build.sh" work/final85$i
    python3 -B "$p/census.py" work/final85$i >work/replay85$i.log
    cmp "$p/offline.log" work/replay85$i.log
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/archive-block/Cargo.toml -j4 --target-dir work/archive-tests85 --test binary_payload --test envelope --test variant_bytes
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

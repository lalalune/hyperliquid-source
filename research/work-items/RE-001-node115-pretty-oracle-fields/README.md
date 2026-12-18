# RE-001 #3929 — JSON variant fields for a rate curve and two oracle maps

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 4afce5e6d6. These three previously unattributed residual-ledger-s3
rows are allocated to foundation as vendored-crates dependencies. No
first-party credit or progress change. The bounded question is which
values the pretty serializer writes under y, o and s.

## Observations

Complete .text FDEs, exclusive ends and calls in ELF VA hex. Raw target
hex, differences, caller paths, iteration strides, displacement bytes,
resolved operands and frame programs are in census.json. bodies.bin
contains the three compiler-produced object functions in row order.

| Range | Caller site | Key literal | Value call | Raw | Outside relocations |
|---|---|---|---|---|---|
| 4732950..4732a74 | 46b6e89 | y at 7d9f8a | 44942a0 | 248/292 | 248/248 |
| 4733130..47332bb | 46bad65 | o at 7da15c | 45ef2b0 | 355/395 | 355/355 |
| 4733480..4733608 | 46bad7b | s at 7d9f8c | 4618510 | 352/392 | 352/392 |

Each calls 4713ba0, writes colon and space and references the two
unreachable branches at vendored serde_json/src/ser.rs 747:42 and
664:42. The two Locations map to SerializeStructVariant::serialize_field
and SerializeMap::serialize_value with raw_value enabled. All three
callers of interest check the returned RAX before continuing.

* 46b68e0..46b735b loads r at 46b6d72 and calls 4593400 with nine
  fields. The y call receives RBX+0x58. The first word equal to 2^63
  selects null. Otherwise 44942a0 writes min_rate, max_rate, kink_rate
  and kink_utilization through 4647370 with offsets 0, 24, 48 and 72.
* 46b9320..46bae39 loads TT at 46bad05 before calling 4593400 with
  three fields. Calls at 46bad52, 46bad65 and 46bad7b pass offsets
  8, 56 and 88. The latter two prepare a tree or split ring iterator
  on the stack. At offset 201 in the o writer two LEAs scale by nine
  and then eight. At that offset in the s writer IMUL scales by 56.
  The downstream collectors use different tree steps and key writers
  but share 46b4230 for values with fields m, n, r, k and c.

## Inference and comparison

The shapes agree with SetBole::Reserve and TT in
src/node115-alt-trading-action-serialize/src/vote_global.rs. Probe types
model the observed layouts, using String and u64 in place of transparent
keys. Exact source names and validation rules remain unresolved. The
measured code specializes the vendored field method on those types.
The iterator model is adapted from RE-001-node115-pretty-entries (MIT).
No capture bytes are used for compilation or placement.

An exploratory single-unit release build inlined the collectors into
1706 and 1653 byte functions with an initial 40-byte value model.
With the 48-byte value and outlined collect_seq the writers still lost
the key length and error check (387 and 384). Taking the key and struct
field function addresses preserved those paths. The measured Rust
1.95.0 release build uses one codegen unit, checked overflow, ThinLTO,
the existing jem_abi probe and the inline attributes in specialize()
on temporary copies of serde_core 1.0.229 and serde_json 1.0.154.
These are probe settings. The crate graph is a comparison harness.

Two clean builds agree on all three bodies and records. Zero raw-equal
bodies, three relocation-qualified, 955/1079 bytes raw and 955/955
outside 31 PC32, PLT32 or GOTPCREL fields (four bytes, addend -4).
The verifier checks each operand against its destination, literals and
panic Locations against object data, and the panic GOT relocation.
Every non-relocation byte is individually perturbed and rejected.
Perturbing a displacement survives the mask and fails the destination
test. CIE and CFA programs agree with no LSDA. Shortening the unwind
range and swapping the map functions fail. The probe test checks both
map backings, both strides, maximal count and absent and present rates.

Helper extents differ, in probe vs target bytes. Key 517 vs 520, reserve
127 vs 142, rate record 272 vs 334, string collector 1461 vs 1963, index
collector 1345 vs 1851. No helper credit. Nested relocations, caller
closure, other xrefs, vtables, final layout and whole-ELF unwind remain
open. Next test the field population needed to reproduce 44942a0 with
its four separate entry calls.

## Reproduce

From repository root on x86_64-unknown-linux-gnu, rustc 1.95.0
59807616e, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7, GNU c++filt
2.42. Only the independent Rust test runs. Target analysis is static.

    D=research/work-items/RE-001-node115-pretty-oracle-fields
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/oracle-fields-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Use a fresh work directory. Generation adds --write to the census
command and --register to register.py before make catalogue.

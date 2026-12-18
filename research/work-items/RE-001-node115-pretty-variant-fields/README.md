# RE-001 #3929 — Pretty JSON struct variant fields

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference e673a5a506. Question: which code writes these fields of the
0x46b9320 and 0x46b68e0 dispatchers? Foundation allocation, vendored-crates
dependency. No first-party credit or gate change.

## Observations

Each row is an exclusive-end ELF VA range decoded from a complete .text
FDE and checked against an empty-attribution residual-ledger-s3 row.
census.json contains the raw target hex, every displacement, caller context
bytes and raw differences. bodies.bin holds the unlinked compiler output.

| Range | Calls | Key(s) | Value model | Raw | Outside relocations |
|---|---:|---|---|---:|---:|
| 4732280..47323b5 | 3 | t | u64 | 262/309 | 261/261 |
| 4732810..4732945 | 1 | a | u32 | 261/309 | 261/261 |
| 4732d20..4732e76 | 2 | t | string | 294/342 | 294/294 |
| 4733610..473373c | 2 | r s | u64 | 256/300 | 256/256 |
| 4733800..4733933 | 1 | m | u64 | 259/307 | 259/259 |
| 4733ea0..4733ff6 | 1 | c | string | 294/342 | 294/294 |
| 47340e0..473422b | 4 | s a e i | low bit | 291/331 | 291/291 |
| 4734230..473437a | 5 | q i scale d m | string | 287/330 | 286/286 |
| 4734530..473465c | 6 | w t u o o a | u64 | 256/300 | 256/256 |

Calls are direct E8 instructions within 46b9320..46bae39 and
46b68e0..46b735b. The scan checks both entire caller FDEs. For example
46b9e21 loads "scale" into RSI, EDX is five, and 46b9e35 calls 4734230
with the string pointer and length in RCX and R8. At 46ba155, RSI and
RDX instead carry the string words. The callee loads the fixed key "t"
at 7d9f88. At 46ba285 the value comes from RBX+16, and 47340e0 tests
bit zero before selecting true or false.

The two panic edges in every writer load 7db8e6 and the Locations at
6494348 and 6493ad0, matching vendored serde_json/src/ser.rs lines 747
and 664, column 42. The first is the RawValue arm of SerializeStructVariant
and the second is the RawValue arm of SerializeMap::serialize_value.
All call 4713ba0 for the key, then emit colon and space. Strings use
46708b0 between quotes, numbers use itoa and memcpy. This supports
dependency ownership of these specialized fields. The probe names are
mnemonics. Original field names, enum discriminants and nominal value
types remain unknown.

## Implementation and controls

The MIT probe wraps SerializeStructVariant::serialize_field on the
serde_json 1.0.154 pretty formatter with a mutable Vec writer. It models
the observed argument specialization and preserves Result where the caller
tests RAX. A pair of one-byte keys permits LLVM to specialize the length.
The extra decimal formatter keeps the itoa routines shared. The stock
16-unit exploratory build retained separate serialize_entry calls.
The measured build uses one codegen unit, release ThinLTO, checked
overflow, the existing jem_abi probe and inline attributes applied only to
temporary copies of serde_core 1.0.229 and serde_json. See specialize()
for the exact changes. These are build hypotheses.

Two clean builds agree. Nine disjoint targets have 2460/2870 bytes equal
raw and 2458/2458 equal outside 103 four-byte ELF RELA fields (PC32,
PLT32 or GOTPCREL, addend -4). Zero raw-equal bodies. Each target
displacement is resolved independently. The number function occupies
one source range shared by 4733610 and 4734530 with identical destination
lists. There are eight compiled functions and seven distinct unlinked
byte sequences. The t and c string functions have different constant
relocations. Swapping them fails the literal check. Each stable byte and
each displacement is separately perturbed. The former must fail comparison
and the latter must fail destination agreement despite passing masking.
CIE and CFA programs agree, with no LSDA. A one-byte range loss fails.
The Rust test checks escaping, empty input, zero, maxima and both flag
outcomes in the model.

The single compiled u64 helper matches two complete FDEs (4301950 and
46ef580) outside their own relocations. Both digit tables, overflow
Locations and GOT edges are checked separately, as are those for the
u32 writer 46ef430. These are per-function comparisons, with no claim
that one linked symbol occupies two addresses. The escape helper matches
outside its relocations. Its nested references remain open. Local key
and reserve helpers have different lengths (515 vs 520, 127 vs 142).
No helper credit here. Indirect calls use panic and memcpy GOT slots.
Library implementations, caller closure, other xrefs, final placement,
whole-ELF data, vtables and unwind layout remain open.

## Reproduce

From repository root on x86_64-unknown-linux-gnu with rustc 1.95.0
59807616e, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7 and GNU c++filt
2.42. The build runs only the independent test and reads the captured
ELF statically. Use a fresh work directory.

    D=research/work-items/RE-001-node115-pretty-variant-fields
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/variant-fields-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to the census command, then --register
to register.py before make catalogue. Next investigate optional string
fields 4732b70 and 47332c0, where the initial probes hoisted a writer
load across the null test.

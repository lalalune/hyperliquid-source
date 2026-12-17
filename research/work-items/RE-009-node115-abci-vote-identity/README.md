# RE-009 · Displaced vote-entry ownership

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static caller and cleanup reconstruction. The [earlier record model](../RE-009-node115-abci-maintenance-identity/tracker.rs) had a 96-byte displaced entry but did not explain the observed element sizes inside its collections.

## Native observations

| Record FDE | Normal drop | Unwind drop | Destination |
|---|---|---|---|
| `0x27606d0` | `0x2760b38` | `0x2760ba9` | `0x277d220` |
| `0x2760bc0` | `0x2761028` | `0x2761099` | `0x277d220` |
| `0x5afa7f0` | `0x5afacfd` | `0x5afadb0` | `0x5b18960` |
| `0x5afadd0` | `0x5afb2dd` | `0x5afb390` | `0x5b18960` |

The live destructor multiplies the first capacity by 104 at `0x277d27b`. At `0x277d31d..0x277d325` it multiplies the second by 32 and then by three. Replay does the same at `0x5b189bb` and `0x5b18a5d..0x5b18a65`. The two containers start at +0 and +32. The live iterator children use leaf and internal sizes 0x488 and 0x4e8 for the first container, 0x400 and 0x460 for the second. The 32-byte comparison at +64 in the record path does not require a destructor.

## Rebuild

[probe.rs](probe.rs) uses the existing [L1Map](../../../src/node115-base/src/l1_map.rs) with 32- and 20-byte keys and a common opaque 72-byte value. These key and value types are a layout hypothesis. The entry outputs are consistent with the [digest selection path](../RE-017-node115-digest-selection-transition/README.md). Neither field names nor the value's internal type follow from matching drop glue.

The [nested-map probe](../RE-002-node115-l1map-nested-drops/README.md) provides a reproducible way to retain the typed iterator boundaries. Without those references a trial outlined the tree drops separately. Retaining both `IntoIter::next` instances produced all eight whole functions for this layout. The cleanup probe uses Rust 1.95.0, two codegen units, overflow checks off and ThinLTO. [vote.py](vote.py) separately recompiles the four previous callers with the inferred container layout under their original three-unit profile with overflow checks on.

| Complete compiler function | Live / replay address | Raw equal live / replay | Fields per body | Placed bytes each |
|---|---|---:|---:|---:|
| Entry drop | `0x277d220` / `0x5b18960` | 334 / 338 | 7 | 362 |
| Second map unwind drop | `0x2777290` / `0x5b0e600` | 163 / 164 | 2 | 171 |
| First iterator | `0x24444f0` / `0x51dfbc0` | 906 / 906 | 8 | 938 |
| Second iterator | `0x2448aa0` / `0x51dda90` | 906 / 906 | 8 | 938 |

Each comparison starts with complete compiler STT_FUNC bytes and an authenticated target FDE. The [field list](compiled.json) covers only compiler RELA operands. A second comparison places those fields using the measured direct child, GOT, PLT and source-location addresses. All 4,818 bytes agree after placement without masks. Placement uses the captured linkage and is not an independent link-address prediction. The checks reject a changed opcode, detect a changed operand and demonstrate why the wrong iterator can pass a masked comparison. [Raw compiler output](bodies.bin) and [placed output](placed.bin) are retained separately.

Only the two entry drops and live second-map drop are newly registered. These 895 bytes are Rust core dependency code. The replay second-map drop and all four iterator FDEs were already registered and have no additional credit.

## Two consecutive results in the transition

The earlier probe discarded a unit result at line 174 and passed a Boolean at line 184. The call sequence alone does not establish the output types. [The new check](transition.py) follows the incoming output pointers into both callees. It also checks the two live calls to the watermark wrappers and the two inlined replay paths.

| Operation | L1 / ABCI live | L1 / ABCI replay | Observed output |
|---|---|---|---|
| Update pending row | `0x2daf740` | `0x4dbe1e0` | On replacement, offsets +0x2e6 to +0x305 copy the previous 8 + 4 bytes to the saved RDI before overwriting the row from the input at RCX. Another path clears the output's first dword at +0x443. |
| Process cutoff | `0x28ac490` / `0x28aced0` | `0x5376540` / `0x5376f80` | Each saves RDI in R13 and writes 16 + 8 bytes at +0x916 and +0x922. Its caller reads a capacity and pointer after restoring RSP and frees with a scale of eight. |

Both results use the same scratch address successively. In the replay L1 function, the first address is RSP + 0xd8 at `0x5afac7a`. After subtracting eight the second is RSP + 0xe0 at `0x5afacba`. There is no intervening consumption of the first result. The second output explains the allocation cleanup. See also [the existing-key path](../RE-017-node115-raw-pending-time-replace/README.md).

[transition.rs](transition.rs) models the first output as three opaque words and the second as a vector of eight-byte elements. The optional mode argument models the zero discriminant and unused register before the caller location. These types remain hypotheses. This version of the two 253-byte watermark wrappers reproduces all 209 bytes outside the eleven ELF fields per function, including cleanup and the lazy initialization branch. The verifier checks the fields against the actual call sites, locations and table addresses, and rejects opcode and destination mutations. These two windows [were already counted](../RE-009-node115-storage-abci-logic-byte-matches/README.md).

## Remaining differences

The [caller outputs](rejected.bin) still measure 1,256 bytes against 1,260 live and 1,455 against 1,491 replay. They fail the extent gate before normalization. The corrected layout establishes cleanup behavior but leaves the four caller identities open. No caller credit, execution of captured code or full block-state acceptance is claimed.

The [second build](transition.bin) keeps those earlier negatives intact. With the two revised call boundaries the live callers measure 1,262 bytes each. Both replay callers now measure the expected 1,491 bytes, but register allocation, copy order and branch layout differ. The [pending insertion experiment](clock.rs) uses a nonzero first word to model the 12-byte optional output. Its occupied and vacant paths retain separate bounds checks. Both 1,229-byte targets still differ in stack-slot allocation. [All comparisons and field lists](transition.json) retain these failures. Stack displacements are never masked.

```sh
p=research/work-items/RE-009-node115-abci-vote-identity
python3 -B "$p/vote.py" --out work/abci-vote-rebuild
python3 -B "$p/transition.py" --out work/abci-vote-rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See [offline verification](offline.log) for the captured results and repository-wide checks.

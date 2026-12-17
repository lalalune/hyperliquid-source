# RE-001 #3906 · Distinguishing two JSON date-time maps

**Comparison only, zero additional registry entries.** Main
0f2f8fb429 registered the remaining visitors while this work was
in progress. The [L1Map packet](../RE-001-node115-foundation-l1-map-serde-visitors/)
lists layout alternatives. This packet tests the assignments against
specific caller and helper edges. Do not register these windows.

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree b4817022ae. Can a real date-time decoder account for
the extra byte and the zero check missing from the 436-byte three-integer
candidate in [numeric rows](../RE-001-node115-foundation-json-numeric-rows/)?

## Observations

ELF VAs. A direct call at 0x3c88c22 in the FDE starting at 0x3c889f0
reaches [0x375be10, 0x375bfc5). After the call to 0x3f4bb00, +0xa7
checks the error tag and +0xae loads the next dword. A zero at +0xb2
exits to map construction. On insertion, +0x59 through +0x61 store an
eight-byte key, four bytes and eight bytes at offsets 0, 8, 12.
The growth call via 0x64e66a8 reaches 0x43bbf00 with stride 24 and
alignment 8. Failure of 0x3cb8ef0 leads to "duplicate key" at 0x79dce8.

The second call site at 0x3ca5b76 in 0x3ca5930 reaches [0x3759510,
0x37596c5). This visitor uses 0x3f4c9b0, 0x3f4b0a0 and 0x3cb60e0 for
key, value and build and grows through 0x64e6600. Its FDE is 0x120799c,
LSDA 0x2c4fe4, with the same CIE as the first visitor.

The first visitor FDE at 0x1207e34 references CIE 0x103d604 and LSDA 0x2c515c.
The replay compares the two complete unwind records except the CIE
personality pointer and FDE CIE pointer, initial location and LSDA pointer.
It checks the personality slot 0x64efa28, destination 0x5cad7b0 and
all 16 compiler exception-table bytes.

## Compilation, inference and controls

The independent Wave 3 SmallMap visitor has two separate Rust
instantiations here. One uses a transparent usize key and a newtype
around chrono 0.4.38 NaiveDateTime. The other uses a transparent u64
key and a struct with a required NaiveDateTime field named t.
The two post-ThinLTO symbols have identical bytes before relocation
but different relocation symbols for the key, value, growth and builder.
Each body is extracted separately. Neither receives a sibling's comparison.

Two relocation-qualified windows, zero raw-equal windows. Both builds
give 804/874 raw bytes equal and 794/794 equal outside twenty 4-byte
PC32, PLT32 or GOTPCREL operands. See census.json for offsets, addends,
symbols, bindings and differences, bodies.bin for compiler bytes and
offline.log for VA, extent, raw and unmasked equality counts. Changing
an opcode fails comparison. Changing the value call displacement or
swapping the visitors passes masked comparison and fails destination
verification. Both plain three-integer controls yield only 436 bytes.

Nine supporting comparisons are outside the lane and receive no registry
credit. From 0x375be10 the value path reaches next_value_seed (0x3f4bb00, 215 B),
deserialize_str (0x3fd2100, 316 B) and NaiveDateTimeVisitor::visit_str
(0x472e8c0, 350 B). The 32-byte Expected vtable at 0x647f458 has a
relocated fmt slot pointing at 0x46de210 (25 B), referencing
"a formatted date and time string". All four complete value-path FDEs match outside
the recorded fields. The 432-byte chrono format array at 0x6405668 and
its five relocated separators match the probe. This supports a naive
date-time interpretation beyond the row layout alone.

From 0x3759510 the separately compiled next_value_seed matches at
0x3f4b0a0 (182 B). It calls 0x40252f0, which tests a one-byte name
against 0x74 at +0x27f and calls 0x3fd2100 at +0x1bd and +0x37d.
The struct interpretation is inferred. Its decoder measures 1527 B
against 1647 B and is excluded.

The key reader 0x3f4ca70 calls 0x3ef3110 at +0x36. The latter matches
the compiled usize deserialize_number over 389 bytes outside relocations.
Vtables 0x646d730 and 0x647b270 both dispatch to 0x38db760 (25 B,
also matched), which prints "usize" from 0x94518f. The other visitor's
0x3f4c9b0 calls 0x3ef2dc0, whose vtables reach 0x38db960 and "u64" at
0x94518c. Both of these u64 helpers also match outside
relocations (389 and 25 B respectively). Both keys use deserialize_u64 on x86-64. This distinction
also applies to the five 0x3f4ca70 callers in numeric rows, whose u64
models only represent the key layout.

## Reproduce

Linux x86-64, Rust 1.95.0, ThinLTO, 16 CGUs, overflow checks, opt-level 3,
Python 3.12, capstone, pyelftools and GNU c++filt. From the repository root,
use two fresh directories. No executable under comparison is run.

```sh
p=research/work-items/RE-001-node115-foundation-json-time
bash "$p/build.sh" work/time5-5
bash "$p/build.sh" work/time5-6
python3 -B "$p/replay.py" work/time5-5 work/time5-6
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration add `--write` to replay, then run

```sh
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

The helper overflow Location at 0x647dd08 refers to serde_json/src/read.rs
570:9, while the build gives 597:9. The MapKey helpers are 175 B against
184 B at 0x3f4ca70 and 0x3f4c9b0. Concrete key type, builder identity, deeper helpers,
personality code, data placement and whole-component identity remain open.
No gate change. At +0x3b after the number call, the target preserves
rax in rcx and sets eax to 1 before testing cl. The build immediately
tests al. Next isolate cross-unit return-value propagation in that helper.

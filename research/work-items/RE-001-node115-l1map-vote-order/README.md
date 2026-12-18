# RE-001 #3906 · How does L1Map enter and order 304-byte vote rows?

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference d1188a2d78b139434588b25b5c7d45e8a0e916e4. Static only.

## Evidence

The [layout probe](../RE-001-node115-l1map-action-search/) leaves the
2,603-byte comparator open. Its 181-byte restricted order was enough to
recover a deque search, but a 240-byte key instead of 176 gave the same
search bytes. Here [entry.rs](entry.rs) instantiates the repository's
[base map](../../../src/node115-base/src/l1_map.rs) with the MIT
[validator vote type and derived order](../RE-001-node115-alt-vote-ordering/src/action.rs).
The nested maps use the ordering packet's iterator model. The 128-byte
value uses the [vote cleanup](../RE-001-foundation-vote-value/) layout
with nested map fields at +24 and +72. The caller establishes its extent.
Internal types and names are inferred. No Cargo graph is needed.

All addresses are ELF VAs. The call at 0x3691900 passes a 176-byte
copy to 0x3cc87b0. The occupied ring path indexes 304-byte rows and
advances 176 to the value. The entry calls 0x4555d80 at 0x3cc87e5.
Five calls at 0x4555dc2, 0x4555e49, 0x4555e6d, 0x4555eda and 0x4555eff
reach the same complete FDE [0x452b0a0, 0x452bacb). All five reference
the same STT_FUNC in the rebuilt search object, the closure defined in
L1Map::entry. This is the basis for foundation ownership. Variant names
below come from the Rust model.

* RDI points at the query, RSI at the stored row. The closure compares
  stored against query. It maps words through 0x800000000000000c to
  outer rank 5 and subtracts 0x800000000000000d for higher words.
  The seven offsets at 0x7d3764 dispatch equal ranks D, Q, C, P, G, O, E.
  P and G share 0x452b0fe, comparing strings then a byte. Q compares
  20 bytes from +9 before the flag at +8. E compares the unsigned word
  at +8 then four 20-byte values at +16, +36, +56 and +76.
* The O arm at 0x452b1f3 maps nonnegative signed words to inner rank 8
  and clears the high bit of negative words. A second table at 0x7d3780
  dispatches 13 OutcomeDeployOperation arms. Ranks 4 and 6 share
  0x452b232, comparing the unsigned index at +32 before the description.
  The table evidence in [census.json](census.json) includes all 20
  destinations checked against instruction boundaries.

## Implementation and comparison

Two complete functions, zero raw-equal, two relocation-qualified, zero
unmatched in the registered denominator. [bodies.bin](bodies.bin) holds
the two unplaced STT_FUNC bodies in table order. Two clean builds agree.
Each body has one match in the full equal-length FDE scan outside fields.

| ELF VA range, end exclusive | Raw | Outside fields | Placed |
| --- | --- | --- | --- |
| 0x452b0a0..0x452bacb | 2464/2603 | 2459/2459 | 2603/2603 |
| 0x3cc87b0..0x3cc8aea | 758/826 | 754/754 | 826/826 |

### Entry

The entry ignores ring length on a miss at this stride. The branch
at 0x3cc87ed skips promotion on a hit. Otherwise it replaces the ring
with an empty one and passes the previous ring to 0x388c780. The tree
arm copies the key at 0x3cc892c, then calls 0x35bfc20 twice in the
search loop. The key drop on the occupied ring path and its exceptional
edge share 0x3d111d0. The tree copy uses 0x38fce20 on both paths.
The occupied result uses 0x8000000000000015 at offset zero. The vacant
tree path stores the tree reference at +176.

All 18 entry fields have addend -4. The verifier places 11 PLT32 fields
and seven GOTPCREL fields, including three memcpy calls, two sized frees
and two panic-in-cleanup calls. It checks the imported symbols and
RELATIVE slots including the personality reference. The 32-byte CIE
and 76-byte LSDA agree after placement. The 88-byte source FDE has
four extra trailing DW_CFA_nop bytes and a different length word.
All remaining bytes match the 84-byte target FDE after placement.
There is no vtable dispatch in either body.

Without the additional BTreeMap::split_off user (--cfg single_user),
the compiler emits a single search_tree call and a 853-byte entry.
With the second user, find_key_index is outlined and the entry matches.
This is a code generation witness. It does not prove that the original
crate called split_off. The allocator declarations use the MIT model
from RE-008-node115-l1map-entry-layouts/candidate.rs. Only the static
cdylib build allows unresolved symbols. Tests use the system allocator.

The same build reproduces 0x4555d80 and the 166-byte IntoIter drop
at 0x393e830 with all nine operands placed, its 44-byte LSDA equal and
the same four-byte FDE padding difference. The similar drops at
0x2481cc0 and 0x5251430 receive no credit. Five other entry
callees differ in extent. The promotion at 0x388c780 is 423 vs 475
bytes, ring cleanup at 0x458d960 is 281 vs 406, key drops at 0x3d111d0
and 0x38fce20 are 864 and 825 vs 82 each, and the tree search at
0x35bfc20 is 3468 vs 3072. Destination checks do not close these gaps.

### Comparison closure

Its CIE (24 bytes) and FDE (188 bytes) agree after placement.
There is no LSDA.

The verifier checks S + A - P with the destinations and addends recorded
per operand. The two PC32 references at +80 and +389 share the same
section with addends -4 and +24. All 80 table bytes agree after the
20 PC32 relocations back into the closure. The 25 GOTPCREL references
use the memcmp GLOB_DAT slot at 0x64dfb50. Nine PLT32 references reach
six helpers. All calls have addend -4. No dynamic library implementation
or global link layout is claimed.

| Direct helper | Model | Same-build result |
| --- | --- | --- |
| 0x4505080 | TemplateInstance comparison | 94 bytes placed |
| 0x457d640 | Template comparison | 458 bytes placed |
| 0x458b180 | OutcomeArgs comparison | 265 bytes placed |
| 0x4545280 | slice chaining | 181 bytes placed |
| 0x3d1af20 | nested string map comparison | 915 vs 439 bytes |
| 0x38ff720 | settlement iterator comparison | 1,850 vs 1,914 bytes |

These are supporting comparisons with no new credit. The 433-byte search
also agrees including unwind. The helper paths beyond these boundaries remain open, including
the hint-map comparison at 0x3d1b7a0. No gate change or full ELF claim.

Compiling with --cfg reverse_key and wrapping the key in Reverse leaves the search text unchanged but yields a
2,579-byte closure. The checker rejects a one-byte shift, either extent
change, one bit flipped in every byte of code and table, and each wrong
relocation symbol, type or addend in both functions. The Rust tests exercise
order, equal prefixes, nested variant ranks, empty promotion and occupied
ring and tree entries. Only the rebuilt tests run.

## Reproduce

At repository root on Linux x86-64 with work/ available, run the following.
[census.py](census.py) gives the exact rustc +1.95.0 invocations, target
x86_64-unknown-linux-gnu, optimization 3, overflow checks on and 16
ThinLTO codegen units for the cdylib. It reuses the search packet's ELF
and xref checks. [offline.log](offline.log) records source hashes, tool
versions, diagnostics and tests.

```sh
p=research/work-items/RE-001-node115-l1map-vote-order
python3 -Bu "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial export used census.py --save, register.py --write and make catalogue.
Next test whether a separate outcome destructor keeps the two 82-byte
key cleanup paths from inlining the inner variant drops.

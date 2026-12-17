# RE-001 / RE-002 · Occupied L1Map replacements

Foundation utilities #3906, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [Wave 20 negative result](../RE-012-node115-wave20-fp-base-node-forks-census/README.md)
left the exceptional exit of `0x24252e0` unresolved. This comparison uses
[OccupiedEntry::insert](../../../src/node115-base/src/l1_map.rs) directly
and follows the displaced field down two levels of cleanup.

## Observations

At `0x24252e0` the tree address is the nonzero first word plus
`0x168 + 88 * index`. With a zero first word, the other path checks the
index against the queue length before adding the head and subtracting
capacity once on wrap. The value starts at byte 32 of a 120-byte row.
From `0x2425333` the old 88 bytes move to the RDI result and the incoming
88 bytes from RDX replace them. No destructor runs on this path. The call
at `0x2e1b278` independently locates this FDE.

The exception table at `0x219ef8` leads from the failed bounds check to
`0x24253b5`. At `0x24253b8` the code advances the incoming pointer by 16
before the call at `0x24253bf`. The distinct 32-byte replacement at
`0x24253e0` instead passes the incoming pointer unchanged from the landing
pad at `0x242546e`. Both resume unwinding and have separate landing pads
for a second failure. The [Rust tests](../../../src/node115-base/tests/l1_map_occupied.rs)
check wrapped storage, tree neighbors, ownership of the returned value
and the drop count after invalid indices equal to length and usize::MAX.

Two calls at `0x2424b49` and `0x2424c1c` in another FDE identify
`0x2438380`. That caller has a 72-byte tree stride and 104-byte queue
stride. The callee decrements an atomic count through a pointer at +56
then walks 360-byte rows starting at byte 16 of the first row. If owner
cleanup unwinds, the landing pad at `0x24383f8` calls `0x2439d30` to
clean up the vector. The row cleanup target is also reached at
`0x1879df0` and `0x1879e50`. Its internals are outside this comparison.

## Interpretation and controls

The [layout probe](entry.rs) makes the 72-byte field common to two
specializations. The reference count, string allocation and vector
operations are consistent with Arc<String> and Vec<Row>. The callback
stands in for a potentially unwinding row destructor. No identity claim
is made for the application types, the payload or its code at `0x2309b80`.
The nested map uses a 20-byte key and 8-byte value. Its 32-byte queue
stride also fits a different layout, so the replay checks the 938-byte
tree iterator from the same build and its two panic records against the
[previous iterator witnesses](../RE-002-node115-wave20-mono-link/README.md).
The 57-byte shared Arc release from [owner.rs](owner.rs) also reproduces.
Both were already registered.

| Measured scope | FDEs | Bytes |
| --- | ---: | ---: |
| Previous Wave 5 and Wave 20 accessors and replacements | 19 | 2,035 |
| Additional occupied replacement | 1 | 242 |
| Additional compiler drop glue, counted as rust-core | 3 | 559 |
| Total compared here | 23 | 2,836 |

The [compiler input bytes](unlinked.bin) match 2,517 bytes directly.
For each zeroed PC32, PLT32 or GOTPCREL operand the replay writes
`destination - 4 - field_address`. The [placed code](linked-code.bin)
matches all 2,836 bytes with no masks. For each FDE the replay checks
the extent and unwind instructions, allowing trailing zero padding.
It resolves the personality field through `DW.ref.rust_eh_personality`
and checks the four local exception tables byte for byte, 120 bytes in
total. The [report](linked-comparison.json) includes raw frame records,
decoded call sites, source symbols, candidate lists and 83 wrong bindings.
Every wrong binding passes a masked comparison and fails exact comparison.
Changing the first instruction fails even with the operand masks.

* The message pair `Out of bounds access` and `occupied entry index`
  occurs three times in order. There are also three runs of consecutive
  Location records for `base/src/l1_map/entry.rs` at 60:13, 64:17 and
  210:39. Two isolated 64:17 records are excluded. The placement pairs
  these runs in address order with the three previous code groups.
  The first accessor in each group uses the first record. The rest use
  the second. This is an inferred association. The compiled locations
  are in l1_map.rs at 150:56 and 157:64. They are recorded separately.
  The comparison binds existing panic data and does not reproduce those
  source coordinates. The standalone code cannot always distinguish
  get from get_mut.
* After binding the row call, iterator, unwind and GOT references, eight
  of 546 same-size FDEs match the vector cleanup and 32 of 640 match the
  nested map cleanup. The nearest complete match to each independently
  located caller gives `0x2439d30` and `0x242ae90` respectively. This
  locality assumption is tested against the callers' raw bytes. Using
  another exact copy breaks each caller. No other copy receives credit.
* The [rejected trials](rejected.json) preserve the 16-unit results.
  With a 64-byte field and no second caller, the 238-byte replacement
  lacks the four-byte pointer adjustment. The 12-byte and 8-byte nested
  values both give divergent iterator code at 16 units. The final two-unit
  build matches the iterator. The sibling or_insert at `0x2424a20` remains
  excluded. It compiles to 532 bytes at 16 units and 337 at two, versus
  527 native bytes. Its calls are address witnesses only.

## Integration and reproduction

The six existing Wave 20 entries cover 751 bytes. Promoting their linked
bodies failed `consolidate.py --verify` with `registered Wave-20 windows
differ from the merge plan`. Its fixed packet list could not replay these
first-party placements. The added packet case checks ownership, previous
and target digests, extents and negative controls before using the existing
placement path. The original priority order, records and skipped entries
are unchanged. No component gate changes.

From the repository root with Python 3.14.10, Capstone 5.0.7, Linux
x86-64 and the pinned Rust 1.95.0 toolchain, use an empty build directory.
The build uses the existing locked tikv-jemallocator 0.6.0 dependency,
ThinLTO, PIC, opt-level 3, two codegen units and overflow checks off.
All node work is static. The [offline output](replay.txt) records a replay.

```sh
p=research/work-items/RE-001-node115-l1map-entries
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/occupied-replay
RUSTDOC=$(rustup which --toolchain 1.95.0 rustdoc) cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline --target-dir work/occupied-tests
python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
python3 -B -m pytest -q tests/test_{first_party_byte_census_115,first_party_wave5_consolidation_115,foundation_l1_map_byte_matches_115,wave20_fp_base_node_forks_115,wave20_consolidation_115,node115_catalogue}.py
```

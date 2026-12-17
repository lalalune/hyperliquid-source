# RE-002 · BTreeMap and BTreeSet FromIterator references

Foundation utilities #3906, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How much of the original [collections census](../RE-002-node115-collections-monomorph-census/)
can be placed from runtime entries and other functions? This study
covers its 222 BTreeMap and three BTreeSet FromIterator windows. All
225 retain at least one mismatch. It adds 5,086 equal byte positions
and **zero** fully identical functions. No gate changes.

| Comparison | Equal positions out of 85,563 |
| --- | ---: |
| Unlinked compiler sections | 77,876 |
| After allocator, exception and unwind bindings | 82,113 |
| After confirmed helper proposals | 82,962 |

The [record](comparison.json) includes every source field, proposal,
accepted binding, residual relocation and differing position. The
[placed bodies](placed.bin) contain only compiler bytes and signed
little-endian displacements computed from a symbol address, addend
−4 and the field VA. Raw counts include all positions. The remaining
732 fields contain the original four zeros. They account for 2,601
different positions, 578 PLT32 and 154 GOTPCREL operands. Only these
four-byte fields are masked for the separate relocation comparison.
The [archived registry entries](previous.json) preserve the input
symbols, sources, hashes and full relocation lists.

## Derivation

The [replay](rebuild.py) requires the exact ELF symbol, unlinked hash,
field offsets, kinds, addends, complete .text FDE and original comparison
count of every caller. It groups compiler aliases only when bytes and
ordered relocation roles agree. Extended section indices and local
references matter. A first name filter omitted BTreeSet and an
alloc-only object filter missed 832 insertion-sort helpers. The final
scan admits all locked collections objects and checks for missing names.

* The [allocator](../RE-002-node115-vecdeque-growth-link/) and
  [sysroot](../RE-002-node115-sysroot-call-link/) replays verify malloc,
  sdallocx, the unwind PLT and panic_in_cleanup. The handle_alloc_error
  name has no direct sysroot anchor. The [wrapper replay](../RE-002-node115-thinlto-import-link/)
  checks two 19-byte compiler sections starting from rust_oom. These
  five bindings account for 1,063 fields.
* The 225 FDEs form 170 runs in .text unwind order. Exclude every
  measured FDE. Decode the two adjacent FDEs for each run completely
  with Capstone. Each must contain one indirect call through a non-fixed
  RELATIVE GOT entry to another unmeasured .text FDE. For n intervening
  callers require exactly n eight-byte slots between the two anchors,
  each targeting an outside .text FDE. Propose them in order. In 51
  runs all 71 proposals match. For example the calls on either side
  of 0x239e870 reference 0x64e5140 and 0x64e5150, predicting 0x64e5148.
  An exploratory look at the slot order motivated the rule. No caller
  operand is read by the replay to derive a slot. This is evidence for
  the displacement, without inferring a Rust type for the destination.
* For direct calls screen other complete FDEs with the same length as
  the named helper or one from an equivalent caller alias. Clear only
  declared four-byte helper relocations and require all other bytes to
  match. These are candidate addresses with no additional helper credit.
  As in the [stable sort study](../RE-002-node115-driftsort-fields/),
  propose the nearest candidate within 16 MiB, using the lower address
  for ties. Repeated calls to the same symbol share one proposal.
  The helper matching alone cannot establish unique destinations.

| Direct operand | Confirmed | Rejected | No proposal |
| --- | ---: | ---: | ---: |
| Vec conversion | 74 | 148 | 3 |
| Bulk push | 24 | 79 | 120 |
| Bulk build | 1 | 1 | 0 |
| Insertion sort | 65 | 152 | 6 |
| Drop | 10 | 54 | 15 |

All plans are frozen before comparing callers. Locality is a weak
predictor. The [failed trials](rejected.bin) keep all 202 callers
with at least one wrong prediction. No second candidate is tried.
Shifting each retained binding by eight breaks all 1,308 fields,
changing 1,348 positions in aggregate. The independent tests read
the executable program header, verify bracketing instruction bytes
and reassemble the proposed and retained operands from the archived
sources. Thirteen callers lack one field each. Can separate references
distinguish the equal-size Vec conversion helpers for that subset?

## Offline replay

Run in Bash at the repository root with Python 3.14.10, Capstone 5.0.7,
Rust 1.95.0, GCC 16.2.1 and the local locked Cargo inputs. Use a commit
containing this packet. The registry used for the plan is from
436dd4fca31adf9cc542aa64d27915b718d9f69f. The subsequent main merge
preserved all 225 entries. The final comparisons use one successful new
release ThinLTO build and the original archived objects. The two replay
logs reuse the new build. Earlier builds were killed under memory
pressure. No captured program ran. The compiler sections retain the Rust
[copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-002-node115-btree-iterator-fields
c=research/work-items/RE-002-node115-collections-monomorph-census
q=work/btree-iter
mkdir -p "$q"
git show 436dd4fca31adf9cc542aa64d27915b718d9f69f:research/byte-windows.json > "$q/registry-436dd4fca.json"
CARGO_BUILD_JOBS=1 RUSTFLAGS='-C save-temps' CARGO_TARGET_DIR="$PWD/$q/build" cargo +1.95.0 build --manifest-path "$c/harness/Cargo.toml" --release --target x86_64-unknown-linux-gnu --offline --locked
python3 -B "$p/rebuild.py" --registry "$q/registry-436dd4fca.json" --deps "$q/build/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q --tb=short tests/test_btree_iterator_fields_115.py
python3 -B -m unittest discover -s tests -p test_collections_monomorph_census_115.py -v
make verify catalogue-check
```

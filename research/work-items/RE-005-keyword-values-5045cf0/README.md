# RE-005 #3912 · Compact keyword sequences at 0x5045cf0 and 0x5050fe0

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Build bases 348714e4ad and c58ef323dd, replayed on 44136e308d. Static ELF VAs throughout.
Do both instance forms share a writer, and how does the template's
hint iterator change the loop?

## Observations

The complete .text FDE [0x5045cf0, 0x50463a4) receives calls at
[0x50c967b](../RE-005-priced-instance-50c9430/) and
[0x50cbb8c](../RE-005-template-instance-50cb970/). Both follow the
keywordToValue name. The function copies 72 bytes from rsi to the stack.
Tag 2 at 0x5045d29 selects two ranges. The shifts and multiplications
by 0xaaaaaaaaaaaaaaab divide each aligned difference by 48. The other
path reads the remaining length at offset 64. Both open an array.

* With zero length, 0x5045dec writes the closing bracket. The iterator
  still advances, including a call at 0x5045e74 on the tree path.
  A null key there jumps straight to success at 0x504621c.
* With a nonzero length, 0x5045e5b gets the first tree pair. The
  contiguous path swaps in the second slice on exhaustion at 0x5045da6,
  advances 48 bytes per pair and uses offset 24 for the value. The
  inner array starts without an outer comma at 0x5045ea1.
* The next tree call at 0x5045fd3 and the second copy of the slice
  path feed the loop with an outer comma. Each pair has two quoted
  strings. The four escapes are at 0x5045edf, 0x5045f3e, 0x504603e
  and 0x504609d. End of iteration closes the outer array and returns
  zero. Capacity checks lead to 18 reserve calls.

The [compact template](../RE-005-compact-template-50c2320/) calls the
second complete .text FDE [0x5050fe0, 0x5051601) at 0x50c292d. It
uses a 32-byte deque stride and again advances after closing the empty
array at 0x50510d6. The tree calls are at 0x5051140, 0x5051273 and
0x505145a. Instead of a second string escape, 0x50511dd and 0x5051346
call 0x547bb00. A nonzero return skips closing the pair and propagates
through 0x50514d4. The writer itself contains no jump table.

## Implementation and comparison

[probe.rs](probe.rs) uses the locked RE-010 harness Text type and models
the two paths as deque and BTreeMap iterators, following the
[pretty pair-store reconstruction](../RE-002-i3929-pair-store-json-seq/).
The nominal iterator and wrapper names are inferred. Both Rust
`serde_core::Serializer::collect_seq` instances are recorded as
vendored-crates:serde_core, allocated to action-wire by the callers.
[vec.rs](vec.rs) specializes the quoted string path for the borrowed
vector. The stateless formatter and reserve-before-append path are probe
choices. A Vec of words also keeps a second reserve element size live.
The [build](build.sh) changes inline attributes and writer bounds in
temporary copies only. It uses the RE-010 rmp0814 Cargo.lock, serde
1.0.229, serde_json 1.0.154, ThinLTO and six final codegen units for values.
The generic string control produces 3,078 bytes and lacks the three
outlined iterator calls. Its four generic escape offsets and object
hash are in [offline.log](offline.log).

For hints the build substitutes the RE-010 HintKind in the value slot,
uses seven final codegen units and forces inline on serialize_str,
serialize_unit_variant and serialize_newtype_struct. Restoring only
ordinary newtype inlining moves the writer load ahead of the key slice
loads twice. The control retains all 21 relocation fields and the full
length but differs at 20 fixed bytes. Both controls are compiled and
checked by the commands below.

Two clean builds per instance agree on the unplaced writer body, symbols after
removing Rust hash suffixes, ELF relocation records, helpers and unwind
programs. [bodies.bin](bodies.bin) preserves both compiler bodies.
Two relocation-qualified writers, zero raw-equal writers. Each PLT32
field is four bytes with addend -4. Both CIE and CFI comparisons agree.
Neither writer has an LSDA.

| Writer | Raw equal | PLT32 | Outside fields |
| --- | ---: | ---: | ---: |
| keywordToValue | 1,641/1,716 | 25 | 1,616/1,616 |
| keywordToHint | 1,506/1,569 | 21 | 1,485/1,485 |

No indirect calls, vtable or data fields observed.

[census.py](census.py) checks the linked probe's call operands against
the named symbols. With both writers hidden under 00 and then ff,
it reads sibling calls at 0x5040d3b, 0x503c2c1, 0x50bfe32 and 0x50cbbd3
and checks those destinations against existing linked witnesses.
The separate HintKind candidate from the dex-registry comparison is
checked against the compiler object, all seven switch offsets at 0x926550,
the seven names and lengths (dateTime, date, string, shortString, hlPerp,
uInt, uDecimal), and all nine escape and reserve call destinations. The addresses
were selected in advance. Placing each destination minus field VA minus
four reproduces the target as a separate diagnostic. Each single omitted
field, each destination shifted by one, either endpoint corrupted and
both adjacent lengths fail. [census.json](census.json) retains all fields.

| Same-build helper | Raw equal | Fields | Outside fields |
| --- | ---: | ---: | ---: |
| BTreeMap next 0x5137a30 | 519/535 | 4 | 519/519 |
| Escape 0x50a3510 | 516/552 | 10 | 512/512 |
| Reserve 0x5963a10 | 132/142 | 3 | 130/130 |
| BTreeMap next 0x5134c20 | 519/535 | 4 | 519/519 |
| HintKind 0x547bb00 | 577/637 | 17 | 569/569 |

Escape and reserve agree across both builds and count once here.
The first three helper rows have four extra trailing DW_CFA_nop bytes
in the probe. The other two have identical CFI. Both tree LSDA headers
and 11-byte call-site tables agree. The personality
pointer is excluded from the tree CIE comparison. No additional helper
or twin credit. Transitive calls, GOT and diagnostic data placement,
the original compilation graph and whole-ELF identity remain open.
No gate change. Next compare the enclosing operation writer at 0x50c5a90.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), GNU binutils 2.42 and Python 3.12.3.
Use fresh directories for the offline builds. No executable is run.

```sh
d=research/work-items/RE-005-keyword-values-5045cf0
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d --no-show-raw-insn --start-address=0x5045cf0 --stop-address=0x50463a4 artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x5050fe0 --stop-address=0x5051601 artifacts/node/115/hl-node
bash "$d/build.sh" work/kv17a
bash "$d/build.sh" work/kv17b
bash "$d/build.sh" work/kv17control control
bash "$d/build.sh" work/kh17a a hint
bash "$d/build.sh" work/kh17b b hint
bash "$d/build.sh" work/kh17order order hint
python3 -B "$d/census.py" --builds work/kv17a work/kv17b work/kv17control work/kh17a work/kh17b work/kh17order
python3 -B "$d/census.py"
python3 -B tools/byte_window_overlaps.py
```

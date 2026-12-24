# RE-001 #3906 · Last-value L1Map collection across three layouts

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison at 16a103c42a. Can one Rust implementation reproduce
the duplicate handling in the word, snapshot and TWAP paths?

## Evidence

Exclusive ELF virtual addresses. [check.py](check.py) decodes each
caller from its actual FDE start, verifies the listed call sites and
compares complete STT_FUNC extents with the corresponding target FDEs.
[comparison.json](comparison.json) holds the linked bytes, object
symbols, field offsets, destinations, call sites, frame records and
comparison offsets. [bodies.bin](bodies.bin) holds unmodified compiler
text for the three qualifying functions.

| Target | Calling FDE start and direct call | Raw | Outside RELA |
|---|---|---:|---:|
| 0x2db01c0..0x2db037c | 0x296a390 at 0x296b62c and 0x296c61a | 420/444 | 420/420 |
| 0x2daff70..0x2db0089 | 0x273bb10 at 0x273bbe8 and 0x273bd20 at 0x273bdf8 | 243/281 | 241/241 |
| 0x2318d90..0x2319061 | 0x2dafe60 at 0x2dafe8c | 713/721 | 713/713 |

At both word sites the preceding collector (0x235e200 or 0x234b000)
writes the vector at rsp+0x1d0. Both paths copy the four-word result
to rsp+0x240. The short sort at 0x26c9cd0 compares unsigned first words.
At 0x2db0265 equal keys jump to 0x2db0280, where MOVSD saves the
later value and writes it over the earlier value after the row copy.
The loop repeats this exchange at 0x2db029d. This distinguishes the
binary64 model from the integer moves in the
[word collector](../RE-001-node115-l1map-word-collector/).
The instructions support the layout but do not identify the nominal type.

The [snapshot callers](../RE-015-node115-info-api-identity-batch-1/)
share an 80-byte stride. The short sort at 0x26cf880 compares 20 bytes.
At 0x23180f0 the deduplicator checks 16 bytes plus four more. See
[the independent exchange trace](../RE-001-node115-utils-two-word-fastpath/referrer-deque-link/).
Both collectors skip sorting below two rows, use insertion sort through
20 and indirect stable sort from 21. The branch at 0x2db02eb or
0x2daffb0 uses the **post-deduplication** length. With 65 inputs and one
duplicate pair, 64 retained rows still take the deque path. With 65
distinct keys the result begins with the tree marker 2^63. Last in
sorted order survives each equal run. Input order for long ties depends
on the unclosed stable-sort calls.

The [TWAP producer](../RE-004-node115-twap-state-number-text/) calls
0x2dafe60 at 0x2b7d549 and 0x2b7e19f. The helper at 0x2318d90 reads
length at +16, returns for fewer than two rows, compares keys 128 bytes
apart at 0x2318dd0 and exchanges duplicate rows starting at 0x2318df8.
The owned string's capacity is at row +24. Two indirect sized frees
resolve via 0x64df4a0. The field layout in rows.rs uses the writer's
offsets. Option types and concrete field names remain hypotheses.

## Implementation and limits

The MIT probe adapts the word collector's sort and swap closure, with a
generic out-of-line consuming caller. main.rs reuses the allocator ABI
from RE-001-node115-oracle-row-cleanup. Two independent builds agree.
Three different object bodies give 1,376/1,446 raw bytes and 1,374/1,374
outside 18 four-byte PLT32 or GOTPCREL fields, all addends -4. Each
operand must also resolve to its expected destination. Zero raw-identical
bodies. Two collectors are foundation, 725 bytes. The 721-byte Vec
helper belongs to rust-alloc. No additional helper or twin credit.

The two collectors have four extra trailing DW_CFA_nop bytes each in
the object. Their normalized CIEs, remaining CFA programs and 74 LSDA
bytes agree. The helper's frame matches with no table. Controls reject
both one-byte shifts, short and long bodies, shortened frames and a low
bit flip at every byte including all operands.

[offline.log](offline.log) reports same-build helper results as compiled
and target lengths, relocation qualification and frame comparison.
Both short sorts and the snapshot deque cleanup qualify. The address
payload only models ownership and nesting. Its deduplicator gives
1,065 versus 1,108 bytes. Both tree collectors, both shrink calls,
the address vector cleanup and both long sorts miss on extent.

The fourth body, 0x2dafe60..0x2daff6f, is excluded. Five of its seven
Rust helpers qualify, including the registered deduplicator above.
The parent gives 221/271 raw and 219/235 outside fields. The first
difference outside fields is +234. The probe covers the deduplication
call with a landing pad and emits deque cleanup before vector cleanup.
The target leaves that call uncovered and reverses those blocks. Next
check how visibility of the non-unwinding deduplicator affects codegen.
Allocator implementation, transitive calls, final placement, full
unwind and component identity remain open. No vtable edge observed in
the three functions. No gate change.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12 and
Capstone 5. build.sh uses only the sysroot, edition 2024, opt-level 3,
overflow checks, upstream rlib bitcode and 16 ThinLTO units. The linker
is disabled. No captured or probe code runs.

```sh
p=research/work-items/RE-001-node115-last-row-2db01c0
for i in a b; do bash "$p/build.sh" work/last85$i; done
python3 -B "$p/check.py" work/last85a work/last85b | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use fresh output directories. Append --write to regenerate the two
comparison files, or --register to update the owning shards, then run
make catalogue after staging the packet.

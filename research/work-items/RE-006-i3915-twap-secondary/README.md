# RE-006 #3915 · Secondary TWAP removal by occupied entry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Orderbook. Base `e2148750b6`. MIT. ELF virtual addresses, exclusive ends.
Static comparison of both secondary callees of [TWAP take](../RE-006-i3915-twap-take/README.md).
No gate change.

## Evidence

| Caller at +0x41 | Complete FDE | Entry | Remove ID | Remove user and map |
|---|---|---|---|---|
| 0x5a10560 | 0x5a11970..0x5a11b7a | 0x4dc6530 | 0x4ddcd70 | 0x4da8570 |
| 0x5a10250 | 0x5a11b80..0x5a11d8a | 0x4dca730 | 0x4ddbc50 | 0x4da8440 |

The [prior logical model](../RE-006-i3915-orderbook-rebuild-secondary-take/README.md)
identified the +0x38 index and pruning on an ID miss. The earlier take
probe moved the index temporarily and emitted 173 bytes for its wrapper.
Here [secondary.rs](secondary.rs) keeps an occupied entry across the
inner removal. A vacant result writes 2 at output+8. A tree entry uses
32-byte values, a deque entry uses 56-byte pairs with the value at +24.
The two calls at +0x6a and +0xc9 use the same inner removal. The deque
index is checked again after that call. The second access is shared.
When the count is zero, the +0x128 call removes the user and returns a
pair. Destructuring the pair before dropping its map produces the target
stack layout. Discarding it directly gave 541 bytes in an initial probe.
The 88-byte record uses a boolean at +8 to model absence. Field meanings
and exact source types remain inferred.

## Implementation and comparison

The standalone probe reuses the MIT [map](../RE-006-node115-priority-range/crate/mymap.rs)
unchanged with the digest checked by [verify.py](verify.py). The allocator
ABI and comparison code adapt RE-006-i3915-twap-take. The verifier runs
two clean builds and five host tests per build, including vacancy, an
empty map on a miss, ID extremes and pruning through multiple tree levels.
This build emits both take and secondary together. The first relocation
of take points directly to this secondary section. Both 779-byte callers
reproduce the prior unplaced body and match with the prior destinations.
There is no detached index in this version. A joint test removes the same
ID from the secondary index first, then from live orders, then checks the
missing result. Caller registration remains in the earlier packet.

For each 522-byte STT_FUNC comparison, 479 bytes equal before placement
and all 474 outside 12 four-byte RELAs match. These are the only two
such FDEs in #115. [windows.json](windows.json) records every field,
symbol, raw difference, caller, helper result and unwind record.
[unplaced.bin](unplaced.bin) is the common compiler body.
[bodies.bin](bodies.bin) gives 1044/1044 equal after signed PC-relative
placement using target-derived destinations, addend -4 and field VA.
No masks remain. The 24-byte CIE and both 64-byte FDEs match after
placing CIE distance and initial PC. No LSDA. Per row 522 byte flips,
12 destination substitutions including swapped Locations and sibling
callees, and four malformed compiler inputs are rejected.

The panic message at 0x9171a2 matches all 20 bytes. Each source Location
points to mymap.rs (160/64 for get_mut and 153/56 for get). The two
target Locations at 0x649cc08 and 0x649cbf0 point to
base/src/l1_map/entry.rs (64/17 and 60/13). The text references are
placed, but the path and coordinates differ. The two GOT slots are
checked as RELATIVE to 0x635de30 and 0x1680bd0. Their roles as sized
free and expect failure are inferred from the source calls.

Both 984-byte entry, 831-byte order removal and 302-byte occupied removal
pairs agree outside their compiler RELA fields. The shared 938-byte
dying_next at 0x51e11e0 differs at 770 non-field bytes. No registration
for those helpers, data or callers. No vtable reference in this pair.
In the same build, both 907-byte live order removals now match outside
RELA fields, as do the 455-byte user search and 139-byte tree drop.
Live user pruning remains 1051 versus 579 bytes. The next question is
which iterator specialization produces the target cleanup.

## Reproduce

From the repository root, with versions and results in [offline.log](offline.log)

```sh
d=research/work-items/RE-006-i3915-twap-secondary
mkdir -p work
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier uses rustc +1.95.0, edition 2024, rlib, 256 codegen units,
opt-level 3, overflow checks, PIE, save-temps and LLVM inline threshold
250. Standard library only. Regenerate with
`python3 "$d/verify.py" --write --register` and `make catalogue`.
Only independently compiled tests execute.

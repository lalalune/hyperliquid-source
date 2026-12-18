# RE-001 #3929 · Expiry, sort order and adjacent duplicate removal in the EVM pool

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 755e5a0945 plus [the pool lookup](../RE-001-node115-evm-pool-lookup/).
Static analysis, ELF virtual addresses, exclusive ends.

## Evidence

The caller [0x4212270, 0x42124bd) receives flag 1 at 0x434db7f
and 0 at 0x421204a. In the former path it obtains a vector through
0x3cd2170 and 0x3f154c0 and passes a zeroed removal counter at
0x42122d6. It subtracts that counter from the word at +32 with
saturation. Both paths then fetch a vector, append a 352-byte row
and saturating-increment that word. The flagged path sorts for
lengths above one, calls 0x3d995c0 at 0x42123b4 and pops until the
length is at most eight. It subtracts the reduction from the count,
again clamping at zero. Both paths test unsigned count >= 10000.
[records.json](records.json) retains the caller bytes, instruction
addresses, incoming sites, helper operands and raw comparison metrics.

The graph finds this single caller for both vector functions. The
retain loop at 0x3d98660 passes each 12-byte leading timestamp to
0x42106a0 at 0x3d986be and 0x3d98756. A false result increments
the removal count with saturation before releasing the payload at
row +16. Compaction preserves survivor order. The predicate uses
86400.0 at 0x459ac0, the duration helper at 0x15ed960 and Chrono
time and date additions at 0x162a9a0 and 0x16290d0. Total nanos
clamp to i64::MAX and failed addition selects the maximum timestamp
at 0x4679d0. Signed date then unsigned seconds and fraction are
compared strictly. Equality expires, including equality at the maximum.

At 0x3d995c0, lengths 0 and 1 skip the loop. Each compared pair
uses tags at +16 to select u64 offsets 128, 120, 136, 152 and 136
from the row start via 0x7be368. Equal keys drop the later row,
including equal keys across different variants. The table matches
all 40 compiler bytes.

The 2–20 item path calls 0x436c390 at 0x4212474. The insertion sort
uses the same five primary offsets via 0x7cb9a0. Its secondary u128
field has offsets 80, 96, 96, 96, 96 from 0x7cb978. At 0x436c4ef
through 0x436c510 the current row moves earlier for a smaller unsigned
primary key or, on equality, a larger unsigned secondary key. Thus
the first retained row for a key has the greatest secondary value on
this path. The five signed switch entries at 0x7c9dbc agree with
object addends after subtracting the slot offsets. The other incoming
edge is a tail jump at 0x424ebba. From 21 items the caller reaches
0x36e2350 via 0x64e8fc8, then 0x3de7110 and 0x424eb60 via 0x64e9780.
The latter uses identical offset arrays at 0x7c9820 and 0x7c97f8.
Full large-vector ordering, nonce and fee interpretations remain open.

## Implementation and comparison

[filter.rs](filter.rs) uses the existing locked [bridge clock support](../RE-001-i3917-bridge-retain-predicates/probe/)
with Chrono 0.4.38. The tag, stride and key offsets constrain a layout
witness. Its callback stands in for the common out-of-line payload
drop 0x3d85960. The callback body is outside all comparisons.
The [signed transaction drop](../RE-011-evm-context-seq-2fae280/)
has independent rust-core evidence at that address.

| FDE | Owner | Raw equal | Equal outside fields |
|---|---|---:|---:|
| 0x42106a0..0x42107f9 | evm | 317/345 | 317/317 |
| 0x3d98660..0x3d987e1 | rust-alloc Vec::retain_mut | 359/385 | 357/357 |
| 0x3d995c0..0x3d99723 | rust-alloc Vec::dedup_by | 331/355 | 331/331 |
| 0x436c390..0x436c69c | rust-core insertion_sort_shift_left | 748/780 | 748/748 |

Two independent ThinLTO builds agree on the filter objects with
build paths remapped to probe. The sort helper matches only at a
separate LLVM inline threshold of 500, also repeated twice. This is
a probe setting. The other three bodies are taken from default
builds. Their code bytes agree in the threshold probe too. Only
28 four-byte ELF PC32, PLT32 and GOTPCREL fields are masked. Replay
checks resolved calls, GOT slots, imports, constants, CFI and both
exception tables. It rejects shifted starts, truncations and a bit
flip at every byte including masked displacements. Switching to
Vec::retain yields 393 versus 385 bytes. No padding or trimming.

All four FDEs are unique by raw body. In the frozen seven-component
list from the lookup packet, none was a member. The two generic
Vec bodies and sort remain dependencies allocated to EVM. The sole use of
the predicate through the EVM filter, its one-day policy and the
pool caller support adding it to EVM. On that fixed baseline the
proposal becomes 581 EVM members (170 raw, 349 relocation-only,
two extent misses and 60 open), 3615 across all seven. This is a
single-member delta. The existing open 0x4212270 now has an extent
miss. The full caller builds to 610 bytes by default and 2532 at
threshold 500 against 589. Default code calls insert_tail in a loop
and calls grow_one directly. The threshold probe inlines retention.
Neither caller receives aligned credit. Source provenance, computed
edges and whole-ELF placement remain open. No gate change. Next
isolate the grow_one and driftsort_main call boundaries.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. The probe saves
objects with ThinLTO, 16 codegen units, overflow checks, opt-level
3 and a no-op linker. No probe or captured program runs.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-filters
bash "$p/build.sh"
python3 -B "$p/replay_filters.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_bridge_i3917_retain_predicates_115.py
make verify catalogue-check reproduce
~~~

Use --cache only after scanning the same target. With --write
the replay regenerates records.json and bodies.bin. Use --register
to upsert the four comparisons and then make catalogue.

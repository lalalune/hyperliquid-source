# RE-002 #3929 / #11363 · What does 0x38dfb50 put in the built-in margin array?

RR04 ELF integration, risk, Rust alloc and core. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 55e46aeebd, upstream d9b6bf8ebf. Static observations
and a partial Rust reconstruction. No registry or gate change.

## Evidence

The [cell packet](../RE-002-i3929-elf-margin-cell/) follows Once to the
RELATIVE relocation at 0x64fb8f0. Its 14-byte initializer was unequal.
Here the new Rust probe also emits the 8,200-byte static with an absolute
relocation at offset zero. The code behind the node's slot spans
0x38dfb50..0x38e00fa. The first two RIP loads at 0x38dfb89 and 0x38dfb90
read the high and low halves of **one empty deque**. In both builds
PC32 addends 12 and −4 address the same 32-byte object. Its four
little-endian words are 0, 8, 0, 0. The eight stores at 0x38dfba0
through 0x38dfbd2 use XMM0 for high halves and XMM1 for low halves.
RAX steps from 0x60 by 128 until 0x2060. Decoding and expanding the
stores relative to RSP+0xc8 yields exactly 512 nonoverlapping chunks
covering 256 rows. The probes use different stack offsets. All three
initial fills hash to the same value in [offline.log](offline.log).

The [data audit](../RE-002-node115-data-objects/) splits the constant
at 0x458820 and 0x458830 and has zero bytes compared for both.
The checker joins all 23 distinct data ranges to that snapshot.
Of 863 bytes, **32** fill those two gaps. The other 831 were already
compared. They include 13 relocated Location records, three Rust source
paths and six assertion texts. At 0x6465068 the object path relocation
has addend 92, landing on map/entry.rs at 0x430444. At 0x646ebc0 the
path is navigate.rs at 0x43a956, line 600 column 48. The initializer,
array drop and dying_next all name this same Location. The previously
examined cell is excluded from these totals.

## Implementation and comparison

[margin.rs](margin.rs) uses the [resolver observations](../RE-007-node115-margin-resolver/)
to model a 32-byte table and a 40-byte key/value pair. The zero-key
entry has an absent first field, zero deduction and a nonzero leverage
byte at value offset 24. The first field's type and the source-level
choice of map API are hypotheses. The 256-row fill precedes replacement
of rows 1 through 255. ID selection by later readers is a separate step.

The checker pairs the following edges by instruction and object symbol.
For unequal callers it uses explicit target offsets and reports both
full hashes. It never compares a shortened extent.

| Target path (ELF VA) | Observed correspondence |
|---|---|
| 0x38dfca5 → 0x370dff0 → 0x3511390 | Vacant insertion, then recursive insertion on the populated path |
| 0x38dfd0f → 0x3db1bd0 → 0x43bd910 → 0x43bd550 | Collect the map iterator into a vector, reserve and finish growth |
| 0x38e00d3 → 0x38f0b50 → 0x39077c0 | Tree cleanup reaches the same iterator helper as all five collection edges |
| 0x38e00e5 → 0x38f1390 | Drop the 256-element array |
| 0x38dfd1a → 0x3cc5bd0 | Conversion calls dedup_by at 0x3d9a120, shrink_to at 0x4565590 with cleanup 0x451fd30, and insertion sort at 0x4370370 |
| 0x3cc5bd0 → 0x387b360 | Large branch reaches 0x3d7be90, bulk_push at 0x3564290 and the same insertion sort |

These are static paths. In particular the one-entry case does not need
bulk construction. Two different insertion-sort specializations agree
raw with the same 191 bytes, counted once. Of 175 masked candidates for
the tree drop, the direct edge selects 0x38f0b50. Substituting the
0x2444fa0 iterator twin in the first collection call passes masked code
equality and fails destination equality. Additional controls shift the
constant eight bytes and flip a non-field bit per match.

Three compile configurations keep different ordinary generic users live.
Single retains a vector push and entry lookup. Paired retains a second
map collection over bytes and a map insertion. The paired 689-byte
collector preserves the alignment 8 and size 40 arguments to reserve.
The single build has the same length but differs outside fields starting
at +480. Conversely the paired array drop and iterator helper measure
925 and 958 bytes against 941 and 938. The matching bodies for those
two are from single. Drivers retains the vector push and map insertion.
The union is evidence across configurations.

The two driftsort_main symbols referenced by conversion and tree
collection resolve by mangled name across configurations. Drivers emits
identical 263-byte sections for both. Each has 24 masked candidates.
The callers select distinct GOT slots 0x64e9120 and 0x64e93b0 with
RELATIVE destinations 0x36eac80 and 0x36fb630 respectively. The two
+159 operands select distinct drift::sort addresses 0x3e08630 and
0x3e3c720. Placement follows those edges. Neither deeper callee matches
(1,661 versus 1,710 bytes for both).

Sixteen distinct FDE extents across 15 unlinked hashes match, two raw
and fourteen outside 145 four-byte PC32, PLT32 or GOTPCREL fields. Raw equality is
10,340/10,915 bytes and outside-field equality is 10,335/10,335.
Parsed unwind records agree except four extra trailing DW_CFA_nop
bytes on the compiled shrink_to. Match lines report variant, section,
start, end, FDE address, length, raw equal, outside fields, field count,
same-size masked candidate count and source and node SHA-256. Field
lines give object offset, relocation kind, addend, target offset, raw
operand, resolved VA and symbol. The eleven internal GOT destinations
are checked as RELATIVE addends against FDE starts. memcpy and memmove
are checked by dynamic symbol. No imported implementation is claimed.

## Replay

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and rustc
1.95.0 (59807616e). The build uses only the locked tikv-jemallocator
0.6.0 package and its dependencies from the existing h2 harness.
The ThinLTO import limit of 150 is a probe setting. A clean build and two independent
rustc runs with cached locked allocator libraries produced identical
logs. A second clean allocator build exhausted shared disk space.
For the retry, CFLAGS=-g0 limits debug information in the C dependency. Run from the repository root.
Neither the captured ELF nor the probes are executed.

```sh
p=research/work-items/RE-002-i3929-elf-margin-init
bash "$p/build.sh" work/i16freshA
CFLAGS=-g0 bash "$p/build.sh" work/i16freshC
for i in A C; do
    python3 -B "$p/check.py" "work/i16fresh$i" >"work/i16fresh$i.log"
    cmp "$p/offline.log" "work/i16fresh$i.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Three caller extents and two deeper sort extents remain unequal. The initializer is 1,483 or
1,467 bytes against 1,450. Conversion is 292 against 294. Tree
collection is 393 against 394. Both sort calls in the probes are
direct while the node uses 0x64e9120 → 0x36eac80 and 0x64e93b0 →
0x36fb630. Next isolate the 49-byte gap in each drift::sort specialization
and the initializer loop's register and induction differences. Whole-ELF
placement, the final pointer value in an integrated link, custom lookup,
unwind runtime and behavior remain open. Existing dependency windows
overlap. No function coverage increment is inferred.

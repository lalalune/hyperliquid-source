# RE-002 #3929 · serde_json locations and the EvmRpcConfig duration reader

Linux x86-64 node #115, ELF VAs, exclusive ends. The input is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR04, foundation allocation for the vendored serde_json data and evm-rpc
for the concrete configuration reader. Reference e0a3a50611. Static only.

## Observations

The [earlier JSON number work](../RE-002-node115-json-number-visitors-link/)
found read.rs line 597 in the probe versus 570 in the node. Does a
different public source explain the full family, including the reference
at 0x1705bab? The repository's serde_json 1.0.152 emits line 570
column 9 for the checked increment in SliceRead::discard.

[check.py](check.py) scans aligned, single-RELATIVE, 24-byte
.data.rel.ro structures pointing at paths under the captured serde_json
src directory. The slot is zero in the file, followed by a u64 byte length
and two u32 coordinates. The detector bounds length, line and column to
1..399, 1..99999 and 1..4999. Every match also agrees with the
[historical object partition](../RE-002-node115-data-objects/) on
start, size and class. The denominator is these 372 records.

| Path | Level 3 | Level 1 only | Total |
|---|---:|---:|---:|
| ser.rs | 153 | 0 | 153 |
| de.rs | 143 | 0 | 143 |
| read.rs | 64 | 1 | 65 |
| error.rs | 10 | 0 | 10 |
| value/ser.rs | 1 | 0 | 1 |

All 8,928 file bytes agree without masks, including 2,976 zero slot
bytes. Each source slot also has a retained R_X86_64_64 to the path.
Check all 372 observed dynamic addends against the five path strings.
The location path prefix is a declared compiler remap. Neither the
path prefix nor the final addresses were predicted. 157 records
(3,768 bytes) had zero comparison in the historical partition.
Earlier evidence can overlap. Count each address once.

The level 3 executable supplies 58 distinct path/line/column tuples.
Examples are 0x63f9460 and 0x640c070 for read.rs 570:9 and 0x63fa510
for de.rs 1882:17. It lacks read.rs 427:61 at 0x64c2480. The level 1
build retains that slice bounds check at probe Location 0x7fc18.
Target FDE 0x5c56920 loads the record at 0x5c56960. The lower
optimization setting is a data witness only. The 70 separate compiler
objects retained in probe.bin include alternate copies for callers.

The scanner decodes displacement candidates from FDE starts and
checks 16,663 RIP-relative LEAs. It does not enumerate every possible
address computation. For a caller pairing, require a PC32 to the
corresponding object at the same instruction offset, equal full extent
and equality outside compiler text relocations. The 167 candidate pairs
collapse to 157 target FDEs taking addresses of 101 records. The first
matching source in address order per FDE gives 63,130/67,970 raw bytes
and 62,378/62,378 outside 1,398 four-byte fields. All 157 frame
comparisons agree. [offline.log](offline.log) retains the offsets and
kinds, symbols, hashes, and pre-deduplication counts.
[records.json](records.json) includes both sets of LEAs, selected
edges and dynamic relocations. These witnesses receive no code windows.

## The reader at 0x17059e0

The four direct calls found by scanning rel32 candidates and decoding
from FDE starts all occur in [0x17080e0,0x1708b42), at 0x1708657,
0x17086a1, 0x170876e and 0x1708871. The caller references keys
including get_logs_time_limit and expensive_call_time_limit. Its LEA
at 0x17089c3 points to 0x640c1a0, whose +24 relocation goes to
0x17577c0 formatting "struct EvmRpcConfig". This is the basis for
the evm-rpc allocation. The generic dependency owner heuristic sees a
serde_json panic path. The finite nonnegative check and "invalid Duration"
at 0x452a10 identify additional behavior beyond a primitive f64 reader.
Both zeros pass. Negative nonzero values, infinities and NaNs fail the
guard. This is an inference from the instructions and compiled predicate,
not a claim about the original Rust module or which tokens JSON accepts.

With one final codegen unit, the independently written Deserialize
implementation in [probe.rs](probe.rs) matches the complete 472-byte
[0x17059e0,0x1705bb8) FDE uniquely. The frame matches. 426 bytes
agree raw, 424/424 outside 12 four-byte fields. Placing those fields
at the observed destinations gives 472/472. [duration.json](duration.json)
retains the linked source relocation types, symbol values and addends,
target destinations and raw differences. [duration.log](duration.log)
also shows helper failures. parse_integer at 0x1700040 and
peek_invalid_type at 0x17006b0 agree outside compiler relocations with
equal frames. This build differs in extent for peek_error (207 vs 102),
custom (110 vs 123) and fix_position (71 vs 85). The panic GOT slot
0x64df520 points to 0x1681da0. The f64 Expected vtable at 0x640be20
has its +24 RELATIVE to 0x16f1030, a matching formatter outside its
PC32 to "f64". The 0x640c070 Location points to 0x4365e0. No helper,
GOT, formatter, literal or vtable credit is added here.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, NumPy 2.3.5,
Capstone 5.0.7, rustc 1.95.0 and locked dependencies cached locally.
The build reuses the [reader manifest and lock](../RE-005-i3912-action-wire-ownership-id-reader/probe/)
with paths resolved and a new binary source. ThinLTO, overflow checks,
v0 symbols, retained static relocations, 16 release codegen units
except for the reader specialization. No probe or captured executable
is run. Each work directory must be fresh.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-json-locations
for d in i85fullA i85fullB; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/check.py" "work/$d" >"work/$d.check"
  cmp "$p/offline.log" "work/$d.check"
  python3 -B "$p/duration.py" "work/$d" >"work/$d.duration"
  cmp "$p/duration.log" "work/$d.duration"
done
for i in locations duration bounds; do cmp "work/i85fullA/$i" "work/i85fullB/$i"; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Both builds agree byte-for-byte. Image hashes are checked on replay.
For initial registration append `--register` to each Python replay and
run `make catalogue`. The data checker adapts the linked
earlier sysroot Location comparison (superseded on main) and uses
the storage Location emitter. The code checker uses the existing
shard-aware registry helper. Controls cover truncated records and
bodies, missing and misplaced slots, shifted paths and addends, flipped
coordinate bytes, all 472 single-byte target mutations after placement,
and shifting each of the twelve destinations individually.

No gate change. The exact dependency revision and production profile,
helper closure, the 2,658-byte caller and whole ELF identity remain open.
Next compare its map-key dispatch and default branches against the
four configuration keys.

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. All object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.

## Withdrawn windows on 2026-12-23

79 of the objects verified here had meanwhile been registered by other
packets on main. `withdrawn.json` lists each address with the window id
that covers it. The checker still compares all objects, but registers
only the others, so the counts above and in the log are comparison
counts and the registry shard is 79 windows smaller.

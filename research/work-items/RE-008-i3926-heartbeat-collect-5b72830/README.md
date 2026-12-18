# RE-008 #3926 · Which heartbeat faults does the collector retain?

Consensus, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0ea60e83cad6ea2bab998323229f8e38d69e8966. One rust-alloc
specialization. No first-party byte credit or gate request.

## Observations

All addresses are ELF VAs. The Location at 0x64b8cf0 resolves via
RELATIVE to the 39 bytes at 0x430c77 naming
node/src/consensus/heartbeat_tracker.rs, line 208 column 39.
The query FDE 0x5a71e20..0x5a71ed9 refers to it at 0x5a71e3d,
adds 0x148 to the tracker pointer at 0x5a71e73 and stores that pointer
in its outgoing frame at +72. From 0x5a71ec3 it calls the builder
0x4d55380..0x4d554f6. That builder passes a stack copy at 0x4d553c7
to the call at 0x4d553cc. See the original
[full disassembly](../RE-008-node115-heartbeat-query-static/0x5b72830.objdump.txt)
and [static evidence](../RE-008-node115-heartbeat-query-static/EVIDENCE.md).

The complete 168-instruction collector FDE is 0x5b72830..0x5b72b2e.
First it passes a pointer to the capture at input +72 via a stack
reference. In the initial search 0x5b72886 tests the tag at row +24
against 3. Equal goes back for another key. Exhausting the iterator
without a hit yields words 0, 8, 0. The first retained row causes a
160-byte allocation at 0x5b7291c. In the later loop 0x5b72a34 skips
tag 3 again. Each retained row occupies 40 bytes. Capacity exhaustion
passes alignment 8 and stride 40 to 0x5963a10. The unwind path tests
capacity before deallocation. The treatment of bytes +20..23 as
padding and the tag as an Option niche is inferred from the Rust build.
No value is inferred for the payload of a missing-key row.

## Implementation and comparison

query9.rs adapts the iterator technique in
[collector-hits](../RE-008-node115-latency-ema-projection/collector-hits/README.md)
to a 96-byte input, using the existing MIT
[per-key classifier](../RE-001-node115-foundation-latency-status/README.md)
and its locked dependencies unchanged in the primary build. The three
references model a map, reloadable limits and current time. Tags 0, 1,
2 correspond to absent, stale and excessive ratio. The classifier
checks ratio before age. The collector only distinguishes 3 from the
others. A BTreeSet iterator plus the moved capture in find_map reproduces
the body. These names and the original iterator spelling remain inferences.

Two clean builds emit identical Vec::SpecFromIter object bytes.
bodies.bin holds the unlinked 766-byte function. census.json records
730 raw-equal bytes, all differing offsets and 726/726 equal outside
the ten four-byte object relocation fields. The following offsets
are decimal from the beginning of the body. All addends are -4.

| Kind | Offsets | Target |
| --- | --- | --- |
| PLT32 | 36, 96, 484 | map iterator next 0x5138730 |
| PLT32 | 74, 503 | classify 0x5a30130 |
| PLT32 | 641 | reserve 0x5963a10 |
| PLT32 | 762 | 0x63f0a50 via JUMP_SLOT 0x64ee178 for _Unwind_Resume |
| GOTPCREL | 238 | malloc slot 0x64df480 to 0x6355830 |
| GOTPCREL | 718 | allocation error slot 0x64df498 to 0x141e264 |
| GOTPCREL | 754 | sdallocx slot 0x64df4a0 to 0x635de30 |

The direct internal calls also reach the named symbols in the local
linked executable. Substituting the checked target placements gives
766/766 conditionally. Each redirected operand passes masking and
fails exact placement. All 766 single-bit changes to placed bytes fail
equality. Each of the 726 unmasked mutations also fails qualification.
Truncation fails. Borrowing the capture instead of moving it gives
764 bytes. A 28-byte key gives 766 bytes but 183 differences outside
relocations. These controls do not establish unique type recovery.

## Reproduction

From the repository root with Rust 1.95.0. Use fresh output paths.
The build uses ThinLTO, 16 units, optimization level 3, overflow
checks, inline threshold 100 and import limit 60. Compilation and ELF
inspection only. No executable produced or captured here is run.
offline.log preserves versions, selected build output with dependency
warnings and full comparator stdout. The packet was built in
work/querypacket before being copied here.

```sh
d=research/work-items/RE-008-i3926-heartbeat-collect-5b72830
for n in 1 2; do
    bash "$d/build.sh" "work/query9/clean$n"
    python3 -B "$d/census.py" "work/query9/clean$n"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Unwind comparison

The two exact object commands and results are at the end of offline.log.
Both runs of tools/unwind_compare_115.py exit 1 with result padding.
The address range, CIE, personality, LSDA and types compare equal
under that tool's reference resolution. The compiled call-frame
program has four extra trailing zero bytes (DW_CFA_nop). No raw
unwind equality is claimed.

## Remaining gaps

The same reserve symbol matches 130/130 outside three fields in its
142-byte FDE. Its error slots and finish_grow destination are checked
without additional credit. The iterator and classifier bodies are
502 vs 534 and 908 vs 1194 bytes in this build. Separate matches
do not close those differences here. Global placement, caller identity,
allocator and diagnostic internals, data, vtables, final unwind placement and
runtime equivalence remain open. Next test whether changing the
import boundary preserves this collector and recovers the classifier
in a single build.

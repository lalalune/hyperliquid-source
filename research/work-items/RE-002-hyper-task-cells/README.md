# RE-002 #3929 #11387 #11388 · Tokio task cleanup for Hyper TLS

Foundation allocation, vendored-crates, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d94f1b71a2. Can the published client reproduce the two remaining
352-byte task deallocations and identify the two 144-byte stage drops?

## Evidence

The offsets below are ELF virtual addresses. Each row covers the entire
.eh_frame FDE and a whole post-ThinLTO STT_FUNC. The compiler emits the
352-byte bodies as Box<Cell> drop glue. Its raw::dealloc functions are
separate five-byte tail jumps. The two target vtable slots refer directly
to the full bodies. The jumps are excluded from the comparison.

| Target interval | Role inferred from the object | Old raw | New raw | Fixed equal |
| --- | --- | ---: | ---: | ---: |
| 0x15de9c0..0x15dea50 | CoreStage for send_request PollFn and Map | 130 | 131/144 | 128/128 |
| 0x15dfe00..0x15dfe90 | CoreStage for MapErr over Connection | 129 | 130/144 | 128/128 |
| 0x15e4920..0x15e4a80 | Box<Cell> with multi_thread Handle | 281 | 298/352 | 296/296 |
| 0x15e4a80..0x15e4be0 | Box<Cell> with current_thread Handle | 281 | 298/352 | 296/296 |

The calls at 0x15e37b1 and 0x15e47c1 enter 0x15de9c0. The
[previous deallocation probe](../RE-002-i11389-tokio-dealloc-cgu4/)
used an enum with a bool niche for its callers. Here the Hyper client
itself emits the guard `80 7f 70 02` and a tail jump to a pooled client
drop. The guard at 0x15dfe10 is instead `83 7f 08 02`. It precedes a
ProtoClient drop. Calls at 0x15e4a1e and 0x15e4b7e reach this second stage.
Both cells have a 0x280-byte allocation and a guard at cell+0x38.

The two cell objects have identical unrelocated text. The scheduler
assignment follows the first GOT relocation at +27. The opposite
assignment fails the complete Arc::drop_slow extent check in both
directions. Each distinct target interval is counted once.

| RELATIVE slot for cell | Scheduler GOT | RELATIVE destination | Object and FDE bytes |
| --- | --- | --- | ---: |
| 0x64024c0 | 0x64dfdc8 | 0x5ce8da0 | 801 |
| 0x6402ce0 | 0x64dfdb8 | 0x5ce86d0 | 389 |

The actual Arc definitions selected by those object symbols agree outside
relocations. So do the shared Arc release at 0x5ce8580 (152 bytes),
Trailer at 0x15ded90 (111) and Box release at 0x15e7650 (43).
Two private-client helpers remain unequal in extent in this build.
Pooled at 0x15d9d30 measures 250 vs 238, ProtoClient at 0x15db000
805 vs 774. The [executor probe](../RE-002-hyper-executor-spawn/)
reproduces the latter in a different compilation context. No helper is
registered here. The sdallocx and panic slots resolve to 0x635de30 and
0x1680cab and the unwind jump goes to 0x63f0a50. These destination checks
leave nested calls, allocator identity and runtime behavior open.

## Implementation and comparison

The independent driver uses the [TLS lock](../RE-002-tls-shutdown-conversion/Cargo.lock)
and its hyper/stream build of Hyper 0.14.16, hyper-tls 0.5.0, Tokio
1.53.1 and futures-util 0.3.31. The driver uses rustc 1.95.0, opt-level
3, overflow checks, ThinLTO, three codegen units and saved objects.
Two independent builds produce identical records and bodies. Changing
only the driver to 16 units produces 169/175-byte stages and 379-byte
cells for the same demangled families. This discriminates build contexts
without uniquely identifying the node profile, feature set or private edits.

[records.json](records.json) preserves symbol names, addresses, raw
differences, FDEs, CFI, LSDA, object relocations and controls.
[bodies.bin](bodies.bin) holds compiler output at source_offset for
source_length bytes. Only four-byte PLT32 and GOTPCREL fields from the
four positive bodies are masked. All 848 other bytes match. Each single
fixed-byte flip and each of 36 relocation omissions fails qualification,
as does shifting each start by one. Other equal-length task objects fail
at 4, 1, 17 and 17 fixed bytes respectively. The original wave-2 candidates
are replayed against #115 and retained as prior_candidate.

## Reproduce

From the repository root on Linux x86-64 with the locked dependencies
cached, Python 3.12, pyelftools 0.33 and Capstone 5.0.7. All comparisons
are static. Neither the captured binary nor the linked driver is run.

```sh
set -e
p=research/work-items/RE-002-hyper-task-cells
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-002-tls-shutdown-conversion/build.sh
bash "$p/build.sh"
python3 "$p/cells.py" >work/hyper-cells-115/replay
diff -u "$p/offline.log" work/hyper-cells-115/replay
python3 "$p/register.py"
```

[Offline log](offline.log). Four replacements, 857/992 raw bytes and
848/848 fixed bytes. No gate change. Next test whether partitioning the
client and scheduler separately can retain both stage drops while also
reproducing the two shorter pool and connection cleanups in one link.

Registry: 0x15de9c0 and 0x15dfe00 are counted by RE-002-i11389-hyper-fork-corestage-drops,
which reached main first. This packet registers 0x15e4920 and 0x15e4a80 only.

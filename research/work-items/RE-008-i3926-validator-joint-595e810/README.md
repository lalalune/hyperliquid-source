# RE-008 #3926 · One validator counter layout for creation and cleanup

Consensus, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 08809d48f0a5d48cd2c28587b5c73144ebe98cd5 in lane consensus-2.
Static, offline. No new byte-window credit or gate change.

## Question and evidence

Can one Rust record reproduce both the order in which fields are populated
and the order in which they are dropped? The prior [creator](../RE-008-i3926-validator-create-595e810/)
had 221 bytes for the allocation cleanup against 439 in the target. The
earlier [cleanup](../RE-008-i3926-validator-bytes-595f2e0/) needed a separate
local build that missed both constructors. This probe emits all four bodies
in one link, including the two direct calls from the named validator metrics
at 0x595f38c and 0x595f3da and the cleanup calls at 0x595eb78 and 0x595ebeb.

| Complete ELF VA interval | Bytes | Raw equal | Outside relocation and TLS fields | Unwind |
| --- | ---: | ---: | ---: | --- |
| [0x595f2e0,0x595f482) | 418 | 363 | 346/346 | padding |
| [0x595e810,0x595ebfe) | 1006 | 901 | 883/883 | equal |
| [0x594aee0,0x594af17) | 55 | 52 | 51/51 | equal |
| [0x594e400,0x594e5b7) | 439 | 403 | 391/391 | equal |

In the last FDE, 0x594e408 loads [rdi+0x148], the first table's bucket
mask. The second table follows at 0x594e449 with [rbx+0x190]. Only at
0x594e485 does the load of [rbx+0x28] test the name's capacity. On both
the ordinary and exceptional paths the writer calls at 0x594e521 and
0x594e590 bind the same DailyLiner destructor to 0x59538f0. The [log](offline.log)
includes the competing instruction streams at the same VA for comparison.
Control displacements are unlinked object values.

## Implementation and control

[base.rs](base.rs) uses Rust field layout and declares the first two
tables before the name. The compiler puts the name earlier in memory
while retaining declaration order for destruction. The header enum and
nonzero limit are layout hypotheses. The 1 and 10000 stores alone cannot
prove their types. All field offsets are compile-time assertions for this
toolchain. [create.rs](create.rs) retains the actual DailyLiner drop as
an inspection root. The previous wrapper is unnecessary. Removing that
root in a trial left the allocation cleanup at 406 bytes.

The negative build moves only the name declaration ahead of the first
table. All offset assertions and all four lengths still hold. The caller,
creator and pending cleanup retain identical object bytes. The allocation
cleanup now loads the name capacity at 0x594e408 and its first two RELA
offsets move from 69 and 129 to 25 and 90. The checker rejects the field
layout difference before applying any masks to this control.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. The [build](build.sh) uses the locked
node115-base dependencies, batch 23 allocator adapter and the creator
packet's support crate settings. The node inline threshold is 100.
The harness leaves allocator symbols unresolved. Neither link is run.

```sh
set -eu
p=research/work-items/RE-008-i3926-validator-joint-595e810
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/validator-joint-595e810-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/verify.py" "$d" >"$d/check.log"
    cmp "$p/offline.log" "$d/check.log"
done
```

Two fresh builds give 1719/1918 raw bytes and 1671/1671 outside the 61
four-byte fields and three TLS opcode bytes. [verify.py](verify.py)
requires the actual STT_FUNC bytes and RELA offsets, types and addends to
agree with the two prior packets, whose raw bodies and per-field records
remain the reference. It binds shared symbols across the four functions,
checks object and linked unwind, and compares the linked opcode of the
relaxed TLS load directly. There is no claim of byte identity for the
352-byte writer destructor against 163 bytes at 0x59538f0. Its target
already has copy evidence. Next compare the writer's nested stream drop
at 0x5951600 and the directory and registration paths in the same build.
Exact source types, wider caller coverage, TLS placement, external symbols
and whole-image equivalence remain open.

## Separate writer comparison

The stream variant keeps RecordWriter destruction as another inspection
root and increases the node inline threshold to 150. This reproduces
[0x59538f0,0x5953993) with 136/163 raw bytes and 127/127 outside nine
fields, plus [0x5954530,0x595457f) with 67/79 raw and 63/63 outside
four fields. The latter is the registration cleanup on the exceptional
edge at 0x5953967. Both paths resolve the registration release through
slot 0x64e10a0 to 0x1570bf0. Both object and linked frames agree with
the target for the two helpers. The stream and release bodies themselves
give 266/213 and 434/347 bytes respectively (compiled/target).
The variant loses the joint match with 52/55 and 435/439 bytes for
pending and allocation cleanup. These helper comparisons add no credit.

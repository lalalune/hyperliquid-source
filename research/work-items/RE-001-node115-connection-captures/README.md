# RE-001 #3929 | Which connection captures survive each suspension?

Component node-runtime, with a foundation boundary. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Static analysis only. The catalogue
lookup uses Git snapshot `48339de1eee13ce2dd46770cdd6cd688e84707ba`.
This extends the [connection task inventory](../RE-001-node115-connection-task-drops/)
and [Stage attribution](../RE-001-node115-task-stage-owners/).

## Evidence

Each spawner calls two schedulers. Each scheduler has a single direct
caller in the FDE scan, as does the loader it calls. A RIP-relative LEA
selects the table. Its RELATIVE slot zero points to a callback calling
both the poll and a setter. The setter calls the task drop. The spawner
also calls the same drop four times, including unwind paths. Each
spawner and poll pair references node/src/connections.rs line 224.

| Spawner | Scheduler | Loader | Table | Callback | Poll | Drop |
|---|---|---|---|---|---|---|
| 0x2ad5980 | 0x2b3f300 | 0x2cd1070 | 0x6449600 | 0x2b1d9a0 | 0x2accee0 | 0x2aa1640 |
| 0x2ad5980 | 0x2b403a0 | 0x2cd1970 | 0x6449790 | 0x2b26920 | 0x2accee0 | 0x2aa1640 |
| 0x2ad6560 | 0x2b3fc30 | 0x2cd2670 | 0x64498d0 | 0x2b24840 | 0x2ad0db0 | 0x2aa3920 |
| 0x2ad6560 | 0x2b3f120 | 0x2cd0e80 | 0x6449a60 | 0x2b22010 | 0x2ad0db0 | 0x2aa3920 |

The polls set cl to 3 at 0x2acd9ed and 0x2ad1906 and jump to stores
at 0x2ad045d and 0x2ad4485. The fallthrough paths set cl to 4.
Both stores use `88 8b 5d 01 00 00`. Both drops read the corresponding
byte at +0x15d. The [records](records.json) include complete drop bodies,
FDEs, incoming sites, both pending branches, flag writes, Location
records, referenced helpers and table paths.

* State 0 drops the intact configuration at +0x98 and stream at +0.
  The configurations at 0x2ac7770 and 0x2a94d30 differ at two calls
  through slots 0x64e7270 and 0x64e7200 respectively.
* State 3 tests the nested tag at +0x2ff0. The initial stream now
  starts at +0x168. The nested cleanup reaches 0x2aa1c40 or 0x2aa7210.
* State 4 tests +0x2f80. The specialized work drops are 0x2aa59f0
  and 0x2aa7750. Their reports drop via 0x2aa9d60 and 0x2aaaac0.
  Cleanup releases the Arc at +0x178 and clears four bytes at +0x161.
  Both polls also clear these four bytes, and set +0x15e through
  +0x160 on entry. The drops use the latter flags for the Arc at
  +0x148, shared field at +0x110 and specialized Arc at +0x138.
* 0x2ac0710 compares the byte at +0x18 with 4 and otherwise releases
  three Arc-shaped fields. Its 32 direct sites belong to eight FDEs,
  exactly the two tasks, two configurations, two work drops and two polls.
  No RELATIVE addend points to it. This supports a single node-runtime
  allocation. At 0x2ab1370 the two inner calls instead reach registered
  consensus helpers 0x2ac62f0 and 0x2a96ba0. Keep their existing allocation.

## Implementation and comparison

[tasks.rs](tasks.rs) extends the earlier asynchronous Rust layout probe.
A partially moved capture and four moved local boxes generate the cleanup
flags. A four-variant field in an optional value models the tag at +0x18.
The generic parameter selects distinct Arc payloads, work and report
symbols. [shared.rs](shared.rs) supplies separate-crate Arc instantiations.
The char, boxes, enum names, work internals and metadata are layout
stand-ins. The probes establish possible drop glue, leaving the source
types, poll behavior and original Cargo graph unresolved.

| Start | Role | Bytes | Raw equal | Fixed equal | Prior |
|---|---|---:|---:|---:|---|
| 0x2aa1640 | first task | 1113 | 994 | 973 | open |
| 0x2aa3920 | second task | 1113 | 991 | 973 | open |
| 0x2ac7770 | first configuration | 210 | 166 | 166 | reloc |
| 0x2a94d30 | second configuration | 210 | 170 | 166 | reloc |
| 0x2ac0710 | optional field | 154 | 126 | 126 | absent |
| 0x2ab1370 | shared enum | 156 | 122 | 120 | reloc |

Two builds agree on all three object files. Of 2,956 bytes, 2,569 agree
raw and all 2,524 outside 108 four-byte PLT32 or GOTPCREL fields agree.
Three previously uncompared starts account for 2,380 bytes. Each relocation
has addend -4. The replay decodes every target operand, checks the symbol
and enforces a one-to-one binding across the six bodies. All eleven GOT
slots resolve to checked RELATIVE addends. The destinations are observations
from #115. Independent linker placement, seven Arc slow paths without
catalogue entries, the three work drops and full helper semantics stay open.
Fixed unwind bytes and all 404 source LSDA bytes agree. FDE CIE pointers,
initial PCs and LSDA pointers are excluded from fixed comparison. CIE and
personality identity remain open.

The [offline log](offline.log) records the equal-length search and controls.
The tasks match two of 16 bodies after masking. Swapping any one of the
six differing operands per task or two per configuration fails the binding
check. The shared enum has three fixed matches including 0x2c974e0 and
0x5a4bab0, only one with the expected callees. Each body rejects a low-bit
change at every byte and both one-byte extent changes. Widening the enum
payload and adding a fifth policy variant changes 70 fixed bytes per task,
grows both configuration drops to 216 bytes, and changes the policy test
at byte 7. Removing a local box grows both tasks to 1,128 bytes.

## Inventory and limits

The replay materializes `members.tsv` with one row per complete FDE,
component, basis, review comparison, prior window or packet and separate
catalogue snapshot owner and status. It checks every extent, the inherited
[member list](../RE-001-node115-heartbeat-config/members.tsv.gzip),
Stage exclusions and task additions. Follow the original rows for earlier
caller, literal and shape evidence. Two node-runtime rows move from open
to relocation-qualified, 0x2ac0710 enters once, two outer drops enter as untested, and the other three
controls receive no additional credit.

| Frozen review set | Starts | Raw | Reloc | Placed | Extent mismatch | Untested |
|---|---:|---:|---:|---:|---:|---:|
| node-runtime | 766 | 167 | 558 | 1 | 3 | 37 |
| All eight | 10066 | 1371 | 8401 | 2 | 16 | 276 |

These are provisional review counts. Earlier comparisons retain their
historical classifications, including stale and disputed allocations.
For example eight foundation rows have another snapshot owner.
The catalogue columns allow separate inspection without assigning
that credit. No total_function_windows, shard or gate changes.

### Outer task ownership

Two configuration callers are 570-byte drops. Each appears as a RELATIVE
addend exactly once, paired with the corresponding spawner in a four-word
trait object table. Each spawner also has just that one RELATIVE reference.
The size is 0x340, the alignment 8. The first LEA loads r8 before a
direct call to 0x15d6730. Each producer also references the table during
cleanup and directly calls its drop. Both the drop and the spawner reach
0x2a9dcd0, consistent with [accept cleanup](../RE-012-tcp-context-port-115/CLEANUP-JOIN.md).

| Producer | Table load | Call | Table | Drop | Poll / spawner |
|---|---|---|---|---|---|
| 0x2ad5600 | 0x2ad5828 | 0x2ad583f | 0x64478d8 | 0x2a9e0f0 | 0x2ad5980 |
| 0x2ad5280 | 0x2ad54ad | 0x2ad54c4 | 0x64478b8 | 0x2a9fca0 | 0x2ad6560 |

The slot pairs, shared configuration destructors and connections.rs
Locations on the spawners support counting both outer drops in node-runtime.
The two producers show only base/src/lu.rs line 215 among node and base
Locations. They receive calls from 0x2aeaef0 and 0x2cb6500. Keep the
existing foundation assignments under review. Next compare the outer
drops with a real Tokio TCP type. Indirect dispatch beyond the checked paths, functions
outside the FDE inventory and whole-component ownership remain open.

## Reproduce

Repository root on Linux x86-64 with Git history, Rust 1.95.0, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33. The standard library build
uses edition 2024, -O, overflow checks and one codegen unit. No captured
code executes. The scan and builds write only under work/.

```sh
p=research/work-items/RE-001-node115-connection-captures
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for out in work/capture-a work/capture-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/check_captures.py" "$out" > "$out/run.log"
    diff -u "$p/offline.log" "$out/run.log"
done
for file in normal.o wrong.o short.o members.tsv; do
    cmp "work/capture-a/$file" "work/capture-b/$file"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the Python comparison to regenerate records.json.
The review.tsv_sha256 field binds the uncompressed list.

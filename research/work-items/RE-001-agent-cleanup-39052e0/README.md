# RE-001 #3914 · Maintenance cleanup at 0x3be7fc0

Component l1-shared, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source base is b924a526e1 plus the lane's maintenance and tree
probes. Their Git tree IDs are `6137bc697603bd15fee881f2c3de054c1bc2bb0b`
(RE-001-agent-maintenance-3be7fc0) and `2d4b66373cbb3fe4ccb1d312105f40b860652522`
(RE-001-agent-tree-inserts).
Can the normal and exceptional exits be tied to the same two tree
iterator implementations in one link?

## Reproduce

From the checkout root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7 and pyelftools 0.33, run

```sh
D=research/work-items/RE-001-agent-cleanup-39052e0
(cd "$D" && sha256sum -c MANIFEST.sha256)
bash "$D/replay.sh" >work/cleanup-replay.log
cmp "$D/offline.log" work/cleanup-replay.log
```

The script prints the build directory to stderr. It calls
[rehash.sh](../RE-001-agent-tree-inserts/rehash.sh) with `--allocator`,
retains both controls and relinks each offline with five binary codegen
units. Both use the same independent Rust, allocator.lock, ThinLTO,
overflow checks, release optimization, two library units and emitted
relocations. Only static readers inspect the executables. To regenerate
the records use `python3 -B "$D/cleanup.py" "$directory" --write`.
[cleanup.json](cleanup.json) contains the raw bodies, digests, fields,
frames, exception tables, decoded paths and call offsets. The verifier
compares the paired builds including their text hashes in each configuration.

## Evidence

All addresses are ELF VAs. The parent FDE covers [0x3be7fc0,0x3be8654).
See the [maintenance packet](../RE-001-agent-maintenance-3be7fc0/) for
the caller through 0x64e7908. Five direct parent calls to the cursors
have displacement offsets +0x1e3, +0x497, +0x657 (pair) and +0x537,
+0x5b7 (single). Five calls to drop glue use +0x5f2 (pair) and
+0x607, +0x61c, +0x66f, +0x67c (single). Each drop loop calls the same
cursor as the parent at its own +119 displacement. These names are
inferences from the linked Rust types and the 40- and 20-byte keys.
The two distinct drop FDEs route through different children.

| Target FDE | Linked VA, five units | Raw equal | Equal outside fields |
|---|---|---|---|
| 0x39052e0..0x390568a | 0x39430 | 906/938 | 906/906 |
| 0x39094e0..0x390988a | 0x39080 | 906/938 | 906/906 |
| 0x3933940..0x39339cb | 0x3a600 | 136/139 | 135/135 |
| 0x3935f50..0x3935fdb | 0x3a9f0 | 137/139 | 135/135 |

The 18 four-byte fields are the two PLT32 cursor calls and eight
references per cursor. GOTPCREL at 229, 298, 499 and 904 reaches
0x64df4a0 → 0x635de30 (sdallocx). At 917 and 932 it reaches
0x64df830 → 0x1680c10 (unwrap_failed). PC32 at 911 and 926 addresses
0x646ebc0 and 0x646ec38. Both the path bytes and the line/column pairs
600/48 and 198/39 in alloc/src/collections/btree/navigate.rs agree.
Each cursor has a 16-byte call-site table. The drops have no LSDA.
All four CIEs and frame instructions agree after resolving record and
personality pointers. Controls reject a bit change at every source
position, redirected target fields and either boundary shortened or
extended by one byte. See [offline.log](offline.log).

## Parent exception paths

The parent comparison checks all 31 linked relocations. Each of the
28 calls must resolve to its expected symbol class, GOT function or
unwind import. The remaining fields load the maximum time, the 6.0
constant and the indexmap bounds location. The four retain calls
share a symbol class and are distinguished here by their order.

The 96-byte exception tables differ. The verifier decodes all 15
call-site ranges, checks instruction boundaries and follows the landing
pads. It compares covered call ordinals (zero based), actions, register
and stack operations, loop recurrence and ordered destinations. It
follows unconditional jumps and skips alignment NOPs. One traversal of
the backward pair loop is recorded with its exit. This is a path
comparison only. No parent instruction is masked for byte credit.

* Calls 0, 1 and 2 are the first three retains. Failures drop the
  accumulating tree at rsp+8. The second also drops rsp+0xc0. The
  third drops the pair tree first, then rsp+0xe0 and rsp+0xc0.
* Calls 3–10 and the bounds failure at 15 drain the pair cursor to
  rsp+0x160 before dropping both single trees. Calls 11 and 12 drop
  both single trees, and 13 drops only the last. Call 14 has no pad.
* Five action-1 rows reach panic_in_cleanup via 0x64df4c0. Other
  nonempty paths terminate at the unwind resume PLT entry. The last
  row has no pad. Controls redirect the first pad to the second,
  change the rsp+0xe0 argument and redirect the loop back edge.
  Parent CFI agrees with four additional DW_CFA_nop bytes in the
  sixteen-unit control only.

## Limits

Five units give 2,085/2,154 raw and 2,082/2,082 outside fields across
four bodies. The parent remains unmatched at 680/1,684. The sixteen-unit
control retains the previous five loop extents but moves the first
cursor fields to 394, 454 and 856. Only its two drops qualify here.
Three retain extents change in the five-unit link. Do not pool the
configurations. All four helper VAs already have dependency windows.
No registration, denominator or gate change. Allocator and panic
bodies, personality implementation, global data, vtables and whole-ELF
layout remain open. Next isolate the extra jump at parent +0x5e4 and
the hash input copied to the stack in the Rust caller.

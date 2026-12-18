# RE-001 #3914 · Agent maintenance at 0x3be7fc0

Component l1-shared. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7b3b0d7b89 with the lane's [retain family](../RE-001-agent-retain-family/).
Can the four map sweeps, insertion of a deadline and destruction of both temporary
sets be linked in a single Rust function with the same callees?

**Partial.** The linked parent has the same 1,684-byte extent, 0x178 stack
allocation and ordered sequence of 31 external references. Only 675 raw
positions agree. No mask is applied to this comparison. No new window,
component denominator or gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42 run

```sh
D=research/work-items/RE-001-agent-maintenance-3be7fc0
tmp=$(bash "$D/build.sh")
python3 -B "$D/verify.py" "$tmp" >"$tmp/replay.log"
cmp "$D/offline.log" "$tmp/replay.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2be4135 --stop-address=0x2be414f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3be7fc0 --stop-address=0x3be8654 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/release/pending_prune"
```

Two clean offline release links use the [pending-prune manifest and lock](../RE-001-node115-l1shared-low-pending-prune/probe/),
Rust 2021, ThinLTO, opt-level 3, overflow checks, 16 binary CGUs and
--emit-relocs. IndexMap 2.7.1, hashbrown 0.15.2, Chrono 0.4.38 and
tikv-jemallocator 0.6.0 are probe dependencies. Exact original dependency
versions and crate boundaries remain open. The MIT sources adapt the retain
family's main.rs and lib.rs and import the repository's
[cadence implementation](../../../src/node115-base/src/cadence.rs).
Only static readers inspect the linked ELFs. Neither executable runs.
Use --write on verify.py to regenerate records.json and body.bin.

## Evidence

All addresses are ELF VAs. At 0x2be4149 the indirect call through
0x64e7908 resolves by RELATIVE to FDE [0x3be7fc0, 0x3be8654).
The caller passes the tracker in rdi, a lookup structure in rsi,
the floor in rdx and a time pointer in rcx. The first three
retain calls have operand offsets +0x59, +0xa5, +0x111 on both sides.
The last is at +0x4b6. The linked symbols resolve to the same four
instances identified independently by their retain_mut calls.

| Tracker offset | Inferred role | Wrapper | Loop |
|---|---|---|---|
| 0 | Primary agents | 0x3ed36d0 | 0x3d97a90 |
| 0x48 | Named agents | 0x3ed3100 | 0x3d97260 |
| 0x90 | Agent to user links | 0x3ed39c0 | 0x3d973d0 |
| 0xd8 | Nonces | 0x3ed33f0 | 0x3d97890 |

The first two passes collect addresses. The third retains the reverse
links and emits ordered pairs. The loop at 0x3be819a reads a 40-byte
element, splits it at byte 20 and uses the second address for the
map at tracker+0x120. The empty entry path at 0x3be8290 initializes an
empty set. Occupied and inserted paths check the index against the
length before multiplying by 56. Both reach the bounds failure with
indexmap/src/map/core/entry.rs line 202 column 26. At 0x3be8333
the loaded double is 6.0. The following nanosecond product is capped at
i64::MAX, and calendar overflow selects the twelve bytes at 0x4679d0.
The insert at 0x3be8195 takes the first address and that deadline.
This supports queuing a delayed removal for each collected pair.
The nonce pass follows iteration and retains equality with the floor.
These names and the by-value Rust types are inferences.

## Linked comparisons and controls

[offline.log](offline.log) gives raw and aligned totals. The four
wrappers, their four loops and ten additional helpers occupy 9,097
distinct bytes. 8,531 agree raw and all 8,513 outside 146 real four-byte
PC32, GOTPCREL or PLT32 fields agree. The verifier follows the parent
edges into the independently checked retain family, excludes its separate
pending pass from these totals, and rejects aliases. All these windows
already have other evidence. No second credit is requested.

* The map hash at 0x4717440 reaches the raw-equal 471-byte write at
  0x45927a0. Sibling lookups and a separate pending-set insert keep
  the hash and tree insertion outlined. Without those callers the
  initial parent measured 1,348 bytes and called IndexMap::entry.
* The constant seconds call through 0x64e0f70 reaches 0x15ed960.
  A straight Duration::from_secs_f64 gave 395 bytes. Reusing cadence.rs
  gives 545 bytes, checks all five floating-point loads and follows
  0x64e1890 into round at 0x63efe40 including both 16-byte vectors.
  The Chrono calls reach 0x162a9a0 and 0x16290d0. The comparison checks
  all 401 year deltas at 0x46bcaa and 400 flag bytes at 0x46be3b.
  Panic paths compare dependency name, relative file, line and column.
  Build prefixes and version suffixes are excluded from path comparison.
* [records.json](records.json) stores both parent FDEs and LSDA payloads,
  raw differences, displacements, addends, symbols, data hashes and helper
  bytes. [body.bin](body.bin) is the full unmodified linked parent.
  Each parent reference is redirected once on each side. Two boundary
  changes per side bring the rejected total to 66. Each of 3,369 bytes in
  the ten helpers is mutated once. A changed field must fail destination
  checking even when the masked bytes would agree.

## Remaining differences

The parent saves the nonce floor at rsp+0xf8 versus rsp+0x118 in the
probe. The two iterator drops after the nonce sweep are explicit in
the probe. The target branches around initialization stores for empty
sets. The probe uses conditional byte materialization. The FDE programs
agree after the 21-byte headers and four additional trailing zero bytes
in the probe. LSDA call-site ranges and landing pad offsets differ.
No personality, complete unwind, vtable or whole-ELF identity is inferred.

The two 139-byte drops agree outside fields but their iterator steps
at 0x39052e0 and 0x39094e0 give 138 and 142 raw positions out of 938.
The first three operand offsets are 229, 298 and 499 in both target
instances versus 394, 454 and 856 in both probe instances. No mask
is used for either. The vacant insertion at 0x3ec7f10 measures 1,029
versus 1,030 bytes. Panic bodies and deeper helpers remain open. Next
compare the iterator basic block order and the empty-tree branch under
implicit destruction before trying to qualify the parent.

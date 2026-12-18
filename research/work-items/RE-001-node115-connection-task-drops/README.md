# RE-001 #3929 | Which futures do the node and consensus task tables own?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses with exclusive ends. The comparison
snapshot is b3cb0dcbab751c3ec8fcfe678eb7c0809c62bdc7. Static reads and
compile-only probes. No binary or application code was run.

## Evidence

The [Stage packet](../RE-001-node115-task-stage-owners/) identified 15 setters.
For each setter, exactly two distinct RELATIVE targets call it at least
four times. Each pointer occupies slot zero of a seven-pointer table. Slots 0, 4 and 6 call that
setter. The two slot-zero bodies share precisely two direct callees other
than the setter, one application or dependency poll and _Unwind_Resume.
The setter and Stage destructor both point to the same running future drop.
These are observations across the digest-pinned FDE reference scan.

Thirty tables have 210 slots and **169 distinct callback FDEs**. The
catalogue has 28 raw and 141 relocation-qualified comparisons for them.
Each table has a single RIP-relative address load in the scan. The
[records](records.json) give all slots, extents, reference bytes, callers,
Location sites, window IDs and the comparison split. The five pairs of
tasks with dependency drop glue and no node Location in their poll stay
outside the review sets. One of those polls, 0x2a64be0, lacks a comparison.
For the remaining ten pairs, the node Location paths split five and five
between consensus and node runtime. This attribution is an inference.
The poll can inline other crates. For example, gossip and nv_stream also
reference net_utils, consistent with the
[transport exclusions](../RE-012-node115-transport-mapped-inventory/excluded_caller_inliners.tsv).

Two tasks have the following complete chains. Each row traces two direct
calls from the spawner through a scheduler function to the table loader,
then slot zero calls the poll. The corresponding spawner and poll both
reference node/src/consensus/server.rs line 690 or node/src/gossip_rpc.rs
line 107 respectively.

| Spawner | Scheduler | Loader | Table | Slot 0 | Poll |
| --- | --- | --- | --- | --- | --- |
| 0x5a77000 | 0x5aa7150 | 0x5965be0 | 0x64b9c10 | 0x5a94b60 | 0x5a77350 |
| 0x5a77000 | 0x5aa76a0 | 0x59658a0 | 0x64ba250 | 0x5a94600 | 0x5a77350 |
| 0x5a5e290 | 0x5aa7060 | 0x5964d40 | 0x64b9a30 | 0x5a97250 | 0x5a60a50 |
| 0x5a5e290 | 0x5aa7400 | 0x5965210 | 0x64b9990 | 0x5a967a0 | 0x5a60a50 |

Each spawner calls its task destructor at four sites. The setter,
Stage tail jump and two other callers bring that to eight. Each poll
alone calls the two corresponding nested destructors and also calls
the work destructor directly. The complete incoming direct sites for
all eight bodies are in graph.incoming. None is a RELATIVE addend.

## Implementation and comparison

[tasks.rs](tasks.rs) models the two asynchronous tasks with layout
stand-ins. The compiler generates the state tests, cleanup order, landing
pads and branches. The work values occupy 0x4d8 or 0x568 bytes. UnsafeCell
hides their niches. The consensus model moves a value into the task and
retains an Arc. The gossip model constructs a value from two captured
objects. Each retains a 32-byte pair. Its helper at 0x5a51a80 was identified
as a pair of permits in the
[earlier analysis](../RE-012-node115-node-runtime-drop-glue-wave16/).
The probes represent it with two owning pointers to trait objects.
[shared.rs](shared.rs) places the Arc payload and a consumer in a separate
crate. None of these stand-ins establishes the original types or poll logic.

| Address | Role | Bytes | Raw equal | Equal outside fields | Previous comparison |
| --- | --- | ---: | ---: | ---: | --- |
| 0x5a5b750 | consensus task | 304 | 258 | 252 | open |
| 0x5a44740 | consensus intermediate | 97 | 84 | 81 | reloc |
| 0x5a44a60 | consensus inner | 64 | 55 | 52 | reloc |
| 0x5a40910 | gossip task | 225 | 200 | 185 | open |
| 0x5a445b0 | gossip intermediate | 97 | 84 | 81 | open |
| 0x5a44a10 | gossip inner | 68 | 58 | 56 | open |

At 0x5a5b750, tags at +0x14a0, +0x1498 and +0x1492 select the
initial work at +0x48, successive work copies at +0x538 and +0xa20,
or the pending report at +0xf20. At 0x5a40910, tags at +0x11ec,
+0x11e0 and +0x11da select initial objects at +0x98 and +0,
work at +0xe8 and +0x688, or a report at +0xc00. Both report drops
call their respective work drop with +0x70. The consensus helper
0x5a5b3b0 and gossip helper 0x5a5ae00 remain unmatched.

### Two connections.rs polls

The other two connection polls at 0x2accee0 and 0x2ad0db0 share three
cleanup bodies. Each poll has its own pair of specialized bodies as well.
The first pair is reached at 0x2acff5e and 0x2acff4c. The second is
reached at 0x2ad3f86 and 0x2ad3f74. Both polls point to node/src/connections.rs.
The corresponding 1,113-byte task drops at 0x2aa1640 and 0x2aa3920
independently call the same work and report destructors as the nested
bodies. See graph.branches for the two sets of bindings.

| Address | Role | Bytes | Raw equal | Equal outside fields | Previous comparison |
| --- | --- | ---: | ---: | ---: | --- |
| 0x2a9fee0 | shared stream owner | 122 | 109 | 102 | open |
| 0x2aace10 | shared intermediate | 97 | 81 | 81 | open |
| 0x2aac2a0 | shared inner | 64 | 52 | 52 | different |
| 0x2aac810 | first intermediate | 97 | 81 | 81 | open |
| 0x2aabe00 | first inner | 64 | 52 | 52 | reloc |
| 0x2aace80 | second intermediate | 97 | 81 | 81 | open |
| 0x2aac7d0 | second inner | 64 | 52 | 52 | reloc |

The shared branch uses a 0xef8-byte work model. Its report starts
at +0xf20 in 0x2aac2a0. Tag 3 calls 0x2aa7210 and clears the byte
at +0x1eb1. Tag 0 tail-jumps to 0x2aa1c40. The same pair of destinations
is used by 0x2aace10 and 0x2a9fee0. The latter also drops a stream at
0x2ab9750. This supports an async state drop at 0x2aac2a0, where the
catalogue has a different same-length h2 candidate. That prior negative
result is preserved. No h2 implementation or owner change is claimed.

For the two specialized branches the work model is 0xf10 bytes.
The same compiled section admits two placements per role. The first
uses 0x2aa59f0 and 0x2aa9d60. The second uses 0x2aa7750 and 0x2aaaac0.
Swapping those destinations preserves fixed bytes but fails the operand
checks. Shared starts count once across both polls. The two specialized
starts count separately even though the compiler can produce one shape.
The two inner bodies were previously compared as
[rust-core drops](../RE-002-node115-rust-core-async-drops/).

### Controls and linkage

Two builds produced byte-identical objects. All 1,208 fixed bytes of
1,460 agree, 1,247 bytes agree raw. Only 63 four-byte PLT32 or GOTPCREL
fields with addend -4 are masked. The verifier checks the decoded
target against each expected destination and checks the symbol at each site.
The same Stream stand-in also binds 0x5a50650 and 0x2ab9750 in separate tasks.
The two GOT slots resolve to 0x5a8c110 and 0x1680cab. Destinations are
target observations. No independent linker placement is implied.
Fixed FDE bytes and all 260 compiler exception-table bytes agree. CIE,
personality and linked placement are open.

Each of the four new gossip and consensus comparisons is unique among FDEs of the same length
after masking. The two consensus controls each have four matches, but
only one has the expected destinations. See the
[prior matches](../RE-008-node115-consensus-nested-future-drop-bytes/).
The replay rejects swapped work or report targets, a low-bit change at
each byte and both length changes. Widening each work value by a word
changes fixed bytes in twelve windows and shortens 0x5a44a10 to 64 bytes.
[Offline output](offline.log) lists every negative offset.

## Inventory and limits

Start with the [heartbeat list](../RE-001-node115-heartbeat-config/members.tsv.gzip)
minus the Stage packet exclusions. Add review.additions from records.json
once per address. This is a delta against that frozen list. Eight previously absent
comparisons cover 1,107 bytes, 952 raw and 919 fixed. Fifteen further
members are open, including four polls already present in the
[node-runtime mapping](../RE-012-node115-node-runtime-mapped-inventory/inventory.tsv).
The rust-core allocations of 0x5a3d8e0, 0x2aabe00 and
0x2aac7d0 and disputed 0x2aac2a0 stay outside the count.
Task-specific state machines are provisionally allocated to the application
path. Shared scheduler callbacks and generic Stage drops remain separate.

| Proposed review set | Total | Raw | Relocation-qualified | Placed | Extent mismatch | Untested |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| consensus | 705 | 170 | 493 | 0 | 1 | 41 |
| node-runtime | 763 | 167 | 555 | 1 | 3 | 37 |

The eight review sets now contain 10,063 distinct intervals. The other
six counts are inherited. These comparisons are supplemental. No shard,
total_function_windows or gate changes. The scan does not resolve all
indirect transfers, code outside FDEs, or the complete component boundary.
Next compare the five work destructors and verify the state saved by each
poll before suspension.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. The scan writes an ignored cache.
The standard library probes use edition 2024, -O and overflow checks.
Use the pinned catalogue commit above in a checkout with its Git history.

```sh
p=research/work-items/RE-001-node115-connection-task-drops
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for out in work/drop-a work/drop-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/compare.py" "$out" > "$out/run.log"
    diff -u "$p/offline.log" "$out/run.log"
done
cmp work/drop-a/normal.o work/drop-b/normal.o
cmp work/drop-a/wider.o work/drop-b/wider.o
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

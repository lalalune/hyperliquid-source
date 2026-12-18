# RE-001 #3929 | Which counter does the gossip worker release?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository and registry baseline `feaa4e91e0a175ffaf5d32c4d01ab98973ff1d7d`.
Components transport, node-runtime and foundation. Static analysis only.
Addresses below are ELF VAs, ends exclusive. [Records](records.json)
retain both bodies, object fields, target destinations, frame records,
exception tables, controls, raw instruction spans and the local member list.
[Log](offline.log) gives the replay counts. No registry or gate edits.

## Observations

The [listener cleanup](../RE-001-node115-accept-cancellation/) left the
512-byte field at +0x20 unnamed. Direct calls to 0x5a59fb0 from that drop
(0x5a5c4bb and 0x5a5c560), its poll (0x5a5ed1f), startup (0x5a62834)
and 0x5a8e75b converge on one body. The startup cleanup passes rsp+0x240.
This is 24 bytes into the allocation image rooted at rsp+0x228.
The same offset occurs in the last caller, a shared owner release.

All four uses of slot 0x64e7360 resolve to 0x4784130..0x4784747.
The caller passes the destination in rdi. At 0x478447b the constructor
takes the address of 0x4783530 and puts it in that destination at +0x168.
Each caller then installs its own predicate before copying 0x200 bytes.
The following labels include the overlapping suffix stores.

| Caller | Slot call | Label | Seconds | New pointer | Destination |
|---|---|---|---:|---|---|
| 0x5a62220 | 0x5a62480 | gossip_rpc_blocks | 60 | 0x5a39840 | shared |
| 0x5a5e290 | 0x5a5e358 | gossip_rpc_requests | 60 | 0x5a39840 | worker +0x20 |
| 0x2ad5980 | 0x2ad5ad2 | abci_stream | 600 | 0x2a92c20 | shared |
| 0x2ad6560 | 0x2ad66b2 | abci_stream | 600 | 0x2a92c20 | shared |

The shared paths write two counts of one, one zero byte, then copy
0x207 bytes including the seven-byte gap before the counter. The final
allocation and copy sizes are 0x218. Startup saves that pointer as the
fourth handle of both the returned client and the request task, increments
the count and loads the table at 0x64b8500 for `gossip rpc request handler`.
The table pairs drop 0x5a5c3f0 with poll 0x5a5e290, size 0xa50, align 8.
Six calls or tails through 0x64e72d8 resolve to 0x5a8e750. There are two
each in startup, client 0x5a4c110 and policy 0x2ac0710. This also supplies
the missing shared referent in [connection captures](../RE-001-node115-connection-captures/).

The 0x5a5e290 poll forms r12 from rbx+0x20 at 0x5a5fed5, passes it to
0x5617370 and then to 0x59db3a0. The latter loads +0x168, calls through
rax at 0x59db3d5 and tests al. The two 52-byte replacement predicates
are raw twins. The caller distinguishes the two. A second dynamic call
at 0x5a5a07e has a different source, an optional pointer at +0x60.

* Constructor 0x4784130 references `ip_rate_limiter_alert_config` and
  calls 0x477dea0 at 0x4784354. That helper stores zero at +0x38 on
  the default path and an error word there at 0x477e0f1. The 16-byte
  lane at rsp+0xf0 moves through rsp+0x1a0 to owner +0x58, placing its
  second word at +0x60. The helper references
  `base/src/file_mod_time_tracker.rs` line 119 column 17.
* The reset edge at 0x56173a8 reaches 0x59db990. It passes owner +0x28
  to refresh 0x57d32a0 with `net_utils/src/rate_limiter.rs` line 131
  column 20. This ties the config watcher and its diagnostic to an
  embedded field. See [rate config](../RE-012-node115-rate-config/)
  and [reset paths](../RE-012-node115-rate-buckets/).
* The four table offsets in declaration drop order are +0x128, +0x170,
  +0x1a0 and +0x1d0. The destructor sizes imply strides 40, 32, 17 and
  32. The first calculation rounds 40 times the bucket count to 16.
  The third forms 17 times the mask before alignment. The optional writer
  begins at +0x78 and calls 0x5a4d200 in ordinary and exceptional cleanup.

## Compiled comparisons

Independent [layout probe](state.rs) with the locked
[FileModTimeTracker](../RE-012-node115-file-mod-time-tracker/base/src/file_mod_time_tracker.rs)
over a u64, anyhow 1.0.86 and tikv-jemallocator 0.6.0. Compile-time checks
cover tracker size 80 and offsets 0, 24, 32, 56 and 64. The writer, row
types, shared header and period are layout models. The private contents
of the maps and exact synchronization primitive remain open.

| FDE | Bytes | Raw equal | Fixed equal | Fields | Allocation |
|---|---:|---:|---:|---:|---|
| 0x4783530..0x4783533 | 3 | 3 | 3 | 0 | initial callback |
| 0x5a59fb0..0x5a5a159 | 425 | 385 | 377 | 12 | transport counter |
| 0x5a8e750..0x5a8e7b4 | 100 | 87 | 84 | 4 | rust-alloc Arc |
| 0x4ecfb10..0x4ecfb4d | 61 | 57 | 57 | 1 | existing hashbrown |
| 0x4ecfb50..0x4ecfb86 | 54 | 50 | 50 | 1 | existing hashbrown |

The 643 bytes give 582 raw equal and all 571 fixed bytes equal. Only
four-byte PLT32 or GOTPCREL fields with addend -4 are excluded. Replay
checks instruction forms, object symbols, destinations and relative slots.
The local Arc relocation resolves to the State section in the same object.
The other codegen unit's private copy agrees on bytes and symbolic fields.
The two compiled hashbrown bodies each have three fully bound matches.
The counter directly selects these two in its unwind path. No other copy
is credited. Both main bodies have unique fixed hits, across 75 and 386
same-length FDEs respectively. The initial false predicate has 189 raw
hits. Only its actual pointer reference supplies membership here.

Two builds agree on the crate objects and TSV. No placement or target
byte insertion. The 48 LSDA bytes and fixed FDE contents agree, excluding
CIE pointers, initial PCs and LSDA pointers. The initial standalone
false-only experiment matched code but differed in final FDE padding.
Compiling both policies in [default.rs](default.rs) gives matching fixed
frame bytes for the default. Its simple private IPv4 check spans 54
versus 52 bytes and adds no credit to either registered replacement.
The earlier untyped header model also reproduced the code. Pointer
behavior alone cannot identify a concrete error type.

The controls exchange two row strides without moving the fields (87
differences outside positive fields), omit the shared wrapper (three
differences), reverse the default, redirect a cleanup to the wrong
hashbrown body and swap callback addresses. Replay rejects truncation,
extension and a low-bit flip at every byte in the four cleanup bodies.

## Proposed review membership

The frozen eight-component TSV grows from 10,070 to 10,074 disjoint
intervals. This is a consumer allocation proposal, with historical
comparison statuses retained. Startup 0x5a62220 moves from foundation
to node-runtime because it constructs and launches the gossip task.
Its two base/lu locations reflect the launch mechanism. Add the mixed
poll 0x5a5e290 to node-runtime through its actual table and task label.
Both remain open. Move untested 0x59db3a0 from foundation to transport
because the watcher diagnostic is inside the counter operation. Assign
the common constructor (open), default callback and counter cleanup to
transport once, shared by both node paths. Keep 0x477dea0 and the writer
in foundation. Exclude the three dependency bodies from first-party totals.

| Component | Intervals | Raw | Relocation | Placed | Unequal extent | Untested |
|---|---:|---:|---:|---:|---:|---:|
| foundation | 5883 | 255 | 5485 | 0 | 7 | 136 |
| node-runtime | 771 | 167 | 563 | 1 | 3 | 37 |
| transport | 231 | 90 | 131 | 0 | 5 | 5 |

Unchanged groups appear in the log. These are bounded proposals.
The constructor's defining module, actual dynamic error vtables, writer
equivalence, the rest of the call graph, indirect references outside
the cached FDE scan, link placement, CIE and full ELF identity remain
open. Next compare 0x59db3a0 with both of its map lookups and the
actual callback gate, and check the other two charging callers.

## Reproduce

Linux x86-64, Git history, Python 3.12, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0. Repository root, offline dependencies. The probe uses
ThinLTO and four units, a comparison setting. The harness lock SHA-256
is `10a9e4992ee6ae3e985d7cc37654cf332bf66e243c960db5c90e421c312bea87`.
No generated executable, captured program or network service runs.

```sh
set -eu
p=research/work-items/RE-001-node115-counter-owners
prior=research/work-items/RE-001-node115-accept-cancellation
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for d in work/counter-a work/counter-b; do
    bash "$prior/build.sh" "$d/prior" "$d/deps"
    python3 -B "$prior/compare_accept.py" "$d/prior"
    bash "$p/build.sh" "$d" "$d/deps"
    python3 -B "$p/compare_counter.py" "$d" "$d/prior/members.tsv" > "$d/log"
    diff -u "$p/offline.log" "$d/log"
done
for f in work/counter-a/{members.tsv,initial.o,opposite.o,{normal,swapped}/state.state.*.rcgu.o}; do
    cmp "$f" "work/counter-b/${f#work/counter-a/}"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The comparator accepts a final `--write` to regenerate records.json.

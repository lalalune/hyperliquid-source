# RE-009 #3910 · Cleanup order in the recursive checkpoint clone

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison. All offsets refer to four-byte fields from the named
function start. The [Storage selector](../RE-009-i3910-storage-integration/edges.tsv)
at `0x59ffa30` calls `0x5223620` at `0x59ffb14`.

**One existing Foundation / rust-alloc window improves from 1,197 to
1,205 of 1,205 raw bytes.** Both PLT32 fields +1148 and +1187 predict
`0x51b6100` while the entire function, FDE, index entry and exception table
are hidden. The [placed body](placed.bin) has 34 assigned fields and no
masks. This result assumes a specific two-copy order survives code generation
and linking. The [original row](prior.json) comes from
`a75b51a99d25661bbe74bc854e1bbaf11841283f`. The sole proposal retains
its ID, label, ownership, extent and candidate history. There is no new
interval, first-party, data, unwind, or milestone credit. Five transaction
setter fields and two U256 reader fields remain open.

## What distinguishes the identical copies

The [earlier packet](../RE-009-i3910-clone38/) also predicted the earlier
address conditionally, assuming direct users of every retained copy.
This experiment needs no such retention assumption. It is retrospective.
The earlier results and subject locations were known. The predictor uses
the field names in a new compiler object and their order in its real link.
It never uses a measured operand value or the prior conditional candidate
to choose a destination.

[probe.rs](probe.rs) retains ordinary Rust set and map clones, their
`String` iterator consumers and related `Vec<u8>` ownership operations.
Rust 1.95.0, six codegen units, checked overflow and ThinLTO produce **two**
196-byte bodies in the same unit. They have identical bytes, frame and
relocations, including two references to the same iterator. One is
`core::ptr::drop_in_place`, the other is `BTreeMap::drop`. The 1,205-byte
set clone's two relocations name the first symbol. A different 1,272-byte
clone names the second. [collect.py](collect.py) follows every relevant
PLT32 reference from ET_REL through a symbol-bearing PIE. The four roles
appear in this order in both section numbers and linked addresses.

| Role | String set section / PIE | String to u32 map section / PIE |
| --- | --- | --- |
| drop_in_place | 18 / `0x13cc0` | 35 / `0x14220` |
| dying_next | 51 / `0x152a0` | 54 / `0x15650` |
| clone_subtree | 66 / `0x168f0` | 99 / `0x1a0e0` |
| Drop::drop | 130 / `0x1a9b0` | 136 / `0x1ac20` |

The [compiler export](compiler.json) records five such families. Independent
trial sources preserve important differences. Plain v0 yields a 949-byte
child. Retaining explicit drop in the extra and legacy trials yields the
196-byte Drop method alone for these clones. The layout trial has 949- and
196-byte children. Only the selected probe demonstrates both 196-byte
roles with a shared iterator and these particular call edges. None of the
five alternate clone sections selecting the later role has a complete
disjoint target peer outside its fields. Nominal type identity remains open.

## Prediction and controls

1. [hide.py](hide.py) skips the three index records after independent
   aligned predecessor extents. Between neighboring FDEs it projects the
   compiler FDE, shared CIE, function displacement and LSDA address. It
   predicts the start of each LSDA from the following record and the
   92-byte compiler section. It replaces each of these twelve intervals
   and six disjoint u32 cleanup fields with `cc`, then `90`. The plans and
   every alternative body must agree across fills.
2. [place.py](place.py) reuses the disjoint search from
   [clone38](../RE-009-i3910-clone38/predict.py) for external slots,
   caller roles and shared literals. Seven unique support FDEs and GOT
   slots, a memcpy import, an unwind stub, two recursive references and
   the shared records of 256 recursive siblings recover all other bindings.
   The same seven records must agree within each 1 MiB neighborhood.
   The local sharing assumption and the incomplete peer at `0x2463d40`
   are retained. Each zero compiler field receives `S + A - P` with
   addend −4. The [plan](predictions.json) includes all competing links.
3. Of 38 full destructor candidates, paired calls at +98 and +135 and
   sized deallocation at +122 give 20 iterator groups. The clone's inner
   and leaf allocations are 376 and 280 bytes. The 938-byte iterator
   must deallocate 376 bytes at all four sites. The local iterator is
   unique and agrees with all four calls in the disjoint scanner.
   A sole copy is sufficient. For a pair the rule requires the exact
   order `glue < iterator < clone < Drop`. It abstains otherwise.
4. For this selector, `0x51b6100 < 0x51ded00 < 0x5223620 < 0x524ebc0`.
   The clone cleans a partial map at `rsp+8`. The scanner's landing
   at `0x5a00780` passes the original at `rsp+0xa8` to `0x524ebc0`.
   Substituting that later copy into the clone changes all eight bytes,
   even though it passes the old masks.
5. Two independent 1,288-byte u32 map controls with both +1227 and
   +1270 erased also have two choices. They predict
   `0x2461080 → 0x2434530` and `0x523d060 → 0x51be830`.
   A third `0x3920030 → 0x39354e0` has one choice. All agree. In total
   eight of 25 typed cases are decided and correct, including all
   three complete held-out set clones. Of 17 abstentions six would
   contradict a blanket earliest-address rule.

[replay.py](replay.py) consults intact outcomes after prediction.
The [comparison](comparison.json) records the complete field disassembly,
earlier candidates, 19 alternative links and the runner-up. At
`0x5223620` the 8-byte search record at `0xc66c84`, 84-byte FDE at
`0x13337fc` and 92-byte exception section at `0x399134` agree exactly.
Fourteen sites consume 89 bytes plus three zeros. The two cleanup calls
belong to the 49-byte range at +1142 with landing +1199. A one-bit
mutation at every byte of each body, index entry, FDE or exception
section fails full equality, as do shifted starts and wrong lengths.

The [post-comparison survey](survey.py) groups terminal callees of the
256 disjoint siblings by complete bytes with external references resolved.
Of 139 two-copy cases, 138 use the earlier address. The exception at
`0x523a4e0` selects the later 849-byte child `0x5245880`. It lacks the
intervening repeated direct call required here. All 70 cases with that
call use the earlier address, covering 65 distinct pairs. This survey
uses the observed child to form each group and cannot predict a family.
The probe's 938-byte iterator differs at 769 of 906 fixed bytes and has
different CFI. The earlier [Wave 20](../RE-002-node115-wave20-mono-link/)
iterator links still agree. No single whole-program build is established.

## Unresolved order tests

[orders.py](orders.py) uses a separate static view with the transaction
conversion and its earlier three peers and metadata hidden. It additionally
erases the set clone and U256 reader and excludes them from FDE lookups.
Both fills produce identical [results](orders.json). These tests make no
registration proposals.

* At `0x176d6c0`, [wire40](../RE-009-i3910-wire40/) distinguished
  the typed hash inputs but rejected four order transfers for setters.
  Among 47 initializer candidates, the +32 callbacks of four complete
  groups match five distinct typed callback bodies after removing their
  external fields. Text order, vtable order and callback order each give
  four different permutations. A fifth group is incomplete. An unaligned
  signed rel32 census of .text finds no other setter reference. The
  tables have only their own decoded references and one spurious word.
  No RELATIVE addend points to these candidates. This leaves no tested
  discriminator for the five setters. The previous 5,568/5,588 stands.
* At `0x3151e90`, [wave639](../RE-009-i3910-wave639/) retained
  +454 and +1655. Scanning 60–275-byte FDEs for the common compiler
  prefix and an Expected vtable with a binary or hex formatter finds
  36 methods. Each of 18 pairs has identical normalized code and
  resolved edges. In [orders.log](orders.log), + means the earlier
  child is called at the smaller field offset, − means the reverse
  and ? marks the unseen pair. Columns sort by vtable address within
  each width and format group. Matching hex and binary order succeeds
  on four of eight comparable pairs. Reversing it also succeeds on
  four. Where both outer groups agree, copying their order fails on
  all four visible middle controls. The 2,058/2,066 result stands.
  Computed or indirect users lie outside the direct census.

## Reproduction

Run from the repository root with the authenticated artifact, original
evidence and Python 3.12, Capstone 5.0.7 and NumPy 2.4.4. The [primary
log](replay.log) is identical for frozen and freshly collected objects.

```sh
p=research/work-items/RE-009-i3910-setter41
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
sha256sum -c "$p/ORDERS.sha256"
python3 -B "$p/replay.py"
python3 -B "$p/orders.py"
```

For the optional independent object and PIE check on Linux x86-64,
use the locally installed toolchain in [build.log](build.log).
Two clean directories on an existing Boat 09 container gave
[identical build logs and PIE bytes](replication.log) with one low-priority
CPU. The build uses the previous
[allocator declarations](../RE-009-i3910-treemap37/adapter.rs)
and a [libc adapter](allocator.c) only to satisfy the ABI at link time.
No jemalloc internals are inferred. Neither captured nor generated
executables ran. Probe source is MIT. Sysroot material retains the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

```sh
p=research/work-items/RE-009-i3910-setter41
d=work/setter41-objects
nice -n 17 bash "$p/build.sh" "$d"
python3 -B "$p/collect.py" "$d"
python3 -B "$p/replay.py" --objects "$d"
```

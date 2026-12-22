# RE-001 #3929 · HIP-3 annotation dispatch and keyword collection

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF VAs with exclusive ends. Source base 34a84aa3ca with the
[valuation](../RE-001-node115-l1-bole-value/) series. Catalogue
16a103c42a17a63135d410c59c1542822e8992d4. Static, offline only.

Which dispatchers reach the same annotation validator? How much of
the iterator chain should count toward exchange?

## Observations

[check.py](check.py) decodes each complete FDE, including the callers.
[windows.json](windows.json) records their digests, all 18 signed table
entries per dispatcher, both table loads, the path bytes and each call
site. See the [wire and field analysis](../RE-010-node115-exchange-annotation/)
for the identification of tag 15 as setPerpAnnotation.

| Direct caller | Dispatcher | Bytes | Table | Entry 15 | Validator call |
| --- | --- | ---: | --- | --- | --- |
| 0x29467e0 | 0x2c47660 | 23689 | 0x60a848 | 0x2c48e18 | 0x2c4b22e |
| 0x52562e0 | 0x55aca20 | 23803 | 0x926ca8 | 0x55ae1d8 | 0x55b060c |
| 0x52563e0 | 0x55b2720 | 23803 | 0x92733c | 0x55b3ed8 | 0x55b630c |

Both loads per table index by the byte at R10 and use signed
four-byte offsets from table base. In each dispatcher only entry
15 reaches the indicated call along direct control flow. Each
shortest path has 58 instructions, including calls via slots
0x64e7c60, 0x64e69b8 and 0x64e7c70 to 0x446aef0, 0x421a8b0
and 0x3be2390. Calls fall through, conditional branches take both
edges and the walk stops at indirect jumps. This is structural
reachability. Feasibility of all branches and other tables stays open.

Scanning .text for direct E8/E9 to the four starts and FF15/FF25
to the sole RELATIVE slot pointing to these starts yields nine
instruction-boundary calls. Three more slot calls come from the
registered exchange wrappers at 0x2c543a0, 0x55c61c0 and 0x55c6310.
All six check the result against 1 and branch on inequality. The
validator calls 0x3d5c180 at 0x3be2643, which calls 0x3d5ccf0 at
0x3d5c1cb, which calls 0x3d3ae00 at 0x3d5cd41. Register-indirect
callers through copied pointers remain possible.

## Comparison

[names.rs](names.rs) independently models the length checks, optional
display, fallible keyword collection and clock copy. Its allocator
declarations and error layout follow the repository MIT margin and
orderbook probes. The error payloads and extra drop users are
code-generation stand-ins. The error enum is incomplete. Two builds
of each probe produced identical object files. [offline.log](offline.log)
and [windows.json](windows.json) retain the failed candidates too.

| Start | Inferred role | Rust / target bytes | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x3be2390 | exchange validator | 1301 / 1295 | extent differs | — |
| 0x3d5c180 | core try_process | 339 / 339 | 317 | 315 / 315 |
| 0x3d5ccf0 | alloc from_iter_in_place | 418 / 414 | extent differs | — |
| 0x3d3ae00 | alloc IntoIter try_fold with keyword predicate | 607 / 331 | extent differs | — |
| 0x3d57ac0 | alloc IntoIter drop | 143 / 143 | 135 | 135 / 135 |
| 0x3d5bad0 | core InPlaceDrop cleanup with second user | 98 / 98 | 94 | 94 / 94 |

The single-user cleanup has the right length but only 35 equal
bytes. Its parameters arrive in registers. A second fallible
collection keeps the by-reference cleanup. Both cleanup windows
are already registered and earn no new credit. Only 0x3d5c180
is proposed for registration under rust-core.

The comparison uses only object PLT32 and GOTPCREL fields of
width four, addend -4. At 0x3d5c180 offsets 76, 321 and 329
refer to the collector, error drop at 0x3d57b80 and unwind resume.
Offsets 204, 279 and 335 use allocator and panic slots. Placement
at observed destinations reconstructs all 339 bytes. Its 32-byte
CIE and 76-byte FDE agree after placing personality slot 0x64efa28,
CIE distance, PC and LSDA address. The 32-byte LSDA agrees raw.
This does not reconstruct the personality, error drop, the complete
linked graph or other unwind records.

Every one-byte bit-zero mutation of each qualifying body, short
and long lengths, changed symbols and changed GOT values are
rejected. Independently reducing the limits 15, 400, 9, 2 and
10 by one changes only the recorded immediate bytes in the
respective Rust function. Six target comparisons check the same
boundaries including both keyword checks. The validator stores
additional words on error. The fold inlines error cleanup in
the probe while the target calls out. No credit for either
or the differently sized collector.

## Proposed inventory

[owners.py](owners.py) overlays the prior lane evidence on 127,354
registered FDEs and refreshes the [eight walks](../RE-001-node115-l1-size-readers/).
The prior catalogue is used only to identify the earlier packet
additions. The new snapshot supplies registered ownership and status.
The three dispatchers add 71,295 open bytes. Their provisional
exchange allocation follows the operation and validated paths
through the wrappers and shared validator. The asset panic locations
stay in the evidence. Exact lexical ownership across exchange,
dex-registry and assets is unresolved. See the earlier
[recording](../RE-001-i11362-w12-deploy-dispatch-owner/) and
[timed](../RE-001-i11362-w11-deploy-owner/) qualifications.
The three upstream callers stay in action-dispatch. The keyword
predicate is inlined into a generic iterator, conservatively
allocated to alloc. There is no separate FDE for that predicate.

| Scope | Members | Compared | Failed within compared | Open |
| --- | ---: | ---: | ---: | ---: |
| action-wire | 4182 | 4171 | 1 | 11 |
| action-dispatch | 717 | 666 | 0 | 51 |
| exchange | 926 | 899 | 8 | 27 |
| orderbook | 1317 | 1311 | 28 | 6 |
| risk | 906 | 901 | 25 | 5 |
| assets | 834 | 826 | 4 | 8 |
| fees | 425 | 425 | 6 | 0 |
| vaults | 260 | 260 | 0 | 0 |
| Union | 9567 | 9459 | 72 | 108 |

[members.tsv](members.tsv) has each start once. The aggregate has
2,465 raw, 6,922 relocation-only, 13 aligned differences and 59
extent failures. Compared includes independent attempts outside
the registry. [changes.tsv](changes.tsv) uses the inherited
tracker baseline. [callers.tsv](callers.tsv) checks the inherited
reader exclusions. The walk includes direct calls, code addresses,
data pointers, vtable candidates, panic paths and named decoder
strings. [pending.tsv](pending.tsv) and the vendor paths in
[crossings.tsv](crossings.tsv) leave 2,771 distinct unresolved
starts. See [inventory.log](inventory.log) for shared paths and
off-FDE edges. These provisional counts do not close identity.
No gate change. Next isolate the validator's error layout and
the collector's exceptional cleanup.

## Replay

From the repository root with the pinned Git snapshots, Python
3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0.
[build.sh](build.sh) uses four codegen units, opt-level 3 and
overflow checks. Use fresh output directories. Registration uses
the existing register.py via check.py --register after review.

```sh
set -eu
p=research/work-items/RE-001-node115-l1-annotation-iter
bash "$p/build.sh" work/annotation-a
bash "$p/build.sh" work/annotation-b
python3 -B "$p/check.py" work/annotation-a work/annotation-b >work/annotation.log
cmp "$p/offline.log" work/annotation.log
python3 -B "$p/owners.py" >work/annotation-owners.log
cmp "$p/inventory.log" work/annotation-owners.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```

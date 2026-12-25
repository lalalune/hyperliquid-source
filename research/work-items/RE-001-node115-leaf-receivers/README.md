# RE-001 #3929 | ABCI leaf receivers beyond the residual interval

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses with exclusive ends. Static analysis and independent
Rust compilation only. No captured or probe execution. Reference snapshot
`a2810ac4bbf66bd99ac431ceeb21d531f47a3b81` plus this packet's windows.

## Evidence

The [forwarder study](../RE-001-node115-abci-leaf-forwarders/) used an
unattributed interval of the residual ledger. Starting instead from the
[five complete leaf constructors](../RE-001-node115-abci-leaf-constructors/)
finds 64 FDEs of exactly six bytes that jump through a GOT slot to one of
them. Eighteen were already registered. Of the other 46, **43** have
descriptor evidence. 0x141bcf0 and 0x156f390 have only GOT references
at 0x64df5e8 and 0x64e12d0. 0x57ba3f0 has no RELATIVE reference.
Decoding the callers from their FDE starts resolves all three and an
additional visitor. Each site pair has no intervening call. Between
construction and visit the caller stores 24 bytes from its stack in the
child. The [registry replay](review.py) checks the paired sites against
the full edge graph and the registered parents' body comparisons.

| Parent | Construction site → method | Visit site → method | Resolved child |
| --- | --- | --- | --- |
| 0x15b3fd0 | 0x15b4023 → 0x141bcf0 | 0x15b4040 → 0x141bd00 | four-byte writer |
| 0x15d1540 | 0x15d158f → 0x156f390 | 0x15d15ac → 0x156f3a0 | packed time at 0x141b1e0 |
| 0x5106b40 | 0x5106bb8 → 0x57ba3f0 | 0x5106bd5 → 0x4d3f7f0 | zero-width key |

All three construction methods jump to 0x141a020. The last parent
uses direct calls. The first two use GOT slots. These four new method
comparisons have caller evidence only. See also the
[packed-time analysis](../RE-009-node115-root-slot11-optional/).

[Full records](census.json) and [replay](census.log) include all **245**
.data.rel.ro descriptors with at least one previously unregistered method
in this search. The drop pointer or zero, size and alignment precede visit
at +24 and fresh at +32. Both method addresses must be RELATIVE references
to real FDEs. The scan follows at most one GOT jump per method. It also
recovers **30** visit jumps and one direct visitor. Of the 379 RELATIVE
references to these 74 physical bodies, 371 are descriptor fields and
eight are GOT entries. Repeated references and compiler aliases get no
additional windows.

* 0x6476f30 pairs 0x150d550 with 0x150d540. The former forwards a
  four-byte, align-four receiver to the CE calendar writer 0x141bdb0.
  The latter selects 0x141a020. The same constructor serves a different
  layout at 0x6477570 and 0x648ead0. Those two descriptors share
  0x43ce3f0 and 0x43ce3e0 but use 0x3d09a70 and 0x4534020 for drop.
* 0x459c800 serves fifteen descriptors including both 8/8 and 24/8
  receivers. It cannot identify a unique type. At 0x64776d8 a zero-size,
  align-one receiver uses 0x43060f0 and a three-byte visit method
  0x3d25bf0 returning 4 unconditionally. The earlier unit model checks
  the tag. These are different behaviors.
* Among the 122 distinct physical drop, method and resolved destination
  starts in this set, the inventory assigns 106 to ABCI and keeps 16
  shared drops outside it. The assignment follows state-root visitor
  semantics and the common constructor family. Storage and other
  clients may use the same functions. Exact source types, signedness
  and the original module layout remain hypotheses.

## Implementation and comparison

[extra.rs](extra.rs) extends the existing two-crate trait probe with real,
calendar, pair, aligned bytes, owned label and terminal receivers.
[writers.rs](writers.rs) models the two extra layouts. The label suffix
is opaque. The methods' separately compiled dependencies keep the
forwarding ABI visible. Rust merges identical fresh methods. The Rust
descriptor selects a real FUNC or a local section with a checked FUNC.
Each selected target is compared to every applicable method model.

Two independent builds agree on extra.o. The 78 whole functions cover
465 bytes. One is raw equal and 77 are relocation-only. There are 159
raw-equal bytes and all 157 fixed bytes agree. Only a four-byte
R_X86_64_GOTPCREL at offset two with addend −4 is masked per jump.
The six-byte and three-byte unlinked bodies are stored once each.
The tool checks the target slot and addend separately. The 77 jumps
use 20 different slots for 15 destinations. CIE and CFA comparisons
pass with no LSDA. Mutations of every target byte, shortened frame
ranges and changed size or alignment words fail the relevant constraints.
This does not link the original executable, establish live dispatch or
give raw placement credit. Matching the receiver header does not
establish drop code identity.

## Receiver ownership and the 61 drop slots

The [second probe](owned.rs) tests the missing drop evidence across
both cohorts. It uses the [archive ownership lock](../RE-009-node115-archive-value-ownership/)
with bytes 1.11.1, Alloy consensus 2.1.1, primitives 1.7.3,
once_cell 1.21.4 and tikv-jemallocator 0.6.0. A marker trait exposes the
24-byte Rust descriptor prefix only. The [comparison](drops.py) follows
the generated LEA and absolute object relocation through the linked
RELATIVE pointer. It checks every native non-null drop slot from the
112 previous and 245 additional descriptors. The 61 slots select 20
distinct drops. Six more bodies are reached through release calls.
[Raw records](drops.json) include both linked and unlinked bodies,
target bytes, operands, frame programs and LSDA bytes.

* All 55 text descriptors (24/8) select one of 14 copies of the
  String drop. Both 32/8 label receivers instead select 0x44dd420
  or 0x44e1ab0. Those drops are raw equal to the Bytes probe with
  indirect release through +32. The label model in the forwarding
  probe witnesses only the layout and the position of the length
  and pointer. Its String cleanup is incompatible with these targets.
* At 0x64452e0, 0x648eb98 and 0x64ab750 the 888/8 receivers pair
  0x4305850 with 0x4305840. The visitor loads the cache state at
  +0x300 and value at +0x309. The archive-style Rust block has a
  768-byte header and an adjacent OnceCell. Its 80-byte drop
  dispatches through the header payload's vtable and reaches the
  body at +0x330 on success and unwind. The earlier opaque record
  model had no destructor. This probe supplies the missing evidence.
* The 336/16 receiver at 0x6479900 pairs 0x43087c0 with 0x43087b0.
  Drop 0x3d59810 matches the 1,056-byte EthereumTxEnvelope specialization,
  including the four table offsets 40, 412, 82 and 237 resolved at
  0x7bd05c, the invalid Once state message and futex.rs 91:18.
  These results support the block and signed envelope interpretations.
  A compatible layout alone cannot prove source identity.

| Block drop | Body | Header vector | Unmatched transaction child | Target bytes |
| --- | --- | --- | --- | ---: |
| 0x29ed650 | 0x29e67d0 | 0x29f26d0 | 0x23001a0 | 330 |
| 0x4534290 | 0x452f820 | 0x4536010 | 0x3d85960 | 748 |
| 0x5635980 | 0x562b310 | 0x563fcd0 | 0x5b11010 | 748 |

The 446-byte bodies call a separate 1,052-byte specialization in
the rebuilt image at both transaction sites. This first build leaves all six
bindings open. The header vector drops measure 208 bytes.
The probe reuses one Rust block, body and vector specialization
across the three target copies. No bijective linked layout is claimed.
One codegen unit also produced a 1,052-byte descriptor drop and
270-byte body in exploration. Two units preserve the distinct copies.

[Two-build replay](drops.log) checks 26 complete dependency FDEs.
Of 3,594 bytes, 3,169 agree raw in the object and 3,186 in the link.
All 3,146 fixed bytes and 416 LSDA bytes agree. Only the 112 four-byte
PC32, PLT32 and GOTPCREL fields with addend −4 are masked. The verifier
decodes each field, separates the six child mismatches, rejects
truncation, extension, single low-bit flips and cross-routing the three
block drops. These are existing dependency windows, excluded from
first-party totals. Nested payload dispatch, remaining child identity
and global unwind placement stay open.

## Transaction dispatch through the block receivers

[Variant retention](variants.rs) uses the same Alloy types and changes
which vector destructors the compiler must retain. [Replay](routes.py)
checks both linked images against the ELF and the earlier raw block
comparisons. [Records](routes.json) preserve each operand, table,
unwind program and the failed caller comparisons. The earlier
[outlined](../RE-011-evm-node-drops-23046c0/) and
[partially inlined](../RE-011-evm-context-seq-2fae280/) transaction
studies used independent models. The question here is which of these
bindings can be reproduced directly from the real Alloy block type.

* With three codegen units, retain vectors of signed 2930 and 1559
  transactions as well as 4844 and 7702 payloads. The 80-byte
  0x29ed650 and 446-byte 0x29e67d0 now reach the correct 330-byte
  specialization at 0x23001a0 on both ordinary and cleanup paths.
  The 0x5e9d4c table, message, futex.rs Location and four distinct
  children at 0x22fb2f0, 0x22fb3f0, 0x230fe00 and 0x230fec0 agree.
  The remaining direct call from the body binds 0x29f26d0.
* With one codegen unit and vectors for 4844 and 7702 only, both
  748-byte functions match with their actual tables at 0x7bda20
  and 0x93d368. The calls from 0x3d85960 bind 0x3d93690 and
  0x3d93750. The calls from 0x5b11010 bind 0x5b23ca0 and
  0x5b23d60. One model is reused across those physical copies.
  The caller now measures 270 bytes versus 446. Its two transaction
  operands at +49 and +177 differ in placement from +49 and +353.
  This build leaves four incoming bindings from 0x452f820 and 0x562b310 open.

The [log](routes.log) lists address, size, raw object matches, raw linked
matches, fixed bytes, fields, LSDA bytes and local edges. Across 14 bodies
(three shared with the earlier probe) the counts are 4,122 bytes, 3,594
raw object, 3,607 raw linked, 3,554 fixed, 142 fields under the same mask,
416 LSDA bytes and 13 bound transfers. Cross-routing and corruption
controls fail. The object FDE for 0x29f26d0 has length 104 versus 100
and four additional trailing zeros. All other fixed unwind comparisons
agree. These checks give no additional registry credit.

## Binding both 446-byte callers to their 748-byte children

Keep the second set of retained vectors but use three codegen units.
With the default optimization settings this restored the 446-byte caller
but the transaction drop grew to 752 bytes. A separate build with
`-Cllvm-args=-inline-threshold=200` reproduces both extents together.
This is a probe parameter. The node's actual inlining settings are unknown.

[Linked evidence](joined.json) starts at the marker-trait coercion
`block`. Its PC-relative LEA reaches a 24-byte descriptor with an
absolute relocation to the 80-byte block destructor. In the linked
image the RELATIVE addend names the same function. The native prefixes
have size 888, alignment eight, and distinct drop pointers. The same
probe chain is compared separately to the two native chains below.

| Descriptor | Drop → body at +44 and +62 | Body → transaction at +49 and +353 | Body → header vector at +393 |
| --- | --- | --- | --- |
| 0x648eb98 | 0x4534290 → 0x452f820 | 0x452f820 → 0x3d85960 | 0x4536010 |
| 0x64ab750 | 0x5635980 → 0x562b310 | 0x562b310 → 0x5b11010 | 0x563fcd0 |

Offsets denote relocation fields. The transaction calls at +240 and
+406 reach the respective 4844 and 7702 children above. [Two builds](joined.log)
agree over 12 FDEs, 3,684 bytes, 3,275 raw object matches, 3,289 raw
linked matches, 3,220 fixed bytes, 116 four-byte operand fields, 392
LSDA bytes and 14 internal transfers. Redirects between copies fail the
destination checks. Both vector FDEs have the same length-word and
four-zero padding difference as 0x29f26d0. The other ten agree outside
the unwind references. The earlier probes already cover all twelve
bodies separately. This adds evidence for four previously unbound
calls without adding physical starts. No original build layout, full
visitor vtable link, indirect payload implementation or whole-program
unwind equivalence is established.

## Linked Bytes receivers

The layout-only label model cannot explain both drop slots. The
[second implementation](payload/label.rs) takes an Alloy Bytes receiver
and passes its byte slice to a length-prefixed writer. Its trait has
the same visit and fresh signatures as the forwarder probe. The built
rlib and [ThinLTO root](payload/outer.rs) join the three methods to
the existing constructor and a separately compiled writer in one image.

| Native descriptor | Drop | Visit → 0x141a8c0 | Fresh → 0x141a020 |
| --- | --- | --- | --- |
| 0x648a270 | 0x44dd420 | 0x459ca50 | 0x459c7e0 |
| 0x648dda8 | 0x44e1ab0 | 0x141bed0 | 0x141bec0 |

The [replay](payload/verify.py) follows the exported coercion through
the PC32 LEA, three absolute relocations at offsets 0, 24 and 32
and all three linked RELATIVE pointers. Each native visit tests the
output tag before passing the receiver's pointer at +8 and length at
+16. Its direct call field at +24 targets the 311-byte writer. The
fresh jumps use slot 0x64df4f8. Both 21-byte drops are raw equal,
including the tail dispatch through +32. This supports Bytes-compatible
ownership without assuming valid UTF-8. A single compiled descriptor
accounts for both sets of methods. No one-to-one link is claimed.

[Records](payload/evidence.json) and [log](payload/offline.log)
cover eight distinct FDEs once each, including one shared constructor
and one shared writer. The last column is fixed unwind equality.
987 bytes, 879 equal raw in objects, 877 equal raw after linking,
871 fixed, 29 relocation fields and 84 LSDA bytes. Each four-byte
PC32, PLT32 or GOTPCREL field has addend −4 except the second
constructor constant at +66 with addend 12. Both constant halves
and the complete 17-byte error format agree. The constructor FDE
has length 60 vs 56 with four extra trailing zeros. Each target byte
flip, shortening, extension, header change, method swap and redirect
to a sibling copy fails. A direct cdylib build with one codegen unit
and ThinLTO generated a 309-byte writer using two direct cold calls
in place of the observed GOT calls. The rlib boundary preserves both
slots. External calls and GOT entries are checked as bindings only.
Neither the downstream payload vtable nor all helper bodies have
been linked to the node. These eight comparisons reuse registered
targets and contribute no additional windows.

## Proposed eight-component inventory

[Changes and descriptor endpoints](changes.tsv) extend the
[observer roster](../RE-001-node115-driver-timing/observer/inventory.tsv).
[Replay](review.py) regenerates the [complete member list](members.tsv) and all edge
records with the [recorded hashes and counts](review.log). Each row
has callers, relative pointers or an entry anchor. The edge file gives
the sites, calls, slots, tables, Locations and literals. The log reports
count, bytes, reference families, external unregistered destinations,
unresolved references and indirect sites before the comparison split.

| Component | Proposed | Raw | Relocation only | Prior only | Extent mismatch | Placement only | Open |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Foundation | 6241 | 256 | 5864 | 1 | 11 | 0 | 109 |
| Serialization | 192 | 186 | 6 | 0 | 0 | 0 | 0 |
| Storage | 127 | 39 | 88 | 0 | 0 | 0 | 0 |
| Transport | 252 | 90 | 150 | 2 | 5 | 0 | 5 |
| Node runtime | 829 | 177 | 596 | 16 | 2 | 1 | 37 |
| Consensus | 737 | 170 | 525 | 7 | 2 | 0 | 33 |
| ABCI | 2323 | 509 | 1796 | 0 | 3 | 1 | 14 |
| Constants | 45 | 38 | 7 | 0 | 0 | 0 | 0 |
| **Total** | **10746** | **1465** | **9032** | **26** | **23** | **2** | **198** |

Of 10,525 first-party registry comparisons rechecked, exclude the interior
suffix 0x141b1ff and 13 previous holds. Preserve the earlier reader
assignments and other packet-only proposals. Replay the entire
451-byte packed-time body at 0x141b1e0 (391 fixed and raw equal)
from the [buffered leaf archive](../RE-001-node115-abci-buffered-leaves/)
without registering the overlapping prefix or suffix separately. The resulting 10,746
disjoint starts add 201 and remove seven from that roster. 10,497 have
fresh aligned comparisons. Of the raw rows, 924 have a prior candidate
or a source path containing `placed`. Raw equality can depend on target
placement. The flag cannot certify the remaining rows independently.
The 26 prior-only rows receive no fresh byte credit.

The [timeout job callers](../RE-008-i3926-timeout-job-5a42400/) support six
consensus cleanup starts across three repeated bodies. The two
[gossip exchange drops](../RE-012-node115-gossip-exchange-drops/) are
counted under node runtime. The [RPC store constructor](../RE-001-node115-rpc-store-update-dispatch/)
at 0x4faf560 moves from open to unequal extent, 1,127 source bytes
against 1,120 in the node. It receives no aligned credit.

These proposed counts remain provisional. 1,113 external unregistered
destinations, indirect dispatch, unresolved references, ambiguous
ownership and non-FDE code prevent a full denominator claim. No gate
or progress change requested. Next inspect the payload dispatch through +32 and whether other
constructors share these child writers.

## Reproduce

Repository root, Linux x86-64, Bash, Python 3.12, Capstone 5.0.7,
pyelftools 0.33, Rust 1.95.0, locked offline inputs of the forwarder
and archive ownership packets and repository history. Leave Python assertions enabled.

```bash
set -eu -o pipefail
p=research/work-items/RE-001-node115-leaf-receivers
q=research/work-items/RE-001-node115-abci-leaf-forwarders
w=$(mktemp -d work/receivers.XXXXXX)
mkdir "$w/index"
git archive a2810ac4bbf66bd99ac431ceeb21d531f47a3b81 research/byte-windows.json research/byte-windows | tar -x -C "$w/index"
for i in a b; do
    bash "$q/build.sh" "$w/$i"
    bash "$p/extra.sh" "$w/$i"
    bash "$p/build.sh" "$w/deps-$i" "$w/drop-$i"
    python3 -B "$p/drops.py" "$w/drop-$i" | diff -u "$p/drops.log" -
    bash "$p/payload/build.sh" "$w/$i" "$w/deps-$i" "$w/payload-$i"
    python3 -B "$p/payload/verify.py" "$w/payload-$i" | diff -u "$p/payload/offline.log" -
    bash "$p/variants.sh" "$w/deps-$i" "$w/routes-$i"
    python3 -B "$p/routes.py" "$w/routes-$i" | diff -u "$p/routes.log" -
    python3 -B "$p/routes.py" "$w/routes-$i" --joined | diff -u "$p/joined.log" -
done
python3 -B "$q/census.py" "$w/a" "$w/b" | diff -u "$q/offline.log" -
python3 -B "$p/census.py" "$w/a" "$w/b" "$w/index" | diff -u "$p/census.log" -
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
python3 -B "$p/review.py" "$w/index" "$w/review" | diff -u "$p/review.log" -
cmp "$w/review/members.tsv" "$p/members.tsv"
cmp "$w/review/changes.tsv" "$p/changes.tsv"
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
python3 -B -m pytest -q tests/test_fde_extents.py tests/test_register_census_delta.py tests/test_byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Initial generation adds `--write` to census.py and `--register` to
register.py before `make catalogue`. Registration uses register_census_delta
and moves only this packet's new entries to fp-abci.json.

## Integration exclusions

The historical delta is replayed in full, including the 78 body comparisons.
The abci-p01 shard already covers 77 jump extents through the
node115-abci-leaf-forward2 series. Only the three-byte terminal at
0x3d25bf0 enters fp-abci from this packet. The historical inventory
uses this probe's original identifiers. Do not add these 77 comparisons
to the registry counts again.

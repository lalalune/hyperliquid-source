# RE-006 · Orderbook trait objects and formatting methods for #3915

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on source base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The original inventory, code ownership and overlap checks used
`a80f73270585577b0febe9b4218d3751fb27ee24`. The component is `orderbook`.
No captured or rebuilt executable ran. No milestone or code-window credit is requested.

## Registration after reconciliation

At revision `2c16f764a3313e8c757e9f07cf1cbe60968f4671` the data shard adds
**26 previously uncovered first-party tables (832 bytes)**. The [29 prior
registrations](already-registered.tsv) remain in the 55-table comparison with
all original source, method and negative checks. The prior set includes four
rust-std deque tables and two newly registered `Slab` tables. Both independent
builds agree on the table bytes and slot relocation for `0x64255d0` and
`0x64265b0`. The two tables stay in `fp-orderbook-expected-vtables.json`.
The 10 new Expected and 16 new Debug tables have 30 decoded uses, 23 distinct
formatting methods and two distinct drop bodies. Their 30 RELATIVE words
account for 240 bytes. All 592 remaining bytes agree.

The run-20 direct inventory has 340 tables and 393 function slots. All 393
point to registered code. Four additional tables in this shard bring
direct coverage from 294 to 298 starts. The rest of these new registrations
were identified from broader references outside that inventory.

The registry replay verifies all 55 original owner and method mappings
and all 145 distinct slot, child and Tif code extents. It requires exact
window ID, owner, dependency and 32-byte extent for each prior registration.
Each new address must still be uncovered when this shard itself is excluded.
The 26 registration pointers index the original 55-row report, preserving
the original byte offsets and digests.

## Original bounded result

The question is which additional single-method trait objects can be rebuilt
from Rust, with evidence for every non-null slot beyond their shared header.
[scope.tsv](scope.tsv) names 55 disjoint virtual addresses, their inferred
types, the corresponding method window IDs and the direct-inventory subset.
There are 21 serde `Expected` objects and 34 `Debug` objects. The four
`VecDeque` rows retain their code owners' `rust-std` dependency tag.
The other 51 objects occupy 1,632 bytes. The four dependency tables are now entirely in the prior set.

| Measurement | Result |
| --- | --- |
| Complete 32-byte tables from independently linked Rust | 55 of 55 raw equal, 1,760 of 1,760 file bytes |
| Verified dynamic slots | 55 formatting methods and 8 non-null drops, 504 zero-filled RELATIVE bytes |
| Other table bytes | 1,256 of 1,256 equal |
| Distinct referenced complete node FDEs | 48 formatting methods and 6 drops, 14,006 bytes |
| Code comparison | 12,305 raw equal bytes, 12,238 of 12,238 equal outside emitted four-byte fields |
| Distinct decoded table references | 69 LEAs in 59 FDEs |
| Immediate referents | 256 literal, 130 vtable and 56 code references |
| Unique nested table pairs | 72 equal complete headers and slot shapes |
| Unique immediate child function pairs | 90 of 97 match the primary build outside relocations. Four more match a separate build |

At the original registry snapshot the direct [data inventory](../RE-006-i3915-orderbook-data-inventory/data.tsv)
had 336 tables with 386 function slots including drops. Every slot was checked
against the actual dynamic relocation and a complete registered .text FDE.
213 direct tables already overlapped registered data. Of the remaining 123,
nine use orderbook-owned first methods. The original proposal included all nine and would have brought direct
coverage to 222 of 336 on that earlier revision. The other 114 first methods belong
to foundation (75), assets (31), consensus (4), node-runtime (2) and bridge (2).
The additional 46 tables here were found outside that direct list. They
contribute zero to the numerator of the direct-list count.

For the broader search, start at each .rela.dyn RELATIVE pointing to a
registered orderbook method. Test the aligned address 24 bytes earlier
inside .data.rel.ro for a single-method layout with a valid alignment, size,
and optional drop at a function start. Exclude existing intervals before
examining the linked vtables and users. The replay fixes the resulting
candidate list and recomputes supporting references from all .text bytes.
The seven-byte RIP-relative LEA scan requires an actual Capstone instruction
at that offset when decoded from its containing FDE. Other materializations,
methods outside the registry and other trait layouts remain open.

## Source and method identity

[main.rs](main.rs) is an MIT formatting and layout probe. It reuses the
independent borrowed map iterator in
[residual-map-debug](../RE-001-node115-residual-map-debug/mapfmt.rs),
the borrowed sort in [seqmap-debug](../RE-001-node115-seqmap-debug/probe.rs)
and the formatter pattern in
[market-quantity-debug](../RE-001-node115-market-quantity-debug/qty.rs).
The [earlier vtable probe](../RE-006-i3915-orderbook-expected-vtables/)
provides the visitor approach. The pinned dependencies include serde_core
1.0.229, indexmap 2.7.1, hashbrown 0.15.2, primitive-types 0.12.2,
chrono 0.4.38 and tikv-jemallocator 0.6.0 with stats and profiling.
The probe uses actual trait coercions, typed fields and compiler drop glue.
Only the visitor's expecting edge is exercised. Its associated Value is
unobserved. The map hasher, order of keys, construction policy, type names
and nested generic types are inferences where other implementations could
have identical layout and formatting. The probe provides no matching-engine
or deserialization behavior claim.

[verify.py](verify.py) authenticates the node and reads .eh_frame FDEs.
It pairs Rust v0 typed symbol names with address-taken dynamic vtable slots.
For duplicate symbols the first matching linked table is used. The output
[vtables.bin](vtables.bin) contains only linked compiler excerpts. No node
bytes supply source fields. The raw equality includes zero RELATIVE storage.
For this reason the verifier also checks all dynamic fields on both sides,
their actual addends, and the complete source symbol versus target FDE
for every slot. [records.json](records.json) retains individual comparison
scores, difference offsets, hashes, source symbol names and destination pairs.

* Each non-null method occupies +24. Eight objects also carry drop glue at
  +0. The two order-core drops at 0x2e02220 and 0x5a57260 each serve both
  markets. Four deque drop targets are 0x2428910, 0x243a4d0, 0x51af0d0 and
  0x5958370. Null drops must have neither a dynamic field nor nonzero storage.
* All 442 top-level fields come from --emit-relocs .rela.text. They consist
  of 386 PC32, 24 PLT32 and 32 GOTPCREL fields. Each is checked at an actual
  instruction operand in both bodies. The linked source destination is
  checked against the symbol and addend, with GOT loads resolved through
  RELATIVE. Paired literals include the visitor prefix and length, record
  names, field names and punctuation. Each nested table has its own shape
  and body comparison. The write adapter at 0x64078f8 has three methods.
* Market assignment follows the actual quantity descriptor. For example,
  0x6433200 leads through the 0x241f4f0 UserState formatter, 0x2d496c0 map,
  0x6433340 untriggered value table, 0x241f7d0 formatter, 0x2d47f50 trailing
  payload and 0x6453098 order core to the price formatter at 0x26a1110.
  Its descriptor at 0x64374e8 carries length four and the text Spot.
  The Perp route must end in Perp. Level goes through LevelSummary and
  BookOrder through its size field. All 16 market-specific top-level
  methods have paired paths in the records.
* Four additional foundation-owned Option&lt;Tif&gt; vtables at 0x64336c8,
  0x64a39d8, 0x642da20 and 0x64a1bd8 are evidence only. The 326-byte
  inline and 336-byte out-of-line wrappers match outside emitted fields.
  The tag check uses 5 for None. Both arrays contain the lengths
  [3, 3, 3, 14, 17] and the corresponding strings Alo, Ioc, Gtc,
  FrontendMarket and LiquidationMarket. The pairs are 0x5f2648 with
  0x6433d50 and 0x91fe90 with 0x64a3f00. The separate module's actual
  47-byte helper uses signed 32-bit relative strings and fails the byte
  comparison. Its array values are checked. The other emitted &Tif helper
  matches the 47-byte node helpers 0x25eacf0 and 0x51ad190 and uses absolute
  pointer slots. The original build did not match the out-of-line helper.
  A separate paired build below resolves this edge.

## Rebuilt out-of-line Tif calls

The [separate Rust probe](tif_edge.rs) isolates the option formatter
and keeps both the single- and double-borrowed Tif formatting methods.
With both borrowed forms retained, the compact and pretty paths in each
336-byte Option formatter directly call the correct 47-byte helper.
Both wrappers and both actual callees match outside the emitted fields,
684 of 766 bytes raw and 678 of 678 outside 22 four-byte relocations.
The length and pointer tables resolve to the five strings in declaration
order. Omitting the double-borrowed instance is a paired control. Both
wrappers still match, while each helper now uses signed relative offsets
and has 17 different non-relocation bytes. That control gives 644 of 678.
The original failed helper and the complete [new report](tif_edge.json)
remain separate. Neither foundation table is registered in this shard.

The replay script runs [tif_edge.py](tif_edge.py) after the original
builds. To rerun just these two paired builds, use
python3 -B research/work-items/RE-006-i3915-vtable/tif_edge.py work/tif-pair
from the repository root with the same Rust 1.95.0 toolchain. The two Linux
hosts produced the same ELF and JSON hashes. Only static inspection ran.

## Negative results and scope limits

[trials.tsv](trials.tsv) records historical linked-image hashes and symbol
sizes from the search. Deriving in one module produced a 773-byte
UntriggeredOrder parent. An explicit trailing formatter produced a 516-byte
parent and a 287-byte child. Separating the derives yields the target
516 and 165 bytes together. Retaining B-tree IntoIter::next yields the
171-byte priority-map drop in place of 43 bytes. The retained source
reproduces the selected build only. Trial sizes do not count as matches.

Four nested map formatters are 1,151 or 1,166 bytes in the main build.
The same named functions match the node's 535 or 519 bytes only with
the lower LLVM import limit. The market trace uses that separate map
build and resumes through the same v0 value-formatter symbol in the primary
build. There is no assertion that one linked image closes every dependency.

The SeqMap drops at 0x2776be0 and 0x4de8a80 are 146 bytes in this probe
versus 172 in the node. Retaining extra IndexMap operations or enabling
allocator-api2 produced 171 and 184 in further trials. The verifier checks
both complete target bodies against the existing
[IndexMap source link](../RE-002-node115-indexmap-drop-link/) as separate
support. The 165-byte _rjem_sdallocx at 0x635de30 has an already relaxed
TLS immediate. The unique 2,632-byte initializer's offset minus PT_TLS
memory size gives −2,680 in the probe and −4,264 in the node. This
difference remains unmasked. The complete node body also equals the
[jemalloc source link](../RE-002-node115-jemalloc-source-link/).
Those existing support records receive no new registrations. Deeper
relocation graphs, dynamic dispatch reachability, the original Cargo graph
and whole-node identity remain unresolved. A next question is which
IndexMap and hashbrown instantiations reproduce the 172-byte drop in the
same image as these particular formatters.

## Replay

From the repository root on Linux x86-64, use Rust and Cargo 1.95.0, GCC
13.3.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32. The script
builds the locked offline Cargo manifest at opt-level 3, overflow checks on,
ThinLTO, 16 codegen units, v0 names and linker --emit-relocs. It also builds
a second profile with -Cllvm-args=-import-instr-limit=40. Use two independent
target directories. The registry option requires the reconciled checkout including
the updated inventory and registered method windows. It can be omitted on
the older source base.

```sh
p=research/work-items/RE-006-i3915-vtable
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt --edition 2021 --check "$p/main.rs"
bash "$p/replay.sh" "$PWD/work/ob-tables-a"
bash "$p/replay.sh" "$PWD/work/ob-tables-b" --registry
```

[verification.txt](verification.txt) contains the actual build, replay
and inventory results. The first extraction used --write. A separate
target directory reproduced both linked ELF digests and all three output
files. The registry check used the stated snapshot's inventory and
registry rows, with the same check_live function used by --registry.
Flipping the low bit once in each of the 1,760 data and 12,238 unmasked
code bytes triggered rejection in every case. Missing slots, wrong addends, short headers,
opcode masks, switched Spot/Perp, two equal-length visitor labels and
a swapped Tif pair were also rejected.

## Replaying in a different checkout

The original verifier completed all node and source comparisons on an
independent checkout, then rejected its JSON because it required identical
compiler virtual addresses and crate disambiguators. The alternate images
placed .data.rel.ro differently and moved some RIP displacements. They
also had distinct Rust v0 crate hashes. In this build the 54 slot bodies
have 12,306 raw equal bytes, one more than the reference. Both builds
agree on all 1,760 data bytes, 12,238 non-relocation code bytes, 442
top-level fields and all negative results.

[portability.py](portability.py) checks the full comparison after it runs.
The unchanged [reference report](records.json) and
[replay fingerprints](replay-identity.json) bind the original ELF pair.
Identical ELF digests still require byte-identical report output. An
alternate linked placement must match the same target addresses, typed
v0 names after removing crate disambiguators, source address aliasing
within each profile, all operand offsets, kinds, addends, target
destinations, recorded rejections and mismatch offsets outside PC fields.
The source-side digests cover every byte outside emitted PC-relative fields
for all 163 comparison records, including unsuccessful helper builds and
the already relaxed TLS immediate. Relocation operands are checked against
the ELF anew. Each build retains its actual raw scores and digests.
The data shard and vtable bytes must always reproduce exactly.

To save the current report away from the committed evidence, pass
`--report "$PWD/work/ob-tables-b/replay.json"` to the replay command.
For prebuilt inputs use
`python3 -B "$p/verify.py" "$PWD/work/ob-tables-b" --report "$PWD/work/ob-tables-b/replay.json"`.
[verification.txt](verification.txt) includes the replay of both original
builds and the alternate checkout. The alternate raw JSON was identical
before and after the cross-check fix. Four additional controls reject
a changed RELA addend, altered type, misrouted slot and erased extent
failure. No source or registration bytes changed in this replay fix.

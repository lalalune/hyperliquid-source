# RE-009 #3910 · Checkpoint property map placement

Storage, Linux x86-64 node #115, ELF virtual addresses, exclusive ends.
The only comparison image is `artifacts/node/115/hl-node` at SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [property probe](../RE-009-node115-rocksdb-checkpoint-properties/README.md)
builds nested maps from shard properties. The
[previous placement](../RE-009-i3910-storage-relocations-wave4/README.md)
left 46 references open in seven of its Rust core and alloc windows. Can
the same functions be placed without consulting those seven bodies or
their frame description entries (FDEs)?

## Observed results

The table gives unmasked equal byte counts against the image in three
stages. The last two columns show how many fields remained after wave 4
and the signed change in frame padding compared with this build.

| Start | Bytes | Object | Wave 4 | Placed | Open before | FDE pad delta |
|---|---:|---:|---:|---:|---:|---:|
| 0x16913c0 | 272 | 252 | 264 | 272 | 4 | 0 |
| 0x16914d0 | 2369 | 2239 | 2331 | 2369 | 10 | -4 |
| 0x1691e20 | 2300 | 2166 | 2254 | 2300 | 15 | 4 |
| 0x1694390 | 376 | 345 | 361 | 376 | 5 | 0 |
| 0x16945a0 | 86 | 72 | 84 | 86 | 1 | 0 |
| 0x1694600 | 1188 | 1158 | 1174 | 1188 | 5 | 0 |
| 0x16957a0 | 1317 | 1269 | 1293 | 1317 | 6 | 4 |
| Total | 7908 | 7501 | 7761 | 7908 | 46 | |

All 111 compiler fields are four bytes with addend -4. Masking only
unplaced fields gives 7,464/7,464 equal bytes in compiler objects,
7,724/7,724 after wave 4 and 7,908/7,908 here, with zero remaining
choices. The gain over wave 4 is 147 raw bytes. The other 37 bytes in
the previously masked fields already matched by coincidence. The
boundary check compares each complete STT_FUNC with the indexed FDE
range after prediction. [Records](records.json) include the prior and
result counts. [The frozen prediction](prediction.json) lists individual
relocation destinations, candidates and witnesses.

## Evidence and inference

* [Compiler inputs](objects.json) contain section symbols, unlinked bytes,
  ELF relocation edges, constant records, FDEs and complete exception
  tables from rustc 1.95.0. The seven input sections reproduce the earlier
  unlinked probe slices exactly. The Vec wrapper also occurs in the sort
  unit. The copy in the map collector's unit is the local edge target.
  Two map-drop functions survive in the probe unit. They exercise the
  same outside navigator as the library copy. The builds do not recover
  the original node's entire Cargo graph or symbol hash assignments.
* [The image reader](image.py) validates the ELF digest and reads the
  address index. It overwrites all seven code intervals through their
  next indexed starts, including alignment, and all seven FDE intervals
  through the next indexed frame. Reads intersecting those ranges fail.
  [The predictor](predict.py) assigns the seven sections as an unordered
  set using their distinct 16-byte-aligned text strides. The index alone
  supplies no exact body size. The disjoint collector at 0x16941e0 calls
  the outer bulk routine and the Vec wrapper twice. The fold at 0x16991e0
  calls the inner collector. Its outer counterpart's caller at 0x1692ff0
  then invokes map drop. The compiler edges bind the remaining children.
* For disjoint callees the search covers every same-sized indexed FDE
  and compares every byte except four-byte compiler fields. Of 14
  driftsort candidates, only 0x1698f80 calls a matching local cleanup at
  the compiler offset. The ELF maps its unique GOT slot to 0x64e2098.
  Two sets of three identical shapes remain for the collector cleanup
  and outer navigator. With the seven callers hidden, only 0x1694510
  and 0x1694e60 respectively have no decoded outside callers. They also
  immediately follow the inner collector and precede the distinct
  958-byte navigator respectively. The absence test covers indexed
  direct calls, jumps, RIP-relative LEAs and indirect calls/jumps via
  slots. It cannot prove absence of arbitrary computed references.
* The two navigators independently use the same two source locations
  among 16 copies each. For the other four repeated locations and two
  repeated assertion strings exactly one copy each has no such outside
  references. These choices also reproduce compiler section order.
  The two strings end at the first property literal reached from
  0x1692ff0. The compiler source prefix is translated to the standard
  /rustc/ path with rustc's full commit for Location matching. The third
  assertion is unique. These structures already have DATA owners.
* The new fields comprise 27 direct calls, 18 RIP-relative data operands
  and one GOT reference. For the other 65 fields the proof resolves
  imported names in the ELF, identifies the PLT stub through its jump slot
  or finds the unique GOT slot for a [disjoint witness](witnesses.json)
  from wave 4. All operands compute the destination plus addend minus the
  field address. No target operand enters the compiler input.

## Unwind records and negative result

The disjoint CIE at 0x103d604 has the compiler shape and resolves to
the Rust personality. Adjacent index pointers fix each frame position.
Moving the final frame of a compiler unit can add or remove four
DW_CFA_nop bytes. All three adjustments above are required by the
indexed gap and checked by the repository unwind comparator. Four other
compiler frames agree without that adjustment. The FDE pointer to each
language-specific data area (LSDA) comes from packing complete compiler
tables between two outside FDE references.

An initial one-sided prediction packed the first run against the next
outside reference and missed three table positions by 20 bytes. It
also missed the LSDA field in all three corresponding FDEs. The
[negative replay](negative.py) reconstructs that exact failed
prediction and checks its SHA-256. Both outside references expose a
40-byte surplus. The complete 20-byte record at 0x18ccac equals the
earlier disjoint record at 0x18cb98. A separate 20-byte record at
0x18cd7c parses exactly to the following boundary. The compiler tables
occupy the intervening 188 bytes. The replay overwrites all seven LSDA
sections and repeats placement, then separately corrupts the duplicate
and each flanking record. The owner of the surplus records remains
unknown. No claim is made for them.

All 532 FDE bytes and 300 exception-table bytes including section
alignment compare raw equal after placement. The 60-byte FDE at
0x1069b88 and 12-byte table at 0x18ced0 were already registered. The
[overlap check](registration.log) leaves 12 separate records totaling
760 bytes. The comparison also rejects 14 forbidden reads, 18 ambiguous
or empty candidate selections, a missing sorter cleanup, changes to
each of 111 fields independently, seven opcode changes and 14 unwind
changes. See [verification](verify.log) and [negative replay](negative.log).

## Offline replay

From the repository root on Linux with Python 3, pyelftools 0.33,
Capstone 5.0.7 and the two previous evidence packets, run the following.

~~~sh
p=research/work-items/RE-009-i3910-props-link
bash "$p/replay.sh"
~~~

Replay compares the in-memory predictions to all three frozen files
before opening the previous comparison or the unmasked ELF for evaluation.
To regenerate the predictions in a separate scratch directory, run the
following from the same directory.

~~~sh
out=$(mktemp -d)
python3 -B "$p/predict.py" "$out"
python3 -B "$p/verify.py" "$out"
cmp "$p/records.json" "$out/records.json"
~~~

For independent compiler extraction use a local Linux checkout of
`7f21f18d2f99514a8d8d5c84635931ecb883bada` as the working directory.
The evidence scripts may be in a different checkout. Later Storage
source and manifest changes can alter the compiler units. Set packet
to the absolute path of this evidence directory. The tested environment
has rustup under /usr/local/rustup, x86_64-unknown-linux-gnu rustc and
cargo 1.95.0, LLVM 22.1.2, libclang 18, system zstd and the offline
Cargo cache. The retained compiler data include source paths,
local section numbers and compiler-specific symbol suffixes. A fresh
extraction can therefore have a different digest. The comparison checks
the body, every field and its callee or constant, then the complete placed
text and unwind bytes.

~~~sh
out=$(mktemp -d)
bash "$packet/build.sh" "$out"
python3 -B "$packet/extract.py" "$out/target/x86_64-unknown-linux-gnu/release/deps" "$out/objects.json"
python3 -B "$packet/rebuild_check.py" "$out/objects.json"
~~~

[The build](build.log) uses the existing probe and pinned lock in
scratch. The offline registry lacked libz-sys 1.1.33 and zstd-sys
2.2.0+zstd.1.6.0. Cargo uses the repository's same-version vendored
sources for those two packages. The build checks the temporary lock
after that substitution. It saves ThinLTO objects with 16 compiler
units for the checkpoint crate and suppresses the final native link.
The [second clean build](second.log) used a separate scratch path.
Cargo completed, then the shell failed reading a wrapper I had updated
during the build. I [reran the checked wrapper](second-replay.log)
successfully. Extractions from before and after the rerun matched each
other. Compared with the first build, all seven symbol suffixes and three
of seven root section ordinals changed. The second build also omitted
the extra four trailing nop bytes on the inner bulk FDE. Its
[independent placement](second-audit.log) reproduced both byte streams
exactly. [Environment and input hashes](environment.log) identify both
builds.

No captured artifact or generated probe was executed. This result
covers seven prior code windows and their unwind data only. It supplies
no behavioral, whole-ELF or component completion claim.

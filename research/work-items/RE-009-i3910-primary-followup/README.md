# RE-009 #3910 · Owned archive writer at 0x5828a30

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The node and all generated probe binaries
remained unexecuted.

**All 29 direct references agree** for the existing 1,355-byte function
`0x5828a30..0x5828f7b`. The [prior comparison](../RE-009-i3910-primary-reference/)
had 25 matches. [records.json](records.json) contains only this caller,
produced in one build. The same FDE and the same ordered 29 four-byte
fields cover 11 PLT32 and 18 GOTPCREL relocations. The other 1,239
bytes agree directly. The [original checker](../RE-009-i3910-storage-reference-check/)
assigns 13 code and 16 symbol matches. No field was removed or widened.

| Displacement | Node function | Previous bytes | New bytes | Actual inspection link |
| --- | --- | ---: | ---: | --- |
| +0xd3 | 0x51eb190 archive tracker | 1,623 | 1,625 | 0xdb750 |
| +0x172 | 0x1629690 UTC now | 264 | 261 | 0xf2380 through GOT |
| +0x48a | 0x57e3180 normal block release | 581 | 620 | 0xd0470 |
| +0x539 | 0x57e3180 cleanup during unwind | 581 | 620 | 0xd0470 |

## Source and compiler choices

[prepare.py](prepare.py) starts with the [typed forwarder](../RE-009-i3910-forward-followup/)
in its signed-types-only configuration. The block header, synchronized
hash cache, Alloy transactions and receipt vector share a Rust crate
with both hash index stores and the owned block store. The existing
[tuple journal](../RE-012-node115-tuple-line-writers/) and
[archive table](../RE-009-i3910-archive-cross/) supply the writer path.
The projection that converts a block for the serializer still has opaque
parts. This is a compile-only model.

* For the tracker, the [eight-byte suffix guard](../RE-009-i3910-entry8/)
  consumes a single decode result. An error and a successful decode
  without a part both leave the height unset. Only `()` is zero-sized
  among the three part types in this probe. Its suffix accepts exactly
  the empty slice. Treating that case directly avoids constructing a
  separate result in the sibling specialization. Removing this branch
  changes the linked height tracker even though the caller stays intact.
* [records.rs](records.rs) retains concrete vector, map, slice, iterator
  and block drop functions. The system transactions use the
  [row drop study](../RE-011-evm-archive-row-drop-230e6e0/)'s transparent
  owner of manually dropped elements. Its serializer forwards the
  borrowed sequence through a non-inlined method. These are candidate
  ownership and inlining boundaries. They do not establish the original
  source spelling or a runtime conversion.
* The toolchain is Rust 1.95.0, LLVM and LLD 22.1.2 on x86-64 Linux.
  The writer uses edition 2021, optimization level 3, overflow checks,
  v0 symbols, ThinLTO and 51 final codegen units. Helper libraries use
  linker-plugin LTO and 16 units, including the shared Chrono 0.4.38.
  The MessagePack dependencies are unchanged. These parameters were
  selected empirically. They do not identify the original build flags.

## Independent checks

[collect.py](collect.py) runs the unchanged compiler reference search
and discards the comparator's target-derived body. [link.sh](link.sh)
uses Rust LLD with retained relocations, no relaxation, a single linker
thread and the Rust store as a root. The inspection ELF leaves native
imports unresolved. [links.json](links.json) records ET_REL symbols,
addends, section owners, linked addresses, GOT or PLT resolutions and
hashes. [object.bin](object.bin) and [linked.bin](linked.bin) contain
compiler output in the slice order given by that file. For each of the
13 code references the replay checks that the actual linked instance
has the precise symbol, size, unmasked hash and masked hash recorded
for its selected child.

The fixed archive has three 620-byte definitions with the same normalized
Rust name and one 555-byte alternative. Both disputed calls are
section-local in the same compiler object as the store, codegen unit 12.
The linked section address 0x3ae40 plus its addend 611884 plus four
selects 0xd0470 for both calls. The alternatives are 0xe84a0,
0xef140 and the shorter 0xcb310. The reader uses that address to disambiguate local
definitions. A symbol-name match alone would also admit the wrong copies.
The I/O destructor has three linked 206-byte copies and receives the same
local-section check. The UTC call uses a GOT entry whose relative
relocation resolves to the 261-byte Chrono function.

A separate [placement replay](place.py) uses the existing
[archive store witnesses](../RE-009-i3910-archive-private-placement/).
It withholds the complete 1,355-byte store before searching the node
and receives only the compiler names, field positions, kinds and addends.
The sibling writers at 0x57c49f0 and 0x57c5120 and the forwarder at
0x5b57860 constrain the shared calls. FDE lengths and distinctive
outgoing edges isolate the tracker, journal, serializer and destructor.
The tracker supplies the key builder. The 17 roles in
[predictions.json](predictions.json) yield [placed.bin](placed.bin),
SHA-256 `b5ee41d8976300df897f28131df763d6aaffb603083bfad18ae286efd870049d`.
This equals all 1,355 observed bytes with no masks. The checker first
overwrites the full observed caller in a private copy and removes the
destination and class labels. Its final comparison uses the intact node.
This corroborates the existing placement under the same cross-caller
assumptions and gives no new byte coverage.

## Negative controls and limits

| Complete build | Direct matches | Difference |
| --- | ---: | --- |
| Fixed, 51 units | 29/29 | Selected |
| [Generic](generic.json), 51 units | 28/29 | +0xd3 reaches a 1,535-byte tracker |
| [Original](original.json), 37 units | 27/29 | +0x225 and +0x2f7 reach a different 533-byte serializer |

Both failed builds keep the complete masked caller. Neither contributes
any fields to the selected row. [check.py](check.py) rejects contradictory
sibling evidence, an altered compiler byte, five corrupt reference
records, three alternate block destructors, a different I/O destructor,
an invalid UTC GOT type and a linked opcode mutation with a refreshed
hash.

[children.json](children.json) retains the eleven actual called
definitions. Their **128 of 154** matches are separate from the
caller. All 73 earlier agreements across the five overlapping
children survive. The checker compares each overlapping record and
any aliases in the prior packet, including the serializer's +0x1bc
reference to the 780-byte address serializer at 0x4e2e850.

| Node destination | Child references | Unresolved |
| --- | ---: | --- |
| 0x51eb190 tracker | 38/41 | Three writable cells |
| 0x1629690 UTC | 6/9 | One code difference and two source positions |
| 0x57e3180 release | 18/22 | Four element cleanup calls |
| 0x5af60d0 serializer | 8/18 | Ten nested encoder calls |
| 0x4e3a980 journal | 4/10 | Five other references and one writable cell |
| 0x58287c0 database write | 18/18 | None at this level |
| 0x57e1970 I/O error drop | 5/5 | None at this level |
| 0x57c48f0 key | 11/11 | None at this level |
| 0x5c842e0 system time | 16/16 | None at this level |
| 0x141e264 allocation error | 2/2 | None at this level |
| 0x1680cab cleanup panic | 2/2 | None at this level |

The direct checker can accept several compatible values for a
reference. This proof keeps the original comparison and the disjoint
placement reasoning separate. The 26 open child references, deeper
callees, imports at runtime, exceptional behavior, exact source types
and complete executable equivalence remain outside this result.
Ownership and Storage completion gates are unchanged.

## Reproduce

From the repository root with the authenticated node, Python 3.12,
NumPy and Capstone, verify the packet and the unchanged external
inputs, then run the offline replay.

```sh
p=research/work-items/RE-009-i3910-primary-followup
q=research/work-items/RE-009-i3910-forward-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256" "$q/source-inputs.sha256"
python3 -B "$p/check.py"
```

The Linux build also requires pyelftools, GNU binutils, the Rust
sysroot and offline Cargo sources for the locked graphs. Choose a
fresh output directory.

```sh
w=work/primary-followup-replay
nice -n 17 bash "$p/build.sh" "$w"
python3 -B "$p/check.py" "$w/proof"
```

[build.log](build.log) records one CPU on the existing Linux worker,
with one job, no network and read-only support caches. The actual
command from the isolated checkout used the following overrides.

```sh
ARCHIVE_DEPS=../../archive-cross-3910/work/proof \
PAIR_DEPS=../../tx-hash/live/target/release/deps \
    taskset -c 9 nice -n 17 bash "$p/build.sh" ../proof3
```

The first path contains the existing archive-cross database and
serialization targets. The second contains the archive-pair-drop
release dependencies from the transaction hash investigation.
[build.sh](build.sh) can build these from the locked manifests when
the overrides are absent. The recorded run reused them. Paths and
dependency builds can affect Rust symbol hashes and the linked image.
The fresh record comparison is strict. [offline.log](offline.log)
records the separate local replay.

[repeat.log](repeat.log) repeats extraction with the independently
compiled 51-unit trial and the same two control links. All nine
extracted files, including the complete fixed link metadata, agree
byte for byte. The repeated control extraction reuses the two control
builds.

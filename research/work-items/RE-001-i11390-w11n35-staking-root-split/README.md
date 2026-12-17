# RE-001 / #11390 / #3929: staking root-split rebuild and remaining inlining gap

**The full root helper remains unmatched.** This packet supplies two reproducible,
complete Rust rebuild comparisons for the previously unregistered
`0x3536100..0x3536a67`, and binds their actual merge/left-steal dependencies to
complete target functions. It does not claim that either shorter or longer
candidate reproduces the root. No coverage registration, numerical credit,
acceptance gate, shared source change, or integrated staking implementation is
requested.

- Component: staking allocation, rust-alloc implementation; worker 35.
- Sole target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Snapshot: `d448906aa`, selected from the coordinator's `w11` reference after
  inspecting a clean checkout. Full commit is in `comparison.json`.
- Authored Rust, tests and replay: MIT. `std::collections::BTreeMap` comes from
  the installed official Rust 1.95.0 sysroot, under Rust's MIT/Apache-2.0 terms.
  No upstream source is copied into this packet and no machine code is inserted
  into any build. No external Cargo dependencies or invented Cargo graph.
- All original addresses below are ELF virtual addresses. Only this new packet
  is edited. The previous worker's `0x3db7f00` collector and the reserved
  `0x3eca790` are excluded.

## Prior evidence and bounded increment

The residual census already classified this as node-level `Root::split_off`,
reported the 12-byte three-word key / 24-byte value layout and a failed
2,763-byte probe. Those observations are **prior work**, not new findings here.
The withdrawal-queue implementation already models the strict maturity split;
that business behavior is not claimed as a discovery either.

The new evidence is a concrete typed Rust instantiation, repeated whole-extent
comparisons, and source-linked balancing-helper comparisons. The isolated and
shared-balancer builds isolate a code-generation obstacle: the target has two
out-of-line `do_merge` calls and one out-of-line `bulk_steal_left`, with the right
bulk steal inlined; the isolated source has two merge calls and both bulk steals
inlined; the shared source has three merge calls, one left-steal call and two
right-steal calls. `direct_callees`, actual linker relocation records and the
complete source bytes retain this distinction. Simply matching key/value size,
changing value drop behavior or accepting a cropped body cannot close it.

The root and every byte-window shard were checked for overlapping registration:
none overlaps the selected root FDE. Existing residual-census mentions are
explicitly retained as prior negatives. This snapshot's seed catalogue has no
inferred address seeds. Queued work outside this snapshot cannot be audited
without forbidden networking; none is claimed absent.

## Reproduce

From repository root, offline on the assigned Linux checkout:

```sh
python3 research/work-items/RE-001-i11390-w11n35-staking-root-split/replay.py
(cd research/work-items/RE-001-i11390-w11n35-staking-root-split && sha256sum -c MANIFEST.sha256)
```

No arguments are required. `--record` is the explicit evidence-generation mode.
Default replay reads saved records, uses automatically removed temporary files
inside this packet, and does not rewrite evidence. Requirements: installed rustc
1.95.0, Python 3, Capstone, pyelftools, and the normal offline system linker.
Exact versions, compiler flags and source hashes are in `comparison.json`.
Only freshly compiled independent Rust tests execute. Neither the target nor
any `artifacts/` binary executes or is emulated; the generated shared libraries
are inspected statically and never loaded. No services or networking are used.

The builds use opt-level 3, two CGUs, ThinLTO, overflow checking, PIC and
`--emit-relocs`. Both candidates are compiled twice with identical complete
function bytes, references and relocation records. The second uses the same
source with `--cfg build_context`, enabling ordinary remove/pop users of the
same map type. These context functions are compilation probes, not recovered
application callers. The code-generation allocator uses malloc/sdallocx for
ordinary alignment and System for over-aligned requests; it is disabled for
executed tests, which use the standard system allocator. The target allocation
implementation and allocator-failure behavior are not closed by this adapter.

## Static observations

`target.tsv` retains every instruction and original byte of the root's entire
2,407-byte FDE. Replay decodes its real `.eh_frame` extent, validates complete
instruction decoding and internal direct branch destinations, and checks the
source symbol against its independent source FDE. It also fully decodes the
two caller FDEs and pins the relevant original call instructions:

- `0x3c3b7ac` in withdrawal draining calls `0x3cec4e0` after selecting state
  `+0x248`. The caller replaces that queue with the returned suffix.
- The tree branch at `0x3cec52d` calls this root helper, followed by the distinct
  length-calculation helper `0x35356c0`. The surrounding hybrid-container and
  collector functions remain outside the new reconstruction.
- The root allocates a `0x198` leaf and `0x1f8` internal nodes, reading height
  from root descriptor `+8`. Node parent is at zero, values start at `+8`, keys
  at `+0x110` with stride 12, parent index at `+0x194`, count at `+0x196`, and
  children at `+0x198`. These corroborate the prior census layout.
- Search compares key word zero signed (`setg` at `0x3536238`), then words one
  and two unsigned (`seta` / `ja` at `0x3536245` / `0x3536252`). Equality takes
  the split boundary rather than advancing. `Key`'s field names are convenient
  timestamp labels, not proof of the original nominal type or date validity.
- Direct helper edges are `0x35364a7 -> 0x3534f10`,
  `0x35364d1 -> 0x3521c40`, and `0x3536609 -> 0x3534f10`.
  The rest include allocator, copy/move, free and panic calls. Register-indirect
  calls and their hoisted GOT loads are visible in the complete disassembly;
  `references` lists address-bearing operands, not a claim that every call is
  direct.

## Whole-extent comparison and controls

| Source context | Target extent | Complete source extent | Result |
| --- | --- | --- | --- |
| Isolated split | 2,407 | 3,175 | Extent mismatch |
| Shared balancing users | 2,407 | 1,684 | Extent mismatch |

There is no aligned-byte denominator or relocation mask for either root
comparison. No prefix, suffix, padding or instruction is removed. Complete
raw target/source bytes, hashes, extents, references and compiler-produced
relocations are retained in `comparison.json`.

As supporting evidence, `do_merge` at `0x3534f10..0x35352f2` is 994 bytes in
both target and both source builds, with no difference outside thirteen actual
four-byte relocation operands. `bulk_steal_left` at
`0x3521c40..0x3521fc7` is 903 bytes in target and the shared build, with no
difference outside eighteen actual four-byte operands. These are already
registered dependency helpers; **they add no new coverage**. Their actual
source call targets are used, not mined replacement bodies. All mask offsets
and the raw mismatches are recorded. These checks do not close panic data,
allocator/runtime callees, or every relocation's semantic binding, and are not
presented as full helper identity.

The independent test oracle ranks the three words arithmetically in a 96-bit
key held in `i128`, independently of `Key::Ord`. It checks both partitions,
ordered contents, cardinality and unchanged vector payload allocation pointers.
7,956 cases / 1,485,564 input-row checks cover empty/singleton maps, 10/11/12/13
node-capacity boundaries, 31/32/33, 63/64/65, 127/128/129, 255/256, 1,024 and
4,096 keys; ascending, descending and permuted insertion; every selected exact
cut and adjacent absent cuts; signed extrema and unsigned high-bit subfields.
These test the source contract, not execution equivalence of the unmatched root.
Arbitrary word extrema are synthetic ordering tests, not valid calendar claims.

Three real source mutations compile successfully, then fail tests (exit 101):
keeping equality on the wrong side, treating the signed word as unsigned, and
treating the two unsigned words as signed. Raw failures are retained with only
temporary paths and process IDs normalized. Comparator calibration accepts the
unmodified complete target body, rejects all 2,407 single-byte changes plus
truncated/extended/shifted inputs, and rejects 52 changes to pinned caller,
comparison and allocation instructions. These last checks test the evidence
comparator, not malformed-tree behavior; corrupt native graphs are never built
or executed. Test wall-clock time is ignored only for replay record comparison.

## Validation and remaining gap

See `offline.log`, `reproduce.log` and `validation.txt`. Initial doctor/verify
passed. `make reproduce` reproduced both retained inventories without executing
either artifact. `make doctor` reports static analysis ready and exact rebuild
not ready; Ghidra is unavailable and is not needed for this bounded inspection.
No generated catalogue, imported evidence, shared source or milestone changes.

Unresolved: the root's code-generation context/inlining split; its complete
machine-code identity; original nominal key/value types; allocation failure,
unwind/LSDA and panic-data closure; surrounding hybrid-map split and application
integration. No target runtime observations are available. The task's full-root
identity objective is therefore **not complete**. Next investigate a source
compilation context that retains left bulk steal out of line while inlining
right bulk steal, preserving both complete negative candidates in this packet.

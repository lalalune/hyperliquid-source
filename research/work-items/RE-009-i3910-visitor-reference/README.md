# RE-009 #3910 · Four Storage reference checks

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Static analysis only. The probes contain unresolved
DB symbols. Neither probe nor the node was executed.

Four existing windows now have matching direct references in two Rust
links. [The original four records](baseline.json) from the
[reference check](../RE-009-i3910-storage-reference-check/) had 110 of
125 equal. [The new records](records.json) have 125 of 125 equal.
All 15 changes are from `other` to `code`. No earlier match regressed.
The final split is 43 code, 79 symbol and 3 source Location fields. The
original `acct-visitor` harness label does not establish which key is
passed to the last window. The matching specialization here is **slot**
delete. Its same-length [account counterpart](rejected.json) fails the
key-builder check at +0x25.

| Start | Root | Original equal fields | New equal fields | Raw object equal | Equal outside RELA | Predicted equal |
|---|---|---:|---:|---:|---:|---:|
| 0x3d4a640 | Slot scan | 31/34 | 34/34 | 1,571/1,700 | 1,564/1,564 | 1,700/1,700 |
| 0x3d4acf0 | Account scan | 29/33 | 33/33 | 1,695/1,820 | 1,688/1,688 | 1,820/1,820 |
| 0x3d4b410 | Contract scan | 36/43 | 43/43 | 1,755/1,918 | 1,746/1,746 | 1,918/1,918 |
| 0x3d4c6a0 | Slot delete | 14/15 | 15/15 | 226/282 | 222/222 | 282/282 |
| **Total** | | **110/125** | **125/125** | **5,247/5,720** | **5,220/5,220** | **5,720/5,720** |

## Compiler evidence

[build.sh](build.sh) uses the existing checkpoint-hash and DB table-delete
Cargo graphs. The scanner model is the [joint checkpoint
probe](../RE-009-i3910-checkpoint-placement/). Public revm-bytecode
and revm-primitives 43.0.0 use the archive digests from the [wave 3
lock](../RE-002-node115-thinlto-wave3-census/w3_alloy25/Cargo.lock).
Only the separate support build uses bytes 1.11.1. The 273-byte
Arc release matches all four contract edges. Keeping a 32-byte-aligned
vector append in the row crate and retaining it at the root with
`black_box` lets the three `grow_one` specializations share the observed
100-byte shape. The two cold inline thresholds are 110 in that crate.
The three 639-byte batch methods and the 93-byte ReadOptions cleanup
resolve in the same 14-CGU final link.

The second model composes the MIT
[table layout](../RE-009-i3923-abci-lthash-erase/probe.rs),
[slice conversion and concat](../RE-009-i3923-abci-lthash-entry-link/entry.rs)
and [RocksDB callers](../RE-009-i3923-abci-lthash-arc-link/rocks.rs).
[keep.rs](keep.rs) retains sibling reads, deletes, a write status caller
and the existing copy and reserve controls. Two CGUs give a 365-byte
`DBCommon::write` at the actual call site. Three give 373 bytes and
change the caller. These are compiler observations. The experiment does
not establish the original flags, types, Cargo graph or source spelling.
The public Rust dependency licenses are unchanged.

[links.json](links.json) records raw and linked root bytes, actual linked
symbol destinations, and linked callee hashes. [capture.py](capture.py)
checks the linked direct displacements and follows indirect ones through
the probe's RELATIVE entries. All 43 code references must name the
right function with the expected extent and bytes outside the child's
own relocation fields. Both object and linked unwind records compare
`equal` for all four roots under `tools/unwind_compare_115.py`. No new
unwind or data registration is claimed.

[Controls](controls.log) include unretained alignment, smaller links,
standalone delete callers and alternate CGU counts. The original 38-byte
growth, 240/586-byte fold, 58-byte options, 261-byte Arc and 370-byte
write mismatches remain in the baseline. The length counts in the
cold-threshold sweep are hexadecimal. The three control groups add
an aligned row, then a u16 row, then a 258-word row. These extra rows
are used only to test compiler specialization.

## Independent operand placement

[inputs.py](inputs.py) extracts [compiler objects and external
anchors](inputs.json) from the cited sibling packets. [predict.py](predict.py)
authenticates the node and uses the [guarded ELF reader](../RE-009-i3910-props-link/image.py)
to replace **all four** text ranges through the next indexed start,
including padding, and all four FDE ranges with traps. The fixed start
set is given. Direct callers outside these ranges check the assignments.
The [prediction](prediction.json) lists the excluded ranges, the complete
candidate sets and the external fields read. The byte stream in
[predicted.bin](predicted.bin) is computed before any comparison with
the hidden bytes.

* The independent prefix scan anchors the shared iterator and options
  cleanups, the source Location and the first of four adjacent grow
  GOT slots. The stride pattern 96, 88, 96, 40 and the first-use order
  are layout assumptions checked against the distinct Rust specializations.
  The Arc release slot selects one of twelve destructor candidates.
* Each typed Rayon consumer and bridge has a unique shape. An unmeasured
  extend must call that bridge. A fold must in turn call that extend.
  This chooses among three identical candidates at both levels.
  The [Rayon compiler packet](../RE-009-i3910-rayon-link/) supplies
  these independent templates. The folds are visible here. This result
  leaves the [seven-window ambiguity](../RE-009-i3910-checkpoint-placement/order/)
  unchanged.
* Outside DB reads at 0x3d48700 and 0x3d48830 bind the key, concat
  and cleanup helpers. The [account batch](../RE-009-i3910-account-batch/)
  write shape has one hit. Its placement comes from the independent
  sibling at 0x2a0e680. The account-delete placement is excluded.
  Other native definitions are checked by full FDE extent and SHA-256,
  with GOT, PLT and imports resolved from ELF relocations.
* Every object field is a four-byte PC32, PLT32 or GOTPCREL with addend
  −4. Each word is computed as destination minus field address minus
  four. The 500 field bytes include 27 zeros that agree by coincidence.
  Only after freezing the full output does the comparator read measured
  destinations. It uses `refs.windows` and `verify.check` unchanged.

The immediate references match. The combined scanner link also reaches
the matching 769-byte extends, but its next bridges are 1,022, 1,038
and 1,022 bytes, versus 790 in the target. Their row increments and
decrements independently identify the expected 88, 96 and 40-byte
strides. These bridges remain unequal. The result gives no full
transitive closure, whole-node equivalence, new registered byte credit,
storage denominator, runtime behavior or gate change.

## Offline replay

Run from the repository root on x86-64 Linux with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and NumPy 2.3.5. [offline.log](offline.log)
includes the positive checks and rejected controls. The full rebuild
also needs rustc and Cargo 1.95.0, libclang 18, the locked offline cache
and the two public revm archives. [build.log](build.log) records the
Rust and LLVM versions, warm support build, warnings, lock digests and
the cached tikv-jemalloc archive used on Boat.

```sh
p=research/work-items/RE-009-i3910-visitor-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
LIBCLANG_PATH=/usr/lib/llvm-18/lib bash "$p/replay.sh" work/i3910-visitor-reference
```

The optional second invocation builds both probes in scratch, checks
their links, reruns all controls and compares the predicted operands,
bytes and both accepted and rejected records with the packet. Use a
fresh directory. The first invocation needs no compiler. Both refuse
16 masked endpoint reads, 11 altered disjoint witnesses, four missing
growth slots, 387 record mutations and a false account-key match.

The Linux scratch used sources from `9eea34cf5015d8a1707e4c6096dbd29160cc1e22`
with the checkpoint and support packets from the integration tree.
The source reference file SHA-256 at extraction was
`90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342`.
The immutable baseline contains only the four original records.

The [second replay](replay.log) rebuilt both final programs in a second
directory using the warm Cargo dependencies. Both links.json files had
SHA-256 313d64c62215cc01400861f9a461980f10aa65914e69a16c6d596591b6f1903e.
The two records.json files had SHA-256
588da19a9c129b7c9cba54b3bf990ff645a144dce4633ee0c703833d323de43e.
A separate ten-CGU trial also reached three 639-byte folds and three
769-byte extends, but failed the first extend shape check. The successful
profile was retained. The controls log preserves the other CGU trials.

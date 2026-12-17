# RE-001 #3906: scalar removal and its iterator in one compiler build

Foundation; Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Bounded compiler observation; no gate change or new byte-coverage claim.

## Result

The [scalar removal packet](../RE-001-node115-l1map-scalar-removal/README.md)
matched the parent but retained **766 non-relocation differences** in its actual
938-byte iterator. A separately matching sysroot witness did not close that
same-build edge. Retaining the iterator destructor with **ten codegen units**
now emits the matching parent and the exact iterator symbol called by its
relocation, using the existing node115-base implementation unchanged.

| Complete ELF VA range | Role | Raw equal / bytes |
|---|---|---:|
| 0x4ddd300..0x4ddd565 | L1Map scalar remove | 594 / 613 |
| 0x51db960..0x51dbd0a | actual called IntoIter::dying_next | 906 / 938 |

All 1,495 non-relocation bytes match. Only fourteen ET_REL PC32/PLT32/GOTPCREL
four-byte operands are masked (56 bytes). Both complete bodies remain
relocation-qualified, not raw equal. No production edits, byte patches,
helper substitution, assembly, clipping or padding are used.

The same ten-unit build also matches complete tree removal (308 bytes), ring
search (289), collection builder (641), and wrap copy (627): all five direct
internal children match in one build. These windows were already counted
elsewhere; this closes a compilation-context gap, not new coverage.

The eight-unit control still matches the parent and four other children, but
retains 766 non-field iterator differences. Two repeated builds of both settings
produce identical records, including compiler-object hashes. Ten units is a
reproducing context, not evidence of the original node's compiler partition.
Original key/value types remain unknown.

## Addresses, calls and data

records.json retains complete unmodified parent/iterator compiler sections,
every raw difference offset, object hashes, compiler relocations and full-body
summaries for the other four helpers. checks.json records file coordinates,
exact FDE extents, instruction counts and all local branch edges. Every byte
decodes and every direct branch lands on an instruction boundary inside its FDE.
The target digest is authenticated before analysis.

Parent offsets 36, 177, 327, 455, 557 and 609 resolve to 0x51d6730, 0x57f47c0,
0x5b86cf0, 0x51db960, 0x580cf10 and 0x63f0a50 respectively. The last is
_Unwind_Resume, checked by the original packet's fresh replay, together with
the incoming callers and FDE/CIE/LSDA bindings. No new caller census is claimed.

Iterator offsets 229, 298, 499 and 904 refer to slot 0x64df4a0, relocated to
0x635de30, associated with the compiler's _rjem_sdallocx references. Offsets
917 and 932 refer to slot 0x64df830, relocated to 0x1680c10, associated with
unwrap_failed. Offsets 911 and 926 reference Locations 0x64a36e8 and 0x64a37a8.
Both compiler data relocations are resolved including actual string addends:
paths, lines and columns agree with library/alloc/src/collections/btree/navigate.rs
at 600:48 and 198:39. Allocator/panic implementations and deeper closure are
not revalidated by these slot bindings.

Controls reject mutations at every one of 1,495 unmasked target bytes. All 56
masked operand-byte mutations pass the mask but fail the destination check.
Four shortened/extended bodies and two shifted entrypoints are rejected.
The original six reconstructed map tests also passed (wrapped hits, unsigned
boundaries, absent/zero values, 31/32/33 rows, promotion/demotion).
No captured artifact is executed.

## Replay

Linux x86-64, rustc 1.95.0 / LLVM 22.1.2, Python 3, Capstone, and cached offline
dependencies. From repository root:

~~~sh
old=research/work-items/RE-001-node115-l1map-scalar-removal
p=research/work-items/RE-001-i3906-foundation-rebuild-removal-iterator
bash "$old/build.sh" work/removal-iterator-deps
python3 "$old/verify.py" --objects work/removal-iterator-deps
for run in a b; do
  bash "$p/build.sh" "work/removal-iterator-$run" \
    work/removal-iterator-deps/deps/release/deps
  python3 "$p/verify.py" "work/removal-iterator-$run"
done
python3 "$p/verify.py"
~~~

Builds are sequential; dependency Cargo commands use -j2, --offline, --locked.
Probe binaries are never run. With an object directory, verify.py requires
exact equality to the retained compiler records. Without one it rechecks the
archived comparisons and controls against the capture. Use ordinary Python
(assertions enabled). Optional probe cfgs preserve exploration inputs; the
final replay uses only --cfg drop. provenance.json binds source/checker inputs,
revision and tool versions; offline.log records final outcomes.

An initial pull failed with "fatal: fetch-pack: invalid index-pack output";
a bounded fetch timed out. Later fetch/fast-forward succeeded with relevant
sources unchanged. A controller heredoc ran out of disk space; single-command
./run execution continued against the remote checkout, which had free space.

New code/docs are MIT; compiler excerpts retain Rust's MIT OR Apache-2.0 terms.
No full exception-metadata, linked-placement, recursive-helper, original-type,
whole-ELF or foundation identity claim. Next: close the deeper collection and
tree-removal edges in this same ten-unit build.

## Resumed validation

Remote checkout /home/user/jobs/1 on bx_eyvyr57n. Latest origin/main inspected: 51380396669285a5593aaed6525116922d3c9dec. All provenance-bound inputs remain identical there; no overlapping removal-iterator packet exists.
Fresh build to work/worker2-resumed-iterator reproduced records.json exactly. make doctor verify and make reproduce passed. Doctor reports analysis_ready=true, exact_rebuild_ready=false, absent optional Rust 1.94.1 and Ghidra; this replay uses Rust 1.95.0 and Capstone. The baseline comparator and six map tests passed again. Full suite/catalogue validation remains coordinator-owned.

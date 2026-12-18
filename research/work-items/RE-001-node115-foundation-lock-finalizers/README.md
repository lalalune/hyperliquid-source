# RE-001 #3906 — What does the out_recver capture release?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 436bfc809c. All addresses are ELF VAs.
Four full rust-alloc Arc::drop_slow bodies match with relocation qualification.
No first-party byte claim or gate request.

## Reproduce

From the repository root on Linux x86-64, with rustc and Cargo 1.95.0, GNU
binutils, Capstone 5.0.7 and pyelftools 0.33, run

```sh
d=research/work-items/RE-001-node115-foundation-lock-finalizers
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/compare.py" >work/lock-replay.log
cmp "$d/offline.log" work/lock-replay.log
make verify catalogue-check
```

The initial registration uses the same command with `--register` followed by
`make catalogue`. build.sh gives all options and builds only, offline. The old
lock-name comparison manifest needed a lockfile update in this checkout.
Instead the probe uses the existing locked node115-base (tokio-supervision)
and RE-008 sender builds for the local dependency graph and allocator,
respectively. No original profile or graph is inferred. Two separate builds
of both Rust inputs share compiled dependencies. They reproduce the four
linked bodies, relocation records and unwind comparisons. No linked image
is run. Rust sources adapt the repository's MIT lock-registry harness and
bucket-run observer layout. The explicit Owned wrapper models a separately
compiled drop site. Its payload type is a hypothesis.

## Evidence

The launch at 0x5a5cd10 drops the +0xa8 capture through 0x5a4e800.
In that FDE the +0x88 field calls 0x5a56f00 at +0x16a. Its first release
at 0x5a56f13 uses slot 0x64e6f08. The other three slots below are reached
directly in the 0x5a4e800 FDE. See offline.log for six decoded xrefs,
source symbols, FDE and LSDA addresses, and each relocation binding.

| Start | Exclusive end | Caller slot | Raw equal | Equal outside fields |
|---|---|---|---|---|
| 0x5a8e150 | 0x5a8e22b | 0x64e6f08 | 207/219 | 203/203 |
| 0x5a8e320 | 0x5a8e3c0 | 0x64e7260 | 134/160 | 124/124 |
| 0x5a8e800 | 0x5a8e8a0 | 0x64e7258 | 132/160 | 124/124 |
| 0x5a8f2e0 | 0x5a8f39d | 0x64e72c8 | 167/189 | 157/157 |

The 160-byte pair free 0x338 bytes. Each calls a distinct destructor
on +0x18, removes a registered lock at +0x68 through 0x64e1088
(0x15516f0), then drops +0x90 through 0x5a39fb0. The two different direct
calls resolve to 0x5a44620 and 0x5a404e0. The former multiplies by 0x198
at +0x80, the latter shifts by three then multiplies by five at +0x86.
These support 408- and 40-byte ring strides. Independent typed Arc drop
shims select the two compiled specializations. The comparator requires
distinct linked destinations and checks repeated destinations across
functions. Neither the shared cleanup nor either caller is counted again.

The third lock finalizer has the same two cleanup calls at field offsets
+0x38 and +0x60 and frees 0x308 bytes. Before them, the bucket-mask
calculation at +0x10..+0x27 fits a 40-byte hash bucket. The separate
0x28-byte tree allocation walks 0x51dc470 until its returned pointer is
null. A BTreeSet with plain 20-byte entries suffices for its outer loop.
Across all four, the last weak decrement and conditional sized free also
occur on the exceptional path.

## Comparison and limits

bodies.bin contains unmodified linked source extents in table order.
windows.json retains hashes and the 30 four-byte PLT32/GOTPCREL fields
from .rela.text, including local section addends. Each target displacement
is checked even inside the mask. The checker follows relative slot addends
and the imported unwind jump. The four LSDAs agree through the call-site
table or type-table base, as applicable. CFI instructions agree, with four
extra trailing zero padding bytes in the 0x5a8e800 rebuild. No CIE or
whole-ELF identity claim. Of 728 bytes, 640 agree raw and all 608 outside
relocations agree. All 728 single-bit controls and each short and long
extent fail. Substituting RandomState for FxBuildHasher preserves the
189-byte length but changes bytes 69, 79, 99, 140 and 160 outside fields.

Helper identity remains open. Source/target extents are 548/226 and
147/328 for the two prefix drops, 201/414 for the common tail, 922/938
for dying_next and 152/165 for sized free. The 1,790-byte lock helper
differs at offset 409 outside its own relocation fields in this build.
The separate RE-001 lock-registry evidence remains authoritative for
that target. Panic, observer internals, indirect callback and vtable
contents, payload type names, concrete tree keys and other callers remain
unproved. Next test whether dropping the observer and its table before
the boxed callback reproduces 0x5a39fb0 and its cleanup edges.

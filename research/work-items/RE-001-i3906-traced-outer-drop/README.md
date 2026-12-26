# RE-001 #3906 · Plain and traced worker cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e558ef9e57044b574eaedf34351c5647cdc0fb97. Two complete FDEs
[0x15dcde0, 0x15dcf32) and [0x15dc550, 0x15dc6f3) in Foundation.

The [stage study](../RE-002-i11389-spawn-forever-stage-p09/) reported
a 338-byte candidate. The [deallocator study](../RE-002-i11389-tokio-dealloc-cgu4/)
left its identity unregistered. This [Rust reconstruction](app.rs)
isolates the outer future of [the worker model](../../../src/node115-base/src/worker.rs).
The compiler derives the async state layout and cleanup.

## How both task cells reach this destructor

In the 346-byte deallocators at 0x15e4be0 and 0x15e5490, the dword at
cell+0x30 selects the stage. Zero passes cell+0x38 to this destructor
at +47. Their LSDAs also map a call at +25 to +241. That cleanup
passes cell+0x30 at +244 and calls 0x15dd140 at +248. In this 138-byte
helper the pending case adds eight to the pointer and jumps at +25 to
the same destructor. Both paths therefore dispose of the same payload.
The checks decode signed displacements in each caller.

## Layout and bindings

The state byte is at +0x70. In state zero the name allocation at +0x38
is released before dropping a 56-byte task via 0x15dbdd0 and then
the boxed reporter at +0x50. The [span study](../RE-001-node115-worker-span-cleanup/)
supports the traced interpretation. The model preserves the size and
alignment of that task and gives it a potentially unwinding release.
State three instead drops the join handle at +0x68. If the atomic
transition from 0xcc to 0x84 fails, the table at handle+0x10 supplies
the fallback at +0x20. A last reference at +0x60 leads through
0x64dfe18 to 0x15c33a0. The name and reporter remain owned.

The task call with operand at +142 can unwind into +308. The two reporter cleanup
calls at +277 and +319 bind to 0x15db990. The box release binds to
0x15e7650. The plain sibling needs a different build as detailed below. Other bindings check the
allocator and panic GOT slots, plus the dynamic resume symbol via the
PLT. Every operand is computed as destination plus addend minus field VA.

## Controlled compilation

Two clean compilation passes at LLVM cold callsite threshold 50 give
the same complete symbol, 288/338 raw equality and all 286 fixed bytes
equal. Thirteen four-byte relocations yield 338 raw-equal, zero
normalized-only and zero unmatched bytes, with no masks. The CIE, CFA,
personality, LSDA and nine call-site entries agree. Controls at 25 and
100 yield 327 and 369 bytes. The threshold is experimental.

The scheduler, metrics backend and task release are opaque. Polling is
a stand-in and only the destructor is compared. The typed captures,
original compiler options and final link remain inferences. No helper
or caller credit and no gate change.

## Plain worker control and second FDE

The [plain model](plain.rs) substitutes a pinned dynamic future for the
56-byte traced task. Its state is at +0x48, name at zero, dynamic task at
+0x18 and reporter at +0x28. The two later fields at +0x38 and +0x40
carry the counter and join handle. The deallocators at 0x15e41c0 and
0x15e5330 make the same direct and exceptional transfers described above,
this time via the stage at 0x15dcf40 to [0x15dc550, 0x15dc6f3).

The [stage study](../RE-002-i11389-spawn-forever-stage-p09/) identified
the ambiguous Box calls. With v0 symbols, the default compiler folds
the two Box::drop functions. Both +366 and +388 then use one symbol.
The [negative control](plain.json) has identical 419 bytes before
placement, yet fails the one-address-per-symbol test.

[plain.py](plain.py) sets RUSTC_BOOTSTRAP=1 only on the temporary rustc
subprocess to use the experimental `-Zmerge-functions=disabled`. The
result retains the two distinct typed functions. The FnOnce reporter
box after virtual drop unwinds through +354 or +356 to 0x15e7650.
The Future box after +156 unwinds through +378 to 0x15e7680. Both
43-byte helpers are themselves compiled, have the expected allocator
slot and match after placement. Their underlying machine code before
placement does not distinguish the types. The two cleanup paths do.

Two clean builds agree, including 367 raw matches, 363/363 fixed bytes,
14 bindings and all nine LSDA sites. The object CFA has four extra
DW_CFA_nop bytes. Placement gives 419 raw-equal bytes without masks.
No additional credit for helpers. The experimental setting is evidence
for a reproducible layout, not a claim about the original build.
[Plain trace](plain.log) gives every binding.

## Reproduction

Run from the root with Python 3.14.5 and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu. Tested on macOS arm64. The model uses the
pinned allocator shim from the [sysroot study](../RE-002-i11390-sysroot-dec25-w1/).
Neither target nor object executes. See [records](records.json) and
[output](offline.log).

```sh
p=research/work-items/RE-001-i3906-traced-outer-drop
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
python3 -B "$p/plain.py" | diff -u "$p/plain.log" -
python3 -B -m unittest discover -s tests -p test_traced_outer_drop_115.py
```

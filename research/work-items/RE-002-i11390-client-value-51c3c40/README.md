# RE-002 · #11390 · Client tree value drop at 0x51c3c40

This adds one foundation / rust-core window on Linux x86-64 node #115.
The Rust destructor covers the full 470-byte FDE [0x51c3c40, 0x51c3e16).
The [earlier client-value study](../RE-001-node115-client-value-drops/)
identified the layout and recorded the original probe. This check rebuilds
its tree specialization offline and verifies the branch and unwind evidence
against the image. It claims no other windows.

* Base e558ef9e57044b574eaedf34351c5647cdc0fb97.
* Image SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
* Earlier records SHA-256 `af6134c02d21786c6fe266c7fb8b473c1e5b1fd008f83bce77dd15510bcb4771`.
  The verifier pins the earlier manifest and checks all its entries before use.

## Replay from the repository root

Install rustc 1.95.0 with the x86_64-unknown-linux-gnu standard library.
The unittest replay requires only Python and the pinned image.

```sh
p=research/work-items/RE-002-i11390-client-value-51c3c40
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_client_value_51c3c40_115.py
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
```

The driver builds two independent copies in temporary directories and a
third control. It invokes rustc directly and never executes the target or
generated code. The model uses the original nested.rs and up.rs unchanged.
Tokio 1.53.1 (sync only) and pin-project-lite 0.2.19 come from src/net-utils/vendor.
The allocator shim from RE-002-i11390-sysroot-dec25-w1 has JemShim renamed
to Jemalloc to satisfy the probe's import. The driver uses ThinLTO with
four codegen units in the final crate and enables overflow checks.

A temporary Tokio copy adds `#[inline(always)]` to AtomicWaker::wake and
take_waker to model the observed inlining. Removing both annotations yields
390 bytes and 17 fields, with an extra out-of-line AtomicWaker::wake at
field +54. The source trees, transformed file and allocator are hashed in
[records.json](records.json). This establishes one reproducible compiler
configuration. The original dependency versions and inlining choices remain open.

## Observations and bounds

The model's 168-byte value contains two counted senders and a collection
tail. The first sender at +0x50 releases its channel and counter. The
second at +0x78 is passed to separate drop glue. The tail includes a
deque and a choice between another deque and a tree. These are layout
witnesses. The application type names and tag meanings remain unknown.

The rebuilt raw body agrees byte for byte with the earlier object. Against
the image, 410/470 raw bytes match and all 406 bytes outside RELA fields
match. Of 49 node FDEs of this length, only this one agrees outside these
fields. Six PLT32 and ten GOTPCREL displacements use addend -4. Compiler
symbol hash suffixes differ from the earlier records at +38, +143 and
+392. The driver checks each symbol role, enforces consistent bindings
for repeated symbols and verifies the opcodes and zero placeholders.

| Field offsets | Observed address or slot | Role |
| --- | --- | --- |
| 38 | 0x581b8c0 | Tx close |
| 143, 392 | 0x64e4cb0 → 0x5a8b950 | Channel Arc slow path |
| 163, 412 | 0x64e4ca8 → 0x5a8c0f0 | Counter Arc slow path |
| 172, 421 | 0x51af5c0 | Second counted sender |
| 196, 297 | 0x64df4a0 → 0x635de30 | Sized deallocation, call and tail jump |
| 343 | 0x51e48d0 | BTreeMap IntoIter dying_next |
| 429, 435, 441, 466 | 0x64df4c0 → 0x1680cab | Cleanup panic |
| 452 | 0x51c87d0 | Tail drop |
| 460 | 0x63f0a50 | _Unwind_Resume PLT jump to a JUMP_SLOT |

The verifier reads all four GOT entries from the image and resolves the
PLT jump through .rela.plt. For the six non-runtime helpers it also checks
the archived bodies, references and unwind data against their node FDEs.
The archived dying_next object FDE has four extra zero padding bytes.
Only the primary destructor contributes bytes. Its [placed.bin](placed.bin)
uses the observed addresses for those 16 fields and matches 470/470 bytes
without masking. This result depends on observed link placement.

| Caller FDE | Length | E8 instruction targeting 0x51c3c40 |
| --- | ---: | --- |
| 0x51bb160 | 98 | 0x51bb1a1 |
| 0x51d6870 | 444 | 0x51d6a19 |
| 0x524c6b0 | 206 | 0x524c741 |
| 0x5255090 | 123 | 0x52550d1 |
| 0x5b92c40 | 680 | 0x5b92e11 |

All five signed displacements are decoded within the specified caller FDEs.
The image FDE at 0x132ccc8 references CIE 0x103d604 and LSDA 0x394e00.
The object agrees on the normalized CIE, personality, range, CFA program,
ten LSDA entries and action filter. The verifier also checks the original
FDE bytes and three alignment bytes after the 69-byte LSDA. Tests reject
altered fields, a channel/counter swap, changed callers and corrupted
unwind records.

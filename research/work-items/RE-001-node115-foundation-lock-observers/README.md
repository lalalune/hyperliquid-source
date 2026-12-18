# RE-001 #3906 — Cleanup shared by three lock finalizers

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Comparison started on 3449a84479 with the sibling lock-finalizers packet.
All addresses are ELF VAs. Two distinct rust-core drop functions qualify
outside 12 compiler displacement fields. No gate request.

## Reproduce

From the repository root, Linux x86-64, rustc and Cargo 1.95.0, GNU
binutils, Capstone 5.0.7 and pyelftools 0.33, run

```sh
t=research/work-items/RE-001-node115-foundation-lock-observers
(cd "$t" && sha256sum -c MANIFEST.sha256)
python3 "$t/replay.py" >work/observer-replay.log
cmp "$t/offline.log" work/observer-replay.log
make verify catalogue-check
```

Initial registration runs the same script with `--register`, then
`make catalogue`. build.sh records the two locked offline Cargo builds
and the Rust compiler invocations. The two ThinLTO builds of the probe
share compiled dependencies. All three linked images are read statically.
The lock type comes from the sibling packet, the observer layout from
RE-001-node115-foundation-bucket-run/guardenv.rs, both MIT. The earlier
finalizer probe has a 201-byte tail. This alternative tests a different
field order and compiles the inner drops separately.

## Evidence

* 0x5a8e320, 0x5a8e800 and 0x5a8f2e0 each call 0x5a39fb0 on both the
  ordinary and unwind paths. offline.log records all six call sites.
* 0x5a39fb0..0x5a3a14e first calls 0x5a50170 at offset 0x12 on the
  field at +0x18. It walks a table at +0x280, scanning 16 control bytes
  per group. The group decrement is 0x2780, the bucket stride 0x278.
  The call at +0x96 drops a value 24 bytes into each occupied bucket
  through 0x4e511c0. The callback at offset zero is dropped last via
  a vtable. Its exceptional cleanup calls 0x5a47670 at +0x18b.
* The cleanup at +0x17a calls 0x4ecfce0..0x4ecfdc0 with the table
  address. This helper calls the same 0x4e511c0 and frees the allocation
  through slot 0x64df4a0. The caller's raw CFI and LSDA through its
  type-table base agree, as does the table helper's CFI. The latter
  has no LSDA in either image.

## Implementation and comparison

The 680-byte Rust layout uses a boxed trait object and two UnsafeCell
fields, a 608-byte Observer and an FxHashMap with 20-byte keys. It fixes
callback, local observer and table offsets through compiler assertions.
This tests drop order and layout. Concrete key type, wrapping, callback
vtable, ownership outside these paths and original flags remain unknown.

| Target | Raw | Outside relocations | Registration |
|---|---|---|---|
| 0x5a39fb0 | 384/414 | 374/374 | rust-core |
| 0x4ecfce0 | 216/224 | 216/216 | rust-core |
| 0x5a47670 | 121/130 | 118/118 | existing callback control only |

bodies.bin holds the two linked extents in table order. windows.json
pins all four-byte PLT32 and GOTPCREL displacements and actual addends.
The script checks both compiled copies, direct calls, shared destinations,
RELATIVE addends and the unwind import. Each single-byte low-bit change
and both shortened and extended bodies fail, including changes inside
the mask. Default cold inlining gives 383 and 533 bytes for the two local
copies of Tail. A cold callsite threshold of 75 gives 414 and 533 bytes.
Only the complete 414-byte copy matches.

One 144-byte source Observer destructor serves two different 188-byte
target helpers. They have separate registrations and neither gains
credit here. The allocator and panic helper bodies, CIE, callback target
and end-to-end equivalence remain open. Next isolate the DailyLiner
drop to see whether the same build also recovers both observer calls.

RE-001 / issue 11390 · node 115 · temp-file guard drop glue (node-runtime, rust-core)
=====================================================================================

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: the captured binary is read and never executed. offline.log holds the raw commands and outputs.
Worker: rust-core-p01 (part list rust-core-p01).

Result
------

One complete .text FDE, 0x15ab1f0..0x15ab264 (116 B, 100 raw-equal), compares relocation-qualified with a body
compiled by rustc 1.95.0, and all 4 relocation fields resolve equal:

| offset | field | node 115 destination |
|---:|---|---|
| 28 | GOT call | slot 0x64e0a28 = 0x1502b80, base::fu::remove_file_if_exists (registered by RE-009-node115-file-utils) |
| 72, 104 | GOT call | _rjem_sdallocx |
| 112 | PLT32 call | _Unwind_Resume stub 0x63f0a50 |

Observations (binary)
---------------------

- 0x15ab1f0 passes the (ptr, len) words at +8 and +0x10 of its argument to remove_file_if_exists, tests the result
  tag byte for 1 (Err) and then calls the first vtable slot of the returned error object (anyhow::Error drop).
  It then frees the String buffer (capacity at +0, pointer at +8); the cleanup pad frees the same buffer.
- Its only caller is 0x15a12e0 (two calls, 0x15a1eb8 and 0x15a1f1f). The owner table
  (RE-001-node115-function-owners) puts both in node-runtime (0x15a12e0 by inventory, 0x15ab1f0 by callers).

Inference
---------

- The type is a guard that owns a path String and removes the file in its Drop impl, written as
  if let Err(e) = remove_file_if_exists(&path) { drop(e) }. The type name RemoveOnDrop is chosen here; the
  binary carries no name for it. The same bytes come from remove_file_if_exists(..).ok() (seen in an exploratory
  build, not committed).
- Negative control (in this build, windows.json negative_controls): the same guard written as
  let _ = remove_file_if_exists(&path); compiles to 116 B too, but tests tag != 0 instead of tag == 1 and
  differs at bytes 35-36 outside relocation fields.

Method
------

1. build.sh copies the RE-009-node115-file-utils workspace (its base::fu source, Cargo.lock and profile:
   ThinLTO, 256 codegen units, overflow checks) to work/p01-file-guard/ws, replaces app/src/main.rs with
   main.rs of this packet and builds it with cargo 1.95.0.
2. pack.py runs the rust-core lane matcher (RE-002-i3929-rust-core-drop-layouts/tools/relmatch.py) over the app
   objects, requires the window to be unregistered, relocation-qualified and every relocation equal, and writes
   bodies.bin, windows.json, the shard research/byte-windows/node-runtime-p01-file-guard-drop.json and the
   evidence pins in research/byte-windows.json.
3. tests/test_node115_p01_file_guard_drop.py rechecks the pins, the complete FDE, both body hashes, the
   comparison, the overlap rule, a one-bit flip at every non-relocation byte, and the negative control.

Limits
------

- Component node-runtime follows the owner table (callers rule, weak evidence). Dependency rust-core: the window is
  core::ptr::drop_in_place glue with the first-party Drop body inlined.
- What the caller 0x15a12e0 does with the guard (an upload with a temporary file, judging by its callees) is not
  established here.

Replay
------

    p=research/work-items/RE-001-i11390-p01-file-guard-drop
    (cd $p && sha256sum -c MANIFEST.sha256)
    bash $p/build.sh $TMPDIR/guard-out && python3 $p/pack.py $TMPDIR/guard-out
    python3 tools/run_tests.py --only tests/test_node115_p01_file_guard_drop.py

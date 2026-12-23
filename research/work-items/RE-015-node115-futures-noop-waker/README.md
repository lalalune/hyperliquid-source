# RE-015: futures-task noop_waker vtable functions in #115 (issue 3909)

Static analysis only: artifacts/node/115/hl-node is read, never executed.

## Observations (offline.log)
- vtables.py finds exactly three .data.rel.ro vtables of the shape (clone, f, f, f), f a single ret and clone
  "lea rax,[rip+vtable]; xor edx,edx; ret" pointing back at its own vtable: 0x64003a8, 0x6409100, 0x644ca90.
  Their users are the registered FutureExt::now_or_never copies (0x15b5c20, 0x16b3b60) and 0x2ccd350, which store
  the vtable on the stack as the Waker.
- One function in all three of wake, wake_by_ref and drop fits futures_task::noop_waker (noop is a single fn);
  core Waker::noop uses three distinct closures.
- The harness (futures-util and futures-task 0.3.34, rustc 1.95.0 thin LTO, --emit-relocs) emits
  futures_task::noop_waker::noop_clone (10 B) and noop (1 B). verify.py: all six #115 functions are relocation-qualified;
  the only operand (the lea in noop_clone) resolves in both binaries to a vtable (noop_clone, noop, noop, noop) with equal bodies.

## Registered here
Only the three noop rets: 0x15b5c10, 0x16b3b50, 0x2b92c00 (1 B each), dependency vendored-crates, shard
research/byte-windows/dep-vendored-futures-noop-waker.json.
The three noop_clone extents (0x15b5c00, 0x16b3b40, 0x2b92bf0) were already registered on main as
node115-i3929-p01nw-* (RE-002-i3929-p01-futures-noop-waker); this packet re-confirms them and does not credit them.

## Limits
A lone ret is byte-identical to every empty function in the binary (the twin lists in records.json). The
attribution rests on the vtable slots that point at each ret, not on the bytes.

## Reproduce
    python3 vtables.py
    RE015_TARGET_DIR=$TMPDIR/nw python3 verify.py --build   (needs cargo +1.95.0 and an offline registry)
    python3 verify.py --check

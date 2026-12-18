# RE-001 #3929 · REVM default bytecode allocation cleanup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d683f70021. All addresses are ELF VAs. The S3 residual ledger has
an empty attribution for unwind index 120881. Which value is destroyed
at `0x5be7250..0x5be7312`? One foundation allocation, dependency rust-core.

## Observations

The 535-byte FDE at 0x5be6db0 constructs a 128-byte allocation.
At 0x5be6eb5 the size goes into EDI, followed by the allocation call.
The cleanup at 0x5be6faf passes rsp+32 to the direct call at 0x5be6fb4.
The compiler's corresponding PLT32 field at +0x205 references the exact
section named for core::ptr::drop_in_place of
`alloc::sync::ArcInner<revm_bytecode::bytecode::BytecodeInner>`.
The section contains the full 194-byte candidate.

The caller references a single zero byte at 0x4376fd and the two halves of
the empty Keccak hash at 0x4585a0. Its table at 0x64bfa00 has five relative
pointers, in compiler order for bytes 1.11.1 static data. The cleanup
loads the table at +0x30 and calls slot +32 at 0x5be7272. For this
constructor that resolves to 0x5be7320, the compiled one-byte static_drop.
The preceding static_is_unique also agrees in full. The two vector
conversion bodies and clone are outside this comparison.

The guards at +0x29 and +0x2e skip release for the high-bit sentinel
and zero respectively. The repeated state check reads +0x78. Both panic
paths reference the same invalid Once state message at 0x9422dd and
Location at 0x64bfad8. The file bytes agree with the compiler's
`std/src/sys/sync/once/futex.rs` at 91:18. This supports an owned or
borrowed jump table and a lazy hash in the payload. The interpretation
comes from the matching public type and caller. No general assumption
about other Bytes tables is needed.

## Reproduce

From the repo root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, binutils 2.42 and rustc 1.95.0 (59807616e).
Cache the two referenced Cargo locks with cargo +1.95.0 fetch --locked
if needed. The build selects five prerequisite libraries from Wave 2b
and verifies the two REVM 41.0.0 archives against Wave 6. See build.sh
for all features, flags and archive paths. The independent probe retains
the public Bytecode::default function. Only static inspection is performed.

```sh
set -eu
p=research/work-items/RE-001-node115-revm-default-arc-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/arc-default-a work/arc-default-b; do
    python3 -B "$p/replay.py" --check "$out" > "$out.log"
    diff -u "$p/offline.log" "$out.log"
done
LEVEL=3 bash "$p/build.sh" work/arc-default-b
nm -S work/arc-default-b/obj/default_arc.default_arc*rcgu.o | grep ArcInner | diff -u "$p/level3.log" -
```

The saved unlinked section (objects.bin), records.json and log replay
identically from two build roots. For initial recording use --record,
then --register on the second root (uses vaults_registry_i3925.upsert_windows),
then make catalogue. The REVM license is retained.

## Results and limits

162/194 raw bytes and 154/154 outside ten four-byte object RELA fields
agree. records.json lists every raw difference, relocation, symbol,
target and both hashes. The checker verifies each displacement, the
dynamic addends at the three GOT slots, the unwind PLT import and the
28-byte LSDA. It rejects truncation, an opcode mutation, each changed
displacement, a changed LSDA and two changed table slots. The level 3
control produces a 180-byte cleanup. Level 2 on the two-unit ThinLTO
probe is experimental. No unique profile or Cargo graph is established.

The caller agrees on the 48-byte LSDA but differs at eight bytes in
the three stack loads at +0x1c5 (raw sequences in records.json).
No credit for the caller, its data, any helper, or twin 0x5b26eb0.
GOT destinations alone do not compare the panic or allocator bodies.
Unwind program identity, full link placement, other callers and component
identity remain open. Next compare the caller with a separate library
codegen unit for the default constructor.

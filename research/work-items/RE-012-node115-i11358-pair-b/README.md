# RE-012 · #11358 · Write options for an offline EvmState delete

**Component** `storage`, with the `hl-node` engine as the integration caller.
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checkout `7e3a3e2f96ee21726add273531791fe1555c8eb8` includes local main
`772049a10d1925b4c925109b0d0f71f8fe8ca642`. Shared HEAD advanced to
`e66749bc19166b3e5412517ffb857d91c98f686a` for validation. The engine and DB
sources were unchanged and the selected 0x3d4c6a0 registry row was identical
across that change. A subsequent shared HEAD
`898dd468d26a28d03d3d8bd0a01dc2da3c948a75` left the checked source paths
and registry parts unchanged. The static replay, engine extraction comparison
and already-built tests passed there. No registry, production source or gate edits.

[Native EvmState](../RE-012-i11358-native-rocksdb/) already exists.
[Slot deletion](../RE-009-node115-whole-storage-proof/) and the
[write helper](../RE-009-i3910-account-batch/) establish entry into
`rocksdb_write`. Which options get through that call to a DBImpl receiver,
and does the engine's stale-key delete pass the same values?

**Result.** Both request WAL enabled and sync off. All eight initialized
fields agree at the C call. This is an interface comparison. The target
caller performs ABCI deletion. The offline caller repairs a checkpoint.
Their purposes, error policies and empty-batch behavior are distinct.

## Reproduce

From the repository root on Linux x86-64 with the local tool versions in
[validation.log](validation.log), GNU binutils, GCC and Capstone for Python:

```sh
p=research/work-items/RE-012-node115-i11358-pair-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh"
```

[check.sh](check.sh) contains all commands, flags and paths. It builds
`src/node115-db` offline with its Cargo.lock and one job. To avoid a large
native build it compiles the repository's Rust adapter and vendored
rocksdb 0.21.0 directly with rustc and the checked-in Linux bindings.
Only the WriteOptions definitions and functions selected from the
vendored librocksdb-sys 0.11.0+8.1.1 source are built with g++.
Upstream licenses stay with their sources. Scratch, synthetic directories
and local binaries live under `work/i11358-pair-b/`. No captured code runs.
Initial probe builds lacked a libc binding and unused open symbols. Explicit
libc linkage and aborting definitions for unused paths resolved these errors.
The first long-branch control mutated the opcode prefix and could not decode.
The recorded control changes the condition byte instead.

## Evidence

- Change types: non-ui
- Test results: 3/3 Rust tests passed, 10/10 static mutations rejected.
  The coordinator owns the repository-wide make checks.
- Proof of change: [verify.py](verify.py) now joins the constructor, GOT,
  receiver vtable, C++ guards and engine call. [raw.txt](raw.txt) retains
  the instructions, data, RELA records, FDE headers and registry comparisons.
- Runtime logs: [offline validation and input hashes](validation.log).
  The final line contains the bounded comparison and test counts.

### Observed in the ELF

Addresses are unrebased VAs. Subtract 0x1000 for .text file offsets.
The listed .rodata, .rela.dyn and unwind records use VA equal to file
offset. The verifier follows .eh_frame_hdr entries to PC-relative FDE
starts and ranges and decodes all 14 selected bodies. The printed trace
is selective. All 14 target and stored source hashes match their registry
entries. Direct comparison of the **existing** source bodies gives 12 raw
equals and two unequal bodies (0x3c27a20, 0x3d4c6a0). No masks, new compiled
windows, two-build identity or component denominator are claimed.

1. At 0x3c27b78 the caller selects 0x3d4c6a0. Delete and count at
   0x3d4c71f and 0x3d4c73d reach 0x5d34ac0 and 0x5d34a40. Zero count takes
   the destroy branch. Otherwise 0x3d4c757 calls 0x3d5eba0, which obtains
   options via 0x64e6f70 and passes that pointer in RSI to 0x5d34410
   via 0x64e6f78 at 0x3d5ebe0. The wrapper tests the error pointer.
   The delete path disposes of a returned allocation.
2. Constructor 0x5d34d60 requests 24 bytes. Stores at 0x5d34d74,
   0x5d34d7a, 0x5d34d7e and 0x5d34d85 initialize six zero bytes, a
   32-bit 4 at +8 and a zero qword at +16. Padding is unspecified.
3. 0x5d854c2..0x5d854d1 installs 0x64c9358 + 16 as the DBImpl vptr.
   RTTI via 0x64c9360 and 0x64c9190 names DBImpl. Slot +0xe0 at
   0x64c9448 resolves to 0x5e940a0. This differs from the StackableDB
   comparator 0x5d2d3e0 via 0x64ed088. For this receiver, 0x5d34444
   takes 0x5d344f8 and 0x5d34504 calls RAX with options in RDX and
   batch in RCX. No particular live receiver is assumed.
4. With +16 zero, 0x5e940ef falls through to the WriteImpl call at
   0x5e94113. For a non-null batch passing the timestamp guard, priority
   4 takes 0x5e91f60 to 0x5e92030. The mask there admits 0 or 8.
   With tracing absent, byte 0 zero skips the byte 1 check at 0x5e9209a.
   Both nonzero lead to the message at 0x969678 via 0x5e92499.

### Interpretation and controls

[probe.cc](probe.cc) checks offsets against RocksDB's options.h.
The six flags are sync, disableWAL, ignore_missing_column_families,
no_slowdown, low_pri and memtable_insert_hint_per_batch. The remaining
fields are rate_limiter_priority (IO_TOTAL) and protection_bytes_per_key.
[interface.rs](interface.rs) compares against fields extracted from #115.
Separate sync and disable-WAL controls each change exactly one field.
The static controls alter branch choices, argument forwarding, slot
displacement, constructor stores, a direct target and three relocation addends.

The test includes the unchanged reset_live_store, family constant and I/O
conversion from src/hl-node/src/engine.rs with only the Io error variant.
A synthetic key list feeds the real NativeShardKvStore write method.
The C boundary records deletes and options, substitutes open and batch
storage, and can return a synthetic error. An empty expected map and one
stale synthetic Es key cause one delete. Matching empty state skips writing.
An unknown family prevents submission. Direct empty adapter batches still
submit. Injected errors propagate as EngineError::Io. The Es prefix is a
fixture choice. No claim covers a native disk write, replay, durability,
full node, container, or whole-ELF equivalence.

Next trace the actual open-result handle into this receiver slot and establish
whether it carries DBImpl directly or through a wrapper.

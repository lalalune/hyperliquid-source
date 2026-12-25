# RE-001 #3906 · Who drops the pending batch when a tracked operation unwinds?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main checked through `bbe2705c14dd7463f0bea77a803a9b3f659015a0`.
Independent Rust, MIT. Static analysis and offline Rust callbacks only.

## Issue and delta

The supplied lalalune/hyperliquid-source #3906 checklist and
[repository issue reference](../RE-001-node115-foundation-split-off-u256/README.md)
agree on foundation. No hosting query. The checklist is partly stale.
For example [RPC store](../RE-001-node115-foundation-rpc-store-lock/README.md)
already covers 0x4f0f310. The [Vec scope attempt](../RE-001-node115-foundation-lock-vec-scope/README.md)
still reports 2597 vs 2613 bytes and uses a dummy item. The
[transport caller](../RE-012-i3911-owned-lock/README.md) identifies the second
worker. The release helper and ABCI inner vector destructor have prior evidence.
Neither wrapper start appears in the byte windows at this revision.
The catalogue lists base/lock_id.rs and the seed list is empty.

New here are the two LSDA paths joined through the ownership flag, an owned
batch adapter over the real node115-base LockId::worker_scope, and tests of
which elements remain owned at each lock depth. The callback can keep the
entire input after a panic. This addresses an outstanding callback error
case in the lock_id family. No identity candidate or gate change.

## Observations

ELF VAs. check.py checks indexed FDE starts, sizes and LSDA pointers against
.eh_frame, decodes each selected body from its start and reads ULEB call sites.
The two 2613-byte scopes start at 0x4f122c0 and 0x4f152a0. Add 0x2fe0 to
the following first-wrapper sites for the second. Callers and destinations
are in offline.log. All three callers clear ECX.

* Detection off branches at 0x4f122e3 to an operation call with no cleanup
  pad. On the tracked path 0x4f1268b increments the 56-byte TLS stack's
  count. The worker check follows at 0x4f12889.
* The diagnostic call through 0x64df4b8 at 0x4f12ad2 lands at 0x4f12b3f.
  It sets BPL to one before both snapshot cleanup exits join 0x4f12bda.
  The operation at 0x4f12b02 instead follows XOR EBP,EBP and unwinds to
  0x4f12bd7. Both call [release](../RE-001-node115-foundation-lock-release/README.md)
  at 0x4f12be2. Only nonzero BPL enters 0x4f12c45. Otherwise control
  resumes unwind at 0x4f12c80. Normal operation return releases at 0x4f12b0f.
* The pending loop reads pointer/length at +8/+16 and calls 0x5b0c670
  every 24 bytes. The inner loop advances 112 bytes and skips exactly
  the 16-bit value 418. Its 0x5b1b250 call has a suffix landing pad at
  0x5b0c6f9 with the same skip rule. Outer and inner frees use capacity
  times 24 and 112 respectively (0x4f12c88 and 0x5b0c6cd).

## Inference and limits

Vec of Vec with an opaque tagged slot models those accesses. The aligned
slot and Release trait keep payload cleanup application-defined. The Rust
adapter moves the input into a once-only operation. Rust drops a pending
capture after the tracking guard on diagnostic failure. The policy panic
injects failure at that ownership stage. It does not reproduce the logging
backend. Callback retention and element panic are synthetic boundary
conditions. Traces use event@held-depth and index=hex-tag for destructor
dispatch. Values above 418 exercise the outer predicate only. No claim
about valid application tags, actual callback internals, allocator calls,
double panic, binary layout beyond observed fields or whole-body identity.
Expected traces are manually derived from checked branches and synthetic
callback choices. Only independently built Rust runs.

## Reproduce from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU objdump 2.42,
rustc 1.95.0 (59807616e), cargo 1.95.0 (f2d3ce0bd). With the supplied
work/index/node-115-fde.tsv and offline dependencies:

```sh
make doctor
make verify
objdump -d -Mintel --start-address=0x4f122c0 --stop-address=0x4f12cf5 artifacts/node/115/hl-node
bash research/work-items/RE-001-node115-i3906-a/replay.sh
```

Doctor passed. Verify stopped at the existing tools/elf_index.py packet
digest mismatch. Run replay independently. It checks the manifest, builds
the locked base crate with two jobs, runs seven cases and two compiled
mutants, checks the ELF and compares offline.log. The mutants change the
skip tag and move policy inside the operation. Two additional controls per
wrapper change the LSDA landing offset and invert the ownership branch in
memory. Expected panic diagnostics stay in work/.

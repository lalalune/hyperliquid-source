# RE-008 #3926 · #115 flat RPC prefix release on unwind

Change types: non-ui

Test results: Linux x86-64 Boat, base 9daf9eb398a6d9318f8320303a9c3658aa72ce79 plus this change. The submission
identifies the resulting commit. Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Run from the repository root with work/ available.

```sh
p=research/work-items/RE-008-node115-part-consensus-03-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline stdout](offline.log) includes compiler, decoder, Cargo
commands and controls. Cargo stderr includes 21 deliberate caught release
panics per profile. The verifier builds both rlibs with rustc +1.95.0 and
runs the crate's eight integration tests in debug and release offline with
two jobs. No capture execution. The [disassembly](body.asm) is the entire
304-byte FDE, ELF virtual addresses, Capstone Intel syntax, no masks.
The verifier parses the .eh_frame entry directly using pyelftools 0.32,
checks four LSDA call sites, and walks normal and landing-pad edges with
resume and the last indirect call treated as terminal. Only two padding
NOPs remain outside that graph. A one-byte LSDA redirection into the first
landing instruction and a changed suffix stride (8 to 16) are rejected
after target digest verification.

## Proof of change

The original core/alloc RingView searches validated rows and materializes
opaque u64 values. Its std TSV driver and six tests cannot observe ownership
transfer or release. The earlier RE-008-node115-rpc-flat-materializer replay
pins lib.rs, Cargo inputs and driver. To preserve that evidence, the new
[src/owned.rs](../../../src/node115-rpc-flat-materializer/src/owned.rs)
builds as a separate library against that real RingView, with no third-party
dependencies. It is also included by the new Cargo integration test. It
does not change the existing crate exports or driver. Each reached hit
acquires an owned handle. A miss drops the prefix in order and success
transfers it. The API makes failure cleanup observable even on unwind.

### Observations

* The index row at 0x50f95f0 agrees with FDE 0x131d924, ending at
  0x50f9720 exclusive. The adjacent body is excluded. The call at
  0x50f9628 targets 0x5b9cab0 (see RE-008-node115-consensus-identity-batch-8).
  A zero flag copies three words to output. Nonzero writes the high-bit
  sentinel first. Length zero bypasses element release.
* At zero-based slot j of n, r14 points at base + 8j and r15 = 1 - n + j.
  The locked decrement at 0x50f9680 conditions the call at 0x50f9689 on
  zero. Its argument is the slot address. Slot 0x64e4cb8 resolves through
  R_X86_64_RELATIVE to 0x5a8e7c0.
* LSDA 0x38dd34 routes [0x50f9686,0x50f968c) to 0x50f96cb with action 0.
  If r15 is zero the suffix is empty. Otherwise 0x50f96f6 advances r14
  by eight and negates r15, yielding n - j - 1. The second loop decrements
  those remaining handles once each, using the same conditional helper.
  It never retries j. A second exception at 0x50f9715 has a distinct
  destination 0x50f971a with action 1. Both normal failure and first
  unwind condition the call through 0x64df4a0 on nonzero capacity and
  pass capacity times eight. Unwind continues at 0x50f96f1.

### Interpretation and limits

The tests compare slot visits against the counter relation above for every
single failing index and no failure at lengths 1, 2, 4, 5 and 9. They
use distinct final-release probes and separately check Arc alias counts,
empty input, first miss, wrapped seam duplicates and successful transfer.
The supplied acquisition must produce a valid owned handle. The injected
panic tests conditional cleanup should a release unwind. It does not
establish that this concrete target helper can raise. Suffix drop order
is observed with this compiler. Double panic, allocator effects, native
locking, ABI and actual object types remain open.

Exploratory compiler probes with an opaque release and a generic prefix
collector gave 120 bytes with outlined drop and 320 with increased LLVM
inlining, versus 304 in the target. Neither qualified. No compiler identity,
new registerable byte window, whole-node equivalence or gate change.

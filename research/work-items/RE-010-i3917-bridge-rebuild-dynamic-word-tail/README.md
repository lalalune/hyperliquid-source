# RE-010 #3917: native bridge dynamic-byte word tail

Component: bridge. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `4cb7d906c`; final overlap check against `b2e0fbe83` found no intervening
changes in the owned bridge paths. Prior committed collector work is unchanged.
New source is MIT.
Scope is ABI word encoding only; no captured execution, emulation, signing,
hashing, chain operations, gate changes, or new first-party byte credit.

## Missing implementation and overlap

The prior tag-5 layout packet established the 17-byte request label case;
the vendor census already compared the licensed ethabi helper's machine code.
The operand-binding packet identified its five calls and one metadata reference
across two functions. This increment independently implements the **complete
word-vector append operation** at `0x169de60..0x169df77` as a compiled Rust candidate in `implementation.rs`, including arbitrary byte lengths,
preexisting words, growth boundaries, and consecutive appends. No existing
owned bridge crate exposed that word-buffer helper. The higher-level bridge
string encoder uses a byte vector, not this native intermediate representation.

Attempted integration into the existing word-flatten crate was tested, then
withdrawn after final `make verify` rejected its `lib.rs` digest: the immutable
prior collector packet pins that file. Its exact error was
`Packet file digest mismatch: src/node115-bridge-word-flatten/src/lib.rs`.
Changing prior evidence is explicitly outside this assignment. The original
crate file was restored byte-for-byte; the new candidate remains entirely in
this packet, compiled and validated by the no-argument replay. The final
verification passes without bypassing or modifying that manifest. Integration
requires a separately authorized update of the existing evidence binding.
Catalogue seed candidates are empty; the ABI-layout and dependency-binding
packets supplied leads, revalidated against the authenticated target and FDEs.

An initial attempt to close the prior collector's fresh-build gap failed:
`-p ethabi -p tikv-jemallocator --offline --locked` against the existing `sv1`
graph required uncached `axum`. `dependency-build-failure.txt` preserves the
actual error. A separate cross-crate collector still emitted 606 bytes versus
602 target bytes. No dependency installation or infrastructure change was made;
that question remains open. This packet pivots to the distinct dynamic tail.

## Observations and inference

All addresses are ELF virtual addresses (the helper's file offset is
`0x169ce60`). `observations.asm` preserves only the 279-byte complete helper;
objdump's nearest exported C++ label is not its identity. `records.json` retains
the FDE, all 78 decoded instructions' coverage count, branch edges, 20 dataflow
anchors, complete caller FDE/hash, and original xref bytes.

- Input registers are RDI = mutable word-vector descriptor, RSI = input byte
  pointer, RDX = byte count. The descriptor uses capacity/pointer/length at
  +0/+8/+16; word stride is 32. The source uses safe Rust `Vec<[u8;32]>`, with
  compiler-specific native layout inferred from its build, not a stable FFI ABI.
- `0x169de7a..0x169de7e` projects the count through EDX/EBX and byte-swaps it.
  The length word has 28 leading zero bytes followed by that low-u32 value.
- `0x169de7e..0x169deb5` grows the vector if full, appends that length word,
  and increments its length. Empty input still appends one length word.
- `0x169deb9..0x169ded7` computes `(length + 31) >> 5` and the final chunk size,
  substituting 32 for a zero remainder. Each loop initializes a zero word,
  copies 32 bytes or the final remainder, then pushes it and advances by 32.
- The source-range end is checked at `0x169df2a..0x169df2e`; failure reaches the
  metadata at `0x6408e00` and the slice-failure helper via `0x64df570`.
- The complete caller FDE `0x169df80..0x169e1c4` contains the tail jump at
  `0x169dfcf` into this helper. Earlier packets establish its raw tag-6 branch.

Valid Rust slices and vector invariants, immutable live input, ordinary memcpy,
and successful allocation are premises. Low-u32 projection is an instruction
observation, not a general ABI length recommendation. The nine scalar-only
width tests require no giant buffers. Invalid pointers, fabricated vector
layouts, allocation failure, panic metadata identity and unwind equivalence
are not behaviorally tested.

## Fresh compiler comparison and call/data dependencies

`build.sh` compiles the independently authored implementation twice using
rustc 1.95.0 (`59807616e`, LLVM 22.1.2), opt-level 3, overflow checks, ThinLTO,
and saved objects. It uses the prior packet's MIT allocator-call-shape adapter;
its unresolved jemalloc imports and resulting shared library are never run.
`fresh.hex` is the unchanged complete compiler function section.

**Both builds emit 330 identical bytes; target extent is 279 bytes.** This is
an extent mismatch with no aligned-byte denominator, masks, padding, trimming,
relocation application, or identity claim. The emitted five relocation fields
are recorded directly from ELF RELA entries with symbols, addends, and section
hashes. The failure is retained as a result, not hidden behind semantic tests.

The target has five RIP-relative call/data sites: two growth calls through
`0x64e2160 -> 0x169c890`, imported `memcpy` through `0x64df508`, panic Location
`0x6408e00`, and bounds failure through `0x64df570`. The replay resolves each
from the original ELF dynamic relocations, and authenticates the complete
callee FDEs. Source growth is 88 bytes versus 100 target bytes; matching the
role does not establish allocator/helper identity. Source Location metadata
also differs. These dependencies and exact original operands are explicit in
`records.json`; no output bytes are taken from the captured executable.

## Deterministic offline replay

From repository root, with Python, Capstone 5.0.7, pyelftools 0.33 and the pinned
Rust toolchain available:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-dynamic-word-tail/replay.py
CARGO_TARGET_DIR="$PWD/work/worker32/tail-tests" CARGO_BUILD_JOBS=2 \
  cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-bridge-word-flatten/Cargo.toml -- --test-threads=2
```

No-argument replay writes only under ignored `work/`, rebuilds twice, checks
retained records and fresh compiler bytes, and runs only authored Rust fixtures.
It does not update tracked files. `--record` was used only during packet creation.
Builds are sequential; cargo validation uses at most two jobs.

- 4,128 cases: all lengths 0..257, prefix lengths 0..3, and four initial spare
  capacities. Python independently constructs the expected byte stream using
  length framing and zero padding, rather than the Rust word-loop algorithm.
- 4,128 second appends preserve the entire first result and append a distinct
  three-byte tail; input ownership and existing words are also checked.
- Nine width projections include zero, word boundaries, u32 maximum, 2^32,
  2^32+1, and usize maximum, without allocating those lengths.
- 256 composed tag-5 withdrawals use the new helper and existing collector;
  they equal both the separate fixed 224-byte Rust request encoder and Python
  byte-stream expectations with distinct address/scalar lanes.
- 22 static rejection controls mutate each dataflow anchor, truncate the body,
  or truncate the authenticated artifact. Output controls independently reject
  truncation and changed length/data bytes for every ordinary fixture.

`validation.txt` records actual results. `make doctor verify`, `make reproduce`,
the crate's three existing tests, and the no-argument replay passed. Full suite
and catalogue remain the coordinator's responsibility. No registry, imported
source, prior packet, generated file, or acceptance gate is changed.

Remaining gaps: integration into the manifest-pinned existing crate, 330/279 extent mismatch, 88/100 growth-helper mismatch, native
allocator and panic/unwind equivalence, compiler data placement, and integrated
bridge/whole-ELF identity. Next bounded question: recover the build conditions
and growth specialization responsible for these complete-function differences.

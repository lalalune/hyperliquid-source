# RE-011 #3922: encoded storage-key read adapter

Component: evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`.
Pre-commit fetch: `8e5c836fd`; no intervening changes in evm-rpc or its key-builder crate.

## New implementation and prior coverage

`src/evm-rpc/src/storage_key_read.rs` independently implements the logical
adapter at `0x3d48700`: form the dynamically prefixed address/slot key, call
one consuming backend read, distinguish absence from backend failure, decode
only a present value, preserve decode errors separately, and release the owned
value after decoding, including a decoder unwind. The result remains optional;
this layer does not fold absence or errors to a zero storage word.

The existing storage-key builder supplies encoding. Backend and decoder are
explicit caller-supplied functions, not reconstructed database/codec engines.
The new public module is compiled in the existing evm-rpc crate with its real
path dependency and unchanged lockfile. It is not yet wired into the broader
handler's `storage_peek` API. No new crate, shared registry, or gate change.

Prior `RE-011-storage-read-115` and `RE-011-node115-state-read-tags` describe
these branches; `RE-011-node115-state-read-callers` covers caller census.
`src/node115-sstore-journaled` consumes scripted read outcomes, rather than
implementing this key-to-backend-to-decoder adapter. Those observations are
credited inputs, not new discoveries. This increment adds executable Rust
composition and resource-lifetime tests with a fresh static whole-FDE check.
Earlier worker key-body, unwind, and prefix commits are not repeated.

The structured catalogue already matches the reward constructor, both sorts,
and vector growth helpers under shared dependencies; they were excluded.
The seed catalogue has no inferred address seeds. The selected read adapter has
no registered body comparison on the inspected base. This packet adds no
machine-code equality claim or matched-byte credit.

## Static evidence and contract

`target.asm` retains every instruction byte of ELF VA
`0x3d48700..0x3d4882d` (301 bytes, end exclusive). Replay authenticates the image,
decodes its actual FDE and CIE ownership, verifies complete instruction decoding
and local branch targets, and checks 22 operand facts. Replacing each fact's
instruction with INT3 must fail its semantic check with outer hashes bypassed.
Three changed-relocation controls independently reject shifted helper targets.
The reader call at `0x43c8a5e` is checked as a direct xref; this is not a new
whole-image caller census.

- `0x3d48716` calls the existing key builder `0x3d47d20`.
  `0x3d4871b..0x3d48743` pairs its vector with an empty `(0,1,0)` descriptor
  and calls concatenation `0x3d9e820`. The temporary key is deallocated before
  the backend call. The logical implementation omits this redundant copy.
- `0x3d4875e` loads the backend from the handle at descriptor +0x18, handle
  +0x40, then calls `0x3d5e960`. The key's ownership handoff is represented by
  passing `Vec<u8>` by value; backend storage and destruction remain external.
- `NEG`/`JNO` at `0x3d48779` separates the INT64_MIN niche from a backend
  error. The error arm writes outer tag 2 and inner tag 3. The niche arm checks
  the dword at stack +0x38 for 1; other values take the absent tag-0 arm.
- Present values use slot `0x64e61b0` to obtain bytes, call decoder `0x3d48180`,
  copy its payload and increment its tag (valid decoder tags 0/1 become 1/2).
  Slot `0x64e61b8` releases the handle on normal return and the decoder cleanup
  landing pad. Both landing pads and `_Unwind_Resume` calls are retained.
  Slot `0x64df4a0` is the temporary-vector deallocator. Replay records the actual
  ELF relocation type, addend and symbol for all three slots.

The Rust API encodes the native valid result domain using typed `Result` and
`Option`. Native raw layouts, malformed enum states, allocation failures,
backend internals, decoder grammar/error formatting, and unwinding through
external helpers are excluded. The generic decoder's error type is retained;
its native inner tag 4 is supplied by the known decoder boundary, not manufactured
by this adapter. Normal valid-memory/helper-return assumptions apply. The
owned value's `AsRef` must expose the intended backend bytes and `Drop` must
release it; those are the Rust integration contract, not recovered native ABI.

## Replay and controls

From repository root on Linux x86-64:

```sh
make doctor verify > work/worker44-round5-doctor-verify.log 2>&1
make reproduce > work/worker44-round5-reproduce.log 2>&1
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-key-read/replay.py
```

Tools: rustc 1.95.0 (`59807616e`), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. Replay builds the real crate offline/locked with at most two
jobs in each of two ignored target directories. It runs the authored tests
against each resulting library. It never executes or emulates target code,
changes tracked files, or accesses the network. Repeated replay can use Cargo's
cache; the first two build directories were fresh.

The three tests exercise backend failure and absence with a decoder that must
not run; decode success, error, and panic with exact borrow/decode/drop ordering;
and all 258 prior key vectors with seven dynamic prefix lengths
(0, 1, 2, 52, 255, 256, 4096). Empty present data is passed to the decoder rather
than confused with absence. Nonuniform payloads and maximum limbs are retained.
Fixtures are model-derived, not target execution observations.

See `verification.txt` for actual results. No raw/normalized Rust-to-target body
comparison, source FDE/LSDA identity, or whole-component identity is claimed.
No normalization masks are applied. Next work: integrate a concrete owned
backend value and the established decoder into this typed boundary, then recover
native allocation/ABI and unwind layout for a complete body comparison.

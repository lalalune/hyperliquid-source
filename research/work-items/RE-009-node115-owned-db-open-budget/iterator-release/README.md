# RE-009 storage #3910 · Family iterator release on bulk construction

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 915642e096846e6e41e6891b1e8e2e335051412e. Independent MIT
Rust fixture release.rs. No package dependencies or lockfile changes.

## Evidence

Change types: non-ui

Proof of change: The bulk-ownership packet left 0x5c3f100 as an
unverified callee. A Rust Peekable over a consuming vector iterator of
(String, one-word owner) reproduces that complete FDE, including when
the cached handle is destroyed relative to unconsumed pairs.

At ELF VA 0x5c40a97, collection sets the initial cached tag to
0x8000000000000001. The builder copies 64 bytes to stack+48 at
0x5c3f2a9..0x5c3f2cc. Both 0x5c3f6ac and 0x5c3fa19 pass stack+48
to the release body. The latter follows a separate handle release
through 0x64e20a0 and optional key release before resuming unwinding.

The body subtracts cursor +40 from end +56, shifts right five and
releases each key with nonzero capacity, then the word at pair+24.
It frees the vector allocation if capacity +48 is nonzero. Only then
does the signed comparison at 0x5c3f179 admit a cached pair for
tags >= i64::MIN+2. Thus an empty cached string still releases its
handle, while the initial and exhausted states skip the entire pair.
The owner drop is inferred from the same 0x5d343c0 binding as the
two vector cleanups in ../bulk-ownership. No claim about the original
type spelling or which exceptional states occur on real DB inputs.

## Compilation and limits

Test results: rustc 1.95.0 release with overflow checks and one codegen
unit emitted 215 bytes against 172. With 16 units the full body agrees
at 157/172 raw positions and 172/172 after five observed GOTPCREL
placements. No masks. Ten mutated targets rejected. Both builds replayed
twice. The single controller candidate is rust-core iterator drop glue
specialized for storage at 0x5c3f100..0x5c3f1ac, FDE 0xfdd6ac.
The placement JSON line carries plain compiler hex, SHA-256 values,
offsets, bindings and raw differences. No first-party credit requested.

Runtime logs: offline.log includes both complete compiler outputs and
raw target instructions. In the synthetic executable, cfg probe selects
the system allocator and a recording handle destructor in place of the
unlinked external ABI. All 10,350 traces agree at levels 0 and 3 with
the static stride and signed-tag model. Inputs vary both consumed ends,
repeated peek, spare allocation, empty keys and UTF-8 keys. These
traces check handle order only. No captured code, native RocksDB calls,
allocator equivalence, forced unwinds or full database gate. The next
question is how returning owners clear the tree before database close.

## Reproduce

Repository root with work/index, Python 3.12, Capstone 5.0.7 and GNU
binutils 2.42. The replay includes exact rustc flags and invokes the
retained-options verifier to authenticate the ELF, FDEs and slots.

```sh
p=research/work-items/RE-009-node115-owned-db-open-budget/iterator-release
python3 "$p/replay.py" | diff - "$p/offline.log"
```

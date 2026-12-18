# RE-010 #3924: display-name tree-to-vector collector

- Component: action-dispatch; worker 18; Linux x86-64 node #115 only.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference snapshot: `28db14324bba70fec04fd2692ad2adbec7958044`.
- Result: first complete compiler comparison for `0x2381be0..0x2381eed`,
  **781 target bytes versus 768 compiler bytes, unmatched**. This is a standard
  collection specialization used by the display-name handler, not new
  first-party business logic or whole-handler identity. No gate changes.

## Selection and reproduce

The prior upsert packet identifies this collector but does not rebuild it.
The prior dying-cursor packet covers its `0x24432e0` callee, not this boundary.
The current root registry and all registry shards have no selected-start
registration. In contrast, insertion `0x24bda40` already has a dependency
comparison and was excluded. The previous deque-search work is also excluded,
regardless of whether it has reached this snapshot. `selection.json` retains
only the focused component, empty seed record, FDE records and overlap findings;
no mutable shared catalogue or whole crate is pinned as a packet input.

From repository root, using Python 3.12, Capstone 5.0.7, pyelftools, GNU binutils
2.42 and rustc 1.95.0 (exact version in `comparison.json`):

```sh
make doctor verify > work/w18-final-doctor-verify.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-name-collect/replay.py
sha256sum -c research/work-items/RE-010-i3924-action-dispatch-rebuild-name-collect/MANIFEST.sha256
git diff --check
```

Replay needs no arguments. It authenticates the entire artifact before static
reads, uses the two digest-pinned repository ELF parsers, and writes only
ignored `work/w18-name-collect`. `--record` explicitly regenerates retained
outputs. No target execution/emulation or networking occurs. Builds are
sequential. No new crate, shared code, prior packet or generated file changes.
Only authored Rust test executables run. The authored boundary uses the
licensed Rust standard library; no unlicensed source was copied.

## Original observations

All coordinates are linked ELF VAs. Complete FDE decoding covers 781 bytes,
including normal return and cleanup blocks; internal branch targets are checked
against instruction boundaries. Upsert FDE `0x2dbff30..0x2dc06d2` has one direct
call to this collector (exact site in `comparison.json`). This establishes a
selected display-name use, not exclusive ownership or an all-caller census.

- RSI points to a 72-byte consumed iterator with remaining count at +64;
  RDI points to a three-word output. The body allocates 48 times that count.
  The unsigned upper bound is `0x2aaaaaaaaaaaaaa = isize::MAX / 48`.
  Overflow supplies zero in EDI to the failure helper; allocation failure
  supplies alignment 8 and requested byte size. Zero rows use pointer 8.
- The iterator is copied to local state. A second remaining-count load greater
  than allocated capacity reaches reserve `0x231e050`, with length zero,
  alignment 8 and stride 48. This edge is retained, though stable valid input
  cannot change its count between those reads.
- Each `0x24432e0` result supplies node/index. Key bytes come from
  `node + 0x110 + 20*index`; a 24-byte string descriptor comes from
  `node + 8 + 24*index`. The destination has key at +0 and descriptor at +24.
  The count increments only after a row is written; the write pointer advances
  48 bytes. The native copy includes four unspecified key-padding bytes.
- Null returned node ends collection. The descriptor capacity word also has
  a `neg`/overflow branch for `0x8000000000000000`; that niche stops writing.
  Valid Rust String capacities cannot contain this sentinel. It is recorded
  statically, not manufactured as an invalid Rust value for testing.
- After writing stops, the body calls the cursor again and drains residual
  descriptors. Nonzero capacity releases pointer/capacity/zero through
  `0x64df4a0`. Output stores capacity/pointer and the actual collected length.
  Cleanup paths retain iterator drop, vector drop, unwind resume and
  panic-in-cleanup calls; their behavior is not erased from the comparison.

`original.tsv` is the complete selected body, not a broad dump. `comparison.json`
records all 19 native call sites, four relocated local bindings, direct helper
FDE extents/hashes and the real `_Unwind_Resume` PLT relocation. The full target
hash and individual helper hashes authenticate those callees; they do not
prove their semantics or recursively close their dependencies.

## Rust comparison and unresolved bindings

`probe.rs` independently expresses the boundary as consuming
`BTreeMap<[u8;20], String>::IntoIter` and collecting owned rows into a Vec.
The original source type names remain inferred. These representative types
have the observed node key/value stride and iterator/result dimensions.
Rustc emits the complete collector into `collect_names`; there is no wrapper
truncation, transplanted instruction sequence or synthesized Cargo graph.

Two fresh objects are byte-identical. Exact flags are `--edition=2024
--crate-name=probe --crate-type=lib --emit=obj -C opt-level=3
-C codegen-units=1`, default unwind, with only checkout-path remapping.
`candidate.hex` contains the unmodified full STT_FUNC/section extent;
`compiler.txt` and `comparison.json` retain all 20 actual compiler relocations.
There are **no normalization masks or aligned-byte percentage** for the
unequal extents. Compilation also emits standard-library helper bodies;
local section names, sizes and hashes are retained for relocation analysis.

| Native binding | Candidate counterpart | Remaining difference |
| --- | --- | --- |
| `0x64df480 -> 0x6355830` | `__rust_alloc` plus no-alloc-shim call | Native supplies size only; compiler supplies size/alignment and an extra shim call. |
| `0x64df498 -> 0x141e264` | `alloc::raw_vec::handle_error` | Same inferred role; helper/exception equivalence unproved. |
| `0x24432e0` | emitted `IntoIter::dying_next` | Native helper 938 bytes, compiler helper 925; no identity or reused byte credit. |
| `0x231e050` | emitted reserve helper | Native passes alignment/stride explicitly; compiler specializes them into its helper. |
| `0x2480dc0`, `0x23135b0` | emitted iterator/Vec drops | Complete helper hashes retained; no recursive equivalence claim. |
| `0x64df4a0 -> 0x635de30` | `__rust_dealloc` | Native third argument is zero, compiler passes alignment 1. |
| `0x64df4c0 -> 0x1680cab` | `panic_in_cleanup` | Mapping is role inference; runtime contract remains open. |
| `0x63f0a50` PLT | `_Unwind_Resume` | Import name resolved on both sides; LSDA/unwind equivalence remains open. |

Other concrete differences include stack frame 0x100 versus 0xe0, load ordering,
register allocation, a 64-bit versus 32-bit key-tail store, and branch encodings.
Thus even patched relocation fields would not establish body equality.
The collector is not integrated into the logical display-name crate here.

## Tests and limitations

The same 7,224 synthetic cases pass in debug and optimized builds. They cover
all front/back consumption combinations for sizes 0..32, tree-size boundaries
through 1024, every key-byte position, high-bit key bytes, empty/NUL/non-ASCII
strings and lengths 100/101. Expectations come from the original BTreeMap's
ordered entries before consuming its iterator. The checks require complete
contents, original string pointers/capacities, exactly one allocation of
48*remaining bytes (none when empty), output capacity/length equal remaining,
and restoration of live allocated bytes after dropping all results. Empty
output pointer 8, iterator count offset and result descriptor layout are checked
against initialized authored objects. Six nonallocating Layout checks cover
zero, one, maximum-1, maximum, maximum+1 and usize::MAX counts.

55 independent instruction requirements each reject a one-byte corruption with
outer target/body hash checks bypassed. Four compiled Rust mutants (reverse,
skip-first, clone strings, excess reservation) are rejected by the same harness.
These are static and authored-code controls, not captured-runtime differential
tests. Allocation exhaustion, invalid native state, unexpected iterator mutation,
helper panics and unwinding are not dynamically covered. The capacity sentinel
and reserve/cleanup paths have static evidence only. Padding contents are not
an initialized output contract. No full-function identity or new first-party
byte coverage is claimed.

Root replay and a replay from a second absolute path containing only this
packet, the two ELF parsers and the authenticated artifact pass with unchanged
records. `validation.txt` retains their concise results. `make doctor verify`
passes; the full suite/catalogue remain assigned to the coordinator. No
inventory or literal analysis was changed, so `make reproduce` is not required.
Next: resolve allocator ABI and emitted reserve/drop helpers, then compare
exception tables and compiler context before attempting collector identity.

# RE-011 #3922: complete number-request visitor comparison

Component evm-rpc; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `120f0989056f10690d71bf72f5fde8537d040ba5`, branch
`codex/verified-round8-43`. Independent MIT Rust, licensed repository Serde,
and static binary observations. No target execution or gate changes.

## New question and overlap

The earlier count-map packet proves the required key guards but supplies no
complete source implementation/comparison of the number visitors. Latest main
already compares all six wrappers and four of its six visitors. The lowest
uncompared visitor in that packet is **0x1e94260**, for the sibling system-txs
number request; the count-by-number visitor **0x1f92200** is also uncompared.
This packet compares both complete bodies to one independently authored Rust
request type, starting with that lower-address unresolved direct call edge.
It does not repeat the integrated hash visitor, container lookahead or ignored
value helpers, or the preserved earlier commits `2bfeb025a` (expectation data)
and `682ed2ffd` (scalar byte admission). Both older branches remain untouched.
The catalogue's evm-rpc scope, empty seed-candidates file, all-branch history,
owned-inventory packet and sharded comparison registry were checked.

## Implementation and binary evidence

`src/lib.rs` defines the six-variant selector and a required `number` field in
`ParamsObject`, using Serde's derive machinery for the complete map/sequence
visitor. The selector delegates to the existing #115-bound
`src/node115-block-number-text` parser. This is substantive request decoding,
including required/missing fields, duplicate rejection and ignored unknown
values. It does not implement an endpoint or replace shared source.

Original ELF virtual addresses and actual decoded `.eh_frame` FDE records:

| Request | Poll callsite | Wrapper callsite | Full visitor FDE |
| --- | --- | --- | --- |
| eth_getSystemTxsByBlockNumber | 0x2d05182 -> 0x1d735d0 | 0x1d73619 | 0x1e94260..0x1e94856 |
| eth_getBlockTransactionCountByNumber | 0x2d0a46b -> 0x1d73b60 | 0x1d73ba9 | 0x1f92200..0x1f927f6 |

`observations.json` retains every instruction byte for these two bounded bodies,
their original FDE/CIE/LSDA locations and hashes, and the four checked parent
edges. Linear decoding covers every FDE byte; all direct intra-body jumps land
on decoded boundaries. This is not complete exception reachability analysis.

The two bodies have identical instruction structure, including all local branch
displacements. Both call `0x26e9e00` at offsets +0x18c and +0x346. That
BlockNumberOrTag reader is already registered by dependency work; its lower
string-to-selector path is established by number-read/storage-selector packets.
The result uses a two-word layout: selector tags 0..5, error niche 6, payload at
+8. The complete source enum and Result reproduce those operations.

The comparison extends prior key-only evidence through both container paths:

- Only the decoded six-byte key `number` selects the retained value. The
  presence check precedes the colon scan and second value read, explaining the
  duplicate error even when the duplicate has no colon or a malformed value.
- Other keys call the shared ignored-value parser before advancing to the next
  key. A malformed ignored value propagates an error; successful skipping does
  not satisfy the required field.
- The sequence path reads one selector and then closes the sequence. It is
  present in this helper even though the RPC polls use a separate positional
  adapter for array parameters.
- Depth is restored before container closing. Closing runs before the retained
  result is selected. An earlier visitor error wins over a closing error;
  discarded close errors go through ErrorCode cleanup and a 40-byte release.
  Success stores both selector words; error position adjustment precedes the
  niche-6 result. Cleanup landing pads remain in the compared full extent.

## Full-body comparison and controls

Two fresh compile-only builds use rustc 1.95.0, release opt-level 3, checked
arithmetic, ThinLTO and 16 codegen units, with two build jobs. Cargo.lock pins
existing repository dependencies; no dependency source is added or downloaded.
The comparison-only allocator supplies the observed sized-release call ABI,
following the existing struct-reader packet. `-Clinker=true` prevents linking;
these allocator objects are **never executed**. Separate default-allocator builds
run the fixtures. Source and upstream license locations are unchanged.

| Complete body | Source bytes | Target bytes | Raw equal bytes | Equal outside real relocation fields |
| --- | ---: | ---: | ---: | ---: |
| 0x1e94260 | 1526 | 1526 | 1352 | 1342 / 1342 |
| 0x1f92200 | 1526 | 1526 | 1350 | 1342 / 1342 |

There are 46 actual four-byte ELF relocations per compiler body, types PC32,
PLT32 and GOTPCREL. Those **184 bytes per target** are the only excluded code
bytes. Every offset, type, source symbol/addend and decoded target binding is
retained; the source is never patched with target bytes. Both typed-reader
bindings are independently required to be `0x26e9e00`. Zero raw-equal functions;
two full functions equal outside relocation fields. This is a conditional code
comparison, **not fully linked identity**: source helper bodies, data/vtables,
panic records and relocation semantics are not all compared. In particular,
the invalid-type vtable operands point to different target objects. Source
CIE/FDE/LSDA equality is not measured, even though target boundaries and unwind
references are retained.

Each fresh executable build passes **3,195 independent fixtures**. They cover
all five named selectors and case variants; zero, u32 and u64 boundaries; padded
hex selectors; all single-character Latin-1 mutations of `number`, prefixes,
NUL suffix and sibling keys; escaped valid/duplicate keys; valid nested unknown
values; malformed unknown values; missing and duplicate fields; list arity,
invalid value kinds and trailing input. These discriminate last-field-wins,
unknown-field rejection and absent-as-latest alternatives. Exact positive values
and expected failure classes are asserted. Selected original output and hashes
of all inputs/output are recorded. The 64-digit padded case also guards against
accidentally substituting the BlockId hash-diversion helper.

Static controls reject 2,684 single-bit changes outside relocation fields,
92 changed binding operands and 24 instruction-anchor mutations. Builds agree
on complete source-body hashes, every relocation and all fixture output.
JSON list/tuple containers are canonicalized for saved-result comparison.
Compiler symbol disambiguator/anonymous-section hash suffixes are ignored only
when comparing saved metadata, so checkout relocation does not demand identical
Cargo identities. Actual symbol names remain in the record; no instruction or
binding normalization is added by this metadata handling.

## Reproducing the Expected table at visitor offset 0x4c6

The archived whole-function record at SHA-256
`63b2784df9c41ef9e92c04af0e573f32a593f45605665634b9701b4028835840`
has anonymous section ordinal 22 at relocation index 21. Moving the source
root can exchange two ordinals. Both tables have *identical* 32-byte contents
before relocation, so comparing those bytes or a demangled method name alone
would also accept the wrong request.

In two source roots the fresh compiler produced the following orderings
under the same lockfile, profile, compiler and flags. Both fresh builds per
root agree on every raw name and byte. `binding-samples.json` retains each
root's two distinct tables and resolved methods in selection order. The
original observation is still checked by digest. It did not include saved
compiler objects, so the historical name alone cannot prove the binding.

| Source root | Selected table | Sibling rejected | Selected string |
| --- | --- | --- | --- |
| A | .23 | .22 | struct ParamsObject |
| B | .22 | .23 | struct ParamsObject |

The replay follows the visitor's PC32 at +1222 (addend -4), then the table's
single R_X86_64_64 fixup at +24. It resolves the exact mangled Expected::fmt
symbol across the saved objects and follows the complete 25-byte function's
single PC32 at +14 to the 19-byte literal. Both target visitors independently
address tables at `0x6424e30` and `0x6426f70`. Each has one R_X86_64_RELATIVE
at +24 to the full FDE `0x29b02f0..0x29b0309`. Its RIP-relative operand points
to `0x602031`, the same literal. Applying the compiler PC32 at this VA produces
the exact 25 target bytes. Only after these checks does saved-result comparison
accept the other ordinal for this one field. All 46 visitor fixups, both
target binding lists and all masks remain as before.

Each build rejects the real sibling (`struct Control`) and 76 single-byte
bit flips across the full table, method and text. Additional checks in both
roots redirected the actual visitor to its sibling in memory, exchanged the
two table method references, and changed the method addend. All failed.
Changing the stored ordinal without its matching object, changing the field
type, offset or addend, inventing ordinal 24 or renaming a different field
also failed in both roots.

Fresh raw results and nested bindings go under `work/number-visitor-replay/`.
The two roots can be reproduced by copying this packet, `tools/*.py`,
`src/node115-block-number-text`, `src/node-runtime/vendor` and the pinned
`artifacts/node/115/hl-node` at their repository-relative paths under a
different source prefix and following the replay instructions there. Compiler
ordinals depend on the chosen absolute path. Each replay verifies its actual
binding independently of which ordering appears. No additional function or
registry credit is claimed.

## Replay and validation

From repository root, with Python 3, Capstone, pyelftools and rustc 1.95.0:

```sh
python3 -B research/work-items/RE-011-i3922-evm-rpc-ownership-number-visitor/replay.py
(cd research/work-items/RE-011-i3922-evm-rpc-ownership-number-visitor && sha256sum -c MANIFEST.sha256)
```

The no-argument replay authenticates the complete target, creates isolated fresh
build directories under ignored `work/`, checks source and target extents and
real relocations, runs only the independent source fixtures, and compares its
results to the record. It never rewrites tracked files. All paths derive from
the script location. `--record` prints the verified fresh observations to stdout.

`make doctor verify` and `make reproduce` passed. Exact commands, exploratory
mismatches and errors, final replay and precommit overlap results are retained
in `validation.txt`. Full suite/catalogue are coordinator-owned. No shared
registry, prior packet or source implementation is modified.

## Remaining gaps

The new source is a complete candidate for the visitor, with the full code
comparison above. It is not full RPC/component identity. The selector adapter's
error text is deliberately descriptive (`Unrecognized`, `InvalidDigit`, etc.)
and is **not** a reconstruction of Alloy's formatted errors; fixtures showing
that text are source results only. Concrete target execution, allocator and
helper identity, escaped-key helper identity, data/relocation closure, source
unwind equivalence, positional RPC admission and response behavior remain
outside this claim. Normal-return fixtures assume valid owned reader storage
and successful ordinary allocation. Next: bind the remaining data/vtable and
helper operands, and reproduce the real selector error adapter before using
these fixtures as exact target-output expectations.

# RE-001 #3906: recover two four-byte-key deque searches

Foundation collection support, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static compiler comparison; no target execution, networking or gate change.
Base revision and exact focused prior inputs are in focused-inputs.json.

## Result and scope

Two previously unregistered complete helpers now reproduce as native Rust:

| Complete ELF VA interval | Row stride | Raw equal / complete bytes |
|---|---:|---:|
| `0x57f6b50..0x57f6cc5` | 40 | 373 / 373 |
| `0x57fba40..0x57fbbba` | 16 | 378 / 378 |

All **751 bytes match without normalization or relocation placement**. These
are Rust alloc `VecDeque::binary_search_by` instantiations, not new private
first-party logic. The independently authored MIT probe supplies a derived-order
four-byte Key and opaque payload layout witnesses. Compiler library code retains
Rust's MIT OR Apache-2.0 terms. Original nominal key and payload types remain
unknown. No assembly, byte patching, clipping or transplanted source is used.

The main registry and all listed shards had no overlapping windows for these
entries at the recorded base. A focused packet/source overlap search found the
IP-query packet, which explicitly left `0x57f6b50` unresolved, and a gossip
connection replay that uses `0x57fba40` as an existing target helper. Neither
provided a Rust byte comparison for these bodies. We do not redo either caller
policy. The seed catalogue has no inferred seeds. Exact original query call
records and that negative catalogue result are preserved in focused-inputs.json;
no changing registry, whole crate or historical Git object is a replay input.
No existing source, evidence or registry file was modified. In particular the
pinned node115-base sources were inspected for allocation context only.

## Observations and inference

The original FDE extents are checked against both a compact frame index and
pyelftools' selected FDE/CIE decoding (pcrel sdata4 encoding). Capstone decodes
all 121 and 124 instructions. Every branch is local and reaches an instruction
boundary. Neither function calls another helper, uses a GOT/data relocation,
or has an indirect jump. Thus there are no masked call-target fields to defer.
Original bodies, FDE/CIE bytes, file offsets, CFG edges and body hashes are in
observations.json; no whole-image dump is retained.

The bodies use deque capacity/pointer/head/length at offsets 0/8/16/24, compare
four bytes through BSWAP and unsigned ordering, and address rows at strides 40
and 16. They choose between both deque spans, including equality at the first
key of the second span, then return Rust Result discriminant/index in RAX/RDX.
The zero-length path returns insertion index zero. The comparison ignores the
payload. The layout witnesses reproduce those bytes; they are not proof that
the original values were `[u64;4]` or `u64`.

A full-text E8 candidate scan, checked on instruction boundaries in complete
caller FDEs, finds four calls to the 40-byte-row helper at `0x4d56830`,
`0x4d56938`, `0x4d56b40`, `0x4d56c5a`, and one to the 16-byte-row helper at
`0x5a63a48`. The latter lies in `0x5a63100..0x5a6434f`; the former callers
are `0x4d566f0..0x4d569f1` and `0x4d56a00..0x4d56d0d`. Caller hashes and
exact call bytes are retained. The prior query packet supplies two independently
recorded edges; fresh decoding rechecks them. This supports collection-helper
ownership and caller reachability, not an exhaustive indirect-reference census.

## Reproduce

From repository root, with the authenticated target present:

```sh
python3 research/work-items/RE-001-i3906-foundation-rebuild-fourbyte-search/replay.py
```

No arguments, Cargo dependencies, network, prior packets or shared crate source
are required. Requires Linux x86-64, rustc 1.95.0 / LLVM 22.1.2, Python 3,
pyelftools and Capstone; exact observed versions are in provenance.json.
The replay verifies MANIFEST.sha256 and the whole target digest first.
It runs two sequential fresh object builds, edition 2024, opt-level 3,
overflow checks enabled and 16 codegen units. Each complete STT_FUNC must occupy
its entire compiler section and have zero code relocations. The wrapper's actual
PLT32 tail-jump relocation must name that exact same-build helper symbol.
The five-byte wrappers themselves are not claimed as original matched functions.
Temporary builds stay under ignored work/. At most one compiler runs at a time.

The replay retains a real negative build: one CGU inlines the helper into each
wrapper, yielding 374 and 379 bytes instead of 373 and 378. These are complete
extent mismatches, without an aligned-byte score. Earlier exploratory attempts
using `-o` with multiple CGUs caused rustc to reset to one CGU; the final build
uses `--out-dir`. Sixteen units reproduce the observed context, not proof of
the original compiler partition. All positive builds have identical selected
function bytes and symbol/relocation records.

Two own-source tests check 811,106 searches against an independent linear
big-endian numeric rank oracle. They cover lengths 0..64, every constructed
head position, 8,064 wrapped layouts across the two payload sizes, duplicates,
empty/singleton inputs, unsigned high-bit and byte-order boundaries, misses,
and payload preservation. Duplicate hits may return any equal-key position.
Two separately compiled corruptions (reversed order and first-byte-only order)
fail those tests. Every one of 751 original body bytes is mutated and rejected
by the full comparator, as are four shortened/extended bodies and two interior
entry comparisons. No controls are disabled in the no-argument replay.
Only authored Rust tests execute; neither captured artifact nor probe object runs.

## Validation and remaining gaps

Exact commands/results are in validation.log. Baseline `make doctor` completed;
`make verify` failed on an existing packet digest mismatch for
`../../../src/node115-base/src/l1_map.rs`. It was not bypassed or repaired.
`make reproduce` passed. The final replay is also checked from two different
absolute isolated roots containing only this packet and the necessary target.
Final verification and diff checks are recorded in the log. The coordinator
owns the full suite and catalogue updates; no new coverage is registered here.

These tests exercise reconstructed Rust against a semantic oracle, not the
captured executable. Valid initialized deque storage, sorted keys and lawful
ownership are preconditions; malformed Rust container metadata is not tested
as a supported input. Original nominal types, arbitrary indirect callers,
source-level wrapper identity, unwind semantic equivalence, the surrounding
IP/gossip policies and whole-node/foundation identity remain outside this result.
No gate is requested. Next: recover the caller's exact payload layout and prove
its sorted-deque invariant before claiming the complete lookup operation.

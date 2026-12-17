# RE-001 / #11359 / #3929: binary state metadata serializer

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: block execution/state metadata serialization. New independent MIT
Rust candidate in this packet only. Base revision is pinned in `records.json`.
No shared source, catalogue, previous evidence or progress gates changed.

## Bounded result

`0x2774150..0x27743d3` is a complete 643-byte FDE with closed local direct
branches and 14 direct helper calls. It serializes six metadata fields into
a MessagePack map (named mode) or array (tuple mode). The caller at
`0x26a56e2` selects it in the existing state-output format wrapper.
The previous `RE-009-node115-state-output-format` packet identified that
call and reconstructed the neighboring **text** projection; it did not
provide a Rust implementation of this binary serializer. The current
registration index and all its shards contain no window for `0x2774150`
or its last-field helper `0x282ef50`. Helper registrations are credited in
the precise `existing_helpers` subset, rather than pinning the whole index.
Unavailable queued changes cannot be ruled out. This does not repeat the
worker's earlier range iterator at `0x4e18c50`.

The new candidate closes the binary serializer's ordered helper-level
contract, optional-field handling and early error propagation. It does **not**
close native timestamp formatting, native error layout or compiled identity.
The complete candidate is **436 bytes versus 643 target bytes**, unmatched.
`comparison.json` retains the full unlinked candidate bytes and digest;
no operands are masked, transplanted or placed. Different callback dispatch
and error representations are explicit ABI differences, not relocations to
normalize away. No numerical reconstruction credit is requested.

## Native observations

All addresses are linked ELF virtual addresses. `records.json` retains full
bodies for the new serializer and last-field helper, eight exact body hashes,
raw CIE/FDE records, the caller edge and six field literals. Complete GNU
objdump exports (trailing line whitespace stripped) accompany the two new selected extents. Replay verifies full
artifact identity, unwind starts and ranges, complete Capstone decoding,
local jump destinations, the complete direct-call lists, and selected
semantic operands separately from the body hashes.

The serializer flag is at state +11; this candidate admits its valid Boolean
values 0 and 1 through a Rust enum. Other flag values are outside the contract:
the target inconsistently uses `== 1` and `!= 0` tests for individual keys.
Nonzero selects map helper `0x25e7670`, zero array helper `0x25e7940`;
both receive count 6. Their marker bases are respectively 0x80 and 0x90.
The complete bodies are pinned, and their existing dependency registrations
are retained as context, not new implementations.

| Order | Name | Input offset | Native value call |
| --- | --- | --- | --- |
| 1 | hardfork_version | +16, u64 | `0x27741f1 -> 0x25e9c70` |
| 2 | initial_height | +24, u64 | `0x2774236 -> 0x25e9c70` |
| 3 | height | +32, u64 | `0x2774277 -> 0x25e9c70` |
| 4 | scheduled_freeze_height | tag dword +0, payload u64 +8 | `0x27742bd -> 0x25e9c70` or `0x27742fe -> 0x226a420` |
| 5 | consensus_time | +40 | `0x2774367 -> 0x227e960` |
| 6 | wall_clock_time | +52 | `0x277437f -> 0x282ef50 -> 0x227e960` |

Key strings are emitted only in named mode. The freeze comparison is exactly
`cmp dword ptr [r14],1`; every other dword takes the nil helper. Nil emits
0xc0. This is an observed machine-level predicate, not permission to construct
invalid native Rust enum values. The safe candidate models that dword as u32
and tests 0, 1, 2 and u32::MAX. This avoids unsafe enum construction.

`0x282ef50..0x282efc2` conditionally writes the last key before delegating its
input through two pointer indirections to the same time helper as field 5.
The registered time helper formats date, writes separator `T` (0x54), formats
time, then passes the result to string helper `0x25e8750`. Its date/time
formatter slots, allocation and unwind closure are not reconstructed here.
The 12-byte time regions in `Metadata` are opaque words, not recovered calendar
fields. Their offsets and the 64-byte candidate layout are tested; the whole
native source type's size and validity invariants are not independently proven.

Primitive/key writes accept helper result tag 2. Failure wraps the two-word
helper error under tag 0x8000000000000000 and exits without later field calls.
The nil and time writers use outer success tag 0x8000000000000004; errors are
forwarded. The candidate maps these success/error contracts to Rust Result,
preserving an opaque test error token and operation order. It does not claim
the same bytes for native error payloads or the same allocator failure behavior.

## Implementation and controls

`candidate.rs` is independently authored from the static instructions. It has
no Cargo dependencies or fabricated Cargo graph. `Fields` exposes the real
helper boundary; `metadata_candidate` implements the complete ordered caller
contract under normal helper returns. The concrete MessagePack sink in tests
emits actual field keys, scalar widths, nil and caller-supplied rendered time
strings. Its synthetic time mapping is solely a fixture adapter, not a decoder
or an implementation of chrono's 12-byte date/time layout.

Four Rust tests cover offsets, 72 complete event traces, all 720 injected
helper-failure positions, exact literal wire bytes and nine unsigned-width
boundary fixtures. Named and tuple forms, absent/present/corrupt freeze tags,
zero and maximal u64, distinct time regions and preservation of partial
operation sequences are covered. Each failed callback is observed once;
no later callback runs. Three separately compiled source corruptions (nonzero
instead of exact-one freeze, wrong height source, wrong arity) must fail tests.
209 single-byte modifications of selected native obligations are rejected
with the full-image and body-hash guards deliberately bypassed. These are
pin-integrity controls, not target execution or independent behavioral oracles.
Static interpretation supplies the expected traces; finite fixtures do not
prove all-input equivalence.

## Reproduce

From repository root, no arguments required:

```sh
python3 research/work-items/RE-001-i11359-w13n9-binary-metadata/replay.py
python3 -O research/work-items/RE-001-i11359-w13n9-binary-metadata/replay.py
(cd research/work-items/RE-001-i11359-w13n9-binary-metadata && sha256sum -c MANIFEST.sha256)
```

Requires Python, pyelftools, Capstone and installed rustc 1.95.0. The replay
uses only this packet and the digest-verified artifact, creates temporary
build outputs, and executes only freshly compiled independent Rust tests.
It checks the retained full candidate comparison exactly on every run.
No historical Git objects, source registry, mutable cache hashes, network,
services, keys or captured execution are needed. Tool versions and raw checks
are retained in `tools.log`, `repository-checks.log`, `reproduce.log`,
`replay.log` and `isolation.log`.

Two distinct absolute-path isolated copies containing only the new packet
and the target artifact passed Python -O replay, including exact candidate
comparison, all tests and all corruption checks. Their command recipe is in
`isolate.py` (optional; main replay remains argument-free). No full make test
was run, per the coordinator's sharded-test instruction.

Next question: bind the two opaque time regions to the native formatter's
validity contract, then compile against the established serializer/error ABI.
Block-body decoding, checkpoint operations/roots, consensus, networking and
full node acceptance remain outside this packet.

## Final repository checks

`make doctor verify` and `make reproduce` passed. Final `make verify` passed
with 10,801 manifests. `make catalogue-check` failed: the existing shared
`research/catalogue/byte-coverage.json` is stale (`final-checks.log`). This
packet changes no catalogue inputs and does not regenerate shared outputs.
The first staged diff check found two trailing spaces in objdump output;
removing trailing whitespace resolved it (`review.log`). Final manifest
verification and staged diff check passed. Full tests remain coordinator-sharded.

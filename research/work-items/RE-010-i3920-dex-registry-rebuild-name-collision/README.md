# RE-010 #3920: complete name-collision validator candidate

Component: dex-registry. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `75ac873a2a21732445f18a81b10253ae1b1e398e` (coordinator/w15).
New independently authored MIT Rust lives entirely in this packet. No existing
registered or manifest-pinned source is modified; no additional crate or
nonstandard dependency is introduced. This is a whole-function candidate at
explicit helper boundaries, **not native identity or helper closure**.

## New gap and prior work

The prior creation-names packet models collision rejection using logical name
slices, and ownership packets track lookup cleanup. They do not provide a
complete native-layout compiler candidate for `0x446a8e0..0x446ab09`.
This increment supplies that candidate, including the 112-byte result copy,
cleanup order, nine-word iterator construction and 56-byte pending-row scan.
The focused window query found no overlapping registered comparison. Exact
component and empty seed records are retained in focused-inputs.json; shared
registries are not pinned as whole mutable inputs.

The short-name validator is explicitly excluded (already recovered by this
worker). The substring helper was considered and rejected as duplicate work:
the storage relocation packet already qualifies its 2,437-byte body. Neither
function is recredited here. Existing semantic discoveries are reused; the
new result is a complete native-layout Rust candidate and measured comparison.

## Original observations

All coordinates are ELF VAs, with file offsets and raw bytes in observations.json.
The target FDE is exactly **553 bytes**, `[0x446a8e0,0x446ab09)`.
FDE and CIE bytes are pinned. Linear decode covers the entire body, all direct
branch destinations are instruction starts within it, and the final branch
returns through the shared epilogue. target.asm is the compact complete decode.
No comment seed establishes these bounds.

- Caller `0x446a3b2` uses GOT `0x64e7d18`, RELATIVE addend `0x446a8e0`.
- `0x446a918` calls `0x43cd5b0` with literal `spot` and the proposed name.
  True returns before lookup. This helper's substring semantics are inherited
  from prior evidence; its implementation is not part of this candidate.
- `0x446a933` uses GOT `0x64e6a68 -> 0x446af70`. Low-word success
  `0x1a2` returns true. Other results are copied through all 112 bytes into
  aligned scratch. The second tag test precedes `0x446a9b9 -> 0x44e0810`,
  which is the opaque cleanup boundary. No success result is disposed here.
- Context words `+0x188..+0x1a0` feed two layouts. Exactly `1<<63` selects
  the sentinel path; other values select circular-buffer arithmetic. For a
  nonempty circular buffer, the head is reduced by the capacity once when
  at/above capacity, then the contiguous and wrapped portions are projected
  to 104-byte strides. Zero count produces two empty ranges without division.
  The sentinel path uses the word at +0x190 as a nonempty test; a zero word
  suppresses the +0x1a0 load. All nine output words are checked by the harness.
- `0x446aa97 -> 0x37c1a00` receives the iterator, a pointer to the saved
  name slice (two words), and scratch at stack+0x58. The helper prologue
  dereferences that name pointer; therefore this boundary is `&&str`, not
  a flattened slice. A true result skips the pending scan.
- Pending base/count at context `+0x228/+0x230` select 56-byte rows. Each
  row's name pointer/length are at +8/+16. Equal lengths call `bcmp` through
  `0x64df9f8` (GLOB_DAT symbol); equality returns true, exhaustion false.

Observed layout and stores are distinguished from inferred type names:
`Context`, `Pending`, and `LookupResult` are authored projections, not recovered
original Rust declarations. The iterator's concrete enum/container type remains
unknown. Its sentinel form is passed opaquely rather than dereferenced here.

## Rust contract and comparison

candidate.rs reconstructs every ordinary return path using ordinary Rust.
Lookup, disposal, substring and iterator-search are explicit external Rust
boundaries, resolved only by harness.rs during testing. Tests check their inputs,
call order, opaque result preservation and short-circuit behavior. These test
helpers do not claim to implement the native helpers. The scratch extent follows
the caller's stack allocation; its interpretation by the search helper is open.
The input premise is initialized native-like metadata, valid UTF-8 names, valid
pending row allocations and nonnull readable string pointers even for empty
strings. Circular-buffer fixtures use head below twice capacity and count at
most capacity. No arbitrary invalid pointer inputs are run. Integer arithmetic
is explicitly wrapping where the target has unchecked operations.

The production-style object build has **552 bytes** against the target's 553:
**extent mismatch**, no masks, no padding/truncation and no identity credit.
The original compiler bytes, object/body hashes and actual relocation records
are in offline.log. Two fresh object builds agree. The candidate has one PC32
literal relocation and five GOTPCREL call/data relocations. Its four external
roles correspond to the observed call targets above; three direct target calls
become GOT-indirect compiler calls. The literal is independently checked to be
`spot`; `bcmp` is bound to the observed dynamic symbol. Register selection, return sharing and pending scan loop differ.
The initial candidate kept lookup scratch live for the full function and
produced 567 bytes (initial-comparison.log). Giving the disposed scratch a
lexical scope allows stack-slot reuse, producing the final 552-byte candidate;
this remains an extent mismatch, not a partial-byte identity claim. No relocation placement
can repair those structural differences; none is attempted. Dependencies and
whole-ELF identity remain outside this result.

## Replay and controls

Run from repository root, offline:

```sh
python3 research/work-items/RE-010-i3920-dex-registry-rebuild-name-collision/replay.py
(cd research/work-items/RE-010-i3920-dex-registry-rebuild-name-collision && sha256sum -c MANIFEST.sha256)
git diff --check
```

Requires Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12, pyelftools
and Capstone. Build commands are explicit in replay.py: edition 2021,
codegen-units=1, overflow-checks=yes, opt-level 0/3. One compiler runs at a
time. Only authored test executables run; the captured artifact is read, never
executed or interpreted. Source is compiled in isolated scratch with relative
filenames; no machine-specific Cargo path or historical Git object is needed.

Tests span capacities 1..17, every head in 0..2*capacity and every count in
0..capacity; empty and sentinel forms (including maximal opaque words); five
lookup tags around the success boundary; both iterator outcomes; four pending
row arrangements; empty, mixed-case, NUL, UTF-8 and 50/51/100/101/4096-byte names.
The circular-buffer oracle uses modulo and a contiguous-length calculation,
independently of the candidate's branch transcription. Six semantic mutants
must fail: equality-only reserved-name check, wrong success tag, skipped
disposal, wrong stride, reading the suppressed sentinel count, and inverted
pending length gate. Every one-byte target-body mutation is rejected by its
pinned digest (553 integrity controls, not native behavioral execution).

Results and exact commands are in checks.txt and offline.log. Replay is also
run from two different absolute roots containing only this packet and the
necessary artifact; Python compares their complete stdout including object
hashes, independently of any crate hash. No controls are disabled.

## Failures and remaining gaps

Initial harness compilation rejected an implicit raw-pointer autoref; the
reference is now explicit. Initial relocation reporting mistook a local-symbol
name for a section name; it now uses the symbol's section index and value.
Those failed attempts are retained in checks.txt, and all controls were rerun.

`make doctor` passes. Baseline `make verify` fails on an unrelated immutable
packet digest for `../../../src/node115-base/src/l1_map.rs`; that input and
packet are untouched. `make reproduce` passes. The coordinator owns full-suite
and catalogue verification. No gate or shared registry changes are requested.

Native Rust ABI/type identity, allocator/error ownership, panic/unwind closure,
substring/lookup/drop/search implementations and integration remain open. This
packet does not establish behavior for malformed native descriptors. Next:
recover the concrete iterator enum and search-helper contract before replacing
the explicit boundary or integrating this candidate into the registered crate.

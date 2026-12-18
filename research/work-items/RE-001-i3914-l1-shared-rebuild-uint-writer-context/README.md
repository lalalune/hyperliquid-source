# RE-001 #3914: complete unsigned-writer compiler comparison

- Component: l1-shared, token/event ID encoding dependency.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Snapshot: `e1809c5c0c0feef690aaab3cecda7ae7914f8964` (coordinator/w14).
- Result: **598-byte Rust candidate versus 626-byte native function; extent mismatch.** Zero new byte coverage, identity or gate credit. This does not complete the requested native recovery.
- Only this new packet is changed. Authored Rust is MIT; existing rmp and its vendored dependencies retain their licenses. Captured code is read as data, never executed or emulated.

## Distinct question and overlap

The token-pair packet matched the 316-byte unsigned tuple element, but its
`0x3d517e0` call was a destination binding, not a rebuilt callee. This packet
builds and compares that **entire previously unregistered parent**, including
its failure paths, rather than repeating the element or the uint-triple adapter.
The prior RE-015 layout-b packet and action-wire uint-result-growth packet
already establish the byte-format and growth semantics. Those are context,
not new behavioral discoveries here.

The concrete new result is a reproducible negative compiler comparison that
prevents closing the ID encoder's helper chain based on the matching element
alone. The native parent makes eight calls; this candidate makes six. This is
an instruction/ABI difference, not just misplaced relocation operands.
The complete native function remains unmatched. No existing proof is edited.

`focused-inputs.json` retains the exact relevant catalogue records, empty seed
record and artifact identity reviewed at this snapshot. Sibling unsigned writers
at `0x25e9c70` and `0x57d00b0` are already registered, with different extents.
Their matches do not establish this parent. Previously queued worker-40
uint-triple work is explicitly excluded from this increment.

## Original observations

Addresses are linked ELF VAs. Replay authenticates the complete artifact,
parses actual `.eh_frame` FDEs, verifies executable-section membership, decodes
complete bodies and checks every local direct branch destination.
The selected parent is `0x3d517e0..0x3d51a52`, 626 bytes. The bounded xrefs are:

- Event triple `0x41d4eb0..0x41d4ff7` calls the unsigned element three times.
- Token pair `0x41d4b30..0x41d4c61` calls the same element at `0x41d4bc9`.
- Element `0x41d2670..0x41d27ac` reaches this parent at `0x41d26fc` and `0x41d2745`.

The parent selects fixint/cc/cd/ce/cf at 128, 256, 65536 and 2^32.
It calls fixed-u16/u32/u64 at `0x3d51d10`, `0x3d51f40`, `0x3d520d0`;
finish_grow at `0x43bd550` twice; and reserve at `0x43bd910` three times.
The existing semantics include a committed cc marker on second-write refusal,
status 0/1/2, and error payload `0x2600000003`. These facts are corroborated by
selected original instruction bytes in `observations.asm`; complete parent
bytes, CFG and calls are in `records.json`.

Names are inferred from prior source-grounded dependency work. Native offsets,
constants, calls and return stores are observations. The caller checks are
focused xrefs, not a whole-node ownership census or proof of caller feasibility.

## Rust and comparison

The packet's independent parent dispatches through three outlined fixed-width
wrappers. Its separate owned Vec writer implements fallible reservation before
extension. The fixed-width encoding and marker types reuse licensed rmp 0.8.14.
The `inline(never)` width boundaries are explicit experimental constraints,
not a claim to know the original Rust annotations. No assembly or target bytes
are used to produce candidate code.

The compiler's full `encode_uint` symbol is 598 bytes. Its six actual
R_X86_64_PLT32 records (addend -4) are at offsets 101, 150, 258, 356, 424 and
540. The first three resolve through ELF section symbols to the authored
w16/w32/w64 functions; the other three name RawVec::finish_grow. In contrast,
the native parent has two finish_grow and three defensive reserve calls.
The different high-width argument projection and helper ABI remain open.
No relocation is applied or masked across these unequal extents; no shifted,
truncated or padded comparison is performed.

`records.json` retains every byte of the compiler-produced parent, its full
hash and actual relocations. It is a negative full-extent comparison, not a
claim that a narrow successful test establishes native identity. Width helpers,
allocator behavior, unwinding metadata and whole-ELF integration are not closed.

## Replay

From repository root, no arguments, offline:

```sh
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-uint-writer-context/replay.py
```

Requires Linux x86-64, rustc 1.95.0 (`59807616e`, LLVM 22.1.2), Cargo,
GNU binutils 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. The locked build uses edition 2021, release opt-level 3, ThinLTO,
overflow checks, `-C save-temps`, and at most two jobs. No registry downloads
or machine-specific Cargo paths are needed. `inputs.json` pins the 68 exact
vendored build/parser inputs used, plus their package locations; it does not
pin a whole registry or changing shared catalogue. The packet manifest pins
all authored files. No historical Git object is required.

Replay writes only ignored `work/` output. `UINT_CONTEXT_BUILD_DIR` optionally
selects an output directory. `--record` was used to create this new packet;
ordinary replay compares fresh results without changing retained evidence.
Source symbol hash suffixes are removed for path-independent naming; machine
bytes and relocation fields are never normalized. Two separate absolute-root
copies containing this packet, its required vendor packages, two parsers and
the authenticated target are tested in `validation.txt`.

Four Rust tests per debug/release profile cover all 65,536 u16 values, larger
width boundaries through u64::MAX, and 6,171 prefix/capacity/value combinations.
A separate refusal-injecting **generic rmp instantiation** checks marker/data
error distinction and retained prefix. It is not allocation-failure injection
into the concrete Vec candidate and not captured-node execution.
Seven retained-record corruption controls reject changed bounds, source bytes,
length, relocation list, callee, target-body digest and a fabricated mask.
Three additional structural controls reject a truncated artifact, altered FDE end
and missing actual compiler-call relocation. Four independently compiled source mutants alter a width boundary or returned
marker; each must compile and fail the boundary test. Compile errors cannot
count as caught mutants.

## Limits and next step

The behavioral tests validate the candidate's intended encoding; the complete
native compiler comparison fails. Concrete allocation refusal, native padding
stores, the original helper calling conventions and full helper implementations
remain unproven by this build. Full-suite/catalogue work remains coordinator-owned.
The next bounded recovery is the native writer/codegen context that preserves
its two fallible-growth and three defensive-reserve calls without losing the
fixed-width helper ABI. Passing these tests alone is not that recovery.

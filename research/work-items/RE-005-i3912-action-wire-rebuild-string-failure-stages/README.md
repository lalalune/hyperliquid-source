# RE-005 #3912: TWAP string writer failure stages

Component: action-wire. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference revision is recorded in observations.json. Independently authored
MIT Rust; encoding only. No captured execution, instruction emulation, network,
signing or gate change.

## New recovery and overlap

Recover `0x41c6110..0x41c6606` as a complete string-writing operation under an
explicit valid-vector and allocator contract. The owned `StringSink` interface
separates storage from the recovered control flow; it supports real bytes and
symbolic lengths without manufacturing giant Rust slices. The implementation is
`src/node115-twap-action-wire/string_failure_stages.rs`; existing high-level
order/cancel APIs retain their previous behavior. The source is compiled directly
by the focused test, without a lib.rs export: earlier evidence pins that file.

Earlier RE-002-node115-rmp-encode-link already compares this dependency body
raw-equal, and earlier TWAP packets identify its calls. Those are not new byte
coverage here. The unresolved increment is independently authored fallible
control flow, exact completed write stages, growth requests and returned error
class, tested at string-length/capacity boundaries. The preceding worker result
at 0x3d517e0 concerned unsigned integers and is not restored or repeated.
Catalogue seed-candidates has no inferred addresses. Existing TWAP source and
packet searches found no string-failure-stage recovery in this snapshot; queued
coordinator work is not visible beyond the supplied reference.

## Original observations

Addresses are ELF virtual addresses. The original text file offsets are VA minus
0x1000. The real `.eh_frame` extent is 1,270 bytes. Capstone decodes all 308
instructions, every branch/fallthrough remains on a decoded instruction, and a
local CFG walk reaches all instructions. This includes defensive slow paths,
not a claim that every path is feasible with a valid allocator.

`observations.json` retains the full-body hash, 50 compact raw instruction
anchors, all 14 call sites and four direct TWAP-cancel xrefs. The cancel caller
FDE is `0x46abec0..0x46ac018`; calls at 0x46abf4c, 0x46abf64, 0x46abf89 and
0x46abfc9 cover the type key/value and a/t keys. Earlier packets supply their
field interpretation; this replay rechecks the actual direct calls.

Observed branch facts:

- 0x41c6126/6133/6202 compare the low 32-bit length with 32, 256 and 65536.
  The marker is fixstr, d9, da or db; da/db length bytes are big-endian.
- The writer descriptor points to vector capacity/pointer/length at 0/8/16.
  Header bytes are committed before attempting the following stage.
- 0x41c6493/64df grow before writing the marker. Failure returns RAX=0,
  RDX=0x2600000003 through 0x41c64ea.
- 0x41c61c6/62cd/6378 grow the length tail; 0x41c6410 grows the payload.
  These failures return RAX=1 with the same RDX through 0x41c641f. Checked
  required-length overflow also returns this class before allocator invocation.
- Successful growth uses max(8, twice old capacity, required length). The
  initial marker path needs only max(8, twice capacity) under valid-vector bounds.
- 0x41c63c5/63d9 use the full 64-bit source length, despite header truncation.
  0x41c644b/6450 return (2,0). Empty strings still append a0, with no payload copy.

Calls: six fallible allocations to 0x43bd550, six defensive reserves to
0x43bd910, marker conversion to 0x3d52310, and indirect memcpy through GOT
0x64df508. No call operand is normalized or relocated in this packet. These
are observed destinations; recursive helper equivalence and dynamic memcpy
identity are not proved here.

## Replay and comparison

From repository root, no arguments:

```sh
python3 research/work-items/RE-005-i3912-action-wire-rebuild-string-failure-stages/replay.py
cargo test --offline --locked -j2 --manifest-path src/node115-twap-action-wire/Cargo.toml
cargo test --offline --locked -j2 --release --manifest-path src/node115-twap-action-wire/Cargo.toml
sha256sum -c research/work-items/RE-005-i3912-action-wire-rebuild-string-failure-stages/MANIFEST.sha256
```

Python, capstone and repository ELF/FDE readers perform static parsing only.
Rust 1.95.0 compiles and runs authored driver.rs at opt-level 0 and 3. No
additional crates are created. Temporary binaries stay under ignored work/.
`offline.log` retains actual output. The oracle is an address-labelled **manual
static branch model**, independently written in Python; it is not target
execution and is not an automatically verified lifting. Complete original-body
hash and raw instruction anchors bind the model's observations to this capture.

Each build compares 79,424 exact traces: returned pair, final capacity/length,
all requested allocations, each header fragment, and the payload-copy extent.
Cases include 0..259, 65535/65536 transitions, u32/u64 extremes, lengths beyond
u32, existing prefixes, spare capacities 0..9, isize limits, checked overflow,
and failure on the first/second/third allocation. Symbolic huge-length cases
check only control flow; actual buffer tests check full bytes up to 65,536.

Seven source mutants are rejected: marker/data failure class, growth minimum,
growth factor, byte order, fixstr boundary, and success tag. 224 single-byte
anchor corruptions fail the byte guard; these are integrity controls, not
additional behavioral cases. A corrupt len>capacity sink panics at the explicit
precondition. Three new Rust integration tests check exact bytes, retained
prefixes and that malformed sink. Debug/release also run existing crate tests.
No new compiler-body equality or normalized-byte result is claimed.

## Assumptions, failures and remaining gaps

The sink must preserve bytes/length on failed allocation and on successful
growth provide the requested capacity. Allocations above isize::MAX fail.
Non-overlapping valid source storage and exact append behavior are required.
The native defensive infallible reserves are unreachable under that contract;
malicious allocator mutation, allocator internals, panic/unwind metadata and
native ABI layout are excluded. Length truncation is observed native behavior,
not advice to accept oversized strings at the high-level codec boundary.

The first replay incorrectly expected two caller xrefs and failed `two keys`.
Inspection showed four (including type key/value); the assertion and description
were corrected, and the complete replay passed. This was a checker premise
error, not evidence of target failure. The first final make verify rejected the lib.rs digest pinned by prior evidence.
Only this change's module export was removed; the test now imports the new source
directly. Prior manifests were preserved. No failed verification was bypassed.

`make doctor verify` passed on the supplied baseline. Final focused checks,
`make reproduce`, final verification and diff check are recorded in validation.txt.
Full suite/catalogue are coordinator-owned. No gates or registries changed.
Remaining: validate the concrete allocation/error helper contract and integrate
this fallible writer into a recovered native caller ABI. Whole-component and
whole-ELF identity remain unclaimed.

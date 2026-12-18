# RE-001 / #11360 / #3929: complete gossip writer across buffer growth

Worker 7; transport / serialization. Sole target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New independent code and analysis are MIT. Only this new packet changes.
Baseline and coordinator snapshot IDs are recorded in `validation.json`.

## Bounded gap and prior evidence

The three growth continuations at `0x2cd82d2`, `0x2cd82fd`, and `0x2cd8333`
were excluded from the greeting comparisons in
`RE-001-i11360-w19-gossip-greeting-roundtrip` and
`RE-001-i11360-w25-greeting-discriminant-boundaries`. This packet tests those
paths through the complete writer, including relocation and allocation failure.
It does not repeat the earlier fixed-record reply decoder or claim a new wire
schema. The earlier `RE-012-node115-peer-response-queue/greeting-send` identifies
the producer and retains an unmatched 235-byte candidate; the runtime sampler
packet also reports an unsuccessful compiler probe at this same writer.
No prior source or evidence is modified, registered, or credited again.

## Observations

Addresses are linked ELF VAs, ends exclusive. `static.json` pins focused complete
FDE hashes and call bytes directly from the authenticated ELF; `disassembly.txt`
contains raw disassembly. Prologue, return, branch destinations and call flow
support the selected writer extent, beyond simply having an FDE entry.

- `0x2cd8270..0x2cd8368` is the complete greeting writer. Its call at
  `0x232ba08` binds the existing producer lead. Writer state starts at encoder
  +16: capacity, pointer, length; the source argument is a pointer to a reference.
- Reserve calls at `0x2cd82ec`, `0x2cd8317`, and `0x2cd8350` reach the actual
  helper `0x231e050..0x231e0de`. It calls actual finish-grow
  `0x231dc90..0x231dd79`. Both helpers are interpreted, not replaced by a
  guessed growth callback. Their generic behavior outside byte growth is excluded.
- Capacity exhaustion is checked separately before each byte. On the tested
  byte paths growth requests `max(8, 2*old_capacity, length+1)` and preserves
  the existing initialized prefix. Zero capacity uses allocation; nonzero
  capacity uses reallocation. All three continuations reload the buffer pointer.
- When allocation returns null, the finish-grow error reaches the nonreturning
  endpoint at slot `0x64df498`, with alignment 1 and requested byte size. Capacity,
  pointer, and length remain as they were at that reserve. Thus failure before
  append two or three retains one or two newly appended bytes. No success tag
  is written on this path. It is not a returned codec-error variant.
- On success the final result tag is 8. The existing schema remains the flag,
  group, then zero. Only valid bool/group representations are supplied.

The reserve and finish-grow bodies belong to the existing allocation dependency,
not new first-party recovery. Their relevant ELF RELATIVE slots and addends are
recorded; the allocator bodies behind those slots are explicitly modeled, not
interpreted. No claim about a production allocator's relocation decision is made.

## Independent Rust and offline comparison

`candidate.rs` independently implements the complete three-append writer with
explicit ABI adapter structures. `driver.rs` supplies a synthetic reserve contract
using owned Rust buffers. It tests failure using a caught synthetic panic; this
is an adapter for the observed nonreturning endpoint, not target panic/unwind
reconstruction. No unlicensed source or original instruction bytes are compiled.

`replay.py` authenticates the artifact, checks focused evidence and tool hashes,
compiles and executes only the independent Rust, and compares its rows with
`tools/x86_115.py` interpreting target bytes. There are no sockets or services.

The 480 rows cover all four valid flag/group pairs, prefix lengths 0/1/7/8/15/31,
free room 0..4, allocator success/failure, and moved/in-place allocation models.
Rust optimization levels 0 and 3, both with overflow checks, must agree before
comparison. Every row checks bytes, final length/capacity, success/failure and
allocation requests. Guards reject writes after the initialized end; moved old
buffers are poisoned so stale-pointer writes fail. Inactive target result payload
bytes must remain untouched. Cases without allocation serve as positive controls
for the failure switch. `vectors.txt` retains every exact row.

Six anchored in-memory instruction mutations must change results or trip a guard:
three capacity branch inversions, changed final byte, wrong group source offset,
and changed minimum allocation. Mutations never modify the artifact. These are
corruption controls, not malformed Rust bool values or network fixtures.

A separate complete object comparison preserves a negative result: rustc 1.95.0
produces 242 bytes versus the target's 248. `results.json` retains the unmodified
compiler bytes, full hash, extent, and all three reserve relocations. Its indirect
reserve calls and buffer reload/register choices differ. No truncation, padding,
normalization, placed bytes, identity claim or registry change is used. Earlier
210-byte exploratory output and the reason for the cold-helper/source adjustment
are recorded in `validation.json`; those trials were not claimed as matches.

## Reproduce

From repository root, with rustc 1.95.0, Python 3, and pyelftools installed:

```sh
python3 -B research/work-items/RE-001-i11360-w14n7-greeting-growth/replay.py
python3 -B -m unittest tests.test_transport_i3911_greeting_codec_extents_115 tests.test_transport_greeting_decode_115 -v
(cd research/work-items/RE-001-i11360-w14n7-greeting-growth && sha256sum -c MANIFEST.sha256)
```

Replay needs no arguments; `--record` explicitly regenerates only packet-local
measurements. Temporary Rust builds are removed. No Cargo graph, registry,
machine-specific path or historical Git object is required. The only repository
code dependencies are the three exact Python files pinned in `static.json`.
The full artifact digest is always checked; no whole mutable catalogue is pinned.

`path-replay.log` records two additional isolated copies at different absolute
paths, containing only this packet, those three Python inputs and the target
artifact. Each copy runs the default replay from its own repository root.
`regression.log` contains seven focused passing tests; `reproduce.log` contains
successful `make reproduce`. Initial `make doctor verify` passed (analysis ready,
exact rebuild not ready, Ghidra unavailable). The full test runner and shared
catalogue are left to the coordinator. No progress or acceptance gate changes.

## Limits and next step

This closes the selected greeting-writer growth composition gap, not #11360.
Small valid capacities only: capacity arithmetic overflow, oversized allocations,
allocator internals, panic/unwind behavior, aliasing-invalid inputs, configuration
interpretation and exact native function identity remain outside the proof.
Helpers have unvisited generic branches; interpreter success is not captured
execution. This packet does not add a runtime integration, full handshake,
frame-reader pairing, successful next request, or peer interoperability claim.
Next close the compiler ABI/aliasing discrepancy without changing established
wire behavior or masking non-relocation differences.

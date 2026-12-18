# RE-010 #3920: fallible HIP-3 record sequencing

Component: dex-registry. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: coordinator/w11 snapshot selected by the assigned controller (recorded
in checks.txt). Independently authored MIT Rust candidate, compiled against the existing registered
`src/node115-hip3-disabled-record` enum; existing sources and Cargo.lock are unchanged.

## Gap and overlap

The prior disabled-state codec packet establishes call ordering and static
failure traces. The record source crate implements successful, owned encoding
only; it has no fallible sink operation. Registered visitor and record compiler
comparisons already exist and are not claimed again here. This increment adds
`fallible::serialize`, including every normal-return failure exit and a sink
whose flag can change between callbacks. It neither restores absent packets
nor repeats the previous range/validator/unwind/halt-drop work.

The new test dimension is flag changes after callbacks: the target performs
six separate flag loads, rather than caching a single map-mode decision.
The tests reject an implementation that incorrectly caches that decision.
This is a static consequence of the loads, not evidence that the native
callees actually change the flag during normal operation.

## Evidence and ABI premises

Coordinates are ELF VAs. Complete FDE `0x2bc06a0..0x2bc08f9`, file offset,
body digest, six exact gate instructions, 12 direct call sites, and the enum
jump table are authenticated in observations.json. Replay parses .eh_frame
and decodes the complete extent, checks all direct internal branch targets,
and validates the whole input digest. Existing source binding and callee-role
attribution are from `RE-007-hip3-disabled-state-codec-115`; the retained
420 family-1 target-interpreted traces are reused with an exact corpus hash.
No target instructions are executed or interpreted during this replay.

The sink models six external roles: header, text, timestamp, unsigned, byte,
and flag access. Header/text/unsigned success is 2; failures become
`[0x8000000000000000, word0, word1]`. Timestamp/byte success is
`0x8000000000000004`; all three error words pass through unchanged. On success
the native caller writes only one word; the safe API returns Ok without
inventing values for the two unused words. Every failure stops immediately,
leaving earlier sink effects intact.

Fields use opaque 12-byte timestamp projections and the full raw m byte;
no date parsing or boolean restriction is invented. Enum validity and stable
input fields are premises. Sink callbacks own formatting, allocation, buffer
writes and panic behavior. Native calling convention and concrete serializer
layout are not represented by this safe trait API.

## Reproduce

From repository root, offline, Python 3 with Capstone/pyelftools and rustc
1.95.0; compilation limited to two jobs:

```sh
python3 -B research/work-items/RE-010-i3920-dex-registry-rebuild-record-fallible/replay.py
(cd research/work-items/RE-010-i3920-dex-registry-rebuild-record-fallible && sha256sum -c MANIFEST.sha256)
git diff --check
```

The replay builds and tests the existing crate in debug/release, compiles
candidate.rs against its real rlib, then compiles the packet tests against the
candidate. No new Cargo crate or synthetic dependency graph is introduced. It compares 420 retained target
traces, sweeps 256 initial flags × four replacement flags × 11 callback
positions (11,264 schedules), and checks all 80,974 failure prefixes for those schedules. Another 88 cases test exact
success-tag boundaries and preservation of extreme opaque error words.
It compiles four candidate-source mutants in ignored work/ and requires their
tests to fail: cached flag, wrong disabled-key condition, reordered primitive
error words, and incorrectly wrapped aggregate errors. Host test executables
contain independently authored Rust only. Scratch logs preserve mutant failures.

## Results and limits

Exact verification and tool output are in checks.txt and offline.log. This is
a packet-local Rust recovery of call sequencing, not a new native-body match.
Raw compiler byte identity, native trait/callee ABI equivalence, relocations,
allocator and panic closure remain unmeasured. The existing compiled-body
registrations are neither changed nor credited to this implementation. No
normalization or target-byte transplantation is used. Target-wide and component
identity remain open; no gate or new coverage percentage is requested.

An attempted crate export failed make verify because prior immutable evidence
pins lib.rs. The authored export was removed and the candidate moved into this
packet; no prior evidence was changed. Integration remains outstanding.

Next question: supply a concrete fallible sink after its native writer layout,
allocation errors and formatting helper contracts have independent validation.

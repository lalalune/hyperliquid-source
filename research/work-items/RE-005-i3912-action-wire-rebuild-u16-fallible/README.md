# RE-005 #3912: fallible fixed-u16 TWAP encoder recovery

Component: action-wire; encoding only. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source snapshot is recorded in records.json. Independent MIT Rust; no captured
execution, emulation, networking, keys, signing or new dependencies.

## Increment and overlap

New `src/node115-twap-action-wire/u16_fallible.rs` supplies a complete safe Rust
operation for **0x3d51d10..0x3d51e9d**, with explicit allocator-policy refusal,
logical capacity and retained partial output. Its new validation exhausts all
65,536 u16 values on both success and payload-refusal paths and checks buffer
boundaries, request traces and malformed construction. This is new Rust
failure-contract validation, not a claim to discover the MessagePack format.

Existing RE-015-rmp-write-uint-b-115 modeled this helper in Python using target
instruction evaluation; that evaluator was neither run nor copied here.
RE-002-node115-rmp-encode-link already provides a linked published-rmp raw match
for this extent. The focused catalogue record preserves that prior result;
**zero new byte-coverage extent or compiler identity is claimed**. The earlier
u64 and string-failure worker recoveries are separate functions and untouched.
The missing increment addressed here is an independent, injectable Rust u16
operation with exhaustive byte-domain and allocation-refusal controls.

The existing library entrypoint is pinned elsewhere and remains unchanged.
The new source is built directly by replay; Cargo library integration is open.
No shared registry, old packet, generated file or gate is changed.

## Observations and inference

`records.json` and `observations.txt` preserve compact original byte ranges and
all instructions of the 397-byte body. Replay verifies the full target digest,
executable-section membership, exact .eh_frame FDE, all 108 decoded instruction
boundaries and structural CFG reachability. Calls are assumed returning for
CFG traversal; reachability does not establish branch feasibility.

ELF VAs are used throughout; file offsets are resolved from section headers.
The TWAP cancel FDE at 0x46abec0..0x46ac018 calls the unsigned dispatcher at
0x46abfa4 and 0x46abfde. Both calls target 0x3d517e0..0x3d51a52. Its comparisons
select this u16 helper for 256 <= value < 65536, through call 0x3d5184a.
The helper itself accepts the entire u16 domain and always emits three bytes.

Observed layout is capacity/pointer/length at +0/+8/+16. Full buffers request
max(8, twice capacity) before the marker; refusal returns 0 with no write.
The store at 0x3d51d37 emits cd and 0x3d51d46 commits length+1. Fewer than two
spare bytes then requests max(8, twice capacity, original length+3); refusal
returns 1 and retains cd. ROL SI,8 and a word store write big-endian payload;
length advances by two and return tag is 2. Successful growth installs the
requested logical capacity even if the host allocator rounds up.

Direct calls at 0x3d51d9c/0x3d51e1d target finish_grow 0x43bd550; defensive
reserve calls at 0x3d51e63/0x3d51e8c target 0x43bd910. The finish_grow layout
bound is pinned at 0x43bd56d..0x43bd580. For alignment one it excludes requests
above isize::MAX. Under valid vectors and a conforming allocator the defensive
reserve branches cannot be reached: the preceding accepted request supplies
the needed space. The safe type enforces these premises. Native corrupt
pointers, malicious allocator responses and allocator internals are excluded.

Names such as Writer and PayloadFailure are inferred labels. Status integers,
write order, request arithmetic and byte order are observations. This records
established semantics with new executable validation, not new target execution.

## Replay and results

From repository root, with Python 3, capstone 5.0.7 and rustc 1.95.0:

```sh
python3 research/work-items/RE-005-i3912-action-wire-rebuild-u16-fallible/replay.py
(cd research/work-items/RE-005-i3912-action-wire-rebuild-u16-fallible && sha256sum -c MANIFEST.sha256)
```

No required arguments, historical Git objects, network or prebuilt outputs.
Only independent Rust executables run. Sequential builds use edition 2024,
optimization 0 and 3, overflow checks enabled, at most two jobs. Repository
ELF/FDE parsers and the new source are hash-pinned in inputs.json. Exact selected
component/seed/catalogue records are copied into focused-inputs.json; changing
shared catalogue files are not pinned inputs. No inventory/literal conclusion
is changed, so make reproduce is not applicable.

Each build compares 147,902 complete records (bytes, status, logical capacity,
ordered allocation requests) against a separate static-transition oracle:
capacities 0..32, every prefix length, ten boundary values and three refusal
policies, plus all u16 values on success and payload refusal. Status counts:
330 marker failures, 66,166 payload failures, 81,406 successes. Outputs from
both builds match exactly. Empty byte strings and empty request traces remain
explicit empty fields in the comparison rather than being discarded.

The separate Rust test checks invalid buffer construction and seven arithmetic
layout boundaries, including exact isize::MAX, oversized required capacity
and doubling overflow without large allocations. Seventeen independently
changed instruction anchors and a truncated extent are rejected. Five rebuilt
Rust mutations (marker, endian, minimum growth, failure status, payload width)
fail the same comparator. The unused-variant warning on the failure mutant is
expected, preserved in validation.txt. No failing check was bypassed.

## Limitations and next step

This is a static-oracle differential, not execution against the target. No new
raw/normalized compiled-byte comparison, ABI equality, allocator closure,
unwind equivalence or whole-action/component identity is asserted. The oracle
is based on human interpretation of the pinned instructions; debug/release
agreement alone does not prove that interpretation. Large layout boundaries
are arithmetic checks, not allocation attempts. Next: integrate the tested
operation through the pinned library API and independently compare native
allocator/ABI behavior. No gate requested.

Final root replay plus two isolated copies under different absolute paths passed
with identical result JSON and output SHA-256
`56f578891b893ab3b74cb54f65db73c4ffa6522063e08db2defb7ca86712d1b4`.
The isolated roots contain only this packet, the new source, the two pinned
ELF/FDE parsers and a symlink to the authenticated target. No historical objects
or older packet is needed by replay. Initial `make doctor verify` passed
(10,684 manifests, 77,782 entries, one grandfathered row). Final `make verify` passed (10,685 manifests, 77,790 entries, one
grandfathered row), and `git diff --cached --check` passed after the correction
below. Full suite and catalogue remain assigned to the coordinator.

The first staged whitespace check rejected a trailing space on the operandless
RET observation. Observation rendering now strips trailing whitespace; the
instruction content and all comparisons remain unchanged. No commit was made
by that failed check.

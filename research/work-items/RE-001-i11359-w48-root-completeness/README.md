# RE-001 / #11359 / #3929: complete versus partial root composition

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: ABCI / storage. This standalone Rust reference joins the existing
ordered field schema, compact child layouts and reduction/hash implementation.
It closes a reference API gap: a partial reconstructed capture must identify
unavailable slots before a caller can obtain a complete root.

Source HEAD `c6364eedb9bd8f5c138ca20978c5ac06356b88bc`; fetched origin/main
`5978c354e7b99cf9945660656bae326472edcff3`. All eight inputs in
[inputs.json](inputs.json) were byte-identical between those revisions. No
existing source or evidence was edited. New authored code is MIT.

## Observations and reference policy

The reused static checks authenticate 606 checkpoint writer instruction pins,
the 74 input pointers, 16-field Locus grouping, 59 capture slots and sparse
reducer branches against the actual ELF. Slot zero represents the entire
Locus, slots 1–58 are Exchange fields, and the serialized Locus `aux` trailer
has no root pointer. Names are obtained from the reconstructed named writer
and independently compared with the authenticated writer records.

At ELF VAs `0x141a3b0–0x141a409`, the reducer advances 24 bytes and increments
the original index on both the vacant sentinel and returned tag-2 paths.
[reducer.txt](reducer.txt) retains GNU objdump bytes and operands without
operand normalization (trailing whitespace removed). The existing verifier checks those branches within the reducer
FDE starting at `0x141a250`, the 59-cell allocation in capture `0x4e34ce0`,
and the empty tag-1 result. These are reproduced facts, not new discoveries.

`reference.rs` wraps those established operations. `None` means unavailable
reconstruction, while `Some(Empty)` and `Some(Omitted)` are explicit native
outcomes. Missing inputs produce every missing native index and field name in
ascending order, before reduction or hashing. A present empty nested child
remains a value; it is neither missing nor omitted. **The missing-input error
is an authored reference API policy, not an inferred target error or wire
format.** No decoder or native pointer-validity claim is made.

## Results

The existing compact adapter supplies exactly slots
`12,13,15,17,23,24,25,26,27,38,46,50,55`; the remaining **46/59** slots are
reported explicitly in [measurements.json](measurements.json), including
Locus slot 0. This is availability through this adapter, not a census of all
recovered implementations elsewhere in the repository.

Two synthetic 0x42c8-byte materialized images exercise absent/present options
at slots 13 and 26, nested quantities at 26 and 27, a packed timestamp, finite
floating-point bits, u64 boundaries and Boolean fields. The independent,
hash-pinned Python reference compares all composition preimage bytes and
BLAKE3 outputs. The composition fixtures explicitly mark the other 46 slots
empty for this comparison only; no real-state emptiness is assumed. The
incomplete inputs themselves return no root.

Controls cover all 59 singleton missing positions, all 59 simultaneously
missing, all-explicit empty/omitted inputs, present empty nested children at
slots 0 and 58, sparse numbering, and dense-renumbering/nil-preimage
corruptions. Existing focused tests pass **11/11**: five compact fragment,
four named checkpoint and two top-level capture tests. `make doctor verify`
passed; doctor reports analysis ready and exact rebuild not ready.

## Reproduce

From repository root on Linux x86-64:

```sh
python3 -B research/work-items/RE-001-i11359-w48-root-completeness/replay.py
CARGO_BUILD_JOBS=2 cargo test --locked --offline -j 2 \
  --manifest-path src/node115-abci/Cargo.toml --target-dir work/w48/replay \
  --test compact_exchange_fragment --test top_level_root_capture --test named_checkpoint
(cd research/work-items/RE-001-i11359-w48-root-completeness && sha256sum -c MANIFEST.sha256)
```

Replay authenticates target and source inputs, reruns both prerequisite static
verifiers, builds the existing crate offline with at most two jobs, and links
the standalone probe using `rustc --edition=2024 -Dwarnings`. It checks against
the saved measurements and writes transient outputs only under `work/w48`.
Exact versions are in measurements: rustc/cargo 1.95.0, Python 3.12.3,
GNU objdump 2.42. The raw excerpt command was
`objdump -d -M intel --start-address=0x141a3b0 --stop-address=0x141a409 artifacts/node/115/hl-node`.
Baseline command: `make doctor verify > work/w48/doctor-verify.log 2>&1`.
Focused results and static verifier output are retained in `checks.log`.
No new inventory/literal interpretation; `make reproduce` is not applicable.
Full suite/catalogue remain assigned to the coordinator.

## Limits and next question

No hashing, child visitor, serialization or native omission step was
reimplemented. This is logical composition validation, not machine-code
identity, whole helper/relocation closure, checkpoint execution, certificate
validation or agreement with a recorded state root. No captured executable
was run. No gate is advanced. The full issue remains open: a documented real
checkpoint, complete slot implementations and authorized recorded root inputs
are still required. Next connect established child producers for the listed
46 missing slots, retaining unavailable as a distinct state until each
producer is validated.

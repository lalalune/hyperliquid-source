# RE-007 #3916 · Perpetual event growth on Linux x86-64 node #115

Base `1ea8993f74015a72e62f4db038bac89fd5754044`, worker part-risk-16.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui

Proof of change: One new candidate for the coordinator, Rust alloc
`RawVec::grow_one` at `[0x59630a0,0x5963104)`, FDE 0xfbb160.
Body SHA-256 `04ae92c671d6a2b1d705f0186f35547d2540a5b5a69cb8d327882555236b1e1c`.
The base catalogue has no overlapping window. The 712-byte spot sibling
at 0x5962310 already belongs to foundation. This candidate is also a
sysroot dependency reached from risk. No registry or gate changed.

Test results: 9 crate tests passed, including seven capacity cases in
`src/node115-oracle-nested-keys/src/event_vec.rs`. One complete compiler
section agrees at 95/100 bytes before placement and 100/100 after, zero
masks. The independently compiled spot section placed at the same VA
disagrees at +46. Flipping the low bit of the target je displacement in
memory disagrees at +63. Both controls require the exact mismatch set.

Runtime logs: [static comparison](results.txt) and [crate stdout](tests.txt).
Run at repository root with the authenticated ELF and work directory.

```bash
set -eo pipefail
d=research/work-items/RE-007-node115-part-risk-16-proof
make doctor
make verify
python3 "$d/verify.py" | diff - "$d/results.txt"
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-oracle-nested-keys/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Observed instructions and placement

Both 955-byte visitor ranges decode through their FDE ends. At 0x5a180c1
and 0x5a18481 the call through relative slot 0x64e5a28 runs on equality
of [r14+16] and [r14]. The unequal branch skips the call to the multiply
by 696. Growth doubles [rdi], selects at least four, passes alignment 8
and size 696, then on success stores the new pointer and capacity before
returning. The error branch at +62 skips both stores to +84 and ends
in a call through 0x64df498. See the prior
[event growth analysis](../RE-007-node115-nested-key-iterator-source/event-growth/README.md)
for visitor attribution and allocator context.

The verifier follows the compiled wrapper's grow_one relocation to select
the section. It applies only the object's two RELA records using destination
plus addend minus field VA. PLT32 at +54 binds to the previously placed
[finish_grow](../RE-002-node115-alloc-vector-link/README.md) at 0x5963650.
GOTPCREL at +96 binds to the slot resolving to
[handle_error](../RE-001-node115-reserve-growth/README.md) at 0x141e264.
Both callee hashes and both dynamic slots are checked. The local build's
175-byte finish_grow differs from the 233-byte target dependency. This
is a section placement using prior identities, without a whole-link claim.

## Interpretation and limits

The crate uses std only. lib and native_filter project keys and cursors,
dispatch removes rows and builds events, perpetual and spot supply status
projections, and event_vec separates requested layout from host storage.
The witness uses arrays to instantiate Vec push with observed sizes and
alignment. It establishes neither the original event type nor identity of
the projected host Vec, visitors, status builders or economic semantics.

Default optimized compilation with only two aligned shapes yielded 43-byte
growth sections. A byte-aligned address shape keeps alignment variable.
LLVM inline threshold 100 was selected experimentally to inline amortized
growth while retaining the finish call. Original build flags remain unknown.

The product check at 0x5963664..0x596368a combines unsigned overflow with
a limit of 2^63 minus alignment. An initial test tried an old capacity of
floor(usize::MAX / 1392) + 1 and failed the old Layout precondition.
That input is outside the model. The final test uses valid old layouts
up to floor((2^63 - 8) / 696) without requesting huge allocations.
No captured code was executed.

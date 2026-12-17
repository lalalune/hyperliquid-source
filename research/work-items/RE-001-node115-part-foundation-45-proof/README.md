# RE-001 #3906 foundation 45 — overlapping scalar buffers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 919b287a3862753dd12f04ad84b687978d2d14cb. Files limited to this packet and
`src/node115-scalar-reduction`. Question — which bytes survive when
the 32-byte source, result and four-byte overflow field share storage?

## Observations

[Offline trace](offline.log) uses ELF VAs and Capstone x86-64 detail mode.
The verifier checks the shared zR CIE encoding and decodes four actual
PC-relative FDE records, then decodes linearly from each entry. The two
336-byte callers each have two direct calls to their corresponding leaf.
These are focused xrefs only. Both 285-byte leaves match the [prior
packet](../RE-001-node115-scalar-reduction/README.md) body hash without
masks. Each has 83 instructions, one conditional edge skipping the last
dword store, and one return. No new registerable bytes.

At 0x632169c through 0x63216bf the qword reads at RSI offsets 24,16,8,0
alternate with byte-swapped stores at output offsets 0,8,16. The fourth
load precedes all four final limb stores. The optional dword comes last
at 0x6321798. The second copy has the same schedule.

## Interpretation and limits

Each preliminary store uses the most recently loaded word. The remaining
arithmetic sees the same registers as a disjoint run whose input comprises
the four words actually read. This follows because the only data reads
are those four loads and no earlier flag store occurs. The verifier uses
the prior disjoint arithmetic result (remainder and threshold), Python
integers and the decoded memory schedule. It does not rerun the solver.
It assumes ordinary valid memory disjoint from the helper stack and code,
without concurrent changes. It makes no claim that callers use overlapping
buffers or that the upstream source API permits them.

The new standalone Rust module overlap.rs calls the existing dependency-free
reduce_be after staging the actual loads. Its reduce_into preflights ranges before writes.
An initial lib.rs and README.md edit failed make verify because the prior
packet pins both files. Both were restored. Include overlap.rs explicitly
as in tests/overlap.rs. It is not exported by the pinned library.
Failure without mutation is a safe wrapper choice. The library corpus test
and tests/adversarial.rs retain value coverage. tests/overlap.rs checks
in-place readback and invalid offsets. probe.rs compiles the actual lib.rs.
Only reconstructed Rust runs. ABI, fault behavior, return registers, timing,
whole callers, independent compiler identity and component gates remain open.

## Evidence

- Change types: non-ui
- Test results: Debug and release each pass six tests. Run from repository root.
- Proof of change: Six 32-byte inputs (ascending bytes, zero, n−1, n, n+1,
  maximum) × 65 output displacements from −32 through +32 × 37 flag placements
  (absent, disjoint, all 35 overlapping the result). All 14,430 complete
  128-byte buffers match. Snapshot reduction differs in 167 of 390 absent-flag
  cases. Changing the second early store displacement from 8 to 9 in a private
  body copy and decoding again gives 3,324 mismatches independent of digest
  rejection. The trace records a concrete in-place counterexample.
- Runtime logs: [offline.log](offline.log) and [tests.log](tests.log).

```sh
P=research/work-items/RE-001-node115-part-foundation-45-proof
S=src/node115-scalar-reduction
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path $S/Cargo.toml
cargo +1.95.0 test -j2 --offline --locked --release --manifest-path $S/Cargo.toml
python3 $P/verify.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

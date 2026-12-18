# RE-007 / #3916: Clearinghouse optional floating-payload reader

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision: `2508a081da`. ELF virtual addresses throughout.
Scope: previously uncompared upper-half FDE `0x3eed650..0x3eed6c4` (116 bytes).
Intended files: this evidence packet only. No acceptance gate or registry change.

## Observations

The inventory's instruction-validated whole-text rel32 scan finds one caller,
Clearinghouse decoder `0x407a530..0x407eec3`, at `0x407e401`. The verifier
rechecks its `struct Clearinghouse` text reference at `0x407bd45` through
`0x647d450` to `0x7c3f39`; proximity does not establish this attribution.
Computed function pointers are outside the caller scan.

The target calls FDE `0x3f4cb30` at `0x3eed660`. Its stack result has a byte
error tag at +0 and payload at +8. Tag 1 writes output tag 2 and forwards the
payload. Otherwise byte +1 controls whether another element is read. Zero
writes output tag 0 without writing its payload. Nonzero calls FDE `0x4125410`
at `0x3eed690`, passing the qword at sequence+0. That result has a dword tag:
1 forwards an error, otherwise its +8 payload is copied with MOVSD and output
tag 1 is written. All paths return void at the machine boundary. No other
external branch, literal, GOT operand or vtable reference occurs in this FDE.
`records.json` pins every instruction and both incoming/outgoing call sites.

## Inference and independent reconstruction

The control flow is consistent with `Result<Option<f64>, error>` over a sequence
access adapter. MOVSD alone does not establish the original source type as f64;
the exact error type and private field name remain unknown. The Rust crate in
`rust/` is an independently authored, MIT-licensed layout hypothesis with two
external helper boundaries. It is not a recovered serde implementation.

Two clean Rust 1.95.0 builds using `cargo +1.95.0 rustc --offline --locked
--release --lib`, opt-level 3, panic abort and static relocation model produce
identical **93-byte** bodies. The target is **116 bytes**. This is a retained
negative comparison: the source combines output stores, uses a larger stack
frame and does not reproduce the target's separate returns. There are no
normalization masks or copied target operands, and no new byte-window credit.
Compiler-emitted source RELA records name `next_present` and `read_float`;
the proposed bindings are exactly `0x3f4cb30` and `0x4125410`. Because the
bodies differ, these bindings are not a relocation-qualified identity claim.

The first callee is already registered as vendored-crates in
`node115-rmp-json-w13-3f4cb30`. The second has no overlapping comparison at this
snapshot. This adapter may itself be generic serde dependency code; association
with a risk caller earns no first-party credit. CFI, LSDA, helper behavior and
whole-component denominator/equivalence remain open.

## Reproduction and evidence

Run `python3 research/work-items/RE-007-node115-risk-option-reader/verify.py`.
It authenticates the target, FDE, every instruction, both exact callee starts,
caller instruction and type text; scans incoming references; rejects seven
corruptions; reports registry overlaps before and after the two isolated builds;
and runs `cargo +1.95.0 test --offline --locked`. `offline.log` preserves the
commands, compiler version, emitted disassembly and RELA, hashes and results.

The Rust test checks absence, first-helper error, second-helper error, and value,
including exact negative-zero bits and that no payload helper is called on
absence/error. Helpers are controlled test substitutes: passing these tests
validates the hypothesis implementation, not target execution or equivalence.
The captured binary was only read. No connected REA tool was available; native
objdump, ELF/FDE parsing and Capstone supplied this bounded static analysis.

Seven negative controls reject changed bounds, digest, an interior helper,
a different valid helper FDE, an omitted outgoing edge, a shifted caller site
and a changed branch tag. Both overlap checks are empty. No old evidence,
registry, denominator or gate is modified.

## Checks and remaining work

Packet verifier, two clean builds and the one Rust branch test pass.
Repository check logs accompany the packet. Initial `make verify` failed on an
existing `RE-001-i11358-w11n11-metadata-content-gate/repository-test.log.gz`
manifest mismatch; that evidence is preserved without repair.

Next: recover the `0x4125410` payload reader and its concrete error ABI before
claiming the optional reader's byte identity. Risk remains 3/4 gates with
identity false and `total_function_windows` null.

Validation details: `make reproduce` passed. The focused runner passed all 11
tests in `test_risk_function_inventory_115.py`, `test_risk_closure_115.py` and
`test_byte_window_overlaps.py` after `make fde-index` supplied the missing ignored
index. The initial missing-index failure is retained. The complete `make test`
run was interrupted during file 21 of 3,475 and is not claimed to pass; its
partial output is retained compressed. `make catalogue` regenerated stale base
outputs as well as this packet count; unrelated generated changes earn no
credit for this work.

After regeneration, `make catalogue-check` passes (see catalogue-check-after.log).

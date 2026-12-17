# RE-012 mode-2 alerter staging request

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `668c13ddd998bc0e9db55a06ccbda615a52929d4`. The truncated public
constant surfaced during review of #11149. This independent reconstruction
follows the descriptor left open in the parent packet. It adds an offline
method on `TimeLockInput` in `src/node-runtime/src/firewall.rs` and the
integration test `src/node-runtime/tests/time_lock_request.rs`.

## Static observations

* At 0x5a6a446 and 0x5a6a449 the 24-byte record receives chain and kind at
  offsets 16 and 17. The 0x5a6a45d call takes the record in RDX and
  0x64b87e0 in RCX. The descriptor contains size 24, alignment 8 and a
  relative relocation at +24 to 0x5a35f50.
* That entry saves RDI in R12. The 0x5a35fb6 comparison tests byte +17
  against zero. Both CMOVNEs use this comparison. For zero, RSI and RDX
  select 0x93add8 and 31. Otherwise they select 0x93adf7 and 51. The
  slices are adjacent. The old 23-byte prefix drops `_FOR_USE` and a
  32-byte read would include the next slice's leading `v`.
* 0x5a35fdc loads a dword from +16 into EDI. The 0x5a35fe1 call through
  0x64e1378 resolves to 0x15880c0. That helper saves EDI in EBX and the
  selected pair at stack offsets 0xd8 and 0xe0. It passes the pair via
  0x15ebba0 to the formatter at 0x158810d with program
  `c0 07 2f616374697665 00` (0x433785). The result is the selected
  directory plus `/active`, 38 or 58 bytes. 0x1588136 zero-extends BL
  before indexing the source tables, excluding the adjacent kind byte.

The model returns the logical chain and source-relative path. The parent
packet identifies the chain/kind fields. The two local indices do not
participate in this selection. Scheduler dispatch, source resolution,
transport, parsing, retries, diagnostics and later comparisons are outside
this projection. The static trace checks selected FDEs, relocations and
operands. No captured execution, live requests, normalization masks, native
equivalence or completion gate are claimed.

## Reproduce

From the repository root with Python 3.14.10, Capstone 5.0.7 and Rust 1.95.0.

    p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/alerter-inputs/staging-request
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -B "$p/trace.py" | diff - "$p/static.log"
    rustfmt +1.95.0 --edition 2024 --check src/node-runtime/{src/firewall,tests/time_lock_request}.rs
    cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test time_lock_request

`tests.log` retains the test output from the first `running` line onward.
The first test alone (lines 1–7) on the base failed with 23 vs 31.
In a scratch copy, inverting `if self.publisher` to `if !self.publisher`
in the patched method failed with 58 vs 38. Both tests passed after
restoration, including 24 combinations of chain, kind and index ordering.

### Integration on f2247832db

The [locked build](integration.log) stopped before compiling the target
test. The lockfile lacked both local dependencies declared by
node115-digest-vote-admission since a140cb27c8. Offline Cargo resolution
added the existing reference-handoff and support-gate edges. No package
versions changed. The same locked test then passed.

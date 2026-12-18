# RE-009: Gate the payload on the newest completed checkpoint

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `7b3b0d7b89634e1719a26e6a85e25bc9757b8395`. This packet covers
only the existing `DbHome::load_latest_checkpoint_with_payload_file` boundary
used by offline startup. It does not change checkpoint roots, native RocksDB
recovery, or the shared node engine.

## Bounded question and observations

If height 200 has a valid completion marker but lacks `checkpoint.bin`, while
height 100 is complete and has that payload, may selection skip 200 and restore
100? The reconstructed local policy answers no at this selection boundary.
Native #115 missing-payload fallback behavior is not established by this packet.

The complete FDEs `0x4468e30..0x44699c0` and `0x59ffa30..0x5a007bb` each call
the numeric path provider with an empty suffix, then make exactly two calls
through regular-file predicate slot `0x64e0950`: one for the global completion
marker and one for the typed EVM marker. The typed path formatter receives
selector 2. No payload-file admission probe appears in either scanner. Earlier
packets identify these marker paths and the canonical numeric row order; this
packet checks the relevant calls directly rather than inferring semantics from
names or unwind membership. These observations establish marker-complete row
discovery only; they do not identify an outer latest-payload selection policy.
Other consumers can apply their own predicates after the scanner returns.

The previous Rust helper applied `find` across completed rows with the payload
predicate. It therefore silently chose older height 100. The reconstructed local
helper now selects the newest completed row first and then requires the requested
regular file. A missing newest payload returns
`UnableToLoadAnyCurrentCheckpoint`. This fail-closed local policy prevents an
older state from bypassing the existing engine payload read; it is not a claim
that native #115 uses the same fallback policy.

## Validation and limits

The new synthetic regression failed before the code change with
`Ok(Candidate { height: 100, .. })` and passes afterward. Existing success and
missing-payload cases remain covered. The integrated `hl-node` fixture now also
requires startup to reject a newest payload-shaped directory rather than restore
the valid height-0 checkpoint. `verify.py` authenticates the target hash, both
exact FDE extents, five instructions per scanner, the two marker-probe slots,
and the reconstructed Rust selection order. Only static target parsing and
locally built code are used.

This establishes marker-first scanner behavior and the reconstructed local
selection order, not native missing-payload fallback policy, native
`checkpoint.bin` format compatibility, checkpoint integrity, decode-failure
fallback, full restart
behavior, whole-node equivalence, or any byte-identity credit. Filesystem races,
allocation failures, symlink policy beyond the existing predicates, downstream
payload decoding, and native #115 state compatibility remain unproven.

From the repository root:

```sh
python3 -B research/work-items/RE-009-node115-latest-checkpoint-payload-gate/verify.py
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --test adversarial_storage_115
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --test integration
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --test checkpoint_home
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test checkpoint_payload_type
```

This packet does not advance any component acceptance gate; see the generated
progress records for current totals. See `validation.txt` for the original Linux
commands and results and `windows.txt` for the authenticated target data.

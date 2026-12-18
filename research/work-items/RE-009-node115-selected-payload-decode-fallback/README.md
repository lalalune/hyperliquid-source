# RE-009: selected checkpoint payload decode and tagged fallback (node #115)

## Scope and result

This packet follows the local payload reader after a newest marker-complete checkpoint has been selected.
It answers the corruption/truncation control-flow question statically, without executing the captured node,
changing storage selection, opening network connections, or modifying native RocksDB recovery.

- Component: local checkpoint payload read/decode and its caller/materialization path.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`.
- Full target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `c93864ce112dab08950d4817b8d5b641dfe4c90c`.
- Claim status: exact FDE and instruction facts are observations; names such as `reader`, `caller_loader`,
  `fallback`, and `intermediate` are inferred roles. No runtime or whole-node equivalence is claimed.

**Established:** a native RMP read/decode error on the selected regular payload file reaches the caller's error
join, which constructs `0x8000000000000003`. The classifier routes that value to `0x2cc1489`. The successful
reader path can also reach the same construction when the result of `0x25d3f20` is
`0x8000000000000000`. None of the recorded error edges calls an older-checkpoint selector before this join.

**Not established:** the later semantic meaning of tag 3, what externally visible state it materializes, and
whether native startup ultimately succeeds, stops, or obtains state elsewhere. In particular, this packet does
not claim that tag 3 is an error return, a genesis reset, or an older-checkpoint retry.

Unsupported versions remain a separate unresolved linkage. A metadata checker at `0x595aff0..0x595b1a0` has an
equality comparison at `0x595b108`, and a snapshot guard at `0x15a20a0..0x15a37fe` rejects a newer state version
at `0x15a2219..0x15a221d`. Neither version-check FDE start is a direct call target in the three inspected local
FDEs. That limited negative result does not exclude indirect calls, wrapper paths, or checks elsewhere, so no
native unsupported-version fallback behavior is claimed.

## Static observations

1. The caller checks the payload's regular-file predicate through the slot at `0x2cc1232`; a false result joins
   `0x2cc1261`. A true result calls reader `0x26a3610` at `0x2cc1249`.
2. Reader FDE `0x26a3610..0x26a392c` calls RMP decoder FDE `0x1b44f30..0x1b463a7` at `0x26a38aa`.
   It requires output byte 9 at `0x26a38af`; every other tag reaches error adapter `0x26a4020` at `0x26a38e6`.
3. Caller/loader FDE `0x2cc1120..0x2cc971b` tests reader status bit zero at `0x2cc1251`. An odd/error result
   joins `0x2cc1261`, then `0x2cc1279`; `0x2cc1283` forms sign-tag 3 and `0x2cc129c` stores it at offset
   `+0x18` of the intermediate record.
4. At `0x2cc145b..0x2cc1483`, a negative tag is XORed with `0x8000000000000000`, two is subtracted, and values
   below two take `0x2cc1489`. For tag 3 the computed value is 3 and the index is 1, so this arm is selected.
   Tags 4 and 5 are independent negative controls for the branch model and take `0x2cc151a`.
5. On the successful reader arm, `0x25d3f20` is called at `0x2cc15de`. A result unequal to the sign sentinel goes
   to `0x2cc195d`; equality goes through cleanup to `0x2cc1644`, which jumps to the same tag construction at
   `0x2cc1279`.

`windows.md` records the exact inspection ranges and key instructions. `verify.py` checks the target digest,
all five exact FDE extents, 28 instruction facts, the classifier branch and negative controls, and the limited
direct-version-call absence. It uses the repository ELF/FDE parsers and Capstone, and never runs the node.

## Reconstruction-only offline regressions

`src/hl-node/tests/checkpoint_payload_decode.rs` creates independent temporary directories containing a valid
height-0 checkpoint followed by a valid height-1 checkpoint. Three tests then damage only the newest selected
checkpoint:

- truncate `checkpoint.bin` and require `EngineError::Codec`, not successful restoration of height 0;
- XOR every compressed payload byte with `0xff` and require `EngineError::Codec`, not older-state restoration;
- replace `abci_state_meta.json`'s numeric `hardfork_version` with `u64::MAX` and require
  `EngineError::StateHardforkNewer`, not older-state restoration.

These tests document **current Rust reconstruction behavior only**. They do not implement or validate native tag
3, do not establish native unsupported-version linkage, and are not native restart-compatibility tests. They do
not depend on the separate `DbHome` selector work.

No production implementation is included: connecting the reconstructed native tag-3 fallback would require
integration in `src/hl-node/src/engine.rs`, which is outside this increment's allowed scope. The reconstruction
currently returns errors in these cases; native startup's later fallback semantics remain open.

## Reproduce

From the repository root:

```bash
python3 -B research/work-items/RE-009-node115-selected-payload-decode-fallback/verify.py
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test checkpoint_payload_decode
cargo test --release --offline --locked --manifest-path src/hl-node/Cargo.toml --test checkpoint_payload_decode
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_restore_verify
cargo test --release --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_restore_verify
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test startup_hardfork
cargo test --release --offline --locked --manifest-path src/node115-abci/Cargo.toml --test startup_hardfork
```

The actual command outcomes are retained in `validation.txt`. No progress gate is requested. Native tag-3
integration, unsupported-version linkage, native restart compatibility, and whole-node identity remain open.

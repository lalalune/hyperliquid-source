# RE-012 #3927 restart timestamp difference on node #115

Change types: non-ui

The initial isolated tests used 9cfee5563a55e8444c160e61a720e639ebd844e3. The integrated probe tests the existing ReadyInputs::from_stamps at 2fa41af074379a164f76d22bfc6079c9053df532 with the added transition tests. The initial Linux AMD64 replay used rustc 1.95.0 (59807616e), Capstone 5.0.7 and pyelftools 0.32. Target artifacts/node/115/hl-node SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Proof of change

The probe feeds the saved and current packed values to ReadyInputs::from_stamps and checks the exact elapsed binary64 result or the exceptional classification. The transition tests then pass this value through Machine::poll with scripted ports. Across midnight, 600 seconds minus one nanosecond and exactly 600 increment 7 to 8. One nanosecond above resets to 0.

Static observations in offline.log use image VAs and half-open ranges. The verifier decodes actual .eh_frame records and checks exact instruction bytes without masking. Within [2aeaef0,2af0654), the call at 2aeff31 writes through a supplied stack destination by inference. The caller copies frame +110 and +118 into a second temporary, passes the two addresses in RDI and RSI and calls through 64e0fc0 at 2aeff63. R_X86_64_RELATIVE resolves to 162a290. The helper FDE [162a290,162a42b) has a normal ret at 162a41d and two zero branches to 162a41e with a separate indirect call.

- Arithmetic shift by 13 and bits 4..12 select the signed year and ordinal by inference. The reciprocal multiply divides by 400 with negative remainder correction. Table 46bcaa matches all 400 cumulative leap counts. Both zero checks use the within-cycle sum before adding cycles. Rust represents this exceptional exit as None.
- At 162a34b the +4 words compare unsigned. A larger first word with second +8 at least a billion adds one second. A smaller first word with first +8 at least a billion subtracts one. The +8 difference uses a signed high product and negative remainder adjustment. RAX includes 146097 days per cycle and 86400 seconds per day. EDX holds the nonnegative remainder.
- At 2aeff69 negative RAX and positive EDX shift the pair toward zero. Signed conversions, division by 1e9, addition, max with zero and an infinity check feed the store at +128. The input widths bound whole seconds below 2^45 in magnitude, so infinity cannot arise here. A negative Euclidean quotient always clamps to positive zero. At 2aeffc2 the strict above branch skips the saturating increment before the +b0 store.

Candidate for coordinator review is the normal subtraction path [162a290,162a41e) and conversion [2aeff69,2aeffc0). The surrounding comparison and state transitions are context from RE-015-node115-restart-threshold-source. No registration, compiler identity, coverage or gate claim. Calendar names are inferred. Raw synthetic words include values whose runtime validity is unknown. Clock acquisition, exceptional handler, parser, message construction and scheduler remain external. No captured executable was run.

## Test results and runtime logs

From the repository root with work/ available, replay the offline comparison and tests.

```sh
p=research/work-items/RE-012-node115-part-node-runtime-11-proof
python3 "$p/verify.py" > work/runtime11-replay.log
cmp "$p/offline.log" work/runtime11-replay.log
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-restart-threshold/Cargo.toml --target-dir work/runtime11-target
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

tests.log records the nine tests from the initial isolated run. The integrated comparison retains the full offline.log and exercises the current crate directly. offline.log records 150 decoded instructions and 26,513 matches including two exceptional edges. The Python reference uses the captured table and signed multiply-shift arithmetic independently of the Rust calendar formula and Euclidean division. The comparison checks binary64 bits or exceptional classification against a static interpretation, with no runtime oracle. Changing JA to JAE in an in-memory copy fails the branch check even with its target unchanged.

Before edits, make doctor passed and make verify authenticated artifacts and imports then stopped at verify_packets: Packet file digest mismatch: probe.rs. Boat's initial upstream update timed out and left unrelated files in the checkout, including a mismatched RE-001-node115-part-vaults-05-proof/probe.rs. The interrupted update was preserved in a local stash. After rebasing, make doctor and make verify passed. No unrelated changes are included.

The integrated check against 2fa41af074379a164f76d22bfc6079c9053df532 ran on macOS arm64 with Rust 1.95.0, Capstone 5.0.7 and pyelftools 0.33. The target remained the pinned Linux x86-64 ELF. The check runs only local Rust and static inspection. The retained Linux comparison logs use pyelftools 0.32.

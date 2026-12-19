# RE-002 (11389): revm CallOutcome drop glue

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: no captured binary was run and nothing touched the network.

## Result

One complete `.eh_frame` `.text` FDE, **0x4357a90 (256 B, 224 B raw-equal)**, matches
`core::ptr::drop_in_place::<revm_interpreter::interpreter_action::call_outcome::CallOutcome>` built
from unmodified revm 41.0.0 crates in every byte outside 4-byte relocation fields. The relocation fields
stay masked, and none were filled from the target. The window is newly registered (id
`node115-i11389-calloutcome-4357a90`) with `component: evm` and `dependency: vendored-crates`
(`vendored-crates:revm-interpreter`), so it is upstream code with no first-party credit.

The census compared the bodies with every uncompared node 115 FDE of the same length; only 0x4357a90
matched. Both library callees agree with the functions node 115 calls at the same sites: the
`Vec<alloy_primitives::Log>` drop at 0x4357180 (239 B) and the `alloy_primitives::Log` drop at 0x3d8e8d0
(57 B), both registered by other packets (`census.json`, `calls`).

## Observations

- 0x4357a90 drops a `Bytes` at +0x18 first (vtable call), then a vector of 0x50-byte elements at +0. Each
  element frees a 32-byte-stride vector and then drops a `Bytes`. `CallOutcome` declares
  `result: InterpreterResult` (whose `output: Bytes` comes first) before `precompile_call_logs: Vec<Log>`.
  Rust drops fields in declaration order, and the layout puts the `Vec` first.
- The 34-B function 0x43565a0 picks between the two variants of a niche-encoded enum (capacity
  `i64::MIN` drops one `Bytes` at +8, any other value tail-calls 0x4357a90). That fits
  `revm_handler::frame_data::FrameResult { Call(CallOutcome), Create(CreateOutcome) }`. It is **not
  matched**: our `FrameResult` drop inlines the `CallOutcome` drop (288 B).

## Build settings that decide the bytes (logged)

- `codegen-units = 3` in the harness (2 and 4 give the same 256-B body). With the default unit count the
  `CallOutcome` drop calls the `Vec<Log>` drop out of line (66 B); see the controls in `offline.log`.
  The unit count is a build device for this one-crate harness, not a claim about node 115.
- `bytes` pinned to 1.11.1 (the release found for node 115 in RE-002-node115-data-objects). With 1.12.2
  the `Log` drop is 51 B and the `CallOutcome` drop 271 B.

## Unknowns

Which node 115 code instantiates the `CallOutcome` drop. Its direct callers (0x433e7a0, 0x4345480,
0x4320530 and others) are large revm frame and handler bodies that were not compared.

## Reproduce

Rust 1.95.0, Python 3.11+, the offline crate cache with the crates locked in `harness/Cargo.lock`.

```sh
p=research/work-items/RE-002-i11389-revm-call-outcome-drop
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py --verify
CARGO_TARGET_DIR="$TMPDIR/oc" python3 -B $p/census.py --verify --rebuild
python3 tools/run_tests.py --only tests/test_i11389_revm_call_outcome_drop_115.py
```

`offline.log` holds the commands and outputs behind every number above, including the controls.
Upstream revm code keeps its MIT license (`licenses.json`); the harness and scripts are MIT.

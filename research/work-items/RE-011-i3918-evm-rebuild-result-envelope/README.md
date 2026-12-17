# RE-011 #3918: Rust read-precompile result envelope

- Component: `evm`; target Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`, `/home/user/jobs/6`.
- Bounded gap: the active `node115-read-precompile-result` crate implemented
  names only. Recover the serializer envelope, including exact reservation
  boundaries, helper order and error propagation, in independently authored Rust.
- Scope excludes alt-chain files, full value writers, allocator internals,
  native ABI, integration and whole-node identity. No gate change.

## Overlap and source basis

Reviewed `research/components.json`, the EVM catalogue and seed catalogue
(which has no inferred address seeds), both active result-name crates,
`evm-call-outcome-codec-115`, the precompile routing `read-dispatch-outcomes`
packet and `RE-011-i3918-evm-relocations-raw-equal`. The latter covers visitor
expecting/name and selector bodies, not this serializer. No `0x5af5570` entry
was found in the byte-window shards. Existing serializer evidence supplied a
static interpreter and Python model, but no active Rust envelope implementation.
New code is MIT and independently authored from target observations; no inferred
proprietary source or transplanted code is used.

## Evidence

All addresses are ELF VAs. `static_evidence.py` authenticates the whole capture,
checks the actual FDE `[0x5af5570,0x5af5af6)`, and independently decodes all
1,414 bytes into 351 Capstone instructions. `observations.json` retains 56
control-transfer records with original bytes, jump-table bytes and destinations,
and the validated direct caller at `0x53138ef` in FDE
`[0x5313860,0x53139a2)`. This is a bounded CFG/call analysis; the E8/E9 scan does
not establish indirect caller closure or ownership of every caller instruction.

Observed four-arm table at `0x93d260`: Ok, OutOfGas, Error, UnexpectedError.
The input tag is at +0, gas at +8, bytes-helper input at +0x10. Ok writes a
one-entry map and `Ok`, then a two-element array or map depending on the valid
boolean at serializer +0x1b. In map mode the keys are `gas_used`, then `bytes`.
The three unit variants serialize only their fixstr names.

The envelope calls `0x57cfd20` at `0x5af575e` and `0x531cd60` at `0x5af57cb`.
The gas writer's failure pair is prefixed with `0x8000000000000000`; the bytes
writer's three error words pass through unchanged. Both preserve already
appended output. Reservation calls to `0x5963a10` occur only when spare capacity
is smaller than the next write, including separate marker and name writes.
Writer roles are inferred from key names, arguments and prior packet analysis;
their actual encoding and allocation behavior are not established here.

## Implementation and replay

`src/node115-read-precompile-result/src/envelope.rs` supplies a typed four-variant
input, `EnvelopeWriter` helper boundary and `write_envelope`. The existing crate
exports the module; Cargo dependencies and lockfile are unchanged. The trait
requires valid length/capacity, a reserve operation that satisfies the requested
space or does not return, and helper writers that manage their own space.
The growth algorithm and synthetic helper marker bytes belong only to the
comparison harness, not the implementation. Invalid bool/tag representations
are excluded by Rust types, as they are outside the observed defined domain.

From the repository root, offline, with Python 3.12, Capstone 5.0.7 and
rustc 1.95.0 (`59807616e`):

```sh
p=research/work-items/RE-011-i3918-evm-rebuild-result-envelope
python3 "$p/static_evidence.py" > work/worker34/observations.json
python3 "$p/replay.py"
python3 -m unittest tests.test_evm_call_outcome_codec_115
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-read-precompile-result/Cargo.toml --target-dir work/worker34/cargo
CARGO_BUILD_JOBS=2 cargo test --offline --locked --release --manifest-path src/node115-read-precompile-result/Cargo.toml --target-dir work/worker34/cargo
cargo fmt --manifest-path src/node115-read-precompile-result/Cargo.toml -- --check
make doctor verify > work/worker34/doctor-verify.log 2>&1
make reproduce > work/worker34/reproduce.log 2>&1
```

Replay regenerates the oracle from authenticated original instructions, compiles
the Rust implementation twice with `--edition=2021 -C opt-level=3`, and compares
2,112 cases. Only newly authored Rust runs natively; the capture is statically
interpreted with helper stubs. Exact compared fields: appended bytes, reserve
calls, final length, result words and writer-call order/arguments. Two library
build hashes agree. All cases match; `report.json` records source/output hashes.
`selected-target-cases.tsv` retains ten compact original boundary/error rows.
The full fresh output remains under ignored `work/worker34/result-envelope`.

Four separately compiled wrong implementations are rejected: inverted header
(672 mismatches), reserve-on-equality (139), wrong gas-error tag (96), swapped
unit spelling (480). The prior oracle's 27 tests also pass, including target-byte
corruption and wrong-digest controls. Debug/release crate suites each pass all
five tests; formatting, doctor/verify and reproduce pass.

## Results and limits

This adds executable Rust envelope semantics where only a name codec existed.
It is a helper-stubbed semantic comparison, not a machine-byte identity result:
no normalized-byte masks, relocated code, linked placement, native ABI or
whole-ELF claim. Native calls, data, relocation placement and complete helper
behavior remain open. Capacity overflow/OOM and real helper partial-write
behavior are not exercised. No full-scope completion is claimed.

The initial `git pull --ff-only origin main` failed with
`fatal: fetch-pack: invalid index-pack output` (exit 1); bounded
`git fetch origin main` attempts timed out (exit 124, 60 and 30 seconds) without output. Current
main freshness is therefore unverified; the base above is the exact inspected
checkout. No push, rebase, external message or captured execution was performed.
The next concrete question is the complete gas/bytes writer implementation and
its error/layout contract, followed by a compiler-produced native comparison.

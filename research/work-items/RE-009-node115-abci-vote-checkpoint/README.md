# RE-009 · ABCI #3923 · Named Exchange vote fields

- Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `artifacts/node/115/hl-node`.
- Reference commit `3ec973d625a1aced38545d4d46000651ed099323`, with the accompanying named checkpoint core and this module in a private offline build. The test build uses the upstream shlex lock correction from `60e0874f09befc07135b476e47b696c35a0a262e` (lock SHA-256 `4eacd45b0eb53ed3060b59a29e630be049d960e2f9413aacaf9c2321df14d91c`). The reference commit's stale lock failed the first locked build. This module adds no dependencies.
- Observed field reads and writes for slots 32, 39, 56 and 57. Rust type names, semantics of letters and extrapolation to unobserved payloads remain inferences. No milestone or equivalence gate requested.

## Reproduce

Run at repository root. `offline.log` records the Linux tools and results of the private module build before registration in the full decoder. The check uses the sibling `RE-009-node115-abci-typed-checkpoint/verify.py`, its prior #115 interpreter packets, Capstone and pyelftools. It authenticates the ELF and interprets its bytes as data. No node or visor execution, chain access, signing or user records are involved.

```sh
p=research/work-items/RE-009-node115-abci-vote-checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
rustfmt +1.95.0 --edition 2024 --check src/node115-abci/src/state/named_checkpoint_typed/vote_trackers/mod.rs
CARGO_BUILD_JOBS=1 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 RUST_TEST_THREADS=1 \
  cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --lib state::named_checkpoint_typed::vote_trackers::
```

`--write` regenerates the eight value files and five TSVs. Use plain verification to compare the checked-in files byte for byte. The two writer layouts below both emit **named** MessagePack.

## Reader and writer observations

Addresses are ELF VAs. The one-field Exchange map loop at `0x2fd7260` dispatches through the signed-dword table `0x655820`. `bindings.tsv` records each arm's argument setup through the direct call, both writer call sites and raw opcodes. The scratch pointer is `rsp+0xb38`. The verifier compares all material bytes there against the destination in the same reader frame after the field is consumed.

| Slot and key | Arm | Reader | Destination / bytes | Compact / expanded source offset | Field writer |
|---|---|---|---|---|---|
| 32 `vtg` | 0x2fd8fa3 | 0x2f7b110 | +0x790 / 56 | 0x3d40 / 0x48b0 | 0x56784c0 |
| 39 `validator_l1_vote_tracker` | 0x2fd913b | 0x30bf1b0 | +0x518 / 72 | 0x4058 / 0x4bc8 | 0x56738f0 |
| 56 `lhvt` | 0x2fd7c6b | 0x32fd620 | +0x2d80 / 184 | 0x3d98 / 0x4908 | 0x56787b0 |
| 57 `advt` | 0x2fd925a | 0x33b2a30 | +0x2e38 / 184 | 0x3e50 / 0x49c0 | 0x56778e0 |

For each accepted input the two writers at `0x5480950` and `0x5481900` receive the same field image with the reader heap preserved. The verifier checks the preceding key, callee and byte interval of this field. It then repeats the read and both writes on the emitted value. It stops the reader before missing-field handling and checks only the selected writer fragment in a synthetic frame. The interpreter inherits the sibling packet's allocator, imports, thread-state model and stop conditions. This packet also handles register-indirect memcpy and memmove via verified import slots `0x64df508` and `0x64df568`. For examples see `0x376b2c4..0x376b358` and `0x364fdc0..0x364fe26`.

- The name tables reached from `0x468ffe6`, `0x46959eb`, `0x445be64` have 114 global, seven validator and 13 outcome tags at `0x6491fa8`, `0x6492b88`, `0x648b0c8` respectively. `tags.tsv` retains each pointer slot, relocated string VA, length, index and name. The fixtures independently supply payloads for every tag and send the global variants through reversed batches of vote-map keys. A bare string denotes a unit variant. Others use single-entry maps.
- Slot 32 has an empty-array policy and a nil-keyed map. The quorum payload under `Q` and keys of `vts` carry global actions. The two voter maps distinguish 32-byte digests and 20-byte users, each with nil values. Slot 39 has a bucket guard, action-keyed map, active flag and two-number policy. The inner vote state uses nil for its resolved payload and vote-map key, with user keys in both voter maps. A nil key occupies a row.
- Slots 56 and 57 have the same observed named shape. The height maps sort the two keys 7 and 3 while the `qrs` vector retains 7 then 3. In the populated input the first `qrs` entry has the address-map backing pointer at +16. Its first 96-byte row contains address bytes at +0, little-endian 256-bit words at +24 and +56, and one byte at +88. `verify.py` checks those bytes for the short quantities 0xa and 0x1234. Digest text has 64 lower-case digits after 0x. Signature words use minimal digits, including 0x0.

## Independent Rust implementation and controls

`src/node115-abci/src/state/named_checkpoint_typed/vote_trackers/` implements owned `Vtg`, `ValidatorL1VoteTracker` and `HashSignatureTracker` via `Value` and `Encode`. It reuses the clock, user, guard, float-bit and signature types. `actions.rs` and `actions/outcomes.rs` define the comparable key enums and typed record fields. The contract is the canonical named writer form with full consumption and byte-for-byte re-encoding. A positional or overlong input can be valid for the target reader and still fail this contract.

- `replay.tsv` contains the two independent inputs per slot, corresponding emitted bytes and a wrong-kind input. The eight `.rmp` files hold just those emitted values.
- `variants.tsv` adds 353 accepted values, including the three complete tag lists, nested cases, empty collections, reversed key batches and 121 accepted numeric probes. The 24 numeric positions are probed at 0, 1, 255, 256, 2^32−1, 2^32 and 2^64−1.
- `refused.tsv` preserves 134 actual visitor failures, including 47 numeric failures and their 47 named counterparts, plus malformed nested elements. Initial candidate shapes that failed include an auction D carrying data (E carries the parameters), a dotted string for `Ip` (the writer emits four integers), an integer reference price (observed names `usdtUsdcPx` and `nativePx`) and a numeric DD.b (observed optional text).
- Totals are 361 distinct test cases, 722 successful interpreted reads and 1,444 named writer passes. The six Rust tests compare all listed canonical cases and controls, exercise every truncated prefix of the main values, trailing bytes, key corruption, nonminimal fields, numeric bounds, vector order and independent mutations of decoded structures. No byte masks.

## Limits

Synthetic child values exercise the observed tag sets and payloads. They do not prove every nested combination, the comparison order of every same-tag key, every numeric limit or a live snapshot. There is no action application or validation of signatures here. Shared helper paths outside the chosen reads and writes, startup rewrites, whole-file round trips, native byte comparison, linker or relocation closure and two-build reproducibility remain unmeasured. The next question is which indexed root streams the decoded map entries and enum payloads visit before any startup transformation.

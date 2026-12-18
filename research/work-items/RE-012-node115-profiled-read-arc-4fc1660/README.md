# RE-012 #3927: profiled Arc read at `0x4fc1660` — negative candidate

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Static analysis only; the node
binary was never executed.

## Result

This packet records a bounded, unsuccessful reconstruction attempt for issue #3927. **No byte window is
registered, no gate is advanced, and no source or binary equivalence is claimed.** The selected candidate
is retained as a reproducible negative result and as evidence for the remaining source-shape question.

The exact target FDE is `0x4fc1660..0x4fc1c58` (1,528 bytes), with FDE record `0x1314054`, CIE
`0x103d604`, LSDA `0x386f74`, and personality slot `0x64efa28`. The registered foundation caller
`node115-fp-foundation-lock-snapshot-4f1b280` reaches it by a direct call at `0x4f1bace` and a tail jump
at `0x4f1b30c`. The verifier checks those edges and the target digest before comparing the candidate.

Observed target anchors include the Arc cleanup slot `0x64e76f8 -> 0x5a8c0f0` (registered as
`Consensus channels: Arc<AtomicU64>::drop_slow`), recorder `0x64e7058 -> 0x4771f70`, sampler
`0x64e1028 -> 0x1562120`, and read-lock helpers `0x64e0fd8 -> 0x5bb1a60` and
`0x64e0fe8 -> 0x5bb2110`. The slow threshold is `3.0` at `0x459608`, and the nanosecond scale is `1e9`
at `0x458d50`. Instruction bytes establish the enable at state `+0xb20`, raw lock at `+0x6a8`, and
returned/cloned `Arc<AtomicU64>` at `+0xb08`. Together with writer-delay tracking, one-in-50 sampling,
and slow reporting, these support a `ProfiledRwLock::compute_read`-style reconstruction, not a unique
source identity.

## Selected negative candidate

`crate/` is an independently authored MIT stand-in built offline with rustc 1.95.0, edition 2024,
opt-level 3, ThinLTO, 16 codegen units, overflow checks, `--emit-relocs`, and `--no-relax`. The selected
source uses a borrowed `ReadSite`, a guard-consuming `tracked` helper with explicit guard drops, and the
flat owned tuple `(result, delay, wait, held)` through `self.read_profile.finish_sample`. `ArcState` uses
padding to place `shared: Arc<AtomicU64>` at `+0xb08`; that padding is not a recovered original layout.

| measure | target | candidate |
|---|---:|---:|
| complete FDE bytes | 1,528 | 1,570 |
| body SHA-256 | `7555ddacf81a5605bd86afcc913e2cce36eac0abeeb02fc1a1a2165422041a43` | `01a15815e037a384c2c31669990208bcd757fdd94e09cb23e0fae17730fac653` |
| disassembled instructions | 327 | 337 |

The candidate has 48 relocation fields and 47 residual instruction hunks. Masking its relocation fields
does not make the bodies equal. The 206 same-offset equal bytes are diagnostic only and earn no window
credit. `records.json` contains all relocation records, both destinations where offsets coincide, and
the complete Capstone/`SequenceMatcher` residual hunks. The residual CFG/control-flow differences and
register/stack-slot allocation remain visible; raw equality is not treated as a similarity score.

Other tested negative forms, retained here to prevent repeated searches, were:

| source-shape variant | bytes | body SHA-256 |
|---|---:|---|
| manual sampling, isolated bare Arc | 1,465 | `0f3b049f19935f3aa31404cede29834e445bed439e1aaba6b3649ad7987fb34d` |
| separate `timed` helper | 1,576 | `dd771000252a1089a692d4b52b4e90c7aa2047de40ce12eb1f147a9714835857` |
| separate `measure` helper | 1,594 | `d534b8699178b607ddbfb459b3c0d046fb5a39acc2e46eba53819607739e1709` |
| nested result/delay tuple | 1,569 | `503daa3a56402cd3d63dd50e6a11b8af6ef53fccfd621e87b998e3f8d294e0d3` |
| inline tracked arm plus owned tuple | 1,507 | `4588bc1e1b63aa3710694e697a4608c9f6d75105554400b42c8354988802f1f6` |
| common guard release | 1,383 | `00c99f05e946116f1d572169fe3d7d3cd6ff77580c9e941ecbd2c9203edbc8b6` |
| borrowed-guard helper | 1,512 | `585e728312d4c147e928111d06fb93905390e253ebdcc8dbf5048999ab0d37c4` |
| automatic tracked-helper drop | 1,523 | `dd7517055e1f2b931cebe0592b2eabd7fef1271508c10ac34fa17202fbca9b54` |
| automatic untracked-arm drop only | 1,546 | `4c973f657ec044cc77774908a554b5b96160a7ebc68d2a46532b9f654369456a` |
| automatic drops in both arms | 1,494 | `1da058d78c905a698f1090138651ae0e9b017cd70209bba5ea3cc44df747cff3` |

By-value site, optional Arc, edition, codegen-unit, and `-Zshare-generics=no` variants also failed. These
negative results bound the tested search; they do not prove that no matching source exists.

## Remaining unknowns

The precise original cleanup/drop structure and source helper boundaries are unresolved. The original
state type and layout beyond the observed offsets are also unknown. No inference is made from the stand-in
padding or dependency stubs to the original types.

## Reproduce

From the repository root, replay the committed records without rebuilding:

```sh
python3 -B research/work-items/RE-012-node115-profiled-read-arc-4fc1660/verify.py
```

Build and compare in a fresh ignored output directory (offline and locked):

```sh
python3 -B research/work-items/RE-012-node115-profiled-read-arc-4fc1660/verify.py \
  --build work/i3927-profiled-read-replay
python3 -m unittest tests.test_foundation_profiled_read_arc_115
```

`offline.log` preserves two fresh build/replay runs and focused-test output. `--write` is intentionally
reserved for regenerating the packet after a source or verifier change; ordinary reproduction does not
rewrite the committed candidate or records.

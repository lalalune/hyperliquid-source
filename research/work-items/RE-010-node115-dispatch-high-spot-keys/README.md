# RE-010 · Recording SpotSend key selector at 0x59d9bb0

Action-dispatch, Issue #3924. Base ea35af179f. Target: Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked ELF virtual addresses; ends are exclusive.
Only 0x59d9bb0..0x59d9ca6 is newly compared, within the high partition.

## Observations

The recording key router at 0x4e0fd10 references table 0x915b34 at
0x4e0fd2c. Entry 29 selects 0x4e0fed7, advances the payload pointer by
8 and calls this selector at 0x4e0fede. Its complete FDE is 246 bytes.

The selector rejects a name length of 101 or more with error 0x158 and
its borrowed String header. It next rejects a nonzero state flag at
**+0x4e1c** with error 0x108. This differs from the central/timed offset
+0x42ac; that operand is not a relocation and is not masked. It then
resolves the name against state +0x90. A miss returns 0x107 with an
owned name copy, including the empty-name case. A hit collects the token
key with two absent endpoints and writes success tag 0x1a2.

The source adapts the repository's MIT
[lower selector reconstruction](../RE-010-node115-dispatch-low-spot-keys/)
and reuses its lookup crate by path. No lower-partition file is modified.
The recording layout is compiled independently; no target bytes or
operands are placed into the compiled body.

## Evidence

Change types: non-ui

Proof of change: All **226/226 non-relocation bytes** match the complete
246-byte target FDE; **230/246 bytes** match without normalization.
[rebuilt.hex](rebuilt.hex) contains the unmodified linked Rust symbol.
Two independent builds with fresh empty CARGO_HOME and target directories
produce the same whole ELF SHA-256
`9f4557e4fd64ae21729c0f9481c1171ff9d7c44ed55f9b8b6fef020dae242fe3`.

The five four-byte fields are checked for instruction form, ELF relocation
kind, addend, symbol and decoded destination in the linked Rust image.
The target has no .rela.text: direct-call encodings and surviving dynamic
relocations establish the destination kinds there. The target bindings
also agree with separate call sites in the central SpotSend admission.

| Field | Compiled kind | Target binding |
| ---: | --- | --- |
| +80 | GOTPCREL | 0x64e50f8 → token resolver 0x46dbba0 |
| +128 | PLT32 | BTreeSet collector 0x451e890 |
| +158 | GOTPCREL | 0x64df480 → _rjem_malloc 0x6355830 |
| +181 | GOTPCREL | 0x64df508 → GLOB_DAT memcpy |
| +242 | GOTPCREL | 0x64df498 → RawVec handle_error 0x141e264 |

Test results: Three Rust tests pass with an empty CARGO_HOME, offline and
locked. Four Python tests check target replay, relocation metadata
substitution, guard/tag changes and partition/layout bounds. Controls
reject all 492 single-byte mutations across both bodies, ten call-field
redirections, a length-check mutation and the old state layout: 504 in all.

Runtime logs: [offline.log](offline.log) retains the build and offline test
outputs. [records.json](records.json) retains raw target bytes, mismatch
offsets, compiler body, input and callee hashes, and all relocation records.
Only reconstructed Rust unit tests execute. Captured node and visor do not.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3,
16 CGUs, ThinLTO, overflow checks and --emit-relocs. The manifest uses
vendored tikv-jemallocator 0.6.0; its two existing cfg warnings remain.

```sh
p=research/work-items/RE-010-node115-dispatch-high-spot-keys
python3 -B "$p/verify.py" --rebuild
TMPH=$(mktemp -d)
CARGO_HOME="$TMPH" CARGO_TARGET_DIR="$PWD/work/high-spot-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
rm -rf "$TMPH"
python3 -B -m unittest -v tests.test_dispatch_high_spot_keys_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits and next question

Names and metadata types remain inferred. The lookup crate models valid
resolved metadata; its original storage and exceptional paths are not
reconstructed here. The resolver, collector and allocator bodies differ
in extent from #115 and receive no byte credit. Data, helper, unwind and
whole-component identity remain open. No acceptance gate changes.
Next reconstruct the recording SendToEvmWithData selector at 0x58c1ac0,
checking its layout and bindings independently.

# RE-010 #3912 · Spot deployment variants and validator profile fields

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3fcd4bf4814, synchronized through 80b715fb001. Static decoding,
offline interpretation with x86_115 and synthetic data only.

## Which readers handle these keys?

[verify.py](verify.py) follows the eleven R1 probable moves in
[effects.tsv](../RE-001-node115-ownership-rules/effects.tsv) back to the
original unplaced Rust objects. It checks each entire FDE, the 100
PC-relative fields with their original addends, all 200 jump slots
against instruction boundaries, the ordered name tables and the
registered unwind results. Every single-field corruption is detected.

The [selector log](selectors.log) covers 3,644 probes. The six readers
in the 0x287b3f0 and 0x53565b0 groups select all sixteen SpotDeployAction
variants. The five in the 0x28905f0, 0x4467ae0 and 0x535e200 groups select
all seven fields of CValidatorAction::changeProfile. Prefixes, changed
bytes, appended zeros and names from the other table reach the error
helper with the expected input and table. Lossy string borrowing on
ASCII errors and the JSON and MessagePack error constructors are modeled
at their call boundaries. The trials check the output tags and included
ordinal on success. No diagnostic message text is inferred.

The transfer of 11,009 bytes from assets and 1,541 from staking changes
ownership only. All 12,550 bytes already matched. Placement uses observed
addresses and does not establish independent link layout.

## Body reader and writers

[forms.py](forms.py) uses the [existing interpreter harness](../RE-010-i3912-written-action-bodies/)
at 0x38d96c0 and the compact and named writers. Its [1,345 inputs](forms.tsv)
give 647 successes and 698 errors (0xc0). Successful writes are decoded
again. The Rust regression compares both outputs or both refusals.

- The spot table orders enableFreezePrivilege before freezeUser. Binary
  keys take the 0x3b516c0 path. The buffered keys accept text, binary,
  positive fixint, uint8 and uint64 ordinals. The tested uint16, uint32
  and signed ordinals fail.
- Profile maps reach 0x3b099e0 and binary fields use 0x4467760. Reversing
  the keys of every one of the 128 field subsets works with either
  changeProfile or ordinal 1 as the variant. Missing unjailed becomes
  false. Explicit nil for it fails. The other six missing fields become
  nil. Unknown and duplicate keys fail. Arrays require all seven slots.
- SignedBody normalizes these inputs before writing. NamedAction's
  canonical parser is unchanged. This comparison does not cover every
  nested spot field spelling, all malformed values, or the full node.

## Replay from the repository root

```sh
p=research/work-items/RE-010-i3912-spot-profile-keys-115
python3 -B "$p/verify.py" | diff -u "$p/selectors.log" -
python3 -B "$p/forms.py" | diff -u "$p/forms.log" -
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline --test written_bodies_115
```

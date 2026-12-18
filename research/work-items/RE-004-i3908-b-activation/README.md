# RE-004 / Issue #3908 / assets-b — upper perp activation checks

Linux x86-64 node #115, 105896032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2e0fbe83da214435193396931804cbf71e77480`. Can the scalar
decision in `node115-assets::perp_admission` be recovered with both
observed owner layouts in the upper address slice?

## Observations

| ELF VA, exclusive end | Direct caller site | Rust probe | Raw equality |
| --- | --- | --- | --- |
| 0x55ff970..0x55ff9d4 | 0x517beb5 | extended_activation | 100/100 |
| 0x55ff9e0..0x55ffa44 | 0x517adc5 | compact_activation | 100/100 |

Both callers also reference 0x64768a8 at 0x517bd8f and 0x517ac9f
respectively. The earlier [static proof](../RE-001-mixed-tuple-threshold-115/proof.json)
binds that Location to l1/src/perp_meta.rs line 163 column 38.
See the full [extended](../RE-001-mixed-tuple-threshold-115/55ff970.gnu.txt)
and [compact](../RE-001-mixed-tuple-threshold-115/55ff9e0.gnu.txt)
disassemblies and the [field contract](../RE-001-mixed-tuple-threshold-115/CONTRACT.md).
Both complete .eh_frame ranges end at ret. Each has 28 instructions,
only internal branches and owner-relative reads, with no calls, RIP-relative
data, GOT or vtable operands. The source of each comparison is a different
complete linked STT_FUNC. No placement, relocation masks or twin substitution.
The bundle is concatenated **compiler output**, extended then compact.

## Reconstruction and interpretation

The prior scalar model left both physical views unregistered. The new
`src/node115-assets/src/perp_admission/activation.rs` models only read
fields. Opaque spans reflect the existing field contract. Key ordering
is signed, unsigned, unsigned. A sufficient key and counter yield AL=2.
Otherwise AL reports whether the counter reached base plus 5000 with
saturation. At +0x40..+0x5d a carry check precedes a saturating fallback.
The direct scalar saturating expression alone omitted this branch. Reading
the current key by value before the counter and comparing to the resident
required tuple also reproduced the load order. Layout names describe
relative lengths. No claim is made about the original types, unread state,
units or high return bits.

## Reproduce from repository root

```sh
D=research/work-items/RE-004-i3908-b-activation
python3 "$D/verify.py" --rebuild
python3 -m unittest -v tests.test_assets_b_activation_115
CARGO_TARGET_DIR=work/activation-build cargo +1.95.0 test --offline --locked --manifest-path src/node115-assets/Cargo.toml
python3 tools/byte_window_overlaps.py
sha256sum -c "$D/MANIFEST.sha256"
```

Python 3.12.3, GNU readelf and objdump 2.42, rustc 1.95.0
(59807616e 2026-04-14), LLVM 22.1.2. The edition 2021 probe imports
the crate module directly and uses opt-level 3, ThinLTO, overflow checks
and tikv-jemallocator 0.6.0. The integrated crate retains its edition.
The rebuild cleans just the probe package twice and compiles offline
against Cargo.lock. Both runs must match bodies.bin. No captured process
or probe runs. See records.json and offline.log (build chatter and test
timings omitted). The crate tests replay 5949 pre-sealed cases per upper
layout including equality, signed boundaries and saturation. The Python
controls reject swapped layouts, truncation, mutations at every byte and
a changed call opcode or destination.

These two FDEs add 200 raw-equal bytes to the assets allocation.
No new denominator or gate. The two 2269-byte caller bodies, their other
calls, shared data and whole-component identity remain separate questions.

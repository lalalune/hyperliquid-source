# RE-001 #3906 | Lazy L1Map insertion under ThinLTO

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `7d22d25c0` with [PR #11164](../RE-001-node115-l1map-lazy-constructors/)
at `ee4fbdf73`. Does its edition 2024 object comparison with LTO disabled
survive the node profile?

[Rebuild](rebuild.py) uses the calendar replay lock to compile the integrated
base crate and tikv-jemallocator 0.6.0 offline. The roots use edition 2021,
rustc 1.95.0, optimization level 3, ThinLTO and checked overflow. The script
examines the post-ThinLTO roots object without running the linked program.
Capstone 5.0.7 is required by the original verifier.

The first run produced a 259-byte indirect method in place of 263 bytes.
Keeping the provider call separate with `#[inline(never)]` reproduces both
lengths and the original compiler byte stream. This models the call boundary.
The constructor implementation and concrete capture types remain unknown.

[Records](records.json) cover two direct methods at 0x24226c0 and 0x4da4790
and two indirect methods at 0x2422930 and 0x4da5330. The comparison retains
all eight call sites, six compiler fields per body and 1,084 one-bit
corruption controls. Of 1,084 bytes, 1,001 match raw and 988 of 988 match
outside the 24 four-byte fields. The tree and queue helper lengths change
from 2,717 and 290 to 2,716 and 294 bytes. No helper credit or gate change.
Only the four original PR records are registered, once each.

## Offline checks

From the repository root, reproduce the [offline results](offline.log).
The shared census also reported an existing unequal transport greeting
at 0x2ce1590. The per-row check identified that as the only unqualified
first-party row at this baseline. All four lazy rows qualified.

```sh
p=research/work-items/RE-001-node115-foundation-lazy-thinlto
python3 -B "$p/rebuild.py"
python3 -B -m unittest -v tests.test_foundation_lazy_thinlto_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

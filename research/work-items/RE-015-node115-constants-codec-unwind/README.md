# RE-015 • Issue #3909 • Cross-CGU Chain and SpotMarkKind placements

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1eed08146. All addresses are ELF virtual addresses. Neither the captured
node nor a release probe was executed.

## Result

Rebuilt the [two derivation probes](../RE-015-i3909-cross-cgu-codec-placements/harness/)
and independently checked the compiler's exception records and name arrays.
The build uses that harness and its Cargo.lock unchanged (serde 1.0.230,
serde_json 1.0.140, rmp-serde 1.3.0, byteorder 1.5.1). An earlier run with
byteorder 1.5.0 gave the same 26 records. This does not identify the node's
original dependency versions.

The [placement replay](verify.py) selects the original 29 IDs and 50 helper
candidates from the live registry. It reruns the [placement rules](../RE-015-i3909-cross-cgu-codec-placements/)
including outside callers, jump tables, GOT anchors and ordered name tables.
All 153 displacements, 18,810 linked bytes and negative-control counts agree.
Three [AwsName visitors](../RE-015-node115-constants-lazy-selectors/visitors/)
have separate raw comparisons and are registered from that packet, because
its entries were still masked on main. This packet covers the other **26**
existing windows. They cover 23 Chain methods and three SpotMarkKind
visitors, going from 7,187 to 7,681 equal bytes with 131 placements. No masks.
The old object slices remain under prior_candidate. The registry reuses
[linked code](../RE-015-i3909-cross-cgu-codec-placements/linked-code.bin)
and the [per-field report](../RE-015-i3909-cross-cgu-codec-placements/linked-comparison.json).

[Records](linked-unwind.json) compare each complete CIE and FDE after relocation to
the captured frame addresses. All 26 agree without padding changes. The six
byte visitors have 20 LSDA bytes each, all equal. The seven compiler descriptor
arrays agree in 400 storage bytes and all 25 absolute references after checking
the ELF RELATIVE addends and the pointed-to spelling and length. All three
SpotMarkKind tables share the Spot and Mark addresses, while ExternalPerp
has three addresses. Unit tests shift each code destination and each string
pointer, corrupt each unlinked field and inject a relocation on a length word.

## Rust behavior

The Chain byte visitors match raw spellings first. At 0x14bdf83 the MessagePack
failure path calls through 0x64df640 (String::from_utf8_lossy), loads the
four-entry array at 0x63f8748 and calls 0x14a1970 at 0x14bdfa8. The JSON
counterpart calls through the same slot at 0x2690c53, loads 0x6437328 and
calls 0x2cf1360 at 0x2690c72. Both conditionally free owned conversion
storage through 0x64df4a0, including on unwind. The two From implementations
in src/node115-chain-name-codec expose this behavior, preserving the existing
owned error forms. The byte comparisons use the Serde probes. No equivalence
claim applies to the hand-authored adapter or the enclosing decoders.

This yields 53 raw and zero normalized-only selected first-party constants
windows. The complete function denominator, indirect and inlined consumers
including the enclosing consensus FDE 0x2e11b00, and full identity stay open.
No new extent or dependency credit.

## Offline replay

Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e), edition 2021,
opt-level 3, ThinLTO, overflow checks and tikv-jemallocator 0.6.0.
The second probe uses one codegen unit. Both retain objects with -Csave-temps.
Run from the repository root. `cargo fetch --locked` in the harness populates
the cache; the build itself is offline.

```sh
p=research/work-items/RE-015-node115-constants-codec-unwind
CARGO_BUILD_JOBS=8 python3 -B "$p/verify.py"
python3 -B -m unittest -v tests.test_constants_codec_unwind_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-chain-name-codec/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) records the rebuild and the tests.

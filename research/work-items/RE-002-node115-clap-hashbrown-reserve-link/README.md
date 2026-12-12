# RE-002 · clap rehash and argument removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct two [registered callers](windows.json) using the
[locked clap build](../RE-002-node115-clap-usage-link/README.md).
Of 2,275 [compiler bytes](source-code.bin), 2,203 match before linking.
All 2,275 [linked bytes](linked-code.bin) match without a mask.

## Independent evidence

* The compiler inlines the 25-byte capacity overflow path from its
  hashbrown object. Verify the complete fragment and all three symbol
  names, kinds, offsets and addends against the caller object. The
  linked image contains seven copies of the message. The Location for
  hashbrown 0.16.1 raw/mod.rs line 37 column 40 is unique. Four
  separate sites identify the panic_fmt slot.
* Search disjoint FDEs in [0x1430000, 0x1460000). Eight reproduce
  the compiler fragment with those two bindings. All eight reference
  the same message at 0x49bd80. Keep these witnesses outside coverage.
  The 16-byte empty bucket mask has one occurrence.
* The alloc object supplies the assertion used by Vec removal. Three
  61-byte FDEs reproduce its shape and panic call. Only 0x141e31e
  names the exact removal format. Use its sole GOT slot. The clap
  Location for arg_matcher.rs line 94 column 29 is unique.
* Three more bindings use compiler sections and nine use 868
  disjoint sites in 139 FDEs. The [report](linked-comparison.json)
  retains the placements, alternative message and assertion addresses,
  fields, controls and unwind profiles.

## Verification

[Replay](rebuild.py) applies ten GOTPCREL, five PC32 and three PLT32
fields before reading the callers. Perturbing each by eight fails
in 20 bytes combined. All eight alternative substitutions fail in
24 bytes combined. Both one-byte shifts fail.

```sh
p=research/work-items/RE-002-node115-clap-hashbrown-reserve-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the hashes. Separate checks verified
identities and hashes against a1b5a7fa6, all fields, reference
groups and disjointness. All six Wave 5 tests passed. No captured
executable was run.

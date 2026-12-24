# RE-007 #3916 - HIP-3 DEX user switch (node #115 0x448cd50)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Ranges are linked VAs with exclusive ends. Component `dex-registry` (all three callers are dex-registry
handlers); the function was on the risk part list risk-p02 by address proximity only.

## Result

`0x448cd50..0x448d086` (822 bytes, complete .eh_frame FDE) is compiled from
[`src/node115-dex-registry-user-switch`](../../../src/node115-dex-registry-user-switch) with rustc 1.95.0
(release, ThinLTO, 16 codegen units, overflow checks, prefixed jemalloc). The object body equals #115 in
790/790 bytes outside 8 four-byte relocation fields (792/822 raw). Every relocation field was left zero by the
compiler and is checked against the destination #115 uses: two direct calls to the ring binary search
`0x455ada0`, `L1Map::entry` `0x3cd1190`, `Entry::or_default` `0x3f16e60`, two GOT loads of `memcmp`
(GLOB_DAT), the allocator GOT slot (RELATIVE `0x6355830`) and `handle_error` (RELATIVE `0x141e264`).
No byte of the body was taken from the target. [offline.log](offline.log) is the raw output of
`verify.py --write`: two clean locked builds, the comparison, eight rejected negative controls and the records.

## Observations (binary)

* GOT slot `0x64e7c98` (RELATIVE to `0x448cd50`) is called at `0x2c4d884`, `0x55b89b4` and `0x55b9984`,
  inside the FDEs `0x2c4d2f0`, `0x55b8420` and `0x55b93f0` (owner table: dex-registry leads).
* The first test is `0 - [self+0x378]` overflow (the Main niche i64::MIN of the row kind) and the second is
  `[self+0x408] == i64::MIN + 1` (an absent hybrid map). Both store error tag `0x19e`.
* With the bool argument set: membership test of the 20-byte key (ring: binary search result only;
  tree: inline search with `memcmp` on 20 bytes), then `len >= 10000` stores tag `0xf0` with the 14-byte
  String `too many users`; otherwise `entry(key).or_default()` and, if the first value byte is 2, a
  two-byte zero store. Without the flag: lookup with a bounds check and a byte store of 2 at value +0.
* Ok is tag `0x1a2`; the sret pointer is returned in RAX.
* Tree nodes: keys at +8 (20 bytes each), len at +0xe6, two-byte values at +0xe8, edges at +0x100; ring
  rows are 22 bytes with the value at +20.

## Inferences (source)

* The map value is `Option<(bool, bool)>`: its default writes byte 2 (None) at +20 of the 22-byte row
  (also stated by [RE-001-node115-foundation-map-layouts](../RE-001-node115-foundation-map-layouts/)), and
  enabling stores `Some((false, false))` (word 0). Disabling stores None.
* The field and error names (`users`, `NotHip3`, `TooMany`) are descriptive guesses. Only the tags,
  the message text and the layout are binary-backed.
* `L1Map::contains_key` is added to the copy of `src/node115-base/src/l1_map.rs` in the crate member `base`:
  #115 tests only the binary-search discriminant, which `get().is_some()` would not.

## Build devices and unknowns

* `main` takes the function address: #115 calls it through a GOT slot, and an internalized copy drops the
  `mov rax, rbx` that returns the sret pointer. This is a build device, not a claim about the caller.
* Our build emits two identical ring binary-search instances (one per closure, from `contains_key` and
  `get_mut`); #115 calls one body at `0x455ada0` from both sites. Whether the source shares one helper or
  identical code was folded is unknown. Both of our call fields are checked against `0x455ada0`.
* The callers, the rest of the row layout and the meaning of the two booleans are not reconstructed.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-dex-user-switch/verify.py
python3 tools/run_tests.py --only tests/test_dex_user_switch_115.py
sha256sum -c research/work-items/RE-007-i3916-dex-user-switch/MANIFEST.sha256
```

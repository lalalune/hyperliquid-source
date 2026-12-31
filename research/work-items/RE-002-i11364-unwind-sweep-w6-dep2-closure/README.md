# RE-002 #11364 — Wave 6 Dependency Unwind Closure Part 2 (`W6-dep2`: `+209` compiled dependency unwinds)

- **Target**: `artifacts/node/115/hl-node` (Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only — never executed).
- **Base commit**: standalone on `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline (`-j 2` max).
- **Claim status**: observation. Part of `#11364`. No gate change.
- **Partition**: strictly dependency-tagged functions (`rust-alloc`, `rust-core`, `rust-std`, `vendored-crates`); `0` first-party records (`0` overlap with `W5`/`W5b`/`W5c`/`W5d`/`W5e`/`W5f` first-party sweeps and `0` overlap with `W6-dep`).

## Summary

This sweep freshly compiles and verifies **209 previously unregistered dependency `.eh_frame` / LSDA unwind records** across **13 `(component, dependency)` buckets** from **113 committed source packets**, achieving **`175` `equal` + `34` `padding` verdicts** (`0` differing; **`15,760` FDE bytes** and **`7,087` LSDA bytes** across **`165` LSDA tables**).

All records are auto-imported by `tools/unwind_registry.py` via `research/work-items/RE-002-i11364-unwind-sweep-w6-dep2-closure/results.tsv`. Zero edits are made to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

- **Global unwind ledger count (`tools/unwind_registry.py`, standalone on `bdf0209e0`)**: `131,419` -> **`131,628`** (`+209` records).
- **Disjointness**: `0` overlap with all `131,419` committed ledger VAs on `bdf0209e0`, `0` overlap with all `586` VAs in consolidated `#67438` (`w4f`, `W5`, `W5b`, `W5c`, `W5d`, `W6-dep`, `W5e`), and `0` overlap with all other open unwind PRs (`#65099`, `#66583`, `#67430`, `#67726`, `#62988`, `#61679`).

### Per-Bucket Dependency Unwind Delta (on `bdf0209e0`)

| Bucket (`component/dependency`) | Registered Dep FDEs | Before (`bdf0209e0`) | Prior `W6-dep` | Added by `W6-dep2` | After `W6-dep2` (on `bdf0209e0`) | Remaining (after both `W6-dep`+`W6-dep2`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation/rust-alloc` | `10,363` | `9,936` | `+95` | `+116` (`97` equal, `19` padding) | `10,052/10,363` | `216` |
| `foundation/rust-core` | `19,683` | `19,368` | `+36` | `+35` (`27` equal, `8` padding) | `19,403/19,683` | `244` |
| `foundation/vendored-crates` | `57,215` | `56,464` | `+8` | `+25` (`22` equal, `3` padding) | `56,489/57,215` | `718` |
| `exchange/rust-alloc` | `83` | `46` | `+7` | `+8` (`6` equal, `2` padding) | `54/83` | `22` |
| `exchange/rust-core` | `84` | `44` | `+5` | `+7` (`5` equal, `2` padding) | `51/84` | `28` |
| `exchange/vendored-crates` | `111` | `95` | `+0` | `+5` (`5` equal, `0` padding) | `100/111` | `11` |
| `risk/vendored-crates` | `97` | `76` | `+0` | `+4` (`4` equal, `0` padding) | `80/97` | `17` |
| `node-runtime/vendored-crates` | `70` | `46` | `+0` | `+2` (`2` equal, `0` padding) | `48/70` | `22` |
| `risk/rust-alloc` | `19` | `13` | `+0` | `+2` (`2` equal, `0` padding) | `15/19` | `4` |
| `abci/vendored-crates` | `164` | `120` | `+0` | `+2` (`2` equal, `0` padding) | `122/164` | `42` |
| `abci/rust-alloc` | `84` | `54` | `+2` | `+1` (`1` equal, `0` padding) | `55/84` | `27` |
| `foundation/rust-std` | `1,163` | `1,146` | `+1` | `+1` (`1` equal, `0` padding) | `1,147/1,163` | `15` |
| `node-runtime/rust-core` | `267` | `249` | `+7` | `+1` (`1` equal, `0` padding) | `250/267` | `10` |
| **Touched Buckets Subtotal** | **`89,403`** | **`87,657`** | **`+161`** | **`+209` (`175` equal, `34` padding)** | **`87,866/89,403`** | **`1,376`** |

## Method and Limits

- Every record is extracted from a fresh offline `rustc 1.95.0 (59807616e 2026-04-14)` object file compiled from committed MIT source packets, matched against node `#115` via `tools/unwind_compare_115.py` requiring exact extent, `>= 8` non-relocation code bytes, 100% non-relocation code equality (`same_code`), psABI relocation relaxation check (`relaxed`), and `cause in ("equal", "padding")`. Zero bytes are copied from node `#115`.
- `padding` verdicts (`34` records) agree on `range`, `cie`, `personality`, `lsda`, `types`, and trimmed CFA instructions, differing only by trailing `DW_CFA_nop` padding bytes from single-object vs whole-binary `.eh_frame` layout.
- No claim is made about relocated callees, original monomorphized source names, or whole-ELF identity. No acceptance gate changes.

## Verification

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-w6-dep2-closure
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --check
python3 -B "$p/verify.py" --self-test
python3 -B -m unittest -v tests/test_unwind_sweep_w6_dep2_closure_115.py
```

## Verified Dependency Unwind Records (`209` total: `175` `equal`, `34` `padding`)

| Start VA | Component | Dependency | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `0x19d31c0` | `foundation` | `vendored-crates` | `equal` | `f54dd50fa4c0e83d` | `84` | `201` | `RE-002-node115-spot-user-state-readers` |
| `0x1c3f8c0` | `foundation` | `vendored-crates` | `padding` | `c1a4537c215e5ebd` | `84` | `73` | `RE-002-node115-reserve-reader` |
| `0x1d743e0` | `foundation` | `vendored-crates` | `equal` | `1f40f02c6c4d01f2` | `84` | `53` | `RE-001-node115-l1map-json-readers` |
| `0x2290d80` | `risk` | `vendored-crates` | `equal` | `f642e0748d212d96` | `68` | `0` | `RE-008-i3926-commit-batch-reports` |
| `0x229c670` | `foundation` | `rust-core` | `equal` | `2b9eecc6cc149dff` | `80` | `0` | `RE-001-node115-user-chain-collectors` |
| `0x229d8b0` | `foundation` | `rust-core` | `equal` | `2b9eecc6cc149dff` | `80` | `0` | `RE-001-node115-user-chain-collectors` |
| `0x22b4d20` | `exchange` | `rust-core` | `equal` | `e84f57015034540e` | `44` | `0` | `RE-010-i3919-exchange-flat-collect-23616f0` |
| `0x22b9bf0` | `foundation` | `rust-alloc` | `equal` | `01cf74c0043bd9cd` | `84` | `77` | `RE-001-node115-address-set-rebuilds` |
| `0x22b9fe0` | `exchange` | `rust-alloc` | `equal` | `7c9a46824fdab86f` | `84` | `45` | `RE-010-i3919-exchange-asset-set-collect-22b9fe0` |
| `0x22bd170` | `foundation` | `rust-alloc` | `equal` | `01cf74c0043bd9cd` | `84` | `77` | `RE-001-node115-address-set-rebuilds` |
| `0x22c0f80` | `foundation` | `rust-alloc` | `equal` | `34a022d26a639651` | `84` | `77` | `RE-001-node115-address-set-rebuilds` |
| `0x22fcb30` | `foundation` | `rust-core` | `equal` | `0f2ff30b19dca681` | `108` | `25` | `RE-001-i3929-ring96-owner-layers` |
| `0x2306190` | `foundation` | `rust-core` | `equal` | `075f06061b4a7513` | `76` | `33` | `RE-001-i3929-adjacent-map-unwind` |
| `0x2313a50` | `foundation` | `rust-core` | `padding` | `178bd2f4ec1bcb40` | `108` | `25` | `RE-001-i3929-vault-buffer-ownership` |
| `0x2319890` | `foundation` | `rust-alloc` | `equal` | `a2589cf93a5606b3` | `20` | `0` | `RE-010-node115-l1map-dedup-row104` |
| `0x231a160` | `foundation` | `rust-alloc` | `equal` | `7dd422063c4e8f3d` | `76` | `0` | `RE-010-node115-l1map-dedup-rows` |
| `0x231a4c0` | `foundation` | `rust-alloc` | `equal` | `b0a1562e6c32ef56` | `20` | `0` | `RE-010-node115-l1map-dedup-rows` |
| `0x231a970` | `foundation` | `rust-alloc` | `equal` | `32e21b1eaad61cb8` | `76` | `0` | `RE-010-node115-l1map-dedup-rows` |
| `0x231ad80` | `foundation` | `rust-alloc` | `equal` | `fce1dd1f3c8c3433` | `68` | `33` | `RE-001-node115-exchange-row-collectors` |
| `0x231b210` | `foundation` | `rust-alloc` | `equal` | `6f6f158eae2d842c` | `68` | `33` | `RE-001-node115-exchange-batch-collectors` |
| `0x231bad0` | `foundation` | `rust-alloc` | `equal` | `6f6f158eae2d842c` | `68` | `33` | `RE-001-node115-exchange-batch-collectors` |
| `0x231be40` | `foundation` | `rust-alloc` | `equal` | `1478bc39665fdc61` | `80` | `41` | `RE-001-node115-inplace-row-collector` |
| `0x231c0c0` | `foundation` | `rust-alloc` | `equal` | `fce1dd1f3c8c3433` | `68` | `33` | `RE-001-node115-exchange-row-collectors` |
| `0x231c6b0` | `foundation` | `rust-alloc` | `equal` | `f8efc0abbd7d6e06` | `84` | `32` | `RE-001-node115-exchange-row-collectors` |
| `0x231cc30` | `foundation` | `rust-alloc` | `equal` | `f8efc0abbd7d6e06` | `84` | `32` | `RE-001-node115-exchange-row-collectors` |
| `0x231d060` | `foundation` | `rust-alloc` | `equal` | `7668bd0ddff0dd15` | `68` | `33` | `RE-001-node115-exchange-batch-collectors` |
| `0x231d2e0` | `foundation` | `rust-alloc` | `equal` | `c8d6631ce080b17f` | `84` | `49` | `RE-001-node115-bid-row-collector` |
| `0x231d720` | `foundation` | `rust-alloc` | `equal` | `7668bd0ddff0dd15` | `68` | `33` | `RE-001-node115-exchange-batch-collectors` |
| `0x2325340` | `foundation` | `rust-alloc` | `equal` | `7f1aa7fc54c85db9` | `84` | `25` | `RE-001-i3929-vector80-guard-fanin` |
| `0x2325cc0` | `foundation` | `rust-alloc` | `equal` | `f1c852c1a4f8e978` | `84` | `25` | `RE-001-i3929-vector56-strides` |
| `0x2326b60` | `foundation` | `rust-alloc` | `equal` | `17cd6acd1d1f632e` | `80` | `33` | `RE-001-i3929-vector-count-offsets` |
| `0x23280f0` | `foundation` | `rust-alloc` | `equal` | `f1c852c1a4f8e978` | `84` | `25` | `RE-001-i3929-vector56-strides` |
| `0x2328510` | `foundation` | `rust-alloc` | `equal` | `17cd6acd1d1f632e` | `80` | `33` | `RE-001-i3929-vector-count-offsets` |
| `0x23297e0` | `foundation` | `rust-alloc` | `equal` | `5512ef34077e134a` | `84` | `25` | `RE-001-i3929-vault-buffer-ownership` |
| `0x2345470` | `foundation` | `rust-alloc` | `equal` | `3e75f417f252bd05` | `84` | `81` | `RE-002-node115-ring-row-collectors` |
| `0x2345780` | `foundation` | `rust-alloc` | `equal` | `41ba40da7fafab74` | `84` | `20` | `RE-002-i11390-tagged-rows-2345780` |
| `0x2345e90` | `exchange` | `rust-alloc` | `equal` | `137bad7b161402c9` | `84` | `27` | `RE-010-i3919-exchange-key-chain-collect-2345e90` |
| `0x2346690` | `foundation` | `rust-alloc` | `equal` | `207f1fd564486b32` | `84` | `20` | `RE-001-node115-user-chain-collectors` |
| `0x23490c0` | `foundation` | `rust-alloc` | `equal` | `6de7bc43bfcc9d39` | `72` | `61` | `RE-002-i11390-ring-owned-80-inline` |
| `0x234bec0` | `foundation` | `rust-alloc` | `equal` | `bd60659f7ce169e2` | `64` | `26` | `RE-002-i11390-tree-refs-234bec0` |
| `0x234cae0` | `foundation` | `rust-alloc` | `equal` | `a9c103f62318838b` | `84` | `93` | `RE-001-node115-tree-digest-rows-to-vec` |
| `0x2350ba0` | `foundation` | `rust-alloc` | `equal` | `1208df7c567e959a` | `84` | `27` | `RE-002-i11390-filter-rows-2350ba0` |
| `0x2350ef0` | `foundation` | `rust-alloc` | `padding` | `1cdac01e49b55728` | `72` | `37` | `RE-002-node115-ring-row-collectors` |
| `0x23516a0` | `exchange` | `rust-alloc` | `equal` | `4b545c66c1f151a6` | `84` | `32` | `RE-010-i3919-exchange-pair-collect-23516a0` |
| `0x2354670` | `exchange` | `rust-alloc` | `equal` | `e8cc54aad6587af5` | `80` | `16` | `RE-010-i3919-exchange-filter-collect-2354670` |
| `0x2354d60` | `foundation` | `rust-alloc` | `equal` | `2968c5f973dbb03a` | `84` | `57` | `RE-002-i11390-shunt-rows-5b70fb0` |
| `0x235b860` | `foundation` | `rust-alloc` | `equal` | `6de7bc43bfcc9d39` | `72` | `61` | `RE-002-i11390-ring-owned-80-inline` |
| `0x235c990` | `foundation` | `rust-alloc` | `equal` | `f7490fe668959d5a` | `76` | `93` | `RE-001-node115-ring-row-collectors` |
| `0x235cf90` | `foundation` | `rust-alloc` | `padding` | `1cdac01e49b55728` | `72` | `37` | `RE-002-node115-ring-row-collectors` |
| `0x235db60` | `foundation` | `rust-alloc` | `equal` | `d93767ad88f44793` | `80` | `61` | `RE-001-node115-ring-row-collectors` |
| `0x23616f0` | `exchange` | `rust-alloc` | `equal` | `ead487620fdbfc76` | `84` | `33` | `RE-010-i3919-exchange-flat-collect-23616f0` |
| `0x23692f0` | `foundation` | `rust-alloc` | `equal` | `3e75f417f252bd05` | `84` | `81` | `RE-002-node115-ring-row-collectors` |
| `0x2369600` | `foundation` | `rust-alloc` | `equal` | `207f1fd564486b32` | `84` | `20` | `RE-001-node115-user-chain-collectors` |
| `0x236d510` | `foundation` | `rust-alloc` | `padding` | `ad4d7156c70b6e4c` | `84` | `39` | `RE-001-node115-user-chain-collectors` |
| `0x23788c0` | `foundation` | `rust-alloc` | `equal` | `414f505c04d7a1c4` | `84` | `33` | `RE-001-node115-flat-row-collector` |
| `0x23792e0` | `foundation` | `rust-alloc` | `padding` | `ad4d7156c70b6e4c` | `84` | `39` | `RE-001-node115-user-chain-collectors` |
| `0x237d110` | `foundation` | `rust-alloc` | `equal` | `666061f1ec5a0ea9` | `84` | `105` | `RE-001-node115-name-vote-collect` |
| `0x237e3b0` | `foundation` | `rust-alloc` | `equal` | `0aea30ddb7acc663` | `80` | `37` | `RE-002-node115-deque-collect-rows` |
| `0x2381ef0` | `foundation` | `rust-alloc` | `equal` | `b5bbe15b011e483d` | `84` | `41` | `RE-002-node115-deque-collect-rows` |
| `0x2383660` | `foundation` | `rust-alloc` | `equal` | `7be9f5a3d1234720` | `84` | `27` | `RE-002-i11390-borrowed-rows-2383660` |
| `0x244ba90` | `foundation` | `rust-alloc` | `equal` | `a41a8447b2e4aa10` | `80` | `20` | `RE-001-node115-tree-digest-rows-to-vec` |
| `0x245b4b0` | `foundation` | `rust-alloc` | `equal` | `812587f70acd5354` | `48` | `0` | `RE-001-i3929-paired-data-key-growth` |
| `0x24ab580` | `foundation` | `rust-core` | `equal` | `b2a48f6cb0b021ad` | `60` | `25` | `RE-001-i3929-nullable-tail-hook` |
| `0x24b6520` | `foundation` | `rust-core` | `equal` | `f1c852c1a4f8e978` | `84` | `25` | `RE-001-i3929-ring-tree-slices` |
| `0x24b98a0` | `foundation` | `rust-alloc` | `equal` | `150cbe692d503180` | `64` | `37` | `RE-001-node115-foundation-vecdeque-insert-variants` |
| `0x24bc8f0` | `foundation` | `rust-alloc` | `equal` | `150cbe692d503180` | `64` | `37` | `RE-001-node115-foundation-vecdeque-insert-variants` |
| `0x25ebd70` | `foundation` | `rust-alloc` | `equal` | `4b6f340b9a335b28` | `28` | `0` | `RE-001-i3929-shared-copy-vtable` |
| `0x26095c0` | `foundation` | `vendored-crates` | `equal` | `32569d4bab12e7a4` | `80` | `0` | `RE-002-node115-json-price-key-element` |
| `0x2706300` | `exchange` | `rust-alloc` | `padding` | `79123936d239723f` | `60` | `21` | `RE-010-i3919-exchange-asset-set-collect-22b9fe0` |
| `0x2779680` | `foundation` | `rust-core` | `equal` | `44ceb79808a831c7` | `80` | `0` | `RE-001-i3929-remaining-row-capacity` |
| `0x277ff30` | `foundation` | `rust-core` | `equal` | `02cb2407f3852753` | `84` | `37` | `RE-001-i3929-row-stride-registers` |
| `0x2828af0` | `foundation` | `rust-core` | `equal` | `44ceb79808a831c7` | `80` | `0` | `RE-001-i3929-iterator-row-capacity-gates` |
| `0x293d490` | `foundation` | `vendored-crates` | `equal` | `a126531d842a0105` | `44` | `0` | `RE-001-i3929-short-field-pair` |
| `0x294c250` | `exchange` | `rust-core` | `equal` | `a1a24543597bdeb4` | `84` | `49` | `RE-010-node115-perp-notional-fold` |
| `0x294d600` | `foundation` | `rust-core` | `equal` | `6df46037ca3b5cb7` | `76` | `0` | `RE-010-node115-l1map-member-find` |
| `0x294e680` | `exchange` | `rust-core` | `padding` | `507803866a1b3c03` | `80` | `31` | `RE-010-i3919-exchange-pair-collect-23516a0` |
| `0x2952250` | `foundation` | `vendored-crates` | `equal` | `82c847d67a049e40` | `84` | `129` | `RE-002-node115-rayon-collect-joins` |
| `0x2952960` | `foundation` | `vendored-crates` | `equal` | `391d129cca9b96e0` | `84` | `129` | `RE-002-node115-rayon-collect-joins` |
| `0x298a630` | `foundation` | `rust-alloc` | `equal` | `9aae5f53bf23eea5` | `52` | `24` | `RE-001-i3929-equal-size-scratch-lifetimes` |
| `0x29e8ec0` | `foundation` | `rust-core` | `equal` | `bcaa15e31d87e1df` | `60` | `37` | `RE-001-i3929-niche-versus-signed-gate` |
| `0x29f89a0` | `exchange` | `vendored-crates` | `equal` | `dba574fd2588b173` | `80` | `0` | `RE-002-i11389-rayon-for-each-helpers` |
| `0x29f8f40` | `exchange` | `vendored-crates` | `equal` | `139db268bb9e9ece` | `72` | `0` | `RE-002-i11389-rayon-for-each-helpers` |
| `0x29f97e0` | `foundation` | `vendored-crates` | `equal` | `1cb04316d573c3a2` | `84` | `37` | `RE-002-node115-rayon-collect-joins` |
| `0x29f9b70` | `foundation` | `vendored-crates` | `equal` | `aacf3a294e8e9de5` | `80` | `0` | `RE-002-i11389-rayon-for-each-helpers` |
| `0x29fa7c0` | `foundation` | `vendored-crates` | `equal` | `aacf3a294e8e9de5` | `80` | `0` | `RE-002-i11389-rayon-for-each-helpers` |
| `0x29fada0` | `foundation` | `vendored-crates` | `equal` | `61ab10ca6e1cea58` | `84` | `37` | `RE-002-node115-rayon-collect-joins` |
| `0x29fb4b0` | `exchange` | `vendored-crates` | `equal` | `139db268bb9e9ece` | `72` | `0` | `RE-002-i11389-rayon-for-each-helpers` |
| `0x29fc240` | `foundation` | `vendored-crates` | `equal` | `c7c9061f6f012ab6` | `84` | `37` | `RE-002-node115-rayon-collect-joins` |
| `0x2ac08b0` | `foundation` | `rust-core` | `equal` | `87950ddcdead79b7` | `44` | `16` | `RE-001-i3929-clear-on-two-states` |
| `0x2b149d0` | `node-runtime` | `vendored-crates` | `equal` | `500806533b8236a6` | `84` | `69` | `RE-012-i3927-node-runtime-dec24-wave15` |
| `0x2b7f3a0` | `exchange` | `rust-core` | `equal` | `404258fdaeaa58d5` | `56` | `16` | `RE-010-i3919-exchange-key-chain-collect-2345e90` |
| `0x2ca4540` | `foundation` | `rust-core` | `equal` | `87950ddcdead79b7` | `44` | `16` | `RE-001-i3929-clear-on-two-states` |
| `0x2cac4d0` | `foundation` | `rust-alloc` | `equal` | `6161ee95b9b7a3c0` | `80` | `20` | `RE-001-i3929-pair-clone-precondition` |
| `0x2cdc7e0` | `node-runtime` | `vendored-crates` | `equal` | `b21018a00186d3e1` | `80` | `37` | `RE-012-i3927-node-runtime-dec24-wave15` |
| `0x2cec1a0` | `foundation` | `vendored-crates` | `equal` | `9e5e567e1aa75f86` | `64` | `33` | `RE-001-node115-l1map-json-readers` |
| `0x2de90e0` | `foundation` | `rust-core` | `equal` | `ee32e44c1588158b` | `76` | `12` | `RE-001-i3929-two-width-owner` |
| `0x2df4850` | `foundation` | `rust-core` | `equal` | `d6a26ceea6594ab5` | `104` | `20` | `RE-001-i3906-foundation-dec24-wave1` |
| `0x2ee76e0` | `foundation` | `rust-alloc` | `equal` | `9b932fe231ff0b13` | `60` | `12` | `RE-001-node115-ring-row-collectors` |
| `0x2eed140` | `foundation` | `rust-alloc` | `padding` | `c9e8301ccb0b6180` | `88` | `32` | `RE-001-node115-residual-star-collect` |
| `0x3001720` | `foundation` | `rust-alloc` | `equal` | `30eae1dcd4b1e168` | `20` | `0` | `RE-001-i3906-rmp-dispatch-offsets` |
| `0x3005000` | `foundation` | `rust-alloc` | `equal` | `30eae1dcd4b1e168` | `20` | `0` | `RE-001-i3906-rmp-dispatch-offsets` |
| `0x3012f60` | `foundation` | `rust-core` | `equal` | `6821a0785abc3aa3` | `20` | `0` | `RE-001-node115-residual-collection-drops` |
| `0x30160a0` | `foundation` | `rust-core` | `equal` | `bd60e6281388310d` | `44` | `0` | `RE-001-node115-residual-collection-drops` |
| `0x3019310` | `foundation` | `rust-core` | `equal` | `09bec2ccebdd43d1` | `96` | `0` | `RE-001-node115-residual-collection-drops` |
| `0x3033ad0` | `foundation` | `rust-alloc` | `equal` | `30eae1dcd4b1e168` | `20` | `0` | `RE-001-i3906-rmp-dispatch-offsets` |
| `0x326d210` | `foundation` | `vendored-crates` | `padding` | `c1a4537c215e5ebd` | `84` | `73` | `RE-002-node115-reserve-reader` |
| `0x35747a0` | `foundation` | `rust-alloc` | `equal` | `3fc175587dbbfb79` | `84` | `109` | `RE-002-node115-btree-bulk-layouts` |
| `0x357d4d0` | `foundation` | `rust-alloc` | `equal` | `3fc175587dbbfb79` | `84` | `109` | `RE-002-node115-btree-bulk-layouts` |
| `0x3655cf0` | `foundation` | `rust-alloc` | `padding` | `ec544c9251be1cfd` | `76` | `0` | `RE-008-i3928-l1map-option-vec-row-115` |
| `0x36cd840` | `foundation` | `rust-core` | `padding` | `1b3ea894fd6f7d82` | `64` | `29` | `RE-001-i3929-pair-empty-unwind` |
| `0x36df160` | `foundation` | `rust-core` | `equal` | `168e87a32352f4e3` | `56` | `0` | `RE-001-i3929-dual-vector-tags` |
| `0x370e350` | `foundation` | `rust-alloc` | `padding` | `6b0430a2d0ecba27` | `68` | `45` | `RE-001-node115-l1map-insert-rows` |
| `0x3914f90` | `risk` | `vendored-crates` | `equal` | `2658db08a30befbe` | `84` | `45` | `RE-010-node115-agy-action-wire-prune-fold-3914f90` |
| `0x3968880` | `foundation` | `vendored-crates` | `equal` | `32a9661686ed5a5a` | `84` | `81` | `RE-011-node115-agy-bridge-bvs-callees` |
| `0x396d0a0` | `foundation` | `vendored-crates` | `equal` | `c554c44feaeb0419` | `84` | `81` | `RE-011-node115-agy-bridge-bvs-callees` |
| `0x3c310c0` | `foundation` | `rust-alloc` | `padding` | `34e3d8074925b0c8` | `40` | `25` | `RE-001-i3929-body-before-short-label` |
| `0x3d37600` | `foundation` | `vendored-crates` | `equal` | `a126531d842a0105` | `44` | `0` | `RE-001-i3929-short-field-pair` |
| `0x3d3a930` | `foundation` | `rust-alloc` | `equal` | `c8e8607edf03104c` | `84` | `33` | `RE-001-node115-template-row-collects` |
| `0x3d5bfe0` | `foundation` | `rust-core` | `padding` | `f0eb4eb89df6df6a` | `76` | `41` | `RE-001-node115-template-row-collects` |
| `0x3d5c460` | `foundation` | `rust-core` | `padding` | `8303a568de9d58d0` | `76` | `29` | `RE-001-node115-template-row-collects` |
| `0x3d5e3f0` | `foundation` | `rust-alloc` | `equal` | `cb4a961839a2816e` | `84` | `41` | `RE-001-node115-template-row-collects` |
| `0x3d60c20` | `foundation` | `rust-alloc` | `equal` | `0ef45bfba8e6c303` | `108` | `25` | `RE-001-i3929-cursor-index-scales` |
| `0x3d64fd0` | `foundation` | `rust-core` | `equal` | `44ceb79808a831c7` | `80` | `0` | `RE-001-i3929-iterator-row-capacity-gates` |
| `0x3d6c790` | `foundation` | `rust-alloc` | `equal` | `5202fd644636b267` | `84` | `27` | `RE-009-i3923-median-collector` |
| `0x3d6cba0` | `foundation` | `rust-alloc` | `equal` | `460988fb95203a10` | `84` | `33` | `RE-002-node115-key-value-texts` |
| `0x3d6e270` | `foundation` | `rust-alloc` | `equal` | `fb115eeec05bf3a8` | `84` | `65` | `RE-001-node115-map-iter-collectors` |
| `0x3d6e6b0` | `foundation` | `rust-alloc` | `equal` | `913f97cd29e21b48` | `84` | `22` | `RE-001-node115-map-iter-collectors` |
| `0x3d70fd0` | `foundation` | `rust-alloc` | `equal` | `468c8e778aa7bac5` | `84` | `65` | `RE-001-node115-map-iter-collectors` |
| `0x3d72aa0` | `foundation` | `rust-alloc` | `padding` | `d663c869d0ed915e` | `84` | `22` | `RE-007-node115-address-amount-rows` |
| `0x3d73430` | `exchange` | `rust-alloc` | `equal` | `4dd506ebf30b7471` | `84` | `89` | `RE-002-i11390-ring-values-3d73430` |
| `0x3d98540` | `abci` | `rust-alloc` | `equal` | `10e6f9ecd108083f` | `80` | `24` | `RE-008-node115-abci-vec-retain` |
| `0x3d98b40` | `foundation` | `rust-alloc` | `equal` | `32c23a145ed82ac5` | `80` | `21` | `RE-008-node115-l1map-vote-dedup` |
| `0x3d98e30` | `risk` | `rust-alloc` | `equal` | `101c8a08399b2396` | `80` | `21` | `RE-008-i3928-l1map-dedup-by-115` |
| `0x3d99c40` | `risk` | `rust-alloc` | `equal` | `b679856a11be1f60` | `76` | `0` | `RE-008-i3928-l1map-option-vec-row-115` |
| `0x3d9a700` | `foundation` | `rust-alloc` | `equal` | `4e939a6b6f374777` | `84` | `21` | `RE-008-node115-l1map-perp-rows-dedup` |
| `0x3d9af80` | `foundation` | `rust-alloc` | `equal` | `0937205470ff4a17` | `80` | `20` | `RE-008-node115-l1map-vote-dedup` |
| `0x3d9b0c0` | `foundation` | `rust-alloc` | `equal` | `4bc9f2ce076e9cf0` | `20` | `0` | `RE-008-node115-l1map-oracle-dedup` |
| `0x3d9ba40` | `foundation` | `rust-alloc` | `equal` | `c52c8beabc0b1758` | `84` | `21` | `RE-008-node115-l1map-nested-map-dedup` |
| `0x3dabed0` | `foundation` | `rust-alloc` | `equal` | `f39d037b3505693c` | `68` | `26` | `RE-001-node115-map-iter-collectors` |
| `0x3dc38f0` | `foundation` | `rust-alloc` | `equal` | `37b112f3eeb3287f` | `80` | `37` | `RE-002-node115-ring-row-collectors` |
| `0x3dc4670` | `foundation` | `rust-alloc` | `equal` | `f6c28daad092221b` | `84` | `32` | `RE-001-node115-template-row-collects` |
| `0x3dc4c20` | `foundation` | `rust-alloc` | `padding` | `5c2c0a751f5d04f6` | `80` | `14` | `RE-002-node115-ring-owned-row-collectors` |
| `0x3dc77c0` | `foundation` | `rust-alloc` | `equal` | `ecbbf632c754fa65` | `84` | `21` | `RE-007-node115-chained-key-set` |
| `0x3dcd440` | `foundation` | `rust-alloc` | `equal` | `b7540a31b157cc67` | `80` | `45` | `RE-001-node115-ring-row-collectors` |
| `0x3dcda40` | `foundation` | `rust-alloc` | `equal` | `be0ac408d7a4557f` | `80` | `14` | `RE-001-node115-consuming-tree-pads` |
| `0x3dcfb50` | `foundation` | `rust-alloc` | `equal` | `213e210f283aa8d1` | `80` | `45` | `RE-001-node115-consuming-tree-pads` |
| `0x3dcffa0` | `foundation` | `rust-alloc` | `padding` | `a897ab5d72ca2fc8` | `84` | `16` | `RE-001-node115-map-keys-to-set` |
| `0x3ddbd00` | `foundation` | `rust-alloc` | `equal` | `8f0b468a70bd6f5b` | `60` | `0` | `RE-001-i3929-subrange-buffer-order` |
| `0x3ddd7f0` | `foundation` | `rust-core` | `padding` | `83902403eb7f20ad` | `76` | `15` | `RE-001-i3929-map-before-vector20` |
| `0x3fce690` | `foundation` | `vendored-crates` | `equal` | `391dd5d3c89db82a` | `84` | `137` | `RE-001-node115-second-band-removal-set` |
| `0x41c4830` | `risk` | `vendored-crates` | `equal` | `f642e0748d212d96` | `68` | `0` | `RE-008-i3926-commit-batch-reports` |
| `0x42204e0` | `foundation` | `rust-alloc` | `equal` | `e24d9da0b5549465` | `48` | `18` | `RE-001-i3929-paired-label-unwind` |
| `0x44f6e80` | `foundation` | `rust-alloc` | `equal` | `812587f70acd5354` | `48` | `0` | `RE-001-i3929-paired-data-key-growth` |
| `0x45363d0` | `foundation` | `rust-core` | `equal` | `f1c852c1a4f8e978` | `84` | `25` | `RE-001-i3929-ring-tree-slices` |
| `0x454f6f0` | `foundation` | `rust-alloc` | `equal` | `9b62fb3e527ab7e1` | `52` | `0` | `RE-010-node115-agy-action-wire-prune-fold-3914f90` |
| `0x46f5570` | `foundation` | `vendored-crates` | `equal` | `36424699e0ecec96` | `108` | `0` | `RE-005-node115-pretty-content-copy` |
| `0x4820030` | `foundation` | `vendored-crates` | `equal` | `2c024fb01547d337` | `84` | `37` | `RE-001-node115-btreeset-abstraction-return-visit-seq-4820030` |
| `0x4820920` | `foundation` | `vendored-crates` | `equal` | `690093e798bc5e63` | `84` | `37` | `RE-001-node115-btreeset-asset-wire-visit-seq-4820920` |
| `0x497abe0` | `foundation` | `vendored-crates` | `equal` | `f54dd50fa4c0e83d` | `84` | `201` | `RE-002-node115-spot-user-state-readers` |
| `0x4b7c150` | `foundation` | `vendored-crates` | `padding` | `c1a4537c215e5ebd` | `84` | `73` | `RE-002-node115-reserve-reader` |
| `0x4c2fb10` | `foundation` | `rust-core` | `padding` | `d6b62470c55fa35b` | `60` | `41` | `RE-001-i3929-split-landing-owner` |
| `0x4e2aa80` | `foundation` | `rust-core` | `equal` | `a810aa65320854b8` | `64` | `45` | `RE-002-i11390-array-partial-4e2aa80` |
| `0x4ef8240` | `foundation` | `rust-std` | `equal` | `57c59ecb5557393a` | `64` | `0` | `RE-012-i3927-fx-key-map` |
| `0x4f352c0` | `foundation` | `rust-core` | `equal` | `27c405b64665548a` | `76` | `17` | `RE-001-i3929-five-niche-box` |
| `0x4f35690` | `foundation` | `rust-core` | `equal` | `06b33ad6e4657328` | `96` | `0` | `RE-001-i3929-two-optional-row-buffers` |
| `0x50b4120` | `foundation` | `vendored-crates` | `equal` | `d362482d8818a8c0` | `52` | `0` | `RE-002-node115-flat-log` |
| `0x5114130` | `foundation` | `vendored-crates` | `equal` | `32569d4bab12e7a4` | `80` | `0` | `RE-002-node115-json-price-key-element` |
| `0x51eea50` | `foundation` | `rust-alloc` | `padding` | `6b0430a2d0ecba27` | `68` | `45` | `RE-001-node115-l1map-insert-rows` |
| `0x53128d0` | `risk` | `vendored-crates` | `equal` | `f642e0748d212d96` | `68` | `0` | `RE-008-i3926-commit-batch-reports` |
| `0x5346420` | `foundation` | `rust-alloc` | `equal` | `d7e76e4815f3bfb2` | `84` | `31` | `RE-002-node115-address-set-collects` |
| `0x543e780` | `exchange` | `rust-core` | `padding` | `507803866a1b3c03` | `80` | `31` | `RE-010-i3919-exchange-pair-collect-23516a0` |
| `0x543f7c0` | `exchange` | `rust-core` | `equal` | `a1a24543597bdeb4` | `84` | `49` | `RE-010-node115-perp-notional-fold` |
| `0x5469310` | `foundation` | `rust-alloc` | `padding` | `6dceae271b2117d3` | `52` | `24` | `RE-001-i3929-equal-size-scratch-lifetimes` |
| `0x5644610` | `foundation` | `rust-alloc` | `equal` | `6161ee95b9b7a3c0` | `80` | `20` | `RE-001-i3929-pair-clone-precondition` |
| `0x57e53d0` | `foundation` | `rust-core` | `equal` | `f1c852c1a4f8e978` | `84` | `25` | `RE-001-i3929-ring-tree-slices` |
| `0x57e9bc0` | `foundation` | `rust-alloc` | `equal` | `150cbe692d503180` | `64` | `37` | `RE-001-node115-foundation-vecdeque-insert-variants` |
| `0x57ed390` | `foundation` | `rust-alloc` | `equal` | `eaf30ef7701a491c` | `64` | `37` | `RE-001-node115-alloc-vecdeque-insert-offset-variants` |
| `0x57ef400` | `foundation` | `rust-alloc` | `equal` | `150cbe692d503180` | `64` | `37` | `RE-001-node115-foundation-vecdeque-insert-variants` |
| `0x5868ad0` | `exchange` | `rust-alloc` | `padding` | `79123936d239723f` | `60` | `21` | `RE-010-i3919-exchange-asset-set-collect-22b9fe0` |
| `0x5945290` | `foundation` | `rust-core` | `padding` | `9c7e449475eaf7d6` | `84` | `25` | `RE-001-i3929-ring96-owner-layers` |
| `0x5968b60` | `foundation` | `rust-alloc` | `equal` | `bdfedf6c4d0d3e7d` | `80` | `0` | `RE-002-node115-order-into-iter-clone` |
| `0x59d1730` | `foundation` | `rust-alloc` | `padding` | `88c63d2aace07c42` | `108` | `25` | `RE-001-i3929-cursor-row-guards` |
| `0x59d3ab0` | `foundation` | `rust-alloc` | `equal` | `d8297db8bd6a17d3` | `108` | `25` | `RE-001-i3929-cursor-row-guards` |
| `0x59d3e10` | `foundation` | `rust-alloc` | `equal` | `d8b51ed68e174e9c` | `108` | `25` | `RE-001-i3929-cursor-row-guards` |
| `0x59d4740` | `foundation` | `rust-alloc` | `equal` | `d8b51ed68e174e9c` | `108` | `25` | `RE-001-i3929-cursor-row-guards` |
| `0x59d48f0` | `foundation` | `rust-alloc` | `equal` | `d8297db8bd6a17d3` | `108` | `25` | `RE-001-i3929-cursor-row-guards` |
| `0x59d52b0` | `foundation` | `rust-alloc` | `equal` | `d8b51ed68e174e9c` | `108` | `25` | `RE-001-i3929-cursor-row-guards` |
| `0x5a3ded0` | `node-runtime` | `rust-core` | `equal` | `f586655cdaa6c236` | `64` | `57` | `RE-001-node115-p01-pair-drop-layouts` |
| `0x5a43e70` | `foundation` | `rust-core` | `padding` | `8f30abeb69615644` | `76` | `18` | `RE-001-i3929-capacity-across-release` |
| `0x5a4a380` | `foundation` | `rust-core` | `equal` | `0823c5eb685d546f` | `56` | `18` | `RE-001-i3929-nested-owner-transfer` |
| `0x5a8c870` | `foundation` | `rust-alloc` | `padding` | `927cd3b1cbbf999d` | `60` | `45` | `RE-001-i3929-inner-hook-landing` |
| `0x5a8df90` | `foundation` | `rust-alloc` | `padding` | `dbd08546afb9bb26` | `76` | `15` | `RE-001-i3929-weak-count-release` |
| `0x5accc80` | `foundation` | `rust-alloc` | `equal` | `fb5e12bdbf179314` | `84` | `22` | `RE-001-node115-map-iter-collectors` |
| `0x5acf4d0` | `exchange` | `rust-core` | `equal` | `e84f57015034540e` | `44` | `0` | `RE-010-i3919-exchange-flat-collect-23616f0` |
| `0x5b1b440` | `foundation` | `rust-core` | `equal` | `92ca0552a5b59ce5` | `76` | `57` | `RE-009-node115-event-pair-chain-drop` |
| `0x5b35f80` | `abci` | `vendored-crates` | `equal` | `c54e9983d80d7d65` | `84` | `105` | `RE-009-i3923-abci-dec24-batch-action-helpers` |
| `0x5b389b0` | `exchange` | `vendored-crates` | `equal` | `57c253e3657f4dfe` | `84` | `109` | `RE-009-i3923-abci-dec24-isolated-dex-holdings` |
| `0x5b3aea0` | `exchange` | `vendored-crates` | `equal` | `57c253e3657f4dfe` | `84` | `109` | `RE-009-i3923-abci-dec24-isolated-dex-holdings` |
| `0x5b3c230` | `abci` | `vendored-crates` | `equal` | `c54e9983d80d7d65` | `84` | `105` | `RE-009-i3923-abci-dec24-batch-action-helpers` |
| `0x5b4ae00` | `foundation` | `rust-alloc` | `equal` | `b4004d171fb7eb2d` | `84` | `37` | `RE-002-i11390-vec-entry-drop-5b4ae00` |
| `0x5b4d2c0` | `foundation` | `rust-alloc` | `equal` | `5512ef34077e134a` | `84` | `25` | `RE-001-i3929-vault-buffer-ownership` |
| `0x5b4ff50` | `foundation` | `rust-alloc` | `padding` | `7df966f16a60f71d` | `84` | `25` | `RE-001-i3929-tree-first-row248` |
| `0x5b6ddf0` | `foundation` | `rust-alloc` | `equal` | `6b40160dae75ece6` | `76` | `33` | `RE-002-i11390-array-partial-4e2aa80` |
| `0x5b70fb0` | `foundation` | `rust-alloc` | `equal` | `1456b62e77d1415e` | `84` | `57` | `RE-002-i11390-shunt-rows-5b70fb0` |
| `0x5b7ca10` | `foundation` | `rust-alloc` | `padding` | `a300257742c53591` | `84` | `27` | `RE-001-node115-alt-dec24-address-collections` |
| `0x5b8bda0` | `foundation` | `rust-alloc` | `equal` | `f08da514ec16a86f` | `84` | `65` | `RE-001-node115-map-iter-collectors` |
| `0x5b91e90` | `foundation` | `rust-alloc` | `equal` | `7c4f0997f6e7ea4f` | `84` | `27` | `RE-012-node115-flagged-address-lists` |
| `0x5ba2240` | `foundation` | `rust-alloc` | `equal` | `59bc0eecc6c9f7a3` | `84` | `38` | `RE-001-node115-map-iter-collectors` |
| `0x5ba49a0` | `foundation` | `rust-alloc` | `padding` | `070613df07ba4550` | `80` | `45` | `RE-001-node115-l1map-insert-rows` |

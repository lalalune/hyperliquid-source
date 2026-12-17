# RE-002 · Vector insertion and rehash aliases

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Three [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) insertion FDEs from the indexmap 2.10.0 build match all 3,112 bytes. Initial raw agreement was 2,875 bytes. All 61 placements agree. Shifting each destination by eight changes 62 bytes. All 342 alternate placements fail.

| Caller | Element size | Grow slot | Rehash slot | Stack cleanup | Pointer cleanup |
| --- | --- | --- | --- | --- | --- |
| 0x3ec6620 | 56 | 0x64e63a8 | 0x64e62e0 | 0x3ddc8b0 | 0x3ddd970 |
| 0x3ec6a20 | 64 | 0x64e62d8 | 0x64e62e0 | 0x3ddc830 | 0x3ddd8f0 |
| 0x3ecd560 | 56 | 0x64e63a8 | 0x64e62e0 | 0x3ddc8b0 | 0x3ddd970 |

## Independent placement

The [cleanup twin replay](../RE-002-node115-indexmap-insert-twins-link/) left a rejected 32-bit call displacement at `0x3ecd560 + 874`. This experiment rederives its outside evidence from scratch. It does not read the previous reports. All 42 registered insertions and removals are cleared before collecting outside references. The same cleanup ordering, transfer signatures and third-group witnesses independently assign the two vector element sizes, grow slots and cleanup destinations.

* Two consumers at `0x3be7200` and `0x3be79a0` traverse the inserted vector in 56-byte steps. The caller at `0x4717bc0` returns a pointer into a 56-byte bucket. Its own consumer at `0x366a620` appends a 64-byte element. Three independent consumers of the full insertion confirm the 56-byte stride through their separate nested cleanup helpers.
* Of the 22 surrounding outside calls in this run, seven reference helpers with multiple rehash slots in the run. Five distinct grow slots all use the same rehash slot for `0x3ed9150`. Two more do likewise for `0x3edd130`. The replay checks that both sets cover every alias of their respective helper. The adjacent rehash slots still point at the correct functions even when they are not called.
* Apply that observed rule to a third helper, `0x3ede850`, which has two aliases. The separate 64-byte full insertion at `0x3ecbc10` is independently rebuilt using its own outside consumer stride and the third-group slot pair. Its complete raw match establishes `0x64e62e0` for this run. It is retained solely as an input witness. None of the three measured fields establishes the common slot.

## Negative control

The `paired-*` archives retain the alternative of always using adjacent slots. This repeats the earlier rejection at offset 874 with predicted bytes `e28a6102`. The same assumption fails at `0x3ec6620 + 217` with predicted bytes `b3fc6102`. The 64-byte insertion agrees under both rules and counts once. The two failed controls retain the unlinked field bytes. The synthetic vector cleanup, generic payload identity, other methods and whole dependency remain open.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build in two fresh roots. Run the following in each root. No captured executable runs.

```sh
packet=research/work-items/RE-002-node115-indexmap-vector-alias-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```

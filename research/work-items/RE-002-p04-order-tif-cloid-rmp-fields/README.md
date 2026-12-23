# RE-002 (11389): rmp-serde field writers for the order keys tif and cloid (key passed by the caller)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: no captured binary was run and nothing touched the network.

## Result

Two complete `.eh_frame` `.text` FDEs, **650 B (614 B raw-equal)**, match two
`<rmp_serde::encode::Compound<W, C> as SerializeStruct>::serialize_field` bodies built from unmodified
rmp-serde 1.3.0 / rmp 0.8.14 / serde 1.0.229 / primitive-types 0.12.2 (impl-serde 0.4.0) in every byte outside
4-byte relocation fields. The relocation fields stay masked; none were filled from the target. Both windows
are newly registered (ids `node115-p04-order-field-<start>`, shard
`research/byte-windows/vendored-p04-order-tif-cloid-rmp.json`). They carry `dependency: vendored-crates,
dependency_identity: vendored-crates:rmp-serde`: upstream generic code instantiated for first-party types,
not first-party credit. The census compared every out-of-line field writer of the build with every uncompared
node 115 FDE of the same length; these two matched, nothing else did.

| window | bytes | value | callers (key) |
| --- | ---: | --- | --- |
| 0x260f420 | 304 | `Option<Tif>` (None: nil; Some: call the Tif serializer) | 0x25db9f9 in 0x25db6d0 (`t`), 0x25dde4d in 0x25ddab0 (`tif`) |
| 0x260e230 | 346 | `Option<H128>` (Some: impl-serde `to_hex_raw` into a 34-byte buffer, then `write_str`) | 0x25dd29a in 0x25dd010 (`c`), 0x25dde7b in 0x25ddab0 (`cloid`) |

Callees (`census.json`, `calls`): the Tif serializer 0x25da920 and both RawVec helpers (0x231dc90, 0x231e050)
are equal outside relocations to our build's; `rmp::encode::str::write_str` 0x25e8750 differs in length and is
not compared here.

## Observations

- 0x25ddab0 writes the keys coin side limitPx sz oid timestamp triggerCondition isTrigger triggerPx children
  isPositionTpsl reduceOnly orderType origSz tif cloid, each through a shared field writer that receives the key
  as (rdx, ecx): the frontend order of the info replies (the String, bool and px writers 0x260e1b0, 0x260f110,
  0x260f230 and the children writer 0x260f920 were registered by other packets).
- 0x25db6d0 is a resting-order serializer that writes key `t` through the same tif writer.
- 0x25dd010 writes key `c` through the cloid writer; its own type is not established here.
- The cloid writer calls impl-serde `to_hex_raw` through the GOT slot 0x64e4d08 (RELATIVE relocation to 0x2eabb50),
  the same slot the book-order `u` writer uses.

## Build settings that decide the bytes (logged)

- The harness is the RE-002-i11389-book-order-rmp-fields harness (codegen-units 8, thin LTO, to_vec_named) plus a
  frontend-order struct and a struct `CW` with a field `c: Option<H128>` among ten others.
- The key is a parameter only when the same writer instance has two callers with different keys. The unmodified
  book-order harness has no 304 B or 346 B writer (control in `offline.log`: sizes 92 145 167 224 264 310; its
  tif writer is the 264 B inline-key body). During development a three-field `CW` gave a 354 B cloid writer
  with the key `cloid` folded in (not logged as a packet control).
- The f64 px value is modelled as a newtype whose Serialize calls an out-of-line formatter; that writer (215 B
  in node 115, 214 B here) is registered by another packet and not claimed.

## Not matched (unknowns)

- The owned-serializer variants of the same order fields (0x260eef0 tif 138 B, 0x260ee30 cloid 185 B,
  0x260e470 px 153 B; callers in 0x25ddf30, Compound flag at +0x1b): their write_str result is not checked, so the
  writer there has an infallible error path. The +0x1b writers of this harness check it and are 133, 120, 196, 152,
  228, 167, 214 and 175 B (`offline.log`); none has the target lengths 138, 185 or 153 B.
- The real order types behind 0x25dd010 and 0x25db6d0.

## Reproduce

Rust 1.95.0, Python 3.11+, the offline crate cache with the crates locked in `harness/Cargo.lock`.

```sh
p=research/work-items/RE-002-p04-order-tif-cloid-rmp-fields
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py --verify
CARGO_TARGET_DIR="$TMPDIR/ot" python3 -B $p/census.py --verify --rebuild
python3 tools/run_tests.py --only tests/test_p04_order_tif_cloid_rmp_115.py
```

`offline.log` holds the commands and outputs behind every number above. Upstream crates keep their licenses
(`licenses.json`); the harness and scripts are MIT.

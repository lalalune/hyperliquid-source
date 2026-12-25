# RE-002: address-keyed L1Map rmp-serde encoder, part vendored-crates-p07 (node 115, partial)

- Component: `action-wire` (the caller is the `LiquidateAction` field writer), tagged `vendored-crates`: the code is
  rmp-serde 1.3.0 / serde_core 1.0.229 generic code, not first-party credit.
- Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: partial. One function of the vendored-crates-p20 part list matches outside its relocation fields; the rest of
  that list is open.

## Question

Which type does the unregistered 1,647-byte `collect_seq` at `0x52cf100` serialize, and does unmodified rmp-serde 1.3.0
reproduce it?

## Result

Counts from `census.py --verify` (see `offline.log`): 1 windows, 1,647 bytes, 1,565 raw-equal bytes, 92 bytes of relocation fields, 1 distinct compiled bodies, and no other differing byte. Callee roles against registered labels: 6 same.

## Observations (static, from node 115)

- `0x52cf100` has one caller, `0x527187e`, inside `0x5271730` (registered as an rmp-serde `Compound` field writer). That
  writer is called once, at `0x51a6603`, from the registered `Serialize for LiquidateAction` (`0x51a6310`), right after the
  field-name string `liquidator_to_assets` (`0x91e6af`).
- Elements are 48 bytes (`shr 4` and the multiplier `0xaaaaaaaaaaaaaaab`): a 20-byte key at offset 0, padded to 24, and a
  24-byte B-tree set at 0x18. The key is passed by pointer.
- The value is written by the registered `serialize_newtype_struct` for a borrowed `BTreeSet<Asset>` (`0x52fba00`) with
  the 21-byte name at `0x935e60`, which reads `UnvalidatedCollection`.
- The key element writer `0x531fe80` (registered as a copy) calls impl-serde 0.4.0 `to_hex_raw` (`0x2eabb50`) through the
  GOT and then `rmp::encode::str::write_str`.
- The closest registered body, `0x52aa060` (p19, `L1Map<u64, SideMap>`, same length), differs in the element size, the key
  offset and the newtype name; 89% of its bytes are equal.

## Method

- `harness/` is a two-crate workspace. `h0` reuses the stand-in `L1Map`, `Addr` (20-byte key written through an out-of-line
  hex function), the value records and the `go!` macro of `RE-002-node115-p19-l1map-rmp-encoders/harness/lib` by path,
  and defines `Asset(u32)` and `UnvalidatedCollection(BTreeSet<Asset>)`.
- `h0` instantiates 14 maps, all with the `Addr` key. With only one `Addr`-keyed map (the other 13 keyed by `u64`, as in
  the p19 shard `g2`), the key writer was inlined into the collector and the body was 1,342 bytes; with 14 `Addr`-keyed
  maps it stays out of line and the body is 1,647 bytes. That first build is a scratch observation of this run and is not
  repeated in `offline.log`.
- Build: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, jemalloc, 16 codegen units, `RUSTFLAGS="-C save-temps"`,
  rmp 0.8.15 from `src/node-runtime/vendor`.
- `census.py` (adapted from the p19 packet) compares every compiled rmp-serde or serde_core function of at least 200 bytes
  in the `p07_` objects with every complete, unregistered node 115 function of the same length; all bytes outside the
  compiler relocation fields must be equal. Relocation fields stay as the compiler wrote them; no operand value is copied
  from the target. Named callees are checked against registered labels.
- The tuple writer `0x53119a0` (603 bytes) is also reproduced by this build but is already registered
  (`node115-harness-rematch-map-writers-53119a0`), so it is not counted here.

## Unknowns

- `Asset` and `UnvalidatedCollection` follow the node (the newtype name string and the action-wire source types); the key
  type name is ours. The 14-map shard is a build condition that reproduces the inlining, not an observed property of the
  original crate graph.

## Reproduce

See `offline.log`. `python3 tests/test_p07_l1map_addr_rmp_115.py` checks the committed evidence without a build.

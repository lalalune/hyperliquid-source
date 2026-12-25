# RE-002 / #3929 p01: ApiSecrets readers (JSON and MessagePack)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet registers **20 relocation-qualified windows, 82,419 bytes** (77,896 raw-equal bytes). They are the
`ApiSecrets` visit_map bodies and field-name visitors and serde_json / rmp-serde instances for its field types, built from a
clean-room `ApiSecrets` type with rustc 1.95.0. It is **partial**: the two enum key readers and the Content reader are
listed below as near misses, not matches.

## Windows

| Start | Bytes | Owner | What |
| --- | ---: | --- | --- |
| 0x157ef70 | 23,580 | foundation (first-party) | `ApiSecrets` __Visitor::visit_map, serde_json MapAccess<StrRead> |
| 0x14a1ed0 | 24,071 | foundation (first-party) | `ApiSecrets` __Visitor::visit_map, rmp-serde MapAccess |
| 0x155f530 | 918 | foundation (first-party) | `ApiSecrets` __FieldVisitor::visit_str |
| 0x155e2f0 | 793 | foundation (first-party) | `ApiSecrets` __FieldVisitor::visit_borrowed_str |
| 0x155e610 | 937 | foundation (first-party) | `ApiSecrets` __FieldVisitor::visit_borrowed_str (second instance) |
| 0x155e9c0 | 2,926 | foundation (first-party) | `ApiSecrets` __FieldVisitor::visit_borrowed_bytes |
| 0x15750f0 | 335 | vendored-crates (serde_json 1.0.152) | from_trait<StrRead, ApiSecrets> |
| 0x1593db0 | 624 | vendored-crates (serde_json 1.0.152) | deserialize_map<ApiSecrets visitor> |
| 0x1594b80 | 1,409 | vendored-crates (serde_json 1.0.152) | deserialize_map, eth_chain_to_rpc_provider_to_keys |
| 0x1592b60 | 1,485 | vendored-crates (serde_json 1.0.152) | deserialize_map, inner BTreeMap<String, Vec<String>> |
| 0x1594020 | 2,904 | vendored-crates (serde_json 1.0.152) | deserialize_map, chain_to_etherscan_ws_urls |
| 0x1593780 | 1,575 | vendored-crates (serde_json 1.0.152) | deserialize_map<MapVisitor<Chain, String>>, chain_to_replica_s3_bucket |
| 0x1595110 | 1,575 | vendored-crates (serde_json 1.0.152) | deserialize_map<MapVisitor<AwsName, String>>, b_keys |
| 0x14ace10 | 2,467 | vendored-crates (rmp-serde 1.3.0) | any_inner<MapVisitor<Chain, String>> |
| 0x14b0470 | 2,467 | vendored-crates (rmp-serde 1.3.0) | any_inner<MapVisitor<AwsName, String>> |
| 0x1592540 | 1,561 | vendored-crates (serde_json 1.0.152) | deserialize_map<MapVisitor<String, Ipv4Addr>>, internal_ips |
| 0x14b2680 | 2,548 | vendored-crates (rmp-serde 1.3.0) | any_inner<MapVisitor<String, Ipv4Addr>> |
| 0x14ad7c0 | 2,100 | vendored-crates (rmp-serde 1.3.0) | any_inner<ApiSecrets visitor> |
| 0x14b3770 | 5,591 | vendored-crates (rmp-serde 1.3.0) | any_inner<MapVisitor<String, BTreeMap<String, Vec<String>>>> |
| 0x14b5e70 | 2,553 | vendored-crates (rmp-serde 1.3.0) | any_inner<MapVisitor<String, (String, Option<String>)>> |

The instance names come from a diagnostic v0-mangled build of the same harness (names only, not evidence). The
generic instances carry `dependency: vendored-crates`; the two visit_map bodies and the four field visitors are
first-party (serde_derive expansion of the base crate type).

## Observations (from #115)

- Field names and declaration order: the 17 names are stored back to back at 0x4680dd..0x4681f9
  (FIELDS order) and the visitor at 0x155f530 maps them to tags 0x16..0x26 in that order (e.g. `cg_key` -> 0x26,
  `visor_remote` -> 0x24, `s3_bucket` -> 0x21). Tags below 0x16 are Content variants: the struct has a
  `#[serde(flatten)]` field.
- The JSON visit_map 0x157ef70 dispatches through an 18-entry table at 0x467cd0. Per field it calls:
  Option<String> reader 0x15d19d0 (9 fields), the shared Vec<String> reader 0x1595740 (3 fields), map readers
  0x1594b80, 0x1594020, 0x1592540, and Option readers 0x15d1eb0 -> 0x1593780 and 0x15d1c20 -> 0x1595110.
  The flatten field goes through FlatMapDeserializer 0x15e8df0, which inserts into a BTreeMap and drops serde_json Values.
- Missing Vec and BTreeMap fields are filled inline with empty values after the loop (0x1580190..).
- Key types: 0x1593780 calls 0x14bcbe0, whose variant visitor is ChainName/Chain 0x14be0b0; 0x1595110 calls
  0x14bceb0, whose variant visitor is AwsName 0x14c07c0; 0x1592540 inserts a String key (cap, ptr, len) and passes the text IPv4 address
  (0x4690d0, 12 bytes) to its value reader 0x1596330, which calls read_ipv4_addr 0x167ccb0.
- serde_json Locations name z_vendor/serde_json read.rs line 570 column 9 and de.rs line 1801 column 17. Line 570
  of published 1.0.152 is `self.index += 1`; 1.0.154 has an impl header there (offline.log).

## Inferences

- ApiSecrets (base/src/api_secrets.rs, owner per RE-001-i11362-w10-config-deserializer-owner) is
  `#[derive(Deserialize, Default)] #[serde(default)]` with fields, in order: slack_key, mainnet/testnet/sandbox
  slack channels, pager_duty_key (Option<String>); eth_chain_to_rpc_provider_to_keys (BTreeMap<String, BTreeMap<String,
  Vec<String>>>); chain_to_etherscan_ws_urls (BTreeMap<String, (String, Option<String>)>); etherscan_keys,
  etherscan_v2_keys, zip_and_upload_skip_cp (Vec<String>); internal_ips (BTreeMap<String, Ipv4Addr>); s3_bucket
  (Option<String>); chain_to_replica_s3_bucket (Option<BTreeMap<Chain, String>>); s3_daily_prefix, visor_remote
  (Option<String>); b_keys (Option<BTreeMap<AwsName, String>>); cg_key (Option<String>); a flatten
  BTreeMap<String, serde_json::Value>. See harness/src/api_secrets.rs. The 12 windows support the field order and the
  types of the fields their readers cover; the String key types of the first two maps and the flatten field type are
  supported by the callee evidence above but their readers are not all matched.
- Chain and AwsName have no `#[repr(u8)]`: #115 compares the map keys as zero-extended signed 64-bit values
  (movzx, cmp, setl/setg), which is derived Ord over an isize discriminant; with repr(u8) rustc emits an unsigned byte
  compare and the two readers differ.
- serde_json has `preserve_order` (indexmap 2.15.0): the flatten value reader 0x15714a0 calls IndexMap::insert_full
  0x1570d50. Without it both visit_map bodies differ (23,657 and 24,135 B; control in offline.log).
- Struct-level `#[serde(default)]` (not per-field) is what keeps visit_map out of line as in #115: with
  per-field defaults an exploratory build (not recorded here) inlined it into deserialize_map.

## Build devices (not claims about the node)

- `io_company`: two never-inlined generic users of drop_in_place::<io::Error> on a serde_json reader type
  (RE-008-alt-state-type-decoders, io-drop-value). Without it the map readers keep a call to drop_in_place<ErrorCode>
  and fail (control in offline.log: 4 vendored windows instead of 12; that build also has repr(u8) keys).
- `rows_chain`, `rows_aws`, `rows_ips`: never-inlined into_iter().collect() users (RE-008 vote-rows device).
- `alloc_dep`: tikv-jemallocator 0.6.0 as global allocator in its own crate, so sdallocx is reached through the GOT.
- `gc`: stand-in for global_constants with Chain and AwsName (variant list from src/global-constants).

## Near misses and unknowns

Same build, best mnemonic similarity from near.py (output in offline.log):
0x14bcbe0 Chain deserialize_enum (710 vs 684 B), 0x14bceb0 AwsName deserialize_enum (3,442 B), 0x1591720 Content
deserialize_any (3,615 B). Unknown: the exact source text and spelling of the flatten field, whether the key types of the
first two maps are String or String newtypes, and the codegen-unit context of the base crate.

## Matcher

match.py is the p01 matcher (FDE body equal outside relocation fields, every relocation followed into #115) with two
additions: PC32 jump-table entries in .rodata must resolve to one consistent function start, and Location paths under
a repository `vendor/<crate>-<version>/src/` directory reduce to `<crate>/src/` like registry and z_vendor paths.

## Replay

```sh
CARGO_TARGET_DIR=$TMPDIR/pk-target RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path research/work-items/RE-002-i3929-p01-api-secrets-readers/harness/Cargo.toml
cd research/work-items/RE-002-i3929-p01-api-secrets-readers
python3 match.py --generate $TMPDIR/pk-target/release/deps --packet .
python3 match.py --packet .
```

offline.log holds the commands and outputs behind every number above.

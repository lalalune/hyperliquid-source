# RE-004 #3908: spot token record (TokenInfo) writers of node #115

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This packet registers 26 previously uncompared #115 functions (8,529 B) under assets. Each is compared with a
function of the same length compiled from source in harness/: the TokenInfo record with derive(Serialize),
written with rmp-serde 1.3.0 into Vec<u8> (struct-map) and FallibleWriter serializers. rustc 1.95.0, release,
ThinLTO, codegen-units 16, overflow checks on; vendored crates through the [patch] table. 7,997 B are raw-equal;
the remaining bytes are relocation fields. Every relocation passes the operand check of
RE-008-alt-state-decoders/census.py (call targets, GOT slots and data references resolve to the roles the
rebuilt object names). Relocation values are not linked by us; they come from #115.

| Writer | Copies | Size |
| --- | ---: | ---: |
| EvmContract::serialize (FallibleWriter) | 3 | 307 |
| EvmContract::serialize (Vec, struct map) | 3 | 560 |
| serialize_field::<Token> (deploy_gas_token, FallibleWriter) | 3 | 145 |
| serialize_field::<Option<EvmContract>> (FallibleWriter) | 3 | 313 |
| serialize_field::<Option<String>> (full_name, FallibleWriter) | 3 | 309 |
| serialize_field::<Option<String>> (full_name, Vec) | 3 | 329 |
| serialize_field::<Option<Wei>> (seeded_usdc, Vec) | 3 | 359 |
| serialize_field::<Option<Wei>> (seeded_usdc, FallibleWriter) | 2 | 333 |
| serialize_field::<Option<Annotation>> (FallibleWriter) | 3 | 299 |

## Observations
- TokenInfo::serialize at 0x2926b60 (not registered here) writes the map length 13, or 12 when annotation is
  None, then the fields in declaration order; it calls 0x293f270 (full_name) and 0x293eaa0 (seeded_usdc) among
  others. The field layout seen there (annotation at +0x80 with the String niche, deployer tag at +0x142, the
  address at +0x143, evm_contract at +0x12c) is that of the harness type.
- The seeded_usdc writers 0x293eaa0, 0x3d36670 and 0x5aaf120 were labelled "Vault::user_states::serialize_field"
  in the vaults part lists; the caller (0x2926b60) and the rebuilt symbol show they write TokenInfo.seeded_usdc.
- The full_name writers are generic serialize_field::<Option<String>>; tests check that each holds or loads the
  key full_name, and that is the only Option<String> field of TokenInfo.

## Inferences
- Field writers are credited to assets: they are monomorphs for TokenInfo and the types it holds, and they carry
  its field keys. This follows the earlier assets registration of sibling writers (RE-004-i3908-assets-token-info-serializers-wave1).
- harness/u models impl-serde 0.4.0 to_hex_raw (0x2eabb50, reached through the GOT). Time wraps chrono 0.4.38
  NaiveDateTime (vendored): #115 writes it with collect_str over date Display, 'T', time Display (0x227e960), and
  its default is the Unix epoch (date word 0xf6401a). Spot's fields are not established; its writer is an outlined call.

## Not matched (next steps)
- Annotation::serialize (FallibleWriter) 0x274b060 676 B, 0x3be1ca0 668 B, 0x5177db0 676 B: not registered.
  With the skips seen in #115 (time equal to its default, String::is_empty, Option::is_none, Vec::is_empty) the
  rebuilt body has the same length as 0x274b060 and 0x5177db0 and differs in one instruction pair: #115 tests
  is_named of the display_name field with cmp 0/je, the rebuild with cmp 1/jne (writers.py --near in offline.log).
  0x3be1ca0 (668 B) calls the rmp newtype-struct writer instead of collect_str for the time. The same cmp 0/je
  form appears on the Option fields of TrailingStopOrder writers (RE-004-node115-order-record-writers): it is tied to
  inline Option fields and not yet reproduced.
- TokenInfo::serialize itself (0x2926b60, 1211 B, and copies) is not compared here.

## Reproduce
    cd harness && CARGO_TARGET_DIR=OBJ RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline
    python3 writers.py --verify --rebuild OBJ/release/deps
    python3 tools/run_tests.py --only tests/test_assets_token_info_writers_115.py

offline.log holds the commands and outputs behind every number above.

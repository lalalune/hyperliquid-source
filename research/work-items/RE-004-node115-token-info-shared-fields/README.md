# RE-004 #3908: TokenInfo fallible writer with keyed field writers (0x3c44290)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This packet registers one previously uncompared #115 function under assets:
0x3c44290..0x3c446c4 (1,076 B), <TokenInfo as Serialize>::serialize for the rmp-serde FallibleWriter
serializer. It is compared with a function of the same length compiled from source (replies.rs, rustc 1.95.0,
ThinLTO, codegen-units 16, built by build.sh). 976 bytes are raw-equal; the rest are the 31 relocation fields.
Relocation values are not linked by us: check.py decodes each destination from the #115 bytes and then checks
that it fits the symbol the rebuilt object names (same literal text, the to_hex_raw GOT slot, an FDE start for
each call, one destination per symbol). The CFI rows are equal, and all 1,077 one-byte flips or truncations of
the target are rejected.

## Observations
- 0x3c44290 is called three times from 0x41a4ea0 (rmp serialize_newtype). It writes the TokenInfo keys
  deployer, spec, spots, deploy_time, deploy_gas_wei, then calls the field writers.
- It differs from the registered sibling 0x5a28c40 (1,052 B, RE-001-node115-token-info-writers-dual) only in
  two calls: here the seeded_usdc writer (0x3d30690, 324 B) and the non_circulating_users writer (0x3d35e90,
  86 B) receive the key pointer and length as arguments, and seeded_usdc is passed by value in r8/r9.
- Both of those writers have a second caller, 0x3c13960 (7,009 B, not registered), so in #115 the instances
  are shared and their key is not constant-propagated.

## Reconstruction
- replies.rs is the dual packet's TokenInfo source plus Sib, a second record whose Serialize calls the same
  field() instances for Option<Wei> and BTreeSet<User>. Sib is a build device standing for the other caller
  0x3c13960; its keys and layout are not claimed.
- Sib::serialize must be inline(never). Without it the two field instances are exported across codegen units
  (ThinLTO may import Sib::serialize) and argument promotion is lost: 1,072 B, seeded_usdc passed by pointer.
  Without Sib the writer is 1,052 B (the 0x5a28c40 form). Both controls are in offline.log.
- The rebuilt keyed field writers have the #115 sizes (324 and 86 B); they are already registered by other
  packets (node115-alt-action-serialize-3d30690, node115-fp-i3923-abci-w12-3d35e90) and are not credited here.

## Not matched
- The serde_json PrettyFormatter TokenInfo writer 0x3c43f00 (899 B, caller 0x45fbd30) is 825 B in this build
  with a JSON instance added, and 937 B with a JSON-only sibling record sharing every field type (scratch
  builds, not in offline.log). In #115 every field writer takes the key, deploy_gas_token is passed by
  reference and deploy_time is written through a double reference.

## Reproduce
    python3 research/work-items/RE-004-node115-token-info-shared-fields/check.py --check OBJ   (runs build.sh OBJ)
    python3 tools/run_tests.py --only tests/test_assets_token_info_shared_fields_115.py

offline.log holds the commands and outputs behind every number above except the scratch JSON sizes,
including the two controls.

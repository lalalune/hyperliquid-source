# RE-005 #3912 · EIP-712 struct hashes of user-signed actions (30 of 40 FDEs)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the
captured binary is never executed.

## Result (partial)

Every type builder registered by
[RE-005-i3912-eip712-type-builders](../RE-005-i3912-eip712-type-builders/README.md) is called
through its own GOT slot by exactly one function, the struct hash of that action
([struct-hash-map.json](struct-hash-map.json), recomputed by `verify.py`). **30 of these 40
struct hashes match relocation-qualified**: 47,690 B, 42,970/42,970 non-relocation bytes equal,
1,180 relocations bound. The 30 windows are newly registered (`node115-fp-i3912-eip712-struct-hash-*`);
`python3 tools/byte_window_overlaps.py` reports no overlap (rerun in offline.log). LSDAs are not compared. **10 struct hashes do not match**
(GovPropose, GovVote, ApproveAgent, UserSetAbstraction, SendToEvmWithData; single and multi-sig
copies); they are listed with sizes in [offline.log](offline.log) and receive no credit.

## Observations (from the binary)

- Each matched body allocates a token vector, calls its paired type builder through the GOT
  (bound: the slot resolves to that builder), formats the chain byte through a pointer table in
  `.data.rel.ro` (Local, Sandbox, Testnet, Mainnet) and a length table in `.rodata` (5, 7, 7, 7),
  encodes every field through the shared field encoder and hashes the ABI encoding. One GOT slot
  per body set is an `R_X86_64_GLOB_DAT` for `memcpy`.
- Field offsets follow the default Rust layout of `{chain_id: U256, chain: Chain, fields...}`
  with the field types read from the builders (CDeposit: wei +0x20, nonce +0x28, chain +0x30).
- UserSetAbstraction passes its 1-byte `abstraction` field at +0x3c by reference to an
  out-of-line converter (0x3b83c80, unregistered) that returns a whole token; the other unmatched
  actions also differ in sizes, consistent with non-String field types. Not modelled here.

## Reconstruction ([typed.rs](typed.rs), [driver.rs](driver.rs), [build.sh](build.sh))

One struct per action implements `ethers_core` `Eip712`: `type_hash` is the builder from the
type-builder packet (still 40/40 matching as a trait method) and `struct_hash` is
`keccak256(encode(&[Token::Uint(type_hash), field(Token::String(chain.to_string())), field(..)..]))`,
the SendMultiSig model of
[RE-010-node115-action-signer-entry](../RE-010-node115-action-signer-entry/typed.rs). `Chain` comes
from the separate `network` rlib built from
[RE-010-node115-action-struct-hash/chain.rs](../RE-010-node115-action-struct-hash/chain.rs)
(one `Formatter::pad` per match arm). The driver prints the struct hash of one fixed value per
action; `verify.py --generate` recomputes all 40 with an independent Python EIP-712 encoder
(Keccak from `tools/action_wire_typed_data_115.py`) and requires equality in both builds.

## Inferences

- Struct and field names, and the extra `chain_id` field, are ours; only offsets are observed.
- The 10 unmatched actions probably use enum or optional field types whose Display or token
  conversion is out of line; their true types are unknown.

## Negative results and controls ([controls.py](controls.py))

- `Chain` defined inside `typed` with a single `pad(match ..)`: type_hash 40/40, struct_hash 0/40.
- 10 struct hashes unmatched with String-typed fields (sizes in offline.log).
- Self-test: 30/30 single-byte mutations and 30/30 shifted relocation maps are rejected.

## Reproduce

    P=research/work-items/RE-005-i3912-eip712-struct-hashes
    bash $P/build.sh work/i3912/eip712-struct-hashes-build
    python3 $P/verify.py --generate work/i3912/eip712-struct-hashes-build --self-test
    python3 $P/controls.py work/i3912/eip712-struct-controls
    python3 tests/test_action_wire_i3912_eip712_struct_hashes_115.py

## Evidence

Change types: non-ui

Proof of change: 30 new relocation-qualified `action-wire` windows (47,690 B). No acceptance gate
changes.

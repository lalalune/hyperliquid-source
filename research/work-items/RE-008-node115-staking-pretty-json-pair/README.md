# RE-008 · Staking Delegations and ValidatorState pretty JSON serializers (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

Two complete #115 .eh_frame FDEs, **545 bytes**, compiled from harness/ and equal to the target outside their
relocation fields (0 differences outside 9 four-byte fields each; raw equal 242/274 and 239/271 in the object files).
Both are registered as component **staking**:

| Window | Bytes | Inferred source |
| --- | --- | --- |
| 0x5b07530..0x5b07642 | 274 | derived Serialize for staking Delegations { user_to_delegations, validator_to_state } |
| 0x5b07650..0x5b0775f | 271 | derived Serialize for the two-field staking ValidatorState { total_delegated, delegator_to_epoch_delegation } |

Both were on the l1-shared-p01 part list by address proximity only. The owner table had them as crate:serde_json
(library-location rule, from the inlined serde_json ser.rs:2022 Location); the bodies are first-party derived
Serialize impls monomorphized for serde_json::Serializer<W, PrettyFormatter>.

## Observations

- 0x5b07530 writes the opening brace, then calls serialize_entry instances 0x5098270 with key
  user_to_delegations (.rodata 0x93eb7f, 19 bytes) and value at +0, and 0x508a150 with key validator_to_state
  (0x93eb92, 18 bytes) and value at +0x20, then end_object 0x5b56530. Only direct caller: 0x56724ca in serde_json
  SerializeStruct::serialize_field 0x5672470 (registered, foundation).
- 0x5b07650 calls 0x507d0f0 with key total_delegated (0x93eb51, 15 bytes) and value at +0x20, then 0x5094a10 with
  delegator_to_epoch_delegation (0x93eb60, 29 bytes) and value at +0. Only direct caller: 0x50073dd in the registered
  serde_json collect_seq instance 0x5007000.
- Both check the PrettyFormatter indent (+0x18) against u64::MAX before the increment (Location
  serde_json/src/ser.rs:2022:9 at 0x64bcba8) and update the Vec length with a memory increment after the brace.
- The field names and the struct split match the staking field visitors in src/node115-staking-field-visitors
  (Delegations and the two-field ValidatorState).

## Method

harness/ is the RE-011-node115-evm-json-pretty-22eab20 harness (serde 1.0.229, serde_json 1.0.154 with raw_value
and unbounded_depth, codegen-units 2, thin LTO, overflow checks, vendored sources from src/node-runtime/vendor) with
two added derived structs and the Buf writer from RE-011-evm-pretty-transfer-5af7500 (a Vec-backed io::Write with
a one-byte path). The writer reproduces the memory-increment length update; with the plain to_vec_pretty writer
a scratch probe gave 277 and 274 bytes (one extra length store each, see offline.log). That writer is a code
generation device, not a claim about the node source.

Field types are layout stand-ins: HashMap<u64, [u64; N], BuildHasherDefault<DefaultHasher>> (0x20 bytes, so the
second field lands at +0x20) and u64. The value serializers are relocation fields and are not claimed; the real
field types are unknown.

## Reproduce

    python3 research/work-items/RE-008-node115-staking-pretty-json-pair/verify.py
    cd research/work-items/RE-008-node115-staking-pretty-json-pair && sha256sum -c MANIFEST.sha256

verify.py builds the harness with cargo +1.95.0 (offline, locked, vendored), reads the post-ThinLTO objects,
compares each body with the target outside its relocations and resolves every relocation field to a registered
#115 function, a GOT slot, the Location or a literal. offline.log holds the commands and outputs.

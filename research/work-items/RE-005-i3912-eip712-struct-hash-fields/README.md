# RE-005 #3912 · EIP-712 struct hashes with enum and optional fields (8 FDEs)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the
captured binary is never executed.

## Result (partial)

Follow-up to [RE-005-i3912-eip712-struct-hashes](../RE-005-i3912-eip712-struct-hashes/README.md),
which left 10 struct hashes unmatched. With the field types below, **8 of those 10 now match
relocation-qualified** (ApproveAgent, UserSetAbstraction, GovVote, GovPropose; single and
multi-sig): 13,742 B, 12,318/12,318 non-relocation bytes equal, 356 relocations bound. Only these
8 windows are newly registered (`node115-fp-i3912-eip712-struct-hash-*`); the other 30 struct
hashes and the 40 type builders also match in this build but were already registered.
`python3 tools/byte_window_overlaps.py` reports no overlap (rerun in offline.log). LSDAs are not compared. **SendToEvmWithData (2 bodies) still
differs** (3,091 B vs 2,964 B and 2,847 B vs 2,746 B) and gets no credit.

## Observations (from the binary)

- ApproveAgent `agentName` (+0) is passed by reference to 0x4527580 through the GOT; that body
  tests the `Option<String>` niche, returns an empty `Token::String` for None or empty, else clones
  twice. UserSetAbstraction `abstraction` (1 byte) goes to 0x3b83c80 the same way; it formats one
  of `default`, `disabled`, `dexAbstraction`, `unifiedAccount`, `portfolioMargin` with `{}`.
- GovVote `choice` (`yes`, `no`, `abstain`) and GovPropose `category` (`accelerated`,
  `constitutional`, `ecosystem`, `electoral`) are 1-byte enums formatted inline through name and
  length tables. GovVote `id` is 32 bytes at +0x20 followed by `nonce` at +0x40 (8-byte aligned).
- SendToEvmWithData `addressEncoding` is a 2-variant enum (`hex`, `base58`) and `data` a
  `bytes::Bytes` cloned through its vtable and copied into `Token::Bytes`.

## Reconstruction

[typed.rs](typed.rs) (40 actions), [fields.rs](fields.rs) (separate rlib: `agent_name_token`,
`Abstraction`, `abstraction_token`), [driver.rs](driver.rs), [build.sh](build.sh) (network, fields
and typed rlibs, ThinLTO driver, rustc 1.95.0). The helper bodies themselves are not matched:
`agent_name_token` is 243 B vs 235 B and `abstraction_token` 232 B equal size but not qualified;
both stay unregistered. The driver hashes equal an independent Python EIP-712 encoder for all 40.

## Inferences

- Enum, helper and field names are ours. The real crate boundaries are unknown; the separate
  rlibs are a code generation hypothesis (helpers must be reached through the GOT).

## Negative results and controls ([controls.py](controls.py), [offline.log](offline.log))

- `agentName` as plain `String` cloned inline: struct_hash 36/40.
- Enum Display via `Formatter::pad` instead of `write!(f, "{}", name)`: struct_hash 34/40.
- SendToEvmWithData unmatched as above. Self-test rejects 8/8 single-byte mutations and 8/8
  shifted relocation maps.

## Reproduce

    P=research/work-items/RE-005-i3912-eip712-struct-hash-fields
    bash $P/build.sh work/i3912/eip712-struct-hash-fields-build
    python3 $P/verify.py --generate work/i3912/eip712-struct-hash-fields-build --self-test
    python3 $P/controls.py work/i3912/eip712-struct-hash-field-controls
    python3 tests/test_action_wire_i3912_eip712_struct_hash_fields_115.py

## Evidence

Change types: non-ui

Proof of change: 8 new relocation-qualified `action-wire` windows (13,742 B). No acceptance gate
changes.

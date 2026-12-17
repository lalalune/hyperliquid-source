# RE-005 · Unvalidated<Token> serialized into serde Content (pointer-argument form)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

### Result

Two 253-byte #115 functions match a rustc 1.95.0 candidate outside relocation fields (from `offline.log`):

| #115 extent | Bytes | Raw-equal | Relocation fields | Equal outside relocations | CFI | LSDA |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x50ba9f0..0x50baaed` | 253 | 211 | 11 (44 B) | 209/209 | 9 rows equal | 40 B raw-equal |
| `0x469a670..0x469a76d` | 253 | 211 | 11 (44 B) | 209/209 | 9 rows equal | 40 B raw-equal |

The function is the derived `<Unvalidated<Token> as Serialize>::serialize` instantiated for serde ContentSerializer:
it builds `Content::U64`, boxes it into `Content::NewtypeStruct("Token", ..)` and boxes that into
`Content::NewtypeStruct("Unvalidated", ..)`. The `&Unvalidated<Token>` argument is read through the pointer
(`mov rax, [rsi]`). Both copies are newly registered as action-wire windows
`node115-aw-unvalidated-token-content-50ba9f0` and `node115-aw-unvalidated-token-content-469a670` in
`research/byte-windows/fp-action-wire.json`; `tools/byte_window_overlaps.py` printed nothing after registration.

Each copy is proven on its own: all 11 relocation destinations are checked (`offline.log`): the `Token` and
`Unvalidated` string constants are equal, the malloc / handle_alloc_error / panic_in_cleanup GOT slots resolve to the
candidate imports, `drop_in_place<Content>` (0x50f0be0 and 0x46ecd10, registered `node115-deps-wave-codec-*`) is
body-equal to the candidate callee, and `_Unwind_Resume` is reached through the .plt stub 0x63f0a50 whose GOT slot
carries the `_Unwind_Resume` JUMP_SLOT relocation.

### Why the RE-010 rebuild does not produce it (observations, scratch builds, not in offline.log)

- In all 11 RE-010 build settings the `Unvalidated<Token>` Content instance is either inlined or 250 B with the value
  passed in a register (argument promotion). The 253 B pointer form appears there only for `Outcome` and `Question`.
- Pre-link IR (`thin-lto-input.bc`, units-2) shows why: `Unvalidated<Outcome>::serialize` and `Outcome::serialize` are
  in different codegen units, so the pointer escapes into an external call and cannot be promoted; `Token::serialize`
  sits in the same unit as `Unvalidated<Token>::serialize` and is inlined, after which the argument is promoted.
- In this candidate, `Token` is declared in the `spot` module (the large SpotDeployAction module) and `Unvalidated` in
  its own module; with 2 codegen units they land in different units and the 253 B form appears. With `Token` in its
  own small module (merged with `unvalidated`) or with 3 to 16 units, the instance is 250 B or inlined.
- Inference (not proven): in #115, `Token::serialize` and `Unvalidated<T>::serialize` were also compiled in different
  codegen units. Which module declares `Token` in #115 is unknown.

### Not credited / open

- Registered RE-010 windows 0x50ac7d0, 0x50b0260 and 0x467afe0 (`serialize_field`, basis `code`) call 0x50ba9f0 /
  0x469a670 in #115, while their RE-010 source calls other serializers (`Hip3SubDeployerActionVariant`,
  `OrderTypeWire`). RE-010 records callee symbols for `code`-basis library generics without checking them. This packet
  does not change RE-010; it gives the matching callee for a later RE-010 rebuild.

### Replay

```
python3 research/work-items/RE-005-node115-unvalidated-token-content/check.py --write   # needs cargo +1.95.0 and fetched crates
python3 research/work-items/RE-005-node115-unvalidated-token-content/register.py
python3 tests/test_action_wire_unvalidated_token_content_115.py                          # compiler-free
```

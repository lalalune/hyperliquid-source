# RE-010 · Downstream copies of the nonce-ring decoder in node #115

- Component ID: `l1-shared` (issue #3914)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes, inference for names and crate layout
- Addresses are linked virtual addresses. The binary was read as data and never executed.

## Question and result

Node #115 holds three MessagePack copies of the `l1/src/nonce_set.rs:141:13`
decoder. The 337-byte copy at `0x4227d30` was already matched. Why are the
other two 353 bytes, and which Rust produces them?

| FDE | Bytes | Raw equal | Non-relocation | Provider |
| --- | ---: | ---: | ---: | --- |
| `0x2923c30..0x2923d91` | 353 | 325 | 325 / 325 | `0x17ca720` |
| `0x5b07c50..0x5b07db1` | 353 | 329 | 325 / 325 | `0x47c1ba0` |

Both are complete FDEs, relocation qualified, 706 bytes in total. Neither is raw
equal as a whole. One compiled body covers both. The mask is seven four-byte
fields per body taken from the compiler object (PC32, PLT32 and GOTPCREL).

## Observations

* The three providers are 3,627 bytes each and have the same instructions apart
  from PC-relative operands, so all three copies use one deserializer type.
  They differ in the crate that instantiated them.
* One build of the [harness](harness/nonces/src/lib.rs) gives both layouts from
  one source. The copy in the crate that defines `From<NonceSetDe>` is 337 bytes
  and equals `0x4227d30`. The copy in a crate that depends on it is 353 bytes
  and equals the two targets.
* The cause is inlining order. The defining crate inlines `from` before ThinLTO.
  A dependent crate sees only a call, so the result pointer `lea rcx,[rbx+8]` is
  formed first and `from` is imported and inlined later. Marking `from`
  `#[inline]` gives 360 bytes in the dependent crate instead of 353.
* The body also depends on other users of the ring iterator in the defining
  crate. With no other user, two registers swap (eight bytes). Deriving
  `Serialize` gives the target bytes, with or without `Clone`. A hand-written
  `Clone` or a method using `rposition` gave them too, so this does not prove
  which traits the original type has. Eleven other added methods did not match.

Each masked operand is resolved in the target and checked: the type name
`NonceSetDe`, the text `nonce invariant`, the source path, line and column, the
panic and deallocation slots, the provider and the unwind call.

The semantics were already established by
[RE-001-node115-nonce-ordering](../RE-001-node115-nonce-ordering/README.md) and
the first match by
[RE-010-node115-action-logic-byte-matches](../RE-010-node115-action-logic-byte-matches/README.md).
`0x4227d30` is a cross-check here and is not registered again.

## Reproduce

`rustc 1.95.0`, edition 2021, optimization level 3, overflow checks, ThinLTO and
default codegen units. Dependencies are locked in `harness/Cargo.lock`. Run from
the repository root, after `cargo fetch` for the harness.

```sh
python3 research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches/verify.py
python3 research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches/verify.py --rebuild
python3 -m unittest -v tests.test_l1_shared_nonce_set_byte_matches_115
(cd research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches && sha256sum -c MANIFEST.sha256)
```

Six controls must fail: a changed target digest, a changed opcode, a missing
relocation, the 337-byte body in a 353-byte window, a wrong FDE end and the
wrong provider. Output is in [validation.txt](validation.txt).

## Limits

The providers are compared with each other, not with compiled Rust. `Holder` is
a stand-in that gives the decoder several users. The crates that own the two
copies are not identified. Unwind tables are not compared. The `l1-shared`
identity gate stays false.

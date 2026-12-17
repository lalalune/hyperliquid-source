# RE-015: the node #115 Locus `chn` field deserializer and the `+0x72` gated-set gate

This packet closes two of the unknowns left open by
`RE-015-node115-chain-set-selectors`: the type identity of the struct whose chain byte lives at
state `+0xb9a`, and the type of the `+0x72` gate byte that selects the fifth address set
`0x64fdbb0`. It also records what the startup path does with the chain byte, citing the
cross-lane node-runtime packet rather than re-deriving it.

- Component ID: `constants` (Global configuration, #3909); task `RE-015`. Continues
  `RE-015-node115-chain-set-selectors` (the five statics and the 28 selector calls) and reuses the
  `Chain` name/tag mapping of `RE-015-chain-codec-115` and the Locus field-name order of
  `RE-008-locus-msgpack-fields-115` without re-deriving them.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
- Source commit / reference commit: repository `main` at packet time (see `MANIFEST.sha256`). No
  inferred reference source was read or copied. No #94 material is used.
- Claim status: **observation** — FDE extents, decoded instructions, RIP-relative targets, branch
  targets, the two relocations, and file-backed `.rodata`/`.data.rel.ro` bytes re-derived by
  `verify.py`. **inference** — the serde roles (`visit_seq`, `invalid_length`, `invalid_type`), the
  "poll future" labels, and the identification of the `+0x72`/`+0x70` byte as an `enum Chain`
  discriminant. **unknown** — see the final section; in particular whether the startup expected
  byte or the state `+0xb9a` byte ultimately derives from the `--chain` CLI value.
- Scope included: the whole Locus sequence visitor FDE `0x2fc21d0..0x2fc35b6` on the `chn` element
  path; the `chn` element decoder `0x467f840` with its `enum Chain` Expected; the two node-run poll
  future FDEs `0x2aeaef0..0x2af0654` and `0x2cb6500..0x2cbbbdf` on the gate path. Excluded: the
  other 15 Locus elements' decoders, the full bodies of the poll futures, and the source of the
  `+0x70`/expected bytes (left to the node-runtime lane). No progress gate is requested.

## Reproduce

```sh
python3 research/work-items/RE-015-node115-locus-chain-field-and-gate/verify.py
(cd research/work-items/RE-015-node115-locus-chain-field-and-gate && sha256sum -c MANIFEST.sha256)
(cd src/l1-shared && cargo +1.95.0 test --offline --locked)
```

`verify.py` authenticates the full SHA-256 before it parses anything, reads only the captured file,
and never executes or emulates it. It uses `tools/elf_index.py` for sections and
`tools/fde_extents.py` for FDE extents, then decodes the relevant FDEs with Capstone and asserts 25
instruction/relocation/string facts, including one corruption control. All 25 pass.

## Observations (binary facts)

### 1. `0x2fc21d0` is the serde sequence visitor for `struct Locus`, and element 5 is `chn`

- FDE `[0x2fc21d0, 0x2fc35b6)`. At `0x2fc2201` it loads `lea rdx, [0x6464530]`; the relocation at
  `0x6464530` points to `0x794eba` and the length qword at `0x6464538` is `29`: the bytes
  `struct Locus with 16 elements`. This is the Expected record every element's `invalid_length`
  error carries (helper `0x2f7fe90`), so `0x2fc21d0` builds `Locus` from a non-self-describing
  (sequence) format.
- The `chn` element is index 5. The element read block at `0x2fc283b`/`0x2fc2847` branches, when the
  sequence is empty, to the `invalid_length` block at `0x2fc2939`, which sets `mov esi, 5`
  (= index 5) before the helper call. The element read immediately before it uses `mov esi, 4`.
  This matches the Locus field-name block order from `RE-008-locus-msgpack-fields-115`, where name
  index 5 is `chn`.
- The element decoder is `0x467f840` (called at `0x2fc2878`). Its returned discriminant byte is
  read at `0x2fc32a8` (`movzx eax, byte [rsp+7]`, saved at `0x2fc288d` from `[rsp+0x331]`) and
  stored to the output at `0x2fc32ad`: `mov byte ptr [rbx + 0xb9a], al`. This is the only direct
  byte store at displacement `0xb9a` (per `RE-015-node115-chain-set-selectors`).
- `0x467f840`'s Expected is `enum Chain`: it loads vtable `0x6491330` (`0x467f860`); the vtable
  `+0x18` slot is relocated to `0x46ddb50`, which emits `lea rsi, [0x482104]; mov edx, 0xa` — the 10
  bytes `enum Chain`. So the decoder for Locus element 5 is a `Chain` deserializer, and the field at
  output `+0xb9a` is `Locus.chn : enum Chain`.

### 2. The `+0x72` gate byte is a `Chain` discriminant copied from `+0x70`

- In both node-run poll futures `0x2aeaef0..0x2af0654` and `0x2cb6500..0x2cbbbdf`, the initial
  dispatch arm copies the future's byte `+0x70` to `+0x72`:
  `movzx eax, byte [rbx+0x70]` (`0x2aeaf5e` / `0x2cb656e`) then
  `mov byte [rbx+0x72], al` (`0x2aeaf62` / `0x2cb6572`).
- The gated static `0x64fdbb0` is read only under `cmp byte ptr [rbx + 0x72], 3`
  (`0x2aeb90a` / `0x2cb6f2a`); on the equal path the set pointer/length are loaded from
  `0x64fdbb0`/`0x64fdbc0` after its `Once` guard `0x64fdbc8`. The byte is also spliced into a key as
  `(chain << 0x18) | 1` at `0x2aeb17c`, i.e. it is used as a full `0..3` discriminant, not a bool.

### 3. There IS a startup comparison of the state chain byte (cross-lane)

`RE-012-node115-startup-join-selection-exits` (node-runtime lane, commit `43e703fb2`) establishes
that the startup join helper `0x56467d0` builds a state through slot `0x64e73a0` → `0x3c13610` and
compares the built state's byte `+0xb9a` with an expected byte (`cmp byte [rax+0xb9a], r15b` at
`0x5646ba8`), returning result tag `0x43` on mismatch. `verify.py` here re-derives, for cross-check,
that this comparison's `rax` is the builder result and `r15b` is the helper's `ecx` argument. That
packet further binds the expected byte to gossip-future field `+0x959` (written at `0x2ad8679`
inside `0x2ad7140`). This packet does not re-derive those; it cites them.

## Inferences

- `0x2fc21d0` is `<Locus as Deserialize>::deserialize`'s `visit_seq` (sequence/bincode-style path);
  `0x467f840` is `<Chain as Deserialize>` reached from it, and the error at `0x44f07a`
  (`invalid type: .., expected ..`) is serde `invalid_type(.., &"enum Chain")`.
- The `+0x72`/`+0x70` byte is an `enum Chain` discriminant: same `== 3` gate as the `chn` tag, same
  Mainnet-only set selected, and used as a `0..3` value. Tag `3 = Mainnet` per
  `RE-015-chain-codec-115`.

## Unknowns (left open / for other lanes)

- The source of the poll future's `+0x70` byte (where the running node's chain comes from) is not
  traced here.
- Whether the startup expected byte (`+0x959`) or the restored state's `+0xb9a` byte derives from
  the `--chain` CLI value at config `+0x90` is **not established**. A partial trace of `+0x959`
  (`0x2ad8679` ← `cl` ← stack `+0x30`, fed by gossip-future fields `+0x962`/`+0x3aa` that ultimately
  read peer-greeting-region bytes at `+0x57`/`+0x7a`) did **not** reach config `+0x90`; it stays in
  the gossip future's own state. The `--chain` path (`0x564ccf7` look-up, `0x564df90` validator,
  store of `0/1/2/3` to config `+0x90` per `RE-012-cli-config-115`) is a distinct field, and the
  built state's `+0xb9a` comes from the checkpoint deserializer `0x2fc21d0` (restored `Locus.chn`),
  not a direct store from config `+0x90`. Tracing the writer of `+0x959` (peer response vs. local
  config) is the next node-runtime step.

## Implementation and comparison

`src/l1-shared/src/chain_ext.rs` previously declared `GATED_TAG3_ADDRESSES` but offered no selector,
noting the gate byte's type was unestablished. With the gate established as a `Chain` discriminant,
this adds `gated_tag3_addresses(ChainKind) -> Option<&[Address; 5]>` and
`is_gated_tag3_address`, which return the gated set only for `Mainnet` (gate `== 3`) and `None`
otherwise — modelling the `+0x72`-gated read of `0x64fdbb0`. `src/l1-shared/tests/chain_selectors.rs`
adds `gated_tag3_selector_fires_only_for_mainnet`, checking the Mainnet-only firing, membership of
the gated extra key, and that the gated set is distinct from the tag-3 wrapper set. Independently
authored, MIT, std only. `cargo +1.95.0 test --offline --locked` passes (5 selector tests, 9
integration tests).

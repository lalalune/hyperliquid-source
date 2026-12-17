# RE-005 / #3912 · Node #115 `action-wire` tagged `Action` arm serializers, batch 3: Order

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`), approach B (denominator growth).
- **Question**: Is the node's `order` arm of the rmp `Action::serialize` (`0x36b1600`) a serde-derived `OrderAction` serializer under `TaggedSerializer<&mut rmp_serde::Serializer<..>>`, reproducible with zero non-relocation byte differences?

## Matched (registered)

| FDE VA range (end excl.) | Size | Raw equal | Equal outside relocs | Relocs | Role |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x36adf90..0x36ae0ef` | 351 | 314/351 | 307/307 | 11 | `<OrderAction as Serialize>::serialize::<TaggedSerializer<..rmp..>>`, no LSDA |

- **Caller (observation)**: sole direct call at `0x36b2239` in `0x36b1600`; caller literals `"Action"` (`0x79d5a6`), `"Order"` (`0x79d634`, len 5), `"type"` (`0x45a144`), `"order"` (`0x79c7aa`, len 5).
- **Body (observation)**: field count `3 - (word[self+0x18] == 0x8000000000000000)` passed with struct name `"OrderAction"` (`0x79d59b`, len 11) to the out-of-line `TaggedSerializer::serialize_struct` `0x471b870`; key `"orders"` then `0x4170040(serializer, &self.orders)` (sequence of the order wire type, out of line); key `"grouping"` then `0x4220900(&self+0x50, serializer)`; if the word at `self+0x18` is not the `Vec`/`String` capacity niche, key `"builder"` then `0x36ae780(&self+0x18, serializer)`. Keys are written through `0x41c6110` only in struct-map mode. The function does not return the `sret` pointer in `rax` (internal, same codegen unit as `0x36b1600`).
- **Recovered schema (inference, exercised by the driver)**: `OrderAction { orders: Vec<_>, grouping: Grouping, #[serde(skip_serializing_if = "Option::is_none")] builder: Option<_> }`, wire `{"type": "order", "orders": [..], "grouping": ..}` plus optional `"builder"`. Layout facts: `orders` at +0 (24 B), `builder` at +0x18 (56 B, niche in its first word), `grouping` at +0x50.
- **Grouping (observation from `0x4220900`, not registered)**: jump table on a 32-bit tag at +0; unit variants written as `"na"`, `"normalTpsl"`, `"positionTpsl"`; a fourth variant writes a one-entry map `{"p": u32 payload at +4}`. The driver's `Grouping { Na, NormalTpsl, PositionTpsl, #[serde(rename = "p")] P(u32) }` compiles to 342 B against the node's 344 B (error-store tail-merge differs), so it is a lead only.
- **Stand-ins (no schema claim)**: order element type `OrderStandIn` and builder payload `BuilderStandIn { b: String, f: u64, x: [u64; 3] }` only fix the out-of-line callees and the 56-byte niche-bearing layout; their own serializers (`0x4170040`, `0x36ae780`) are not compared.

## Harness findings (observation from controlled rebuilds)

- With `OrderAction` in the `arms` module (another codegen unit than `Action::serialize`) the body differs only by a trailing `mov rax, rbx` (354 B). With `OrderAction` defined next to `Action` the arm becomes internal to that codegen unit, the `sret` return copy disappears and the body matches at `-Copt-level=3`. At `-Copt-level=2` it does not match.
- `Grouping::serialize` stays out of line only when the same monomorphization has a second caller; the driver adds `encode_grouping` for that. Without it the grouping body is inlined into the arm (529 B).
- `ScheduleCancelAction` (`0x44c4360`, registered by `RE-005-i3912-tagged-arm-serializers`) is re-matched by both builds as `CROSS_CHECK` and not registered again.

## Limitations

- One FDE registered (351 B). Order element, builder and grouping serializers (`0x4170040`, `0x36ae780`, `0x4220900`) are not matched.
- `rebuilt.bin` holds unlinked compiler section bytes; relocation fields are masked and their destinations verified separately (7 direct calls to FDE starts, 4 `.rodata` literals). No linked raw identity claimed. No captured binary was executed. No gate changes.

## Offline reproduction

Toolchain and locked crates as in `RE-005-i3912-tagged-arm-serializers` (`rustc 1.95.0`, sv1 lockfile, `-Copt-level=3`). Two builds give identical bodies and relocations. Negative controls: 307 non-relocation byte flips, 11 relocation shifts, 1 extent truncation and 4 `.rodata` literal mutations are rejected; caller literals are re-read from the node. Use a fresh `CARGO_TARGET_DIR` (the script requires exactly one rlib per dependency).

```bash
d=research/work-items/RE-005-i3912-tagged-arm-order
bash "$d/build.sh" work/i3912/arms-order-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/arms-order-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_tagged_arm_order_115.py
```

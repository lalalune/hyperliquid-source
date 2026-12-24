RE-012 / 3921: destructor 0x29f09e0 of the reply built by 0x2b91db0 (relocation-qualified match)
================================================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: MATCH (relocation-qualified). The complete FDE 0x29f09e0..0x29f0b41 (353 B) is compared with a rebuilt function
  of the same length: 303 raw-equal bytes, 52 relocation bytes, 0 other differences. Registered in
  research/byte-windows/info-api-3921-dec24.json. The types are layout stand-ins (see Inferred): this is a codegen match
  of the destructor, not a recovery of the type names. The exception table is not compared. No gate change.

Observed (static disassembly of node 115)
-----------------------------------------

- Callers: four direct calls, all in 0x2a389f0 (0x2a390f8, 0x2a39110, 0x2a39128, 0x2a39137), which also calls the builder
  0x2b91db0 of the 0x50-byte reply {Vec, Vec, Vec, f64} (RE-015-node115-info-api-collect-builder).
- +0x00: Vec of 0xa0-byte rows; the row drop 0x22fe8a0 frees buffers at +0, +0x18, +0x30, +0x48, +0x60 and, when the
  signed capacity is positive, +0x78. Its calls have no landing pad in this function.
- +0x18: Vec of 0x70-byte rows; the out-of-line Vec drop 0x2329980 frees buffers at +0 and +0x18 and calls 0x24722c0 for
  +0x40 and +0x58.
- +0x30: Vec of 0x50-byte rows; the row drop 0x230ebb0 frees a buffer at +0, then a map at +0x18 whose first word i64::MIN
  selects 0x2474250 and otherwise a deque of 32-byte rows (0x24fffc0). The loop is inlined on the normal path; the
  unwind path of the second Vec calls the complete Vec drop 0x29f36d0.
- The f64 at +0x48 needs no drop. Buffers are freed through GOT slot 0x64df4a0 (_rjem_sdallocx).

Ownership
---------

- RE-001-node115-function-owners lists 0x29f09e0 as lead component:info-api: its only caller 0x2a389f0 is in the info-api
  inventory, and the builder of the same reply is registered under info-api.
- RE-015-node115-info-api-p01-owners (older) leaves the owner open, because 0x2a389f0 has only sysroot Locations and is
  called by foundation lock-scope code. The window follows the function-owners lead; it is not an ownership proof.

Inferred (model, harness/drop.rs)
---------------------------------

- Element types behind the buffers, map key and value types and all names are stand-ins.
- Which drops stay out of line is decided by how rustc merges the crate into codegen units. The model keeps the row
  drops of the first and third Vec shared (modules ka, kc), and two unrelated functions (kz, ky) shift the merge. They
  say nothing about the node's source. Other key types, unit counts and sharing give 321 to 544 B with the same calls in
  other inlining states.

Reproduction
------------

```sh
python3 -B research/work-items/RE-012-i3921-user-reply-drop-29f09e0/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_i3921_user_reply_drop_29f09e0_115.py
```

# RE-010 spot order of the lending liquidation

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDEs 0x2c80670..0x2c80a3d and
0x5a31270..0x5a3163d? Earlier packets describe parts of the behavior, such as
[the constructor handoff](../RE-007-node115-bole-record-bound/).

Result: one source matches both, 973 of 973 bytes in extent and 897 of 897
outside operands in each.

## Observations

* The two copies differ only in their relative operands. All name the same
  addresses except the caller location: 0x644d9c0 and 0x64b7ff8. Both
  locations read `l1/src/exchange/impl_bole.rs` 384:35.
* Token 0 returns early. Otherwise the first listed spot pair whose second word
  is zero is used. A missing token panics at `l1/src/spot_meta.rs` 119:33, a
  bad pair index at 590:25.
* The order counter (+0x38) is advanced with saturation before the order is
  placed. A refused order does not restore it.
* The limit is `round(price * (1 + (factor - 1)))`, clamped to u64 and at
  least 1. Both unit steps are separate floating-point additions.
* Two order infos share the order id. The first owner is 20 bytes of 0xbb, the
  second is the user.
* The user pointer is loaded at 0x2c807db, before the rounding. The address
  itself is copied after it, at 0x2c80966, in field order.

## Inferences

* Both order infos are built as one array before the limit is computed. LLVM
  then keeps the address copy in field order. With the array built at the call
  it moves the copy to the front of the block, and 146 bytes differ.
* The last field of the order info fits `Option<[u8; 16]>`: a tag at +0x114 in
  a record of 0x128 bytes. Only the tag is written here, so a flag with
  padding compiles identically.
* The side argument is narrower than 64 bits. Its type is otherwise unknown.
* Map lookups cross a codegen unit: the sorted-row search is known to LLVM but
  not inlined, and the tree search is an ordinary call.
* All names are inferred.

## Build conditions

The probe has two crates, because the order entry point is called through the
GOT. The module `around` only gives rustc enough code to keep several codegen
units. It is not a reconstruction and gets no credit.

The flag `-import-instr-limit=50` lowers how much code LLVM imports from other
units (default 100). At the default the tree search is inlined here, for 1051
bytes, which is kept as a control. The original may reach the same result
through a longer call chain, since the limit shrinks with each step. This was
not established.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. Every single-byte change of either target body is rejected.
[bindings.json](bindings.json) lists the 19 operands of each copy. The nine
constant operands are compared over the full width that is read. The contents
of the three source locations differ by design. The order entry point
(0x449bd50) is a stand-in. No callee gets credit.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0 and no dependencies. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-bole-order/verify.py
python3 -B -m unittest tests.test_exchange_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-bole-order && sha256sum -c MANIFEST.sha256)
```

# RE-005 #3912: the order type as a buffered field

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what do 0x25120e0 (686 bytes) and 0x25125d0 (695) compile from? Each is a complete FDE and has one direct
caller, the buffered writer of `Order` (0x2893090 and 0x28926d0, `RE-010-alt-action-serializers`).

Answer: `serialize_field::<OrderTypeWire>` of the `SerializeStruct` with which serde buffers a struct as `Content`, with
the error types of serde_json and rmp-serde. The types are those of `node115-alt-trading-action-serialize`, unchanged.
All 1,229 bytes outside the relocation fields, both exception tables and both frame records are equal.

- The writer of `OrderTypeWire` is inside the field writer. In the shared crate's own build the two are in different
  codegen units and stay apart (233 and 268 bytes that call one of 420). Here there is one unit.
- The writer of `Trigger` is a call. The replay names both error types in full, so it requires the two callees to be the
  two different functions 0x2762b80 and 0x27631c0. In one program LLVM merges them, hence two programs.
- The names of `Tif` are compared with the pointers and lengths of the target's tables, in this order: `Alo`, `Ioc`,
  `Gtc`, `FrontendMarket`, `LiquidationMarket`.

## Inferences and gaps

- `Held`, `Users` and `Tagged` are build devices, found by search, and are not counted. They take the place of `Order`,
  give `Trigger` and the table of `Tif` a second user, and keep the field writer a function.
- The writers of `Trigger` have 527 bytes here and 698 and 730 in the target. `RE-010-alt-action-serializers` matches
  them. They are not credited here.

## Reproduce

```sh
P=research/work-items/RE-005-i3912-order-type-field
bash $P/build.sh work/ot-a
bash $P/build.sh work/ot-b
python3 -B $P/replay.py work/ot-a work/ot-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_i3912_order_type_field_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, one codegen unit, overflow checks), pyelftools, GNU c++filt. All crates are vendored in
this repository. The controls in the test change every byte outside the fields, move each operand, change the frame
records, the exception tables and each name, and exchange the two error types.

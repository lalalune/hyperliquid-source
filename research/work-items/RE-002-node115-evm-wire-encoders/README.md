# RE-002 · EVM wire encoders among the vendored-crate functions

Issue #3929, component `vendored-crates`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are original ELF virtual
addresses. The captured node was only read, never executed.

## Result

`harness` writes the EVM block and transaction wire records of the node with `Serialize`, using the vendored Alloy
crates (alloy-consensus 2.1.1, alloy-eips 2.1.1, alloy-primitives 1.7.3, alloy-serde 2.6.1). Compiled with rustc 1.95.0
and 16 codegen units it gives bodies equal to 7 whole `.text` functions (3,631 bytes) outside their relocation
fields: 5 (3,417 bytes) are `Serialize` of a wire type and 2
(214 bytes) are rmp-serde generics. Raw equality is 3,125 bytes; they use 4 distinct compiled bodies.

All functions are in `../RE-002-node115-trading-state-encoders/scope.txt`, the functions assigned to this work, and no
other packet holds them. The types and field names come from the decoder library of `RE-011-alt-evm-decoders`, so
they are not independent evidence.

## What counts as a match

`rebuild.py` uses the procedure and rules of `../RE-002-node115-trading-state-encoders/rebuild.py`: equal bytes outside
relocations over a complete FDE, every string literal and jump table equal (42 operands checked), and
identification by literals (7 functions). The other 86 operands are recorded, not checked.

## Reproduce

    CARGO_HOME=$(mktemp -d) python3 -B research/work-items/RE-002-node115-evm-wire-encoders/rebuild.py --build NEW_DIR
    python3 -B research/work-items/RE-002-node115-evm-wire-encoders/rebuild.py
    python3 -B tests/test_node115_evm_wire_encoders.py

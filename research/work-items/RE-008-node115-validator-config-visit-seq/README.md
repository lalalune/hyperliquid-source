# RE-008 | `visit_seq` of the validator configuration over single bytes, 0x480e170

- Component: consensus (called from the MessagePack reader of the same type, 0x4951b60). Issue: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

## Result

The complete function 0x480e170..0x480e41e (686 bytes) equals a function that rustc 1.95.0 emits for the harness: 659 bytes are equal
without masking, the other 27 lie inside the seven relocation fields. The unwind program is equal and neither side has an exception table. It is the derived
`Visitor::visit_seq` of `ValidatorConfig` for `serde`'s `SeqDeserializer` over the bytes of a slice, with the error type of rmp-serde 1.3.0.

RE-008-node115-validator-config-seq proved which function this is and left it open. The difference was the module of `SentryIps`: here the type
has a module of its own. In one module with `ValidatorConfig` the best build has 658 bytes, because the element reader of `SentryIps` stays a call.

## Observed

* The text for a short input is `struct ValidatorConfig with 2 elements`. The first element is a 32-byte hash, the second the sentry addresses.
* A missing second element gives an empty list, a missing first element the length error.

## Inferred

* `H256` of primitive-types 0.12.2 stands for the key type; the node calls the same reader for it. Field names come from the packet above.
* That `SentryIps` has its own module in the node's source follows only from the inlining.

## Operands

| Field | #115 | Harness |
| --- | --- | --- |
| +0x2c | 0x6499808, the string slice `struct ValidatorConfig with 2 elements` | equal text |
| +0x33 | 0x64978f8, vtable of size 16 and alignment 8 (`&str` as `Expected`) | equal size and alignment |
| +0x3a | 0x47d2d20, registered as serde_core `Error::invalid_length` | the same function, equal body |
| +0xb3 | 0x4e1ff60, registered as serde_core `Visitor::visit_u8` | the same function for the hash visitor, equal body |
| +0x243 | 0x595a500, registered as the `SentryIps` reader for one byte | the same function, equal body (251 bytes) |
| +0x2a4 | 0x649cef8, panic location `serde_core/src/de/value.rs` | the same file, line and column of serde_core 1.0.229 |
| +0x2aa | 0x1681da0 `panic_const_add_overflow` | the same name |

## Build

`harness/Cargo.toml` (crates `eth` and `app`), release profile (opt-level 3, overflow checks, thin LTO), 5 codegen units for every crate, v0 symbol names.
3 units give the same function; 4, 6, 8 and 16 do not. `harness/jem` declares the calls of tikv-jemallocator without the C library, because the
objects are compared and never linked.

## Check

```sh
python3 -B research/work-items/RE-008-node115-validator-config-visit-seq/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_validator_config_visit_seq_115.py
```

`verify.py` alone replays the stored body; `offline.log` is the output of the first command. The controls change an opcode, a field, a binding and the
unwind program, and shorten the body; each must be rejected.

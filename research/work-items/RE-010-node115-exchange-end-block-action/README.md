# RE-010 node #115: one action that the node runs itself at the end of a block (three copies)

- Component: exchange; dependencies: none. Issues: #3919, #3924, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f7cb060d77`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (1,869 bytes, 1,687 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c70fe0` | 623 | main | `l1::short::block_action::run_block_action` |
| `0x5601970` | 623 | main | `l1::long::block_action::run_block_action` |
| `0x5601be0` | 623 | main | `l1::short::block_action::run_block_action` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the function does

`0x2c70fe0`, `0x5601970` and `0x5601be0` are one function in three copies for two layouts of the exchange state: the chain byte is at `+0xb9a` (`0x2c70fe0`, `0x5601be0`) or at `+0x170a` (`0x5601970`). The block-end function `0x2c71250` calls `0x2c70fe0` at two places. Arguments: result pointer, state, user (20 bytes), action (0xf0 bytes, moved), and a 32-byte value.

1. If the state has an action counter (`Option<u64>` at `+0`), the transaction hash is computed from the chain byte, the time at `+0x28`, the counter and sub-index 0 (`0x421dc00`), else 32 zero bytes are stored. Nothing reads this hash afterwards.
2. The action runs through the timed dispatcher (`0x2c69220`, `0x55f4760`, `0x55f4d60`) with flag 0, no number, and a source record of tag 0 and the 32-byte value.
3. The answer has its tag in byte 0. Tag 15 is an error of 112 bytes at `+0x10`: it becomes a text (`0x25f77a0`, `0x4e4c690`), is dropped, and the reply is tag 15 with this text. Every other answer goes to `0x36aec00`, which writes the reply.
4. The action counter goes up by one and stops at the largest value; without a counter it becomes 1.
5. The lazily initialized build mode (`0x64f01c0`) is read; nothing uses the value.
6. The result is a row of 0x130 bytes: action, reply at `+0xf0` (40 bytes), user at `+0x118`.

## What the code shows about the source (inference)

* The conversion of the answer is a function of its own that was inlined: the function has two separate blocks that abort on a panic during cleanup.
* The unused hash is still written to the stack. In the harness this happens, with the node's argument registers, when the dispatcher passes the hash on to an inner public function that ignores it. With an inner function that is private, or as a plain unused value, the stores disappear; when a public dispatcher ignores the hash itself, the stores stay but the call has one more argument.
* The chain byte is an argument of the hash method and is read before the counter is tested. Read inside the test, the code is the same but the exception table is not: the load would lie before the range of the call.
* The counter update is a `match` with an in-place change. Eight spellings were compiled: at least one other gave the same code as this one, the rest gave other code.

## Harness and build devices

* `harness/errm` is the layout stand-in of the shared error (112 bytes, 418 variants), `harness/base` holds the build mode with a stand-in initializer.
* The action, the answer and the reply are layout stand-ins with the right size and tag; their other fields only give the drop functions some size.
* `run`, `central`, `describe`, `data` and `action_hash` are stand-ins, their bodies are not modelled. `run_signed` stands for the second caller of the dispatcher (`0x22ec9b0`), `end_block` for the callers of the function, `forget` and `forget_parts` are second users of drop functions and of `describe`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 23 referenced symbols: 18 different body; 2 equal body; 2 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `l1::long::block_action::action_hash` | `0x421dc00` | L1 transaction hash from chain, height, index and sub-index: ABI or MessagePack  (RE-001-l1-tx-hash-421dc00) | different body: 103 bytes built, 1393 in the node |
| `l1::long::block_action::run` | `0x55f4760` | Action dispatch recording wrapped caller at (RE-010-node115-callers-and-handler-twins-wave3) | different body: 70 bytes built, 1526 in the node |
| `l1::long::block_action::data` | `0x36aec00` | bound to symbol /^_ZN2l15short12block_action4data17h[0-9a-f]{16}E(\.llvm\.\d+)?$ (RE-010-node115-exchange-end-block-action) | different body: 130 bytes built, 865 in the node |
| `l1::long::block_action::describe` | `0x4e4c690` | Action error reply converter (RE-010-i3912-action-reply-converters) | different body: 82 bytes built, 586 in the node |
| `l1::short::block_action::action_hash` | `0x421dc00` | L1 transaction hash from chain, height, index and sub-index: ABI or MessagePack  (RE-001-l1-tx-hash-421dc00) | different body: 103 bytes built, 1393 in the node |
| `l1::short::block_action::run` | `0x2c69220` | Action dispatch wrapped action caller at (RE-010-i3924-action-dispatch-relocations-wave1) | different body: 70 bytes built, 1395 in the node |
| `l1::short::block_action::run` | `0x55f4d60` | Action dispatch timed wrapped caller at (RE-010-node115-callers-and-handler-twins-wave3) | different body: 70 bytes built, 1392 in the node |
| `l1::short::block_action::data` | `0x36aec00` | bound to symbol /^_ZN2l15short12block_action4data17h[0-9a-f]{16}E(\.llvm\.\d+)?$ (RE-010-node115-exchange-end-block-action) | different body: 130 bytes built, 865 in the node |
| `l1::short::block_action::describe` | `0x25f77a0` | exact copy of node115-action-wire-reply-describe-46de430; every callee and data  (RE-001-node115-exact-copy-registration) | different body: 82 bytes built, 586 in the node |
| `l1::short::block_action::describe` | `0x4e4c690` | Action error reply converter (RE-010-i3912-action-reply-converters) | different body: 82 bytes built, 586 in the node |
| `core::ptr::drop_in_place<errm::Error>` | `0x2df6730` | exact copy of node115-info-error-cleanup-29ec3c0; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 842 bytes built, 488 in the node |
| `core::ptr::drop_in_place<errm::Error>` | `0x5951270` | ABCI action check result cleanup, inlined inner dispatch (RE-009-abci-check-drop) | different body: 842 bytes built, 815 in the node |
| `core::ptr::drop_in_place<l1::long::block_action::Reply>` | `0x563a9c0` | Post-block outcome cleanup (RE-009-abci-postblock-outcome) | different body: 233 bytes built, 401 in the node |
| `core::ptr::drop_in_place<l1::long::block_action::Action>` | `0x5632f20` | drop glue of a first-party type (_ZN4core3ptr67drop_in_place$LT$node115_alt_trad (RE-005-i3912-action-drop-units-2) | different body: 532 bytes built, 4379 in the node |
| `core::ptr::drop_in_place<l1::short::block_action::Reply>` | `0x2c9f490` | core::ptr::drop_in_place of the ABCI batch-runner row column enum (field at +0xf (RE-009-node115-abci-row-column-drop) | different body: 233 bytes built, 359 in the node |
| `core::ptr::drop_in_place<l1::short::block_action::Reply>` | `0x563a9c0` | Post-block outcome cleanup (RE-009-abci-postblock-outcome) | different body: 233 bytes built, 401 in the node |
| `core::ptr::drop_in_place<l1::short::block_action::Action>` | `0x2c97a00` | drop glue of a first-party type (_ZN4core3ptr67drop_in_place$LT$node115_alt_trad (RE-005-i3912-action-drop-units-2) | different body: 532 bytes built, 4192 in the node |
| `core::ptr::drop_in_place<l1::short::block_action::Action>` | `0x5632f20` | drop glue of a first-party type (_ZN4core3ptr67drop_in_place$LT$node115_alt_trad (RE-005-i3912-action-drop-units-2) | different body: 532 bytes built, 4379 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-end-block-action/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-end-block-action/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

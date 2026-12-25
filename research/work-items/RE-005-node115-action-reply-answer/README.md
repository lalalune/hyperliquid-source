# Reply of an action to its public form (0x36aec00)

- Component: action-wire; dependencies: none. Issues: #3912 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `03bddc8a0a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (865 bytes, 823 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x36aec00` | 865 | main-u5 | `<action_reply_answer::reply::Reply>::answer` |

Builds: `main-u5` is `harness/Cargo.toml`, 5 units.

What the node code shows. The function takes a 16-aligned enum by pointer and a flag, and writes a smaller enum with the same tag byte. Its jump table has 15 entries:

| Tag | Work | Payload |
| --- | --- | --- |
| 0 | collect 0x3d72170 with the flag | vector of 112-byte rows at +8 |
| 1 | collect 0x3d72990 with the flag | vector of 112-byte rows at +8 |
| 2, 7 | copy | 20 bytes at +1 |
| 3, 12 | copy | 24 bytes at +8 |
| 4 | success copies one word, an error becomes a text | error at +0x10, success tag 0x1a2 |
| 5 | the same without a success value | error at +0x10, success tag 0x1a2 |
| 6, 8, 9 | copy | 8 bytes at +8 |
| 10 | copy | 1 byte at +1 |
| 11 | copy | 32 bytes at +1 |
| 13 | copy 16 bytes, then a chrono date becomes milliseconds since 1970, at least 0 | 16 bytes at +8, date at +0x18 |
| 14 | nothing | none |

An error is moved to the stack, turned into a text by 0x46de430 and dropped by 0x3d57b80.

Observed: offsets, sizes, tags, the success value 0x1a2, constants and call targets. Inferred: all names, that the copied 20 and 32 bytes are an address and a hash, and the split into helper functions. The error record is a stand-in with the right size, alignment and niche; its drop, its text and the order payload are stand-ins as well.

What decides the body: the helpers that convert a result or a vector are in another codegen unit than this function. They are inlined only when the units are linked, so the payload is read in place and an error is copied whole. The same holds for the conversion of tag 13: because its helper is inlined only at the link step, it writes into the reply directly, the word at +0x18 first and the 16-byte pair at +8 last. That last store is then shared with tags 3 and 12 (label at 0x36aed0b). The helper reads the pair before it converts the time. With the conversion written in the match itself, LLVM stores the pair first and nothing is shared.

Build devices: unit count; `#[inline(never)]` on the error drop and the error text; an empty guard (`Quiet`) around the calls for tags 4 and 5. Its drop calls an exported empty function in the other unit, so that the call has a landing pad until the units are linked; without it LLVM lets the helper write into the reply directly. The guard is not a claim about the node: something in the original gives that call a landing pad, and it is not known what.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 3 different body; 2 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `action_reply_answer::error::error_text` | `0x46de430` | Action error reply converter (RE-010-i3912-action-wire-relocations-wave2) | different body: 196 bytes built, 586 in the node |
| `<action_reply_answer::error::Error as core::ops::drop::Drop>::drop` | `0x3d57b80` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 58 bytes built, 842 in the node |
| `<alloc::vec::Vec<action_reply_answer::error::Status> as alloc::vec::spec_from_iter_nested:` | `0x3d72170` | <Vec<OrderStatus> as SpecFromIterNested>::from_iter (RE-010-i3912-action-wire-relocations-wave3) | different body: 251 bytes built, 482 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-action-reply-answer/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-action-reply-answer/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

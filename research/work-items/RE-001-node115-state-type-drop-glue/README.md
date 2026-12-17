# RE-001: node #115 drop glue of the recovered state types

- Component: foundation (research allocation), dependency `rust-core` (compiler-generated `drop_in_place`)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: partial. Byte comparison of complete functions outside relocation fields, with a check of every field. No gate is requested.

## Question

Earlier packets recovered about 340 state types from their MessagePack decoders. Does rustc 1.95.0 produce the node drop glue for the same type definitions?

## Method

`harness/l` is the type library of `RE-008-alt-spot-evm-outcome`, with one private module and three private aliases made public and hashbrown built with its `allocator-api2` feature (`harness/a`, the stand-in of `RE-007-node115-dex-registry-identity-batch-10`). That feature adds the zero-size check that the node has before it frees a hash table. `gen.py` reads the library source, resolves every field type, expands generic types and writes one `keep::<T>()` per type expression. `harness/k/src/lib.rs` takes the address of the drop glue of `T`, `Option<T>`, `Result<T, rmp_serde::decode::Error>`, `Vec<T>`, `[T]`, the `Vec` iterator and, for maps and sets, the tree and its iterator. The iterator matters: with a single caller `IntoIter::dying_next` is inlined, and the node keeps it as a function.

`match.py` compares the post-ThinLTO bodies with every `.text` FDE that has no registered window. Its docstring states the acceptance rules. Relocation values are read from the target and checked. They are never written into the compiled bodies, so each body keeps its relocation fields empty and the raw-equal count below excludes them.

## Result

All numbers are in `offline.log` and `windows.json`.

| Measure | Value |
| --- | ---: |
| Drop functions compiled | 9,607 |
| Already registered windows that the bodies reproduce (controls, no credit) | 7,033 |
| New windows | 94 |
| Bytes | 41,312 |
| Raw-equal bytes | 37,035 |
| Windows / bytes with no contradicted callee | 53 / 16,089 |
| Windows / bytes with a callee that differs | 41 / 25,223 |
| Distinct compiled bodies | 27 |

A window in the second group has the compiled bytes outside relocation fields, but at least one function it calls differs from the compiled callee. For many of them the callee is `IntoIter::dying_next`, which has the right length and a different block order here. Other packets match it with other codegen-unit counts. The label of such a window says "layout-equivalent representative type".

## Limits

- 35 fields that address a relative jump table are counted as unverified: the table entries were not compared.
- Type names are the harness names. Several types can share one body. The label gives the number of harness types when more than one fits.
- The link step fails because the allocator functions are only declared. The comparison uses the compiler objects, not a linked program.
- `relobj.py` and `relnode.py` come from the shared tools of the rust-core workers.

## Reproduce

```sh
cd research/work-items/RE-001-node115-state-type-drop-glue
python3 gen.py && ./build.sh /path/to/scratch && python3 match.py /path/to/scratch/objects
python3 -m unittest tests/test_state_type_drop_glue_115.py   # from the repository root, needs no build
```

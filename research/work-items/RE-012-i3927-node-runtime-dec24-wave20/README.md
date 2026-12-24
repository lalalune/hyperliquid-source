# RE-012 #3927, dec24 wave 20: the cold quorum worker (2 FDEs, 1,600 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over both complete `.eh_frame` FDEs, and
  `tools/unwind_compare_115.py` gives `equal` for both.

| FDE | Bytes | Function |
| --- | ---: | --- |
| `0x5444cb0` | 746 | the closure of rayon `ThreadPool::install`, with the check of `node/src/node.rs` inlined |
| `0x59ed8f0` | 854 | rayon-core 1.12.1 `Registry::in_worker`, with the same check inlined |

## What was missing

`RE-012-node115-cold-quorum-closure` and `RE-012-i3927-pair23-A-gossip` describe both functions. The second one had
every instruction, with two 16-byte spill slots swapped. The slots hold the end of the first buffer and the second
buffer with the word after it.

The order comes from how those values are typed. When the second buffer and the word are fields of one struct, and that
struct is moved from the captured state to the result as a whole, both functions match. The same struct on only one of
the two sides does not, and neither does a struct of both buffers or of all three values.

So the worker returns `{buffer, {buffer, word}, root}`. This is a statement about the types, not about their names.

## Observed

- The bodies and the callers are described in the two packets above. This packet changes none of those readings.
- The static at `0x64f01c0` is a lazy cell. Both functions test its state word at +0x18 and pass the cell itself.
- `0x59ed8f0` loads the worker thread pointer through `R_X86_64_GOTTPOFF`. The linker rewrites that load in #115 and in
  the harness executable. `bodies.bin` keeps the compiler's own three instruction bytes, read from the ThinLTO object,
  and `verify.py` compares them after the documented rewrite.

## Inferred, not established

- All names. The state, the record, the errors and every callee are layout stand-ins, and their bodies are not compared.
- The quorum hash is copied through a byte slice before the comparison. A plain copy of the field gives 745 and 860
  bytes. What the source writes there is unknown.
- The error type has at least two variants that own memory, because its drop is a call.
- Both functions are registered as node-runtime without a dependency: they hold the inlined first-party check. The
  rayon part of `0x59ed8f0` is the thread test and the two fallback calls.
- Sixteen codegen units are a build condition. Both sizes are also right at 6 and 8, not at 2, 3 and 4.

## Checks

`verify.py` checks the target digest, the complete FDEs, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one within each window, that fields of
one static keep their distance, the thread-local offset, and the address of `_rjem_sdallocx` and `_Unwind_Resume`.
`--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed bodies. `--self-test`
rejects one flipped bit at every byte outside the relocation fields plus 12 structural corruptions. The unit test also
rejects another register in the thread-local load.

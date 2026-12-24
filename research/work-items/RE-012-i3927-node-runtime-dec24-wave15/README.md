# RE-012 #3927, dec24 wave 15: tokio `blocking_recv` of a worker thread (2 FDEs, 1,354 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address. Both
  unwind records are equal, and the four cases of the jump table branch to the same offsets.

| Key | #115 start | Bytes | Attribution | Compiled function |
| --- | --- | ---: | --- | --- |
| `block_on` | `0x2b149d0` | 791 | node-runtime, `vendored-crates` | tokio 1.53.1 `future::block_on` for `UnboundedReceiver::blocking_recv` |
| `poll` | `0x2cdc7e0` | 563 | node-runtime, `vendored-crates` | core `PollFn::poll` with the tokio channel receive inlined |

## Observed

- The only caller found of `0x2b149d0` is `0x2b1df60` at `0x2b1e252`, and `0x2b149d0` is the only caller found of
  `0x2cdc7e0`. The caller lowers a counter at +0x10 of another allocation after each receive, and leaves its loop when
  the received pointer is null.
- The panic locations in `0x2b149d0` name `sync/mpsc/unbounded.rs` 167:47 and `runtime/park.rs` 258:14. Both lines hold
  the matching code in tokio 1.53.1 and also in 1.52.3, so they do not decide the version.
- The channel item has 16 bytes. `Option` of it has a tag of its own, so the null pointer already means something: the
  item is itself optional.
- The item's type changes the code. Plain integers, a slice pointer and an optional `Box` or `Arc` with one `u64` gave
  poll bodies of 424 to 531 bytes. An optional `Arc` followed by two 4-byte values gives the 563 bytes of #115.

## Inferred, not established

- That the item is an `Arc` with two 4-byte values. An `Option<Arc>` beside two 4-byte values gives the same size, and
  the caller passes the second word on as one 8-byte value. Other aggregates with drop code may give the same bytes.
- What the messages are, and all names in the harness.
- Two codegen units and the second caller in the harness are build conditions, not findings about the original build.

## Thread-local storage

- `CONTEXT` is loaded through `R_X86_64_GOTTPOFF`. The linker rewrites the load in #115 and in the harness executable.
  `bodies.bin` keeps the compiler's own three instruction bytes, read from the ThinLTO object, and
  `byte_progress.compare` checks the rewrite `gottpoff-ie-le` byte for byte.
- `CURRENT_PARKER` is reached through `R_X86_64_TPOFF32`. `verify.py` subtracts the compiler's addend and requires one
  base for each variable: `fs-0x1130` for `CONTEXT` in both windows, `fs-0x418` for `CURRENT_PARKER` at four places.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one within a
window, the thread-local bases, the jump table and the address of `_Unwind_Resume`. `--rebuild` makes two offline
builds, each with an empty `CARGO_HOME`, and requires the committed bodies. `--self-test` rejects one flipped bit at
every byte outside the relocation fields plus six structural corruptions per window. The unit test also rejects a
changed jump table, another register in a thread-local load and a wrong thread-local addend. Output:
[offline.log](offline.log).

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so they
are observations, not output of the build. Tokio and its dependencies are path patches to crates vendored in `src/`;
`Cargo.lock` has no registry entry.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave15/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave15_115

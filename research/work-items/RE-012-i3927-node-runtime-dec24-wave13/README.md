# RE-012 #3927, dec24 wave 13: a thread-pool `install` in the ABCI driver (1 FDE, 231 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x59edc50` is rayon-core 1.12.1 `Registry::in_worker` with one closure inlined. Every byte outside the
  relocation fields is equal over the complete `.eh_frame` FDE and the unwind record is equal. Component node-runtime,
  tagged `vendored-crates`: the body is rayon code, so it gives no first-party credit.

## Observed

- The closure captures two references: a bundle whose first field is a vector, and one byte. It reads the byte, maps
  the rows of the vector in parallel and collects 24-byte rows into a new vector. It returns that vector together with
  the reference to the bundle.
- The byte is read after the vector is named. In the source this shows as the capture order (bundle first).
- The callees were matched before as rayon and std code: `par_extend` `0x3d9ce60`, `LocalKey::with` `0x4f0c910`,
  `in_worker_cross` `0x59e9610`; the pad drops the new vector through `0x452db50`.
- The caller seen in the disassembly is `0x5a34440` at `0x5a34e49`. It holds the text
  `spawn_slow_abci_driver_apply_block` and passes the pool found at +0xb58 of a shared state.

## Inferred, not established

- What the rows are. A conversion of block actions with one flag for the chain fits the caller, but the mapped function
  is not part of this window. Names, the input row size and the drop code of the output row are stand-ins.
- Sixteen codegen units are a build condition, not a finding about the original build.

## The thread-local load

The worker pointer is loaded through `R_X86_64_GOTTPOFF`. The linker turns `mov reg, [rip + x]` into `mov reg, imm32` in
#115 and in the harness executable. `bodies.bin` keeps the compiler's own three instruction bytes, read from the ThinLTO
object, and `byte_progress.compare` checks the named rewrite `gottpoff-ie-le` byte for byte. `verify.py` also checks
that the offset lies in the thread-local image of #115.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed body.
`--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions. The
unit test also rejects another register in the thread-local load and a load without the named rewrite. Output:
[offline.log](offline.log).

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so they
are observations, not output of the build. Rayon and its dependencies are path patches to crates vendored in `src/`;
`Cargo.lock` has no registry entry.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave13/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave13_115

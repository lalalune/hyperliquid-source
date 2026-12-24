# RE-012 #3927, dec24 wave 26: start-up of the replica line writer (1 FDE, 1,200 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x5a6dd30` (node-runtime, first-party, 1,200 bytes) equals one compiled function outside the relocation
  fields, over its complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.
- `RE-017-loader-checkpoint-result-115` describes parts of its control flow. This packet adds the compiled form.

## Observed

- The run name is the UTC start time as `%Y-%m-%dT%H:%M:%SZ`.
- If the mode byte is not 2 and `0x154abf0` gives a profile string, then:
  1. The state is saved through `0x4e4a740` to `/tmp/abci_checkpoint.rmp` and `/tmp/abci_checkpoint_evm_db`. The third
     argument, the blocking flag of `run_maybe_blocking`, is 1. The result is freed and not used.
  2. A key `{profile}/hyperliquid/abci_checkpoints/{chain}/{run}.lz4` is built. The chain is the byte at `+0x48` of the
     lazy value at `0x64f06c0`, displayed by `0x1774e60`.
  3. A thread is started through `0x5614960` with the key and the path of the saved state. Its handle is dropped, so
     nothing waits for it or sees its result.
- If the mode byte is not 2, the lazy value at `0x64f01c0` is then forced. Its value is not used.
- The writer is made by `0x595ac30` (wave 25) with the run name, `replica_cmds`, the height at `+0x28` of the state, and
  a flag that is set if the mode byte is not 2. In wave 24 a clear flag makes the writer remove older files.
- The callers are `0x2aeaef0` and `0x2cb6500` (both open). `RE-012-node115-nonvalidator-mode2-startup-route` ties mode 2 to
  `run-non-validator`.

## Method

- The save gives a 32-byte result. With 24 bytes one byte-sized stack object lands elsewhere. This agrees with
  `RE-001-node115-nested-blocking-captures`, where the save returns a buffer and the height.
- The chain name is a named local that lives until the thread is started. Written as an argument of `format!`, it shares a
  stack slot that it does not share in #115.
- The upload is a helper that returns early if there is no profile. Written in place, or with `if let`, the size differs.
- `Arc<Packet<()>>::drop_slow` is used from an upstream crate. In #115 the matching copy, `0x5bc2a80`, is next to the
  code of `rayon-core`. The harness crate `base` starts such a thread for the same effect.

## Inferred, not established

- That the source has this spelling, and all names. What the thread does with the key and path is not compared here.
- The bodies in `harness/base` and the callees in `harness/src/replica.rs` are stand-ins and are not compared.
- Eight codegen units are used. Four, six, twelve and sixteen give the same size; one, two and three do not.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.

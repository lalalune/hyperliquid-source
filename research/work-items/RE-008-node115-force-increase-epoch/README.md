# Forced epoch increase of the staking snapshots (0x36c93c0)

- Component: staking; dependencies: none. Issue: #3928.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for names, types and source shape.
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

**Result.** The complete function `0x36c93c0..0x36ca5a8` (4,584 bytes, the full FDE) has the length of the function that rustc 1.95.0 emits for [harness](harness). Outside the 64 relocation fields all 4,328 bytes are equal: 0 differing non-relocation bytes. 4,359 bytes are equal without masking. The unwind program and the 164-byte exception table are equal too.

The 256 bytes of the relocation fields are not claimed as reproduced by a link. Each field is resolved in the node to one destination per symbol, and `cases.json` binds the symbols to those addresses. The bindings were read from the node.

## Observed behaviour

Arguments: rdi = result (112-byte error enum with a u16 tag, 0x1a2 is Ok), rsi = snapshots, edx = chain, rcx = the action, by value.

- Snapshots: +0x00 map epoch -> snapshot (0x38-byte rows), +0x20 live validator map (0x68-byte rows), +0x40 its time, +0x50 period in seconds, +0x58 active epoch, +0x60 next epoch.
- Action: +0x00 map of 32-byte validator keys to 72-byte signatures, +0x20 epoch, +0x28 nonce.

Order of the checks:

1. The time argument of both snapshot calls is the live time plus the period; it saturates at the latest date.
2. Without a snapshot for the active epoch the function only takes one for the next epoch (`0x36cab90`): Ok if it was taken, else 0x9c.
3. More than 10,000 signatures: 0x158 with the count at +0x20. An epoch of `u64::MAX / 20` or more: 0x154 with the epoch at +8. An epoch below the next epoch: 0x9c.
4. For every signature: Keccak-256 of the ABI encoding of ("forceIncreaseEpoch", epoch, nonce) is the connection id of the typed Agent message (source "a" on chain 3, else "b"; the last field is 1337). A digest or recovery failure gives 0x7e with the boxed error. The validator of the key is looked up in the snapshot of the active epoch: 0x9b without a snapshot, 0x98 without a validator. A signer other than the validator's address at +0x34 gives 0x12e.
5. No quorum of the active epoch (`0x36c7f70`): 0x9d.
6. The snapshot for the new epoch is taken; if that fails: 0x9c. Else the new epoch becomes the active one.

The hash is computed again for every signature.

## What the exact body needed

Each point is a statement about this model, not proof of the original source.

- The bound check, the map lookup, the step of the map iterator, the agent and the signer helper have no inline attribute. They sit in other codegen units and are inlined at link time.
- The ABI message is a named value, so its stack slot stays live while the hash is written. The hash goes through a one-field type.
- The result of the validator lookup is matched as a whole. With `?` the address gets another slot.
- The action is moved as a whole before it is taken apart. The function then uses two drop functions, one of the action (`0x36d0ce0`) and one of the map (`0x36cf9b0`), as in the node.
- `L1Map::into_iter` names the large form first.
- The seconds are converted inside the call that adds them, as in the foundation helper of RE-001-i3906-foundation-dec24-wave6.

Build devices: 16 codegen units, thin LTO, one unit for tiny-keccak; second users of two std functions and the address of the map search, so that LLVM keeps them as calls; six extra droppable variants of the error enum, so that its drop function stays a call.

## Callees

`records.json`, `referents`, states per symbol how far the identity is shown. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields. The encoder, the typed digest, the error conversion, `maybe_snapshot` and `has_quorum` are stand-ins with the observed signature; their bodies are no claim. The map search, the tree walk `0x3909890` and the drop functions of the error enum and of the key set differ from the node here. This packet claims none of its callees.

## Reproduce

From the repository root with rustc 1.95.0 and its x86_64-unknown-linux-gnu std (no linker is needed):

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-force-increase-epoch/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-force-increase-epoch/verify.py --rebuild --controls
python3 -B -m unittest tests.test_staking_force_increase_epoch_115 -v
```

`verify.py` alone replays the stored body. It is the verifier of RE-008-node115-register-validator with a fixed Linux target triple. [offline.log](offline.log) is the output of the second command.

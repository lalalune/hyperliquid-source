# RE-012: What does node #115 start with when no gossip config loads?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Windows, each one complete FDE:

| Function | Range | Bytes | Code bytes compared |
| --- | --- | ---: | ---: |
| Fallback, `node/src/gossip_config.rs:113` | `0x5644c40..0x5644fc7` | 903 | 751 |
| Drop of the config value | `0x56378d0..0x5637981` | 177 | 149 |

- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

It logs a warning and starts with a tracker for `override_gossip_config.json`.

```rust
load(chain, None).unwrap_or_else(|err| {
    warn!("using default gossip config: {err}");
    let file = File { path: "override_gossip_config.json".to_string(), required: false };
    let config = ReloadableGossipConfig::Tracked(RwLock::new(FileModTimeTracker::new(file, &chain)));
    Arc::new(config)
})
```

All code bytes outside the relocation fields are equal, and no other FDE is equal to either function.
The windows are relocation-qualified, not raw-equal.

## What was missing

[gossip-config-fallback](../RE-012-node115-gossip-config-fallback/README.md) reached 159 of 161
instructions with stack offsets masked, and 130 with them compared. Its open points are settled:

- **The value is an enum.** The unknown zero word before the tracker is the enum tag. The drop tests
  a tag byte at `+0`. Tag 0 frees a tracker at `+0x10`, behind the lock word at `+8`. Any other tag
  frees a config at `+8`. No `repr(C)` is needed.
- **The timestamp comes from one call that returns the formatted time.** The clock result then shares
  a stack slot with the print arguments, as in the target.
- **The fallback is a closure, and the file and the config are named values.** Other spellings put the
  file in another slot.
- **The drop of the enum has another user in its unit.** The loader (`0x5644fd0`) calls it too. With
  one user, the compiler calls the drop of the whole `Arc` contents instead.

The drop also fixes the tracker's field order: path, config, last error.

## What the calls show

The loader is called through the GOT and the tracker constructor (`0x57d2200`) directly. The probe does
the same when `node` is a library crate and the constructor is generic and not `inline(never)`.

## Limits

- The loader, the constructor, the error type and their fields are stand-ins. Those callees are bound
  by address only. Type, field and function names are guesses, `required` included.
- The probe's `Location` has the target's path but another line and column. The target's column, 93,
  suggests that the source spells the `config` line differently.
- 4 and 8 codegen units give the same code. The target's unit count is not known from this.
- `src/node-runtime` reloads the override file but has neither this fallback nor its warning yet.
- Unwind tables are not compared. No gate changes.

## Reproduce

Every dependency is vendored in this repository, so an empty Cargo home works.

```sh
./build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each compared code byte is changed in turn and rejected. The test also moves every operand.

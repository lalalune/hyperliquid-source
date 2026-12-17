# RE-010 #3914: byte identity of the node #115 named-agent erase `0x3be79a0`

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

`probe/`, built by `cargo +1.95.0 build --offline --locked --release` (opt-level 3, ThinLTO, overflow checks, default
codegen units; only dependencies vendored in this repository), produces a 1,241-byte `Tracker::erase` equal to the
complete FDE `0x3be79a0..0x3be7e79` in all 1,141 non-relocation bytes. Two builds are byte-identical. The 100 masked
bytes are 25 four-byte fields. `verify.py` checks each field against its exact target address, and checks that the
probe field reaches the matching symbol, dynamic import or constant. Window `node115-i3914-l1-shared-agent-erase-3be79a0`.

## Observations

- Field `+0x499` is the `Location` `l1/src/agent_tracker.rs:137:48`, passed to the `Vec::remove` failure path.
- The function finds or creates the user's row, removes the first agent whose name matches, builds a one-element
  ordered set of (agent address, time + 6.0 s) and stores it for the user in a second map. The old set is dropped.
- Result tags are `0x5c` for no match and `0x1a2` for success. A miss keeps the row created by the lookup.
- The deadline saturates to `NaiveDateTime::MAX` (constant at `0x4679d0`).

## Inferences (needed for byte equality)

- The set is built in a nested scope and moved out. Building it as a plain local gives a frame 32 bytes larger.
- The time helper takes the start by reference and converts the duration inside the `checked_add_signed` argument.
  Binding the nanoseconds to a local first moves the copy of the start after the conversion call.
- Both maps have other users (`get`, `insert`, and so on). These keep the map helpers out of line.
- Names, `repr(C)` padding and the 418-variant error stand-in are placeholders chosen for layout only.

## Limits

- Of the direct callees, `0x3900d60` (389 B) and `0x3eca790` (1,147 B) are not registered, and the probe's copies have
  different sizes. Only the call boundary is compared here. The probe's panic `Location` contents differ by design.
- The `_rjem_sdallocx`, `panic_bounds_check`, `assert_failed` and `panic_in_cleanup` slots are pinned by address; the
  target has no symbols to confirm those names.

## Reproduce

```
python3 research/work-items/RE-010-node115-agent-erase-identity/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift. `offline.log` holds one
verifier run and one run of the probe's own behavior assertions (the probe is our code, not the target).

# The thread monitor of `thread_spawn_forever` and the latency observer of an L1 step

- Component: foundation; dependencies: none. Part of #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a62db8fae4`.
- Claim status: observation for bytes, unwind data, constants, panic positions and call destinations; inference for type and field names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,791 bytes, 1,528 equal without masking) equal functions that rustc 1.95.0 emits for the harnesses in this packet. The source is independent code; names in it are descriptive.

| Node function | Bytes | Harness | What it is |
| --- | ---: | --- | --- |
| `0x15ec360` | 890 | `monitor` | poll of the async block that watches the thread of `thread_spawn_forever` (`base/src/lu.rs`) |
| `0x4da7e20` | 901 | `step` | `Entry::or_insert_with`: makes the latency observer of one L1 step |

## Observations

- `0x15ec360` asks once a second whether the thread has ended, then joins it. It sends "crashing because thread_spawn_forever ended" or the same text with "with error, err=" and the panic message to a one-shot channel. A dropped receiver is a panic. The positions of its panics equal the node's: `lu.rs` 162:18 (the async block), 174:88 and 183:22 (the two sends).
- `0x4da7e20` names the observer `seq_task/l1/<step>`. The limit of a step is:

| Step | Limit |
| --- | ---: |
| 0 | 0.15 when the host byte at 0x48 of `0x64f06c0` is 10, 19 to 26 or 32, else 0.08 |
| 1 | 0.03 |
| 2 | 0.32 |
| 3 | 0.05 |
| 4, 5 | 0.01 |

  A tenth of the limit is the observer's factor (0 when that is not finite), and the limit itself is stored as its first field. A captured flag sets the byte at 0x25c of the observer.

## What decides the form (inferred from the builds in forms.log)

- `monitor`: edition 2024 for the base crate (edition 2021 gives 882 bytes), and `JoinHandle::is_finished` compiled in the unit of its caller.
- `step`: the host byte is read by a function that is inlined only at link time, here from another crate. If the closure reads the cell itself, 134 disassembled lines differ. The base crate in 16 units leaves 4 lines.

The bytes show these divisions, not the crate names or the unit counts of the node.

## Harness and build devices

Two workspaces under `harness/`. The map is `src/node115-base/src/l1_map.rs`, used unchanged. `observer.rs` is the layout witness of [l1map-sampler](../RE-001-node115-l1map-sampler/README.md) with the last two parameters of `new` exchanged. The allocator shim is that of [foundation-dec24-wave9](../RE-001-i3906-foundation-dec24-wave9/README.md).
Devices, not claims about the node: the unit counts in the two `Cargo.toml` files, blank lines in `lu.rs`, a second caller in each harness that keeps callees from being inlined, and a call through an opaque pointer for `or_insert_with`.

[forms.log](forms.log) has other source and unit choices, including those that do not match.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: constants by content, library panic positions by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

The panic position in `or_insert_with` is `base/src/l1_map/entry.rs` 64:17 in the node and another line of `l1_map.rs` here. `records.json` keeps both.

Referenced functions and how far their identity is shown (`referents` in `records.json`):

| Function | Node address | Basis |
| --- | --- | --- |
| raw_vec::handle_error | `0x141e264` | equal body |
| fmt::format::format_inner | `0x141e3a0` | equal body |
| Observer::new | `0x1548bb0` | different body: 284 bytes built, 909 in the node |
| panic_message | `0x1561f10` | different body: 504 bytes built, 528 in the node |
| JoinHandle::join | `0x15b8810` | different body: 358 bytes built, 350 in the node |
| Display of String | `0x15e9480` | equal body |
| poll of sleep_seconds | `0x15ebbe0` | equal body |
| drop glue of an optional tokio Timer | `0x15f5af0` | different body: 210 bytes built, 136 in the node |
| drop glue of the sleep_seconds future | `0x15f5b80` | equal body |
| drop glue of the thread handle | `0x15f6110` | different body: 58 bytes built, 113 in the node |
| drop glue of the one-shot sender | `0x15f6680` | different body: 135 bytes built, 142 in the node |
| one-shot Sender::send | `0x15fbe20` | different body: 330 bytes built, 578 in the node |
| expect_failed | `0x1680bd0` | equal body |
| unwrap_failed | `0x1680c30` | equal body |
| panic_in_cleanup | `0x1680cab` | equal body |
| panic_const_async_fn_resumed | `0x1681e60` | equal body |
| panic_const_async_fn_resumed_panic | `0x1681e80` | equal body |
| Display of a step | `0x41c9f80` | different body: 44 bytes built, 148 in the node |
| BTreeMap VacantEntry::insert_entry | `0x51f1d30` | different body: 3876 bytes built, 395 in the node |
| Display of a reference | `0x5616320` | equal body |
| VecDeque::insert_mut | `0x57eca70` | different body: 292 bytes built, 286 in the node |
| Once::call | `0x5c87d50` | equal body |
| Arc::drop_slow (second of two) | `0x5ce86d0` | same length, 8 fixed bytes differ |
| Arc::drop_slow (first of two) | `0x5ce8da0` | same length, 13 fixed bytes differ |
| _rjem_malloc | `0x6355830` | not compiled by this harness |
| _rjem_sdallocx | `0x635de30` | not compiled by this harness |
| _Unwind_Resume | `0x63f0a50` | static or table |
| static with the host description | `0x64f06c0` | static or table |
| memcpy | `memcpy` | import |

"equal body" means that the harness compiles the callee too and it equals the node function outside its own fields. The others are tied to the node only by their place in the caller.

## Limits and unknowns

- The callees with another size here are stand-ins or were compiled in another setting. They are not claimed.
- What the host byte means is not shown. The harness numbers its values.
- Names of steps come from their `Display` text in the node (`0x41c9f80`); names of fields are inferred.
- `verify.py` is an unchanged copy of the one in [hinted-optional-rows](../RE-001-node115-l1map-hinted-optional-rows/README.md).

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (all dependencies are in the repository):

```sh
python3 -B research/work-items/RE-001-node115-thread-monitor-step-observer/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the command above.

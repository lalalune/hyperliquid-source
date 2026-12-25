# RE-012 #3927, dec24 wave 41: applying a block and waiting for execution (1 FDE, 2,540 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5a897e0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (source locations `node/src/nv_stream.rs:305`, `:371`, `:386`).

The [analysis packet](../RE-001-node115-nv-stream-execution-wait-loop/) described this function and left the code open. This packet supplies it.

## Observed

It is the poll of an `async fn` with a second `async fn` inlined.

- The outer one passes a block (two `Arc`s) to `0x5a89540`. An error is returned. If that gives no batch, it is done; otherwise it
  awaits the inner one with the batch.
- The inner one starts a cadence of 60 seconds at the current time and then repeats:
  1. If the stream's channel is closed, it prints the warning "client block receiver closed while waiting for execution" and returns error 0x39.
  2. It calls `0x5a81650` ([wave 40](../RE-012-i3927-node-runtime-dec24-wave40/)) with the batch. An error is returned. No result means it is done.
  3. If the batch comes back, it reports "nv stream is waiting" when the cadence allows it, with the committed round, the limit
     (`final_until`), the last sent round and the number of blocks. It keeps the batch and sleeps 0.01 seconds.

## What the bytes required

- Edition 2024 for the crate. With edition 2021, every form tried puts the cleanup of the inner future at the end of the function. In
  #115 it is before the loop. The two editions drop the temporaries of a tail expression at different points.
- The result of `0x5a81650` lives over the sleep, so the source matches on it directly.
- Both early exits of the inner function are `return`s. With `break`, the drop flags differ.
- The report's options come from a method that returns the changed value. `0x5a81650` sets the field in place.
- Two callers await the function directly, as `0x5a82d3c` and `0x5a8438a` do in #115. A call through a vtable adds an instruction.

## Inferred, not established

- All names that do not occur in a message text. `0x5a89540`, `0x5a81650`, the report and the cadence are stand-ins and are not credited here.
- `feed`, `feed_one`, `task1`, `task2` and [other.rs](harness/home/src/other.rs) exist only as further users of shared code. They claim nothing about the node.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on an FDE
start or in the PLT, that referents and destinations correspond one to one, six known callees, the 8 jump table entries, three source
locations with their path, and three message texts. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires
the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions.

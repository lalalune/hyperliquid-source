# RE-001 | Supervision of long-lived tasks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline Rust tests only.

## What terminates the watcher

The [scheduled launch analysis](../RE-001-node115-foundation-scheduled/README.md)
left the handoff at `0x15d6730` open. Both branches pass the same table at
`0x64013f0` to the spawned task. It describes a 32-byte capture aligned
to 8 with release at `0x15e0740` and one call at `0x15d8530`.
The [Rust implementation](../../../src/node115-base/src/supervision.rs)
reproduces these methods with an owned name and a Tokio one-shot
Sender<String>. The callback formats the task name and error, sends the
message once and unwraps the result. A closed receiver makes it panic.
Dropping the unused callback closes the sender.

The handoff passes the other channel end to `0x15d60b0` after detaching
the worker. The two call sites at `0x15d65bc` and `0x15d6c21` supply
`thread_spawn_forever` and `tokio_spawn_forever`. The watcher copies
the original name, formats `Crasher: {name}`, spawns and releases the
handle before freeing the temporary label. The spawn Location points to
base/src/lu.rs line 368 column 9. The label's use outside the observed
lifetime is unknown.

At `0x15ebfa0` state 3 waits for the one-shot result. Both delivery and
cancellation reach the warning. The 511-byte Debug implementation at
`0x1603cb0` distinguishes Ok(String) and Err(RecvError(())). The watcher
then stores 20.0 and calls the wait
at `0x15ebbe0`. State 4 resumes it. After completion, slot `0x64e0b30`
selects `0x15d6070`, which calls the [argument cache](../RE-001-node115-foundation-build-mode/README.md),
drops an empty String and passes 1 to `0x5c9b030`. The exit interpretation
is inferred from the non-returning call and the Rust exit path. The
implementation takes warning and exit callbacks. Timestamping, global
warning configuration and exit side effects are outside the match.

## Thread path

At `0x15d63c0` the parent name, when present, prefixes the new thread's
name with a colon separator. The monitor at `0x15ec360` checks for
completion before its first one-second wait and after every subsequent
wait. It joins once. Normal return sends a fixed 43-byte report. Panic
passes the boxed payload to `0x1561f10`. Both 16-byte TypeId operands
match the independent downcasts in order, first &str then String.
An opaque payload uses the Debug fallback at `0x14cb200`. The two paths
both send through `0x15fbe20`. A sender unwind inside that function
uses a distinct 142-byte cleanup, compared separately from the callback's
155-byte cleanup.

### Thread name and cleanup evidence

The [first rebuild](prior-thread.json) used an if-let binding for the parent
thread. Its release on the unnamed path differed, producing 911 bytes.
Using Option::map_or_else keeps the parent alive through either naming
operation. The full 873 bytes then match after checking the initial-exec
to local-exec CURRENT rewrite at +42. The displacement -0x428 also occurs
in the initialization path at `0x5c9d206`. The std spawn routine at
`0x15b73c0` matches all 1,727 bytes outside relocation fields and selects
the 56-byte closure table at `0x64004f0`. Both the 228-byte release and
388-byte invocation match. The local handle release calls pthread_detach.

The RE-001 comparison at `0x15b8e40` was blocked by the local-exec
panic cleanup pair. The existing verifier rejected the decrement at
+349 and byte clear at +357 even though all other bytes outside ELF
relocations matched. The two RELA operands name the same 16-byte
thread-local counter at -0x460, with addends 0 and 8. Its independent
check at `0x5c9f140` uses the same address. The small extension in
[byte_progress.py](../../../tools/byte_progress.py) checks the complete
18-byte pair, including the zero immediate and both source placeholders.
Only the two displacements receive masks. The regression test corrupts
every byte in each copy and varies offsets, base and addends.

## Validation and limits

The [comparison](records.json) and [raw source bytes](rebuilt.hex)
retain 30 complete FDEs and all source relocation offsets. Masks cover
four-byte ELF relocation operands and the three verified instruction
bytes of the CURRENT rewrite. All other bytes match. The verifier
checks local symbols in their owning codegen units, five vtable shapes,
method destinations, formatting data, Locations, imports and 37 surrounding
instruction sites. Two offline builds and mutation tests are recorded in
[validation.txt](validation.txt). Compiling the same implementation
directly in a binary produced direct Arc calls and 574 bytes for send.
The library plus ThinLTO build reproduces the indirect calls and all 578
bytes after relocation masking.

Two new Foundation bodies have 1,074 raw equal bytes of 1,251. The 20 additional
dependency bodies have 3,720 raw equal bytes of 4,251. The reporting shim
is charged to core. Eight rechecks, including send and receiver cleanup,
add no credit. The [driver](driver.rs) only retains function references.
It is never run. Tests use local channels, short-lived test threads and
supplied callbacks without executing a captured artifact.

| Unmatched | Source | Target |
| --- | ---: | ---: |
| Thread monitor | 889 | 890 |
| Watcher poll | 750 | 946 |
| Panic conversion, different registers | 528 | 528 |
| Arc slow release in this build | 171 | 176 |
| Watcher Tokio spawn | 522 | 537 |

The complete launcher, tracing branch, inner worker and component identity
remain open. New code is MIT. Upstream crates retain their licenses.

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, whose builds used edition 2024.
Both builds in the [log](validation.txt) use edition 2021 with rustc 1.95.0,
ThinLTO, optimization level 3 and checked overflow. The source needs one added
`Future` import. Tokio 1.53.1 is built
[without its signal and process features](Cargo.toml).
The object bytes are unchanged.
Registered as two first-party Foundation windows (1,251 bytes), 0x15d60b0 and
0x15d63c0. The module stays outside the crate build because it needs Tokio.
Its [unit tests](checks.rs) run in each build. No gate change.

## Replay

`$deps` is a release dependency directory with tikv-jemallocator 0.6.0.
Run from the repository root.

```sh
stem=research/work-items/RE-001-node115-foundation
for i in a b; do
    w=work/supervision-$i
    CARGO_TARGET_DIR="$PWD/$w/tokio" cargo +1.95.0 build --offline --locked --release \
        --manifest-path "$stem-supervision/Cargo.toml"
    bash "$stem-supervision/build.sh" "$w/out" "$deps" "$w/tokio/release/deps"
    python3 -B "$stem-supervision/verify.py" "$w/out"
done
```

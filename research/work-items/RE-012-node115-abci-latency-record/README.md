# RE-012: What source gives the node #115 ABCI latency sampler and its record writer?

- Components: `node-runtime` (sampler), `foundation` (writer), issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

[probe/](probe) reproduces four functions in full outside their relocation
fields. Two of them occur more than once in the target.

| Function | Address | Bytes | Occurrences | Component |
| --- | --- | ---: | ---: | --- |
| End of a block, `abci_latency_sampler.rs` | `0x51c9a70` | 573 | 1 | node-runtime |
| Record writer, one per record type | `0x4e3d2c0` | 477 | 37 | foundation |
| Flushing drop of the open file | `0x4e507b0` | 213 | 5 | foundation |
| Flush of the writer | `0x1546a70` | 48 | 1 | foundation |

That is 44 windows and 19,335 bytes. They are relocation-qualified, not
raw-equal. None was registered before.

```rust
fn sample(&mut self, key: [u64; 3], time: &NaiveDateTime, now: NaiveDateTime, first: bool) {
    let Some(start) = self.start else { return };
    if first {
        self.wait.observe(since(start, *time), 1);         // 70:38, 0 if start < time
    }
    let elapsed = seconds(now - start);                    // at least 0; 0 if not finite
    self.apply.observe(elapsed.clamp(0.0, 60.0), 1);       // 73:48
    self.writer.write(now, &Record { key, elapsed, time: *time, start });
    self.writer.flush();
}

fn write<T>(&mut self, now: NaiveDateTime, record: &T) {
    let rolled = self.rolled(now);                         // 0x1546570
    if let Some(liner) = &mut self.liner {
        if let Some(((date, hour), path)) = rolled {
            *liner = Liner::new(path);                     // flushes and closes the old file
            self.date = date;
            self.hour = hour;
        }
        Line { liner, now }.put(record);                   // 0x50e6e50 for this record
        self.last = now;
        if self.flushed && FLUSH.load(Relaxed) {           // +0xaa and 0x64ffe50
            self.flush();
        }
    }
}
```

This agrees with the [earlier semantics](../RE-012-node115-abci-latency-windows/README.md)
packet. The [handoff](../RE-001-node115-latency-record-handoff/README.md) packet
described the writer but left its helpers open. New facts about the source:

- The elapsed time in the record is not capped. Only the observed one is.
- The observer takes a 64-bit count. With `u32` one pair of moves is swapped.
- The cap is a comparison (`clamp`), not `f64::min`.
- The opened file is declared before its path, because it is dropped first.

## Copies

rustc emits the writer once per record type and the drop glue once per crate
that uses it. [records.json](records.json) lists every copy with the operands
that are its own. For each copy every other operand must lead to the same
function or static as in the first one. The exceptions are checked as follows:

- the line writer is a complete function that no other writer calls
- the drop glue is one of the five matched here
- the `BufWriter` drop is registered as that std function
- the `Option<BufWriter<File>>` drop equals the one this probe compiles

The record types of the other 36 writers are not identified here.

## Build shape

Two rules add to those in the [disable worker](../RE-012-node115-node-disabler-launch/README.md)
and [checkpoint worker](../RE-012-node115-node-checkpoint-worker/README.md) packets:

- In the probe each codegen unit has its own copy of the drop glue. If a unit
  holds only one call, LLVM inlines it. The writer's unit
  therefore needs a second generic user, here `renew`.
- A value moved out of a struct in place keeps the struct on the stack. The
  target shows this for the writer and time pair, modelled as `Line`.

## Checks

[rebuild.py](rebuild.py) uses the checks of the checkpoint worker packet and adds
the floating-point constants 1e9, infinity and 60, and the copies. All 42 operands
of the first four bodies are resolved. Each of their 1,143 code bytes changed
alone is rejected. Tests redirect operands of the first bodies and of copies, and
give two copies one line writer. Two builds in different directories agree.

## Limits

- The probe does not reproduce Location lines or columns. Only the path is equal.
- `observe`, `rolled`, `Liner::new`, the file opener `0x14c3950`, the line writer
  and the flag are stand-ins. The probe's opener is 301 bytes, the target's 354.
  The target's line writer emits JSON; the probe formats with `Debug`.
- The meaning of the three key words, of the flag and all names are ours.
- Writer copies are counted as Foundation because that crate holds their source,
  although other crates instantiate them.
- Unwind tables are not compared. No gate is requested.

## Reproduce

The build needs rustc 1.95.0 and the crates in `probe/Cargo.lock`.

```sh
p=research/work-items/RE-012-node115-abci-latency-record
bash "$p/build.sh" work/abci-latency-record
python3 -B "$p/rebuild.py" --objects work/abci-latency-record --check
python3 -B -m unittest -v tests.test_node_runtime_abci_latency_record_115
```

Next question: which record type does each of the 37 line writers serialize?
Several, like `0x50e6e50`, are also 388 bytes.

# RE-012: What source gives the node #115 JSON line writers?

- Component: `foundation`, called by `node-runtime` and other crates, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

[probe/](probe) reproduces two functions in full outside their relocation fields.

| Function | Address | Bytes | Occurrences |
| --- | --- | ---: | ---: |
| JSON line writer, one per record type | `0x50e6e50` | 388 | 30 |
| Line append with a timed flush | `0x14c37f0` | 171 | 1 |

That is 31 windows and 11,811 bytes. They are relocation-qualified, not
raw-equal. None was registered before.

```rust
fn put<T: Serialize>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    match serde_json::to_string(record) {
        Ok(mut text) => liner.text(*now, &mut text),   // pushes '\n', then line()
        Err(err) => drop(err),
    }
}

fn line(&mut self, now: NaiveDateTime, data: &[u8]) {
    if let Err(err) = self.file().write_all(data) {    // 0x14c3950, 16 KiB buffer
        drop(err);
    }
    if self.gate.due(now) {                            // +0x38, 0x154ce40
        self.flush();
    }
}
```

- A record that cannot be serialized is dropped without a report.
- A failed write or flush is also ignored. The caller never learns of it.
- The text is compact JSON from `serde_json` with one line feed.

28 of the 30 line writers are called by one of the 37 record writers of the
[latency record packet](../RE-012-node115-abci-latency-record/README.md). The
callers of `0x25f4be0` and `0x50e2f80` are not traced here. The other nine record
writers call larger line writers, which presumably contain their serializer.

## Copies

[records.json](records.json) lists every copy with the operands that are its own:

- its serializer, a complete function that no other copy calls
- its crate's drop of `io::Error`, equal to the one this probe compiles

All other operands lead to the same functions as in the first copy.

## Build shape

- The time is copied before the append because the flush gate is in another
  codegen unit. In the same unit LLVM sees that it only reads the time.
- `RawVec` growth keeps its size and alignment arguments only if the unit also
  grows a vector of another element size.

## Checks

[rebuild.py](rebuild.py) uses the checks of the latency record packet. All 19
operands are resolved, and each of 483 code bytes changed alone is rejected.
Tests redirect every operand of both functions and of one copy, give two copies
one serializer, and change the line feed. The probe also reproduces the sampler
and record writer of the other packet.

## Limits

- `Gate::due`, `Liner::new` and the file opener are stand-ins.
- Names are ours. Which record type each serializer handles is not identified,
  except that `0x51c9fd0` is the latency record.
- Unwind tables are not compared. No gate is requested.

## Reproduce

The build needs rustc 1.95.0 and the crates in `probe/Cargo.lock`. The serde
crates come from `src/node-runtime/vendor`.

```sh
p=research/work-items/RE-012-node115-json-line-writer
bash "$p/build.sh" work/json-line-writer
python3 -B "$p/rebuild.py" --objects work/json-line-writer --check
python3 -B -m unittest -v tests.test_node_runtime_json_line_writer_115
```

Next question: what are the fields of the 30 record types? Their serializers,
starting with `0x51c9fd0`, name every key.

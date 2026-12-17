# RE-012: What do the tuple line writers of node #115 write?

- Component: `foundation`, called through record writers of several crates, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

[probe/](probe) reproduces five line writers in full outside their relocation
fields. One of them occurs twice. Each writes one JSON array per line.

| Address | Bytes | Record |
| --- | ---: | --- |
| `0x50e39e0` | 578 | `[time, {block, receipts, system_txs, read_precompile_calls, highest_precompile_address}]` |
| `0x50e50b0` | 578 | `[time, {hardfork_version, initial_height, height, scheduled_freeze_height, consensus_time, wall_clock_time}]` |
| `0x50e4c70` | 679 | `[null, number, {block, receipts, …}]`, the element of `0x50e39e0` |
| `0x50e32a0` | 712 | `["0x" + 32-byte hash, null, {blockNumber, index}]` |
| `0x50dfa20` | 819 | `["0x" + 32-byte hash, null, number]` |
| `0x50e5300` | 748 | `["0x" + 20-byte address, {coin, px, sz, side, time, …}]` |

That is six windows and 4,114 bytes. They are relocation-qualified, not
raw-equal. None was registered before.

The three `null` values are always written. In each case the source holds `()`
or another value that always serializes as a unit.

## The shared source

All six, and the 388-byte writer of the
[earlier packet](../RE-012-node115-json-line-writer/README.md), come from one generic:

```rust
pub fn put<T: Serialize>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    let _ = serde_json::to_string(record).map(|mut text| liner.text(*now, &mut text));
}
```

`0x50e32a0` narrows this. The earlier packet used a `match`, which gives the same
code for every other writer but swaps two stack slots here. Both slots have the
same use density (20 uses in 24 bytes, 10 in 12), so LLVM orders them by creation.
The target has the copy of the time first. Passing a closure to `Result::map`
gives that order. `.map(…).ok()` and `.map(…).unwrap_or_default()` also match, so
the discarding of the result is not determined. `match`, `if let`, `let else` and
a helper method do not match.

The integers are written by itoa 1.0.11, not by the 1.0.19 in
`src/node-runtime/vendor`. The newer release returns an offset from its
out-of-line part, and the calling code differs.

## Elements

[records.json](records.json) lists the keys that each element serializer passes
to `serde_json`, read from the target:

- `0x5af62f0`, an EVM block
- `0x51addb0`, a height status. The field offsets are 0 for
  `scheduled_freeze_height`, 0x10, 0x18 and 0x20 for the version, initial height
  and height, 0x28 and 0x34 for the two times.
- `0x5b57620`, a position in the chain
- `0x514c900`, a fill. Three more keys are written by out-of-line helpers
  (`0x5209e50`, `0x5209a80`, `0x5209e90`) and are not listed.

## Checks

[rebuild.py](rebuild.py) uses the checks of the latency record packet. All 81
operands of the five bodies are resolved, as are those of the copy. Each of 3,212
code bytes changed alone is rejected. Tests redirect every operand, and change
the `null` text and the copy's element. The probe also reproduces the 388-byte
writer.

## Limits

- The element serializers are stand-ins and are not reproduced here.
- Type names are ours. What the hashes identify is inferred only from the values.
- `base::to_hex` stands in for `impl_serde::serialize::to_hex_raw`.
- Unwind tables are not compared. No gate is requested.

## Reproduce

The build needs rustc 1.95.0 and the crates in `probe/Cargo.lock`. The serde
crates come from `src/node-runtime/vendor`. `probe/itoa-1.0.11` is the unchanged
crates.io source (archive SHA-256
`49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b`), without its
tests and benches.

```sh
p=research/work-items/RE-012-node115-tuple-line-writers
bash "$p/build.sh" work/tuple-line-writers
python3 -B "$p/rebuild.py" --objects work/tuple-line-writers --check
python3 -B -m unittest -v tests.test_node_runtime_tuple_line_writers_115
```

Next question: which function fills the height status that `0x50e50b0` writes?

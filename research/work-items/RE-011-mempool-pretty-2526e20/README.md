# RE-011 #3918: what do 0x2526e20, 0x462e6d0 and 0x5051e60 write?

- Component: evm. Dependency windows: serde_json 1.0.154, instantiated for a first-party map.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main 9f10183e49.
- Claim: observation for the three functions and their operands. Type and field names are inferences.

## Reproduce

From the repository root on Linux x86-64, with `work/` available.

```sh
q=research/work-items/RE-011-mempool-pretty-2526e20
(cd "$q" && sha256sum -c MANIFEST.sha256 && cargo +1.95.0 fetch --locked)
python3 -B "$q/census.py"                          # stored bodies against the node, no build
bash "$q/build.sh" mempool-a && bash "$q/build.sh" mempool-b
python3 -B "$q/census.py" work/mempool-a work/mempool-b
```

rustc 1.95.0, release profile, thin LTO, overflow checks, 8 codegen units, not incremental, prefixed jemalloc. The
probe is compiled and never run. `--write` refreshes `bodies.bin` and `census.json`, `--register` adds the windows.

## Evidence

VAs, ends exclusive: [0x2526e20,0x2527bdc), [0x462e6d0,0x462f48c), [0x5051e60,0x5052c1c), 3,516 bytes each. The first is called at
0x25943f4 in the map entry 0x25942e0, which the `EvmMempool` writer 0x275d490 calls at 0x275d4f6 with the key
`address_to_txs`; the next key there is `len`. The other two are called at 0x466e004 and 0x5085424 in the entries
0x466def0 and 0x5085310.

| Fact | Instruction in 0x2526e20 |
| --- | --- |
| two-state iterator, tag 2 is a ring of 48-byte pairs, else a B-tree | `cmp qword [rsp+0x20], 2` at 0x2526e60, `lea rcx, [rax+0x30]` at 0x2526f75 |
| the value is a vector of 0x160-byte rows | `imul rax, rax, 0x160` at 0x2527284 |
| a row is a date-time at 0 and a transaction at 0x10 | `collect_str` call at 0x2527456, `add rsi, 0x10` at 0x2527505 |
| the transaction is cloned to `rsp+0x1a0`, converted to `rsp+0x70`, written and dropped | calls at 0x2527514, 0x2527524, 0x2527534, 0x252753f |

The clone, convert, write and drop order is what serde derives for `#[serde(into = "...")]`. The two stack slots put
the wire value within 0x130 bytes, which leaves no room for a cached hash in it; a probe with a hash field has the same
859 instructions and a frame that is 0x20 bytes larger.

## Implementation and comparison

`src/main.rs` declares the record, the map and its iterator, and saves the record as pretty JSON. The iterator is a
struct around the two-state enum, as in
[RE-002-node115-state-tree-writers](../RE-002-node115-state-tree-writers/README.md). With the enum alone LLVM inlines the
B-tree `next`, which the node calls. `wire/src/lib.rs` has the signed transaction, a newtype over the alloy-consensus 1.7.3
`EthereumTxEnvelope`, and its written form.

Two clean builds agree. All 3,328 bytes outside the 47 four-byte operand fields are equal in each copy; before any
operand is placed 3,329, 3,330 and 3,364 of 3,516 bytes are equal. Unwind instructions, exception table and the four
`ser.rs` panic locations are equal.

Callees, compared with the bodies of the same build:

| Function | Node, per copy | Result |
| --- | --- | --- |
| `RawVec` growth, 30 calls | 0x231e050, 0x43bd910, 0x5963a10 | equal, 142 bytes |
| `Vec<u8>::extend_from_slice` | 0x2317660, 0x3d984d0, 0x5b2c010 | equal, 106 bytes |
| envelope clone | 0x22b38a0, 0x41f8060, 0x5acd160 | 620, 4,438 and 4,546 bytes. The second equals another copy in the build; the first is 623 here, the third is open |
| B-tree `Iter::next` | 0x23876e0, 0x37c3960, 0x5133d90 | differs here, 506 against 538; registered already |
| address writer, date-time `collect_str`, conversion, written form, its drop | see `census.json` | differ here; each has its own window |

Controls: every single-byte change outside the fields and both one-byte shifts are rejected. Without the MessagePack
writer of the same record (`--features control`) the function is 3,961 bytes, because `next` and the clone are inlined.

## Limits

The functions after `mempool_rmp` in `src/main.rs` are extra users of shared helpers. They only steer inlining and say nothing
about the node. The unit count is a build device. The address type is a stand-in: only its size and its separate
writer are established. No gate change.

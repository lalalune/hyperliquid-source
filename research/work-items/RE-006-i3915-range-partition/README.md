# RE-006 · Orderbook #3915 · The 226-byte gap between priority searches

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `61fd42282d`. Addresses are ELF virtual addresses. Static analysis only.

## Observation

The [mapped inventory](../RE-006-node115-orderbook-mapped-inventory/inventory.tsv)
flags `0x57f2fb0..0x57f3092` as an uncompared orderbook bracket. The two
[priority helpers](../RE-006-node115-priority-range/README.md) on either
side each have 390 bytes. The range builder at `0x4dce580` calls those
neighbors at `0x4dce692`, `0x4dce6cc`, `0x4dce6ea` and `0x4dce700`.

The middle FDE has a different caller. The [cache range path](../RE-012-node115-gossip-range-bounds/README.md)
calls `0x4dce320` at `0x5a5e1a7`. In its ring arm the first endpoint
goes to `0x57f2fb0` at `0x4dce3a4`. For the second endpoint the flag
selects either the same strict search at `0x4dce3b7` or the inclusive
search at `0x4dce3e3`. The middle FDE compares the first qword only,
including at `0x57f302e` and `0x57f306e`. Both binary searches use
24-byte strides.

## Reconstruction and limits

For unsigned sorted keys this is the number of keys strictly less than
the endpoint, including when a duplicate run straddles the wrap. A Rust
1.95.0 VecDeque partition_point specialization with a three-word row
reproduces all 226 bytes. The other words are opaque. The row type, all
possible callers and the runtime ordering invariant remain unknown.
Count one **rust-alloc dependency** and zero first-party bytes. This
resolves one mapped-inventory lead only. The older 159-row inference
and the open identity denominator are separate.

## Evidence

From the repository root run

```sh
d=research/work-items/RE-006-i3915-range-partition
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier follows each Rust wrapper's PLT32 symbol to its own ThinLTO
function in two fresh locked offline builds with `-Csave-temps -Crelocation-model=pie`.
Only the strict specialization is registered. Its STT_FUNC fills the
entire section with no relocations or masks. [Raw output](records.json)
and [log](offline.log) include the FDE comparison and eight call edges.
All 226 one-byte mutations, the inclusive variant and two swapped call
targets fail. The Rust test checks 72 length and head combinations with
eight endpoints each against linear counts. Registration checks every
shard before and after insertion. Replay checks the sole registered row.
The separate 554-byte priority range builder still needs a complete match.

# RE-002 · HIP-3 star state in the rmp-serde option reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope

Only `0x22a3a80` is under comparison for new credit. The historical
[HSE1](../RE-002-i3929-harness-same-extent-census/) record 920 has
232 raw agreements in this 241-byte FDE. The immediate at offset
12 differs. The raw object in [bodies.bin](bodies.bin) comes from
two independent builds of the
[batch 9 harness](../RE-007-node115-dex-registry-identity-batch-9/).
Its complete rmp-serde `deserialize_option` specialization for
`Hip3StarState` loads `0x8000000000000001` in r14 and increments
it on error. It agrees with 233 of 241 raw bytes, covering all 233
bytes outside the two four-byte compiler relocations. The two
operands stay zero and unresolved.

## Type and caller evidence

Four 241-byte compiler functions were considered. Only the option
visitor qualifies. Its [comparison](comparison.json) covers all 98
equal-length node .text FDEs. Two of the three qualifying FDEs were
already identified in batch 9, at source offset 109969. The node
guided candidate selection.

| Caller | Option | Short-read descriptor | Inner reader | Extent |
|---|---|---|---|---|
| `0x1c31270` | `0x22a3a80` | `0x641ccb0` | `0x193bac0` | 5,519 |
| `0x4ae7bd0` | `0x4d42b50` | `0x6497718` | `0x49545d0` | 5,519 |
| `0x33900c0` | `0x451cae0` | `0x64622f0` | `0x3205ae0` | 6,855 |

The caller references the option at operand 9,371. Each caller
references the `ss`, `schema`, `hip3_backstop_liquidator_state` and
`df` keys. The two larger caller FDEs still lack complete source
matches. The option references the short-read descriptor at offset
83 and the payload reader at 158. All three descriptors have an
independent pointer to the same 27-byte error message.

Both 5,519-byte payload readers match the rebuilt `any_inner` symbol
outside its fields and have the same `as` and `mes` keys. Only this
pair passes the displacement-only peer check. The last row is a
negative size control. Its caller and payload match the separate
[batch 11](../RE-007-node115-dex-registry-identity-batch-11/) records.
These controls check the three paths without counting any new
helper, peer, data or first-party bytes.

## Replay

The [offline log](offline.log) records two isolated builds and rejection
of corrupted bytes, shifted starts, omitted operands and crossed
references. The latter 12 controls still pass a field-only comparison.
The independent address checks reject them.

The comparison used the batch 9 ThinLTO import limit and existing
jemalloc archives through `JEMALLOC_OVERRIDE` to skip rebuilding C.
The commands below allow Cargo to build the pinned allocator by default.
The disabled final link only preserves compiler outputs. No target or
probe executable runs.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-hip3-star-option
prior=research/work-items/RE-007-node115-dex-registry-identity-batch-9
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
export CARGO_HOME="$tmp/empty" CARGO_BUILD_JOBS=2
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
for i in 1 2
do
  cargo +1.95.0 rustc --offline --locked --release -p alt_state_decode_bin \
    --manifest-path "$prior/harness/Cargo.toml" --target-dir "$tmp/build-$i" -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$tmp/build-$i/release/deps"
done
```

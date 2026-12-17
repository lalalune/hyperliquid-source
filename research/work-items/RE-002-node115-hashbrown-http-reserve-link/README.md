# RE-002 · HTTP raw-table reserve

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The 1,477-byte FDEs at 0x2e50be0 and 0x2e55ec0 retain their
[Wave 3](../RE-002-node115-zforks-wave3-byte-matches/) identifiers.
Placement improves 2,874 raw equal bytes to 2,954 of 2,954.

The locked harness builds both http 0.2.12 and 1.5.0. Each produces
the same unlinked hashbrown reserve_rehash code, relocation layout
and ten placements. Both methods reference one 16-byte control
constant twice and the same allocator, movement and panic helpers.
The [comparison](linked-comparison.json) records both object members.
Their equality leaves the crate-to-address assignment unresolved.

The compiler references the Rust sysroot location
`/rust/deps/hashbrown-0.16.1/src/raw/mod.rs`, line 37, column 40.
This distinguishes the overflow descriptor from the standalone
crate versions listed in the earlier census. Seven copies of the
message occur in the ELF. The [outside-reference search](../RE-002-node115-hashbrown-alloy-link/rebuild.py)
excludes all Wave 3 hashbrown ranges. All 68 disjoint FDEs found with
the same descriptor and panic helper agree on one message address.

The full comparison uses no masks. All 26 alternate destinations,
20 shifts by eight and 2,954 one-bit mutations fail. The
[field report](partial-comparison.json) has no unresolved entries.
The helper bodies and whole-package identity remain outside the count.

## Offline replay

Run the [HTTP map build procedure](../RE-002-node115-hashbrown-http-map-link/README.md#offline-replay)
through its locked Cargo build. Retain the same variables and repeat
in a second fresh root. No captured binary or probe is run.

```sh
packet=research/work-items/RE-002-node115-hashbrown-http-reserve-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/$target/release/deps"
```

The [offline log](offline.log) records both replays.

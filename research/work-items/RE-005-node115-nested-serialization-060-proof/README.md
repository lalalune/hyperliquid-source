# RE-005 #3907 · node #115 · nested-serialization-060

Linux x86-64, base b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Changes confined to this README, replay.py, offline.log and MANIFEST.sha256.

## Question and result

Can the fixed20 size path and the enclosing record's other collection branch
predict every unresolved field in the deque length-counter caller? The existing
RE-008-node115-vecdeque-entry-size-encode comparison reads destinations from
that caller and qualifies 16 relocation bytes. Here all four destinations
are derived outside the deque and scalar windows before comparison.

Coordinator candidate for existing node115-re008-vecdeque-entry-size-encode-5828000
(vendored), 0x5828000..0x5828154. The fresh cdylib remains 329/340 raw,
11 differences at offsets 40,41,241–243,330–332,336–338. All 324 ordinary
bytes and 16 independently predicted field bytes agree at target placement.
This is a field proof. No re-linked raw artifact, new membership, registry
change or gate credit. Scalar 0x5822b90..0x5822c44 is corroboration only
(175/180 raw in this build, 172 ordinary + 8 predicted, already independently
matched in RE-005-node115-bincode-fork-cross-cgu-reloc-placements).

## Observations

The counter/Cargo.toml under src/node115-fixed20-record-encoder has no
dependencies and points to ../../node115-varint-size-state/lib.rs. The parent
uses count_u64. This adapter tests checked accounting and has no original
symbol ABI claim. For actual compiler relocations replay uses the separate
RE-008 locked bincode 2.0.1 probe, its three documented fork changes and
release ThinLTO profile. The probe's synthetic prefix and Dt stand-in do
not establish production Rust types. No captured code runs.

* Within 0x4e09dd0, jne at 0x4e09eef splits calls at 0x4e09efb (map)
  and 0x4e09f0c (deque), supplying independent starts. The map calls
  0x5822b90 and 0x4eca960. The former is also the common destination of
  all four scalar calls in 0x5967e80 after its prefix step at 0x58223a0.
* That prefix helper and enclosing record agree on the write.rs 78:9
  Location and indirect overflow slot. The slot's RELATIVE addend lands
  on the 25-byte FDE 0x1681da0. No original panic symbol name inferred.
  Both rebuilt functions reference the very same Location and panic symbols.
* The deque sends [input+24] in RDX and encoder+16 in RSI to the counter,
  tests tag 8, and in the loop checks for unsigned overflow before adding
  20 and passing element+20 to the sibling map's field helper. The observed
  peer pairing supports the packed-time interpretation from RE-008. The
  deque length uses the same physical u64 counter as the fixed20 words.
  No inference about source usize versus u64 from that ABI alone.

| deque offset | ELF relocation | independent placement | signed field |
|---|---|---|---|
|40|PLT32|0x5822b90|−21660|
|241|PLT32|0x4eca960|−9820053|
|330|PC32|0x64b0ef0|13143458|
|336|GOTPCREL|0x64df520|13333452|

The log includes full build excerpts and original .rela.text rows. The
section-relative Dt call resolves via build .text + 0x3a0bc + 4 to its
function symbol. After resolution use destination minus 4 minus field VA
(local direct calls, Location, or GOT slot respectively). Compare signed
integers and every intervening byte without rewriting either image.
Unwind extents come from .eh_frame. The initial all-instructions-reachable
check failed on alignment at 0x58280b5. Replay requires unreachable
instructions to be NOPs and still compares their bytes. Intraprocedural
CFG assumes normal calls return except the terminal overflow call.
100 reachable instructions, one skipped NOP. Post-digest comparison
controls independently invert each bit in each input window (2720 + 1440).

## Replay from repository root

Only the first command needs registry access on a cold cache.

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-vecdeque-entry-size-encode/harness/fetch/Cargo.toml
make doctor
make verify
CARGO_TARGET_DIR=$PWD/work/060counter cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-fixed20-record-encoder/counter/Cargo.toml
p=research/work-items/RE-005-node115-nested-serialization-060-proof
python3 -B "$p/replay.py" >work/060-replay.log
diff -u "$p/offline.log" work/060-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The child frozen_native_state_rows test passed. On initial 9db3ecb8ae
make verify rejected the unrelated perp_trade_limits.rs digest. After
Boat sync it passed on 453fee8003. A 120-second retry on the listed base
timed out during packet verification. No external packet was changed.

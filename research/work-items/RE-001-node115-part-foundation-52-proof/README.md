# RE-001 #3906 · foundation 52 · tracker events

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Boat base `58f0dc0c180a13aa7c26e256ddbf88e29e83e997`. Static offline reads only.

## Observations

The prior overflow-event-identity packet covers the recorder and reset plus two
collection conversions. Its arithmetic examples do not explain the following
eight calls. The FDE index and the actual pcrel sdata4 start and range fields
in .eh_frame agree. Each row has two decoded calls through slot 0x64e4ea8
(R_X86_64_RELATIVE addend 0x4524e40).

| Caller FDE | EDI | line 107 | line 123 |
| --- | --- | --- | --- |
| 0x27606d0 | 10 | 0x276096b | 0x2760b15 |
| 0x2760bc0 | 11 | 0x2760e5b | 0x2761005 |
| 0x5afa7f0 | 10 | 0x5afaa88 | 0x5afac37 |
| 0x5afadd0 | 11 | 0x5afb068 | 0x5afb217 |

RSI resolves via RIP-relative LEA to two pairs of Locations. Relocated file
pointers and lengths give `l1/src/abci/hash_signature_tracker.rs` at 107:28
and 123:32 in both pairs. The recorder loads 16 bytes and a u32 at +16
and calls 0x3cded00 at 0x4524ea2. The column is absent from Site.

* At 107 a 64-bit NEG followed by JO bypasses the event and cleanup for
  0x8000000000000000. Zero reaches the recorder before TEST/JE skips the
  call through the free slot. Calling this word a capacity is plausible
  from the shift by five and free, but the implementation leaves it raw.
* At 123 the two 16-byte loads from rsp+0x130 (second pair +0x170) and
  the next 16 bytes compare against rsp+0x190 and +0x1a0. PCMPEQB twice,
  PAND, PMOVMSKB and CMP/JE skip exactly the event on mask 0xffff.
  Therefore any differing byte reports. Both sites can write the same key.

## Implementation and limits

Independent Rust under src/node115-overflow-event adds tracker.rs and a
crate-private explicit Site write to the existing LazyLock and parking_lot
0.12.3 RwLock in overflow_event.rs. This preserves the target file and line
without changing the track_caller path. lib.rs exports the two edge methods.
adaptive_map.rs retains the deque/tree implementation. Twelve Kind variants
cannot exercise its 64-key promotion via this recorder. The insert remains
unmatched in this crate despite a separate stand-in match in
RE-001-node115-foundation-l1map-insert-inlined. No new dependencies.

Each decision assumes control reached its block. Tracker names are inferred.
No claim about the upstream helpers, data meanings, reachability of arbitrary
words, cleanup implementation, whole callers, or runtime equivalence. No new
registerable byte windows or gate changes. The four caller starts are leads
for the coordinator.

## Replay from repository root

```sh
make doctor
make verify
p=research/work-items/RE-001-node115-part-foundation-52-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
CARGO_BUILD_JOBS=2 RUSTUP_TOOLCHAIN=1.95.0 python3 research/work-items/RE-001-node115-overflow-event-identity/replay.py
```

offline.log captures verify.py including the release Rust tests
(`cargo +1.95.0 test --release --locked --offline -j2 --manifest-path src/node115-overflow-event/Cargo.toml`).
Capstone disassembles from each FDE start. The verifier checks local branches,
operands, destinations and Locations and rejects three independent bit flips
per caller in decoded target input after digest verification. No normalization.
tests/tracker.rs exercises the sentinel and neighbors, zero, 64 one-bit word
changes, every single mismatch position, all 65,536 resulting masks per kind,
replacement, isolation and reset. This compares Rust with static branch
semantics, without executing node code. Cargo warns of an unused autocfg patch.

regression.log preserves compact negative results and the existing comparison
summary. Sharing a helper in the original recorder lost its 369-byte match,
so the original write expression remains intact. The first mask sweep ended
on equality and left 107 in K11. The isolation test now establishes a mismatch
explicitly. The existing probe again matches four relocation-qualified windows
(2,004 bytes total, 86 fields), all previously credited.

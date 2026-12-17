# RE-012 · Transport formatter placements · Issue #3911

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `133e3d697` with the transport greeting decoder change.
All coordinates are linked ELF virtual addresses. Static analysis only.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) covers two independent ThinLTO builds, a Rust literal test and Python corruption checks.
- Proof of change: 21 existing transport FDEs, 551 bytes. The unplaced objects gave 463 equal bytes and 21 normalized-only bodies. After placing 22 PC32 references all 551 bytes match, with 21 raw-equal bodies and no residual masks. No new extent or gate credit.
- Runtime logs: [Build comparisons](offline.log), [unplaced objects, references and controls](records.json), [placed code](placed.hex).

The driver builds the six [wave-three descriptions](../../../src/node115-first-party-byte-census/src/expecting_wave3.rs),
two [alert visitor descriptions](../RE-012-node115-stream-c-byte-matches/lib.rs)
and [BroadcastGroup](../../../src/net-utils/src/gossip/greeting.rs) Debug from
Rust. The comparator accepts only a complete STT_FUNC for each symbol and
checks the full `.eh_frame` extent for each of the 21 placements.

For the 20 visitor copies the compiler emitted one PC32 field at +14,
addend -4. The predicted address comes from searching all of `.rodata`
for the compiler's literal. Longer serde diagnostics ending in a count
of elements are separate strings. Exactly one remaining occurrence is
required. Each visitor also occurs in at least one relative relocation
after a zero-sized, alignment-one vtable header (30 slots total).
The table association is consistent with serde Expected. It does not
uniquely identify the type of every caller.

For `0x2b415d0` the two fields are +20 and +27. Four contiguous
`DefaultSplitClientBlocks` pairs exist. The independent outer formatter
at `0x2b40880` loads the type string at `0x606b64` and the group table
at `0x644a628`. Its +24 method resolves to this FDE. Predicting the
nearest pair to the type name selects `0x606b92` and `0x606b99`.
This locality rule is a hypothesis tested against both operands.
The target displacements of the 21 bodies never enter prediction.
The separate TcpId literal is ambiguous and remains unplaced.

The replay applies S + A - P to the compiler fields before reading
the corresponding target functions. It rejects 22 one-byte destination
shifts and 86 alternate placements. Tests corrupt all 551 source bytes,
check ambiguity and reject duplicate extents. All prior candidates are
retained in the registry. This comparison leaves the indirect writer
implementation, whole vtables, final linker layout, unwind identity
and other transport bodies open. Next find a separate reference to the
standalone TcpId string.

## Reproduce

Python 3.12.3, rustc 1.95.0 (59807616e 2026-04-14), edition 2021 driver,
opt-level 3, checked overflow, ThinLTO, tikv-jemallocator 0.6.0.
From the repository root with the locked dependencies cached, run

```sh
P=research/work-items/RE-012-node115-transport-visitor-placement
(cd "$P" && sha256sum -c MANIFEST.sha256)
for d in build independent; do
  export CARGO_TARGET_DIR="$PWD/work/transport3911/$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --offline --locked --release --manifest-path "$P/Cargo.toml" -- -Ccodegen-units=1
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path "$P/Cargo.toml"
python3 -B -m unittest -v tests.test_transport_visitor_placement_115
```

The recorded object symbols come from the offline build on `61a87d112`.
The Cargo path change for `node115-owned-cstring` in `e3b40e914` changed
the Rust symbol hashes on replay. The verifier checks the full mangled
name except for its terminal 16 hexadecimal hash digits. It still checks
all code bytes, relocation fields and comparison results. No additional
byte mask is applied.

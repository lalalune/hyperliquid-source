# RE-012 · Stream peer address · Issue #3911

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `transport`. Baseline `1e03791c3`. Can all four linker fields
in `Stream::peer_addr` be predicted without decoding the target operands?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) covers two locked builds, replay and corruption checks.
- Proof of change: [The compiler output and predictions](records.json) reproduce
  the [original](../RE-012-node115-tcp-stream-polls/records.json) 94/110
  equal bytes. [Independent placement](placed.hex) gives 110/110 for the
  full FDE `0x4784e20..0x4784e8e`. No additional coverage interval.
- Runtime logs: [Static comparison](offline.log). No captured program ran.

The Rust driver takes the address of the net-utils method. It opens no
socket. Replay checks a complete STT_FUNC, compares its relocation set to
the prior object, and applies the emitted addend of -4 at each field.

| Offset | Operand evidence outside this FDE |
| --- | --- |
| 23 | A single FF 15 call to the dynamic getpeername slot at 0x5c8b7ee belongs to the FDE starting at 0x5c8b7a0. |
| 91 | Eleven complete 100-byte FDEs match the previously reconstructed anyhow conversion outside its five linker fields. The closest to this method is 0x4775ea0. |
| 100 | Eight records share Tokio poll_evented.rs line 302, column 26. The separate panic path at 0x5a662d7 selects 0x64c5840. Its containing FDE also calls this method at 0x5a66010 and 0x5a69734. |
| 106 | The same panic path uses GOT slot 0x64df830. The relative relocation points to 0x1680c10, which references the Option unwrap failure literal. |

Proximity of the conversion and reuse of the caller's panic records are
placement hypotheses tested by the final unmasked comparison. Tests change
each object byte, substitute all other candidate addresses and perturb each
destination. The five 4-byte masks apply only to finding conversion copies.
No byte in the placed peer function is masked. Rust symbol names use the
prior packet's `stable` normalization for private suffixes and crate hashes.
This does not establish identity of the callees, unwind data or whole ELF.

## Offline reproduction

From the repository root with the pinned compiler and cached packages,
repeat with a second empty target directory for an independent build.

```sh
D=research/work-items/RE-012-node115-transport-peer-placement
export CARGO_TARGET_DIR="$PWD/work/peer-build"
RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --offline --locked --release --manifest-path "$D/Cargo.toml" -- -Ccodegen-units=1
python3 -B "$D/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
python3 -B -m unittest -v tests.test_transport_peer_placement_115
(cd "$D" && sha256sum -c MANIFEST.sha256)
```
